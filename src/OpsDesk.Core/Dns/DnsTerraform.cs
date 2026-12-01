using System.Diagnostics;
using System.Text.Json;

namespace OpsDesk.Core.Dns;

/// <summary>One record read from a Terraform state document. Read-only; never applied.</summary>
public sealed record DnsTerraformRecord(string Name, string Type, string Content, int Ttl = 0, bool Proxied = false, int? Priority = null);

public sealed record DnsTerraformDiff(
    DnsRecordInfo? Live,
    DnsTerraformRecord? Terraform,
    string State)
{
    public bool IsDrift => State is "Differs from Terraform" or "Not in Terraform";
}

public sealed record DnsTerraformDriftReport(
    int Matches,
    int Differs,
    int NotInTerraform,
    int NotInLive,
    IReadOnlyList<DnsTerraformDiff> Rows,
    string Summary)
{
    public bool HasDrift => Differs > 0 || NotInTerraform > 0;
}

/// <summary>Parses `terraform show -json` and compares its DNS resources with a live zone. No commands that mutate state.</summary>
public static class DnsTerraformDrift
{
    public static IReadOnlyList<DnsTerraformRecord> ParseState(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return [];
        try
        {
            using JsonDocument doc = JsonDocument.Parse(json);
            List<DnsTerraformRecord> records = [];
            if (doc.RootElement.TryGetProperty("values", out JsonElement values)
                && values.TryGetProperty("root_module", out JsonElement root))
                WalkModule(root, records);
            return records;
        }
        catch (JsonException)
        {
            return [];
        }
    }

    private static void WalkModule(JsonElement module, List<DnsTerraformRecord> records)
    {
        if (module.TryGetProperty("resources", out JsonElement resources) && resources.ValueKind == JsonValueKind.Array)
            foreach (JsonElement resource in resources.EnumerateArray())
                if (FromResource(resource) is { } record) records.Add(record);

        if (!module.TryGetProperty("child_modules", out JsonElement children) || children.ValueKind != JsonValueKind.Array) return;
        foreach (JsonElement child in children.EnumerateArray()) WalkModule(child, records);
    }

    private static DnsTerraformRecord? FromResource(JsonElement resource)
    {
        string type = Str(resource, "type").ToLowerInvariant();
        if (!resource.TryGetProperty("values", out JsonElement v) || v.ValueKind != JsonValueKind.Object) return null;
        string? kind = type switch
        {
            "cloudflare_record" or "cloudflare_dns_record" => "cloudflare",
            "aws_route53_record" => "route53",
            "digitalocean_record" => "digitalocean",
            "hetznerdns_record" => "hetzner",
            "porkbun_dns_record" => "porkbun",
            "desec_dns_rrset" or "desec_dns_record" => "desec",
            "bunny_dns_record" => "bunny",
            _ => null
        };
        if (kind is null) return null;

        string name = Str(v, "name");
        string rtype = Str(v, "type").ToUpperInvariant();
        string content = Str(v, "content");
        if (content.Length == 0) content = Str(v, "value");
        if (content.Length == 0 && v.TryGetProperty("records", out JsonElement rows) && rows.ValueKind == JsonValueKind.Array)
        {
            List<string> values = rows.EnumerateArray().Where(e => e.ValueKind == JsonValueKind.String).Select(e => e.GetString() ?? "").Where(s => s.Length > 0).ToList();
            content = string.Join(" ", values);
        }
        if (content.Length == 0 && v.TryGetProperty("alias", out JsonElement alias) && alias.ValueKind == JsonValueKind.Array)
        {
            JsonElement first = alias.EnumerateArray().FirstOrDefault();
            if (first.ValueKind == JsonValueKind.Object) content = Str(first, "name");
            if (rtype.Length == 0) rtype = "ALIAS";
        }
        if (name.Length == 0 || rtype.Length == 0 || content.Length == 0) return null;

        int ttl = Int(v, "ttl") ?? 0;
        bool proxied = Bool(v, "proxied");
        int? priority = Int(v, "priority");
        return new DnsTerraformRecord(name, rtype, content, ttl, proxied, priority);
    }

    public static DnsTerraformDriftReport Compare(
        IReadOnlyList<DnsRecordInfo> live,
        IReadOnlyList<DnsTerraformRecord> terraform,
        string zoneName)
    {
        string zone = zoneName.TrimEnd('.').ToLowerInvariant();
        List<DnsTerraformDiff> rows = [];
        var matchedState = new HashSet<int>();
        int differs = 0;
        int notInTerraform = 0;

        foreach (DnsRecordInfo record in live.Where(r => r.Type is not ("NS" or "SOA")))
        {
            string name = Relative(record.Name, zone);
            string content = Canon(record.Content);
            int index = Find(terraform, name, record.Type, content, zone);
            if (index >= 0)
            {
                DnsTerraformRecord state = terraform[index];
                matchedState.Add(index);
                bool diff = (state.Ttl > 0 && record.Ttl > 0 && state.Ttl != record.Ttl)
                    || state.Proxied != record.Proxied
                    || !string.Equals(Canon(state.Content), content, StringComparison.OrdinalIgnoreCase);
                if (diff) differs++;
                rows.Add(new(record, state, diff ? "Differs from Terraform" : "Matches Terraform"));
            }
            else
            {
                notInTerraform++;
                rows.Add(new(record, null, "Not in Terraform"));
            }
        }

        List<int> unmatched = terraform.Select((r, i) => (r, i)).Where(x => !matchedState.Contains(x.i)).Select(x => x.i).ToList();
        foreach (int index in unmatched) rows.Add(new(null, terraform[index], "Not in live DNS"));
        string summary = $"{(rows.Count(r => r.State == "Matches Terraform"))} match · {differs} differ · {notInTerraform} not in Terraform · {unmatched.Count} only in Terraform";
        return new(rows.Count(r => r.State == "Matches Terraform"), differs, notInTerraform, unmatched.Count, rows, summary);
    }

    private static int Find(IReadOnlyList<DnsTerraformRecord> records, string name, string type, string content, string zone)
    {
        for (int i = 0; i < records.Count; i++)
        {
            DnsTerraformRecord candidate = records[i];
            if (!string.Equals(candidate.Type, type, StringComparison.OrdinalIgnoreCase)) continue;
            if (!string.Equals(Relative(candidate.Name, zone), name, StringComparison.OrdinalIgnoreCase)) continue;
            if (!string.Equals(Canon(candidate.Content), content, StringComparison.OrdinalIgnoreCase)) continue;
            return i;
        }

        // A rename-only TTL/proxy difference should still pair by name+type when exactly one candidate exists.
        List<int> sameName = records.Select((r, i) => (r, i))
            .Where(x => string.Equals(x.r.Type, type, StringComparison.OrdinalIgnoreCase)
                && string.Equals(Relative(x.r.Name, zone), name, StringComparison.OrdinalIgnoreCase))
            .Select(x => x.i).ToList();
        return sameName.Count == 1 ? sameName[0] : -1;
    }

    private static string Relative(string name, string zone)
    {
        string value = name.Trim().TrimEnd('.').ToLowerInvariant();
        if (value is "@" or "") return "@";
        if (zone.Length > 0 && value.EndsWith("." + zone, StringComparison.Ordinal)) return value[..^(zone.Length + 1)];
        if (zone.Length > 0 && value == zone) return "@";
        return value;
    }

    private static string Canon(string value) => DnsEmailRecords.Unquote(value).Trim().TrimEnd('.');

    private static string Str(JsonElement e, string name) =>
        e.TryGetProperty(name, out JsonElement v) && v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : "";

    private static bool Bool(JsonElement e, string name) =>
        e.TryGetProperty(name, out JsonElement v) && v.ValueKind is JsonValueKind.True;

    private static int? Int(JsonElement e, string name) =>
        e.TryGetProperty(name, out JsonElement v) && v.ValueKind == JsonValueKind.Number && v.TryGetInt32(out int value) ? value : null;
}

/// <summary>Local-only Terraform state loader. It runs `terraform show -json`; never plan, apply or state mutations.</summary>
public static class DnsTerraformRunner
{
    public static async Task<(IReadOnlyList<DnsTerraformRecord> Records, string? Error)> LoadAsync(
        string path,
        TimeSpan? timeout = null,
        CancellationToken ct = default)
    {
        string value = (path ?? "").Trim();
        if (value.Length == 0) return ([], "Choose a Terraform state file or working directory.");
        if (value.Contains("://", StringComparison.Ordinal)) return ([], "Only local state files or working directories are supported.");

        try
        {
            string full = Path.GetFullPath(value);
            if (File.Exists(full))
                return (DnsTerraformDrift.ParseState(await File.ReadAllTextAsync(full, ct).ConfigureAwait(false)), null);
            if (!Directory.Exists(full)) return ([], "The path does not exist.");
            return await RunShowAsync(full, timeout ?? TimeSpan.FromSeconds(30), ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return ([], ex.Message);
        }
    }

    private static async Task<(IReadOnlyList<DnsTerraformRecord>, string?)> RunShowAsync(string directory, TimeSpan timeout, CancellationToken ct)
    {
        var start = new ProcessStartInfo("terraform", "show -json")
        {
            WorkingDirectory = directory,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };
        try
        {
            using Process process = new() { StartInfo = start };
            process.Start();
            using CancellationTokenSource linked = CancellationTokenSource.CreateLinkedTokenSource(ct);
            linked.CancelAfter(timeout);
            string output = await process.StandardOutput.ReadToEndAsync(linked.Token).ConfigureAwait(false);
            string error = await process.StandardError.ReadToEndAsync(linked.Token).ConfigureAwait(false);
            await process.WaitForExitAsync(linked.Token).ConfigureAwait(false);
            if (process.ExitCode != 0) return ([], $"terraform show -json exited {process.ExitCode}: {Trim(error)}");
            return (DnsTerraformDrift.ParseState(output), null);
        }
        catch (OperationCanceledException) { return ([], "terraform show -json timed out."); }
        catch (System.ComponentModel.Win32Exception ex) { return ([], "terraform is not installed or not on PATH: " + ex.Message); }
    }

    private static string Trim(string value) => value.Length <= 240 ? value.Trim() : value[..240].Trim() + "…";
}
