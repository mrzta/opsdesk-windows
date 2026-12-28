using System.Diagnostics;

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
}

/// <summary>Parses `terraform show -json` and compares its DNS resources with a live zone. No commands that mutate state.</summary>
public static class DnsTerraformDrift
{
    public static IReadOnlyList<DnsTerraformRecord> ParseState(string? json) =>
        DnsCore.Call("terraformParse", new() { ["state"] = json }, DnsCoreJson.Default.IReadOnlyListDnsTerraformRecord)!;

    public static DnsTerraformDriftReport Compare(
        IReadOnlyList<DnsRecordInfo> live,
        IReadOnlyList<DnsTerraformRecord> terraform,
        string zoneName)
    {
        DnsTerraformComparison result = DnsCore.Call("terraformCompare", new()
        {
            ["live"] = DnsCore.Node(live, DnsCoreJson.Default.IReadOnlyListDnsRecordInfo),
            ["terraform"] = DnsCore.Node(terraform, DnsCoreJson.Default.IReadOnlyListDnsTerraformRecord),
            ["zoneName"] = zoneName
        }, DnsCoreJson.Default.DnsTerraformComparison)!;
        List<DnsTerraformDiff> rows = result.Rows.Select(row => new DnsTerraformDiff(
            row.Live is { } i ? live[i] : null, row.Terraform is { } j ? terraform[j] : null, row.State)).ToList();
        return new(result.Matches, result.Differs, result.NotInTerraform, result.NotInLive, rows, result.Summary);
    }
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
