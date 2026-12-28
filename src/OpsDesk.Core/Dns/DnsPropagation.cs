using System.Text;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.NativeInterop;
using System.Text.Json;

namespace OpsDesk.Core.Dns;

public sealed record DnsObservation(string Resolver, string Role, DnsQueryResult Result)
{
    /// <summary>Alias that keeps UI code free of the blocked Task.Result-looking member name.</summary>
    public DnsQueryResult QueryResult => Result;
}

public sealed record DnsPropagationReport(
    string Name,
    string Type,
    IReadOnlyList<DnsObservation> Observations,
    bool Consistent,
    IReadOnlyList<string> Differences);

/// <summary>Read-only comparison across public resolvers and an optional SSH host's authoritative view.</summary>
public static class DnsPropagation
{
    public static readonly (string Label, string Resolver)[] PublicResolvers =
    [
        ("Cloudflare 1.1.1.1", "1.1.1.1"),
        ("Google 8.8.8.8", "8.8.8.8"),
        ("Quad9 9.9.9.9", "9.9.9.9")
    ];

    private static readonly HashSet<string> QueryTypes = new(StringComparer.OrdinalIgnoreCase)
    {
        "A", "AAAA", "CNAME", "MX", "TXT", "NS", "CAA", "SRV", "DS", "DNSKEY"
    };

    public static string ValidateType(string? type)
    {
        if (RustCore.TryNormalizeDnsType(type, out string nativeType) && QueryTypes.Contains(nativeType))
            return nativeType;

        string value = (type ?? "").Trim().ToUpperInvariant();
        if (!QueryTypes.Contains(value)) throw new ArgumentException("Unsupported DNS record type.", nameof(type));
        return value;
    }

    public static async Task<DnsPropagationReport> ComparePublicAsync(
        IDnsQueryClient client,
        string domain,
        string type,
        CancellationToken ct = default,
        bool includeSystemResolver = true)
    {
        string name = DnsNames.ValidateDomain(domain);
        string recordType = ValidateType(type);
        var observations = new List<DnsObservation>();
        if (includeSystemResolver && (recordType is "A" or "AAAA"))
        {
            try
            {
                var family = recordType == "A"
                    ? System.Net.Sockets.AddressFamily.InterNetwork
                    : System.Net.Sockets.AddressFamily.InterNetworkV6;
                System.Net.IPAddress[] addresses = await System.Net.Dns.GetHostAddressesAsync(name, ct);
                var answers = addresses.Where(a => a.AddressFamily == family)
                    .Select(a => new DnsAnswer(name, recordType, 0, a.ToString())).ToList();
                observations.Add(new DnsObservation("OS resolver", "system",
                    new DnsQueryResult(name, recordType, 0, false, false, answers, [])));
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                observations.Add(new DnsObservation("OS resolver", "system",
                    new DnsQueryResult(name, recordType, -1, false, false, [], [], ex.Message)));
            }
        }

        using SemaphoreSlim gate = new(3);
        await Task.WhenAll(PublicResolvers.Select(async resolver =>
        {
            await gate.WaitAsync(ct);
            try
            {
                DnsQueryResult result = await client.QueryAsync(name, recordType, resolver.Resolver, ct);
                lock (observations) observations.Add(new DnsObservation(resolver.Label, "public", result));
            }
            catch (Exception ex)
            {
                lock (observations) observations.Add(new DnsObservation(resolver.Label, "public",
                    new DnsQueryResult(name, recordType, -1, false, false, [], [], ex.Message)));
            }
            finally
            {
                gate.Release();
            }
        }));
        return Build(name, recordType, observations);
    }

    private static DnsPropagationReport Build(string name, string type, IReadOnlyList<DnsObservation> observations)
    {
        var differences = new List<string>();
        string[] successful = observations.Where(o => o.Result.Success).Select(Signature).Distinct(StringComparer.Ordinal).ToArray();
        if (successful.Length > 1)
            differences.Add("Public resolvers return different answer sets.");
        if (observations.Any(o => !o.Result.Success))
            differences.Add("At least one resolver failed or timed out; result is incomplete.");
        return new DnsPropagationReport(name, type, observations, differences.Count == 0, differences);
    }

    private static string Signature(DnsObservation observation) =>
        string.Join('|', observation.Result.Answers.Select(a => Normalize(a.Data)).Order(StringComparer.Ordinal));

    public static string Normalize(string value) => (value ?? "").Trim().TrimEnd('.').ToLowerInvariant();

    /// <summary>Read-only authoritative NS inventory on the selected host; never mutates DNS.</summary>
    public static string BuildHostProbe(string domain, string type)
    {
        string name = DnsNames.ValidateDomain(domain);
        string recordType = ValidateType(type);
        string qName = RemoteActionCommands.ShellQuote(name);
        string qType = RemoteActionCommands.ShellQuote(recordType);
        return $$"""
            if ! command -v dig >/dev/null 2>&1; then printf '@@DNS|ERROR|dig is not installed on this host\n'; exit 0; fi
            ns_list=$(dig +short NS {{qName}} 2>/dev/null | sed 's/\.$//')
            if [ -z "$ns_list" ]; then printf '@@DNS|ERROR|No authoritative NS records found\n'; exit 0; fi
            for ns in $ns_list; do
              ips=$(dig +short A "$ns" 2>/dev/null)
              if [ -z "$ips" ]; then printf '@@DNS|ERROR|Could not resolve NS %s\n' "$ns"; continue; fi
              for ip in $ips; do
                printf '@@DNS|NS|%s|%s\n' "$ns" "$ip"
                dig +short {{qType}} {{qName}} @"$ip" 2>/dev/null | sed "s/^/@@DNS|ANS|$ns|/"
                printf '@@DNS|END|%s\n' "$ns"
              done
            done
            case {{qType}} in
              A|AAAA)
                if command -v getent >/dev/null 2>&1; then
                  getent ahosts {{qName}} 2>/dev/null | awk '{print $1}' | sort -u | sed 's/^/@@DNS|SYS|getent|/'
                fi
                if command -v resolvectl >/dev/null 2>&1; then
                  resolvectl query {{qName}} 2>/dev/null | grep -Eo '([0-9]{1,3}\.){3}[0-9]{1,3}|[0-9A-Fa-f:]*:[0-9A-Fa-f:]+' | sort -u | sed 's/^/@@DNS|SYS|resolvectl|/'
                fi
                ;;
            esac
            """.Replace("\r\n", "\n");
    }

    /// <summary>Parses the host probe; missing or malformed rows stay unknown.</summary>
    public static IReadOnlyList<DnsObservation> ParseHostProbe(string? output, string domain, string type)
    {
        string name = DnsNames.ValidateDomain(domain);
        string recordType = ValidateType(type);
        string? native = RustCore.ParseDnsHostProbe(output ?? string.Empty, name, recordType);
        if (!string.IsNullOrWhiteSpace(native))
        {
            try
            {
                using JsonDocument document = JsonDocument.Parse(native);
                if (document.RootElement.ValueKind == JsonValueKind.Array)
                {
                    var parsed = new List<DnsObservation>();
                    foreach (JsonElement item in document.RootElement.EnumerateArray())
                    {
                        string resolver = item.TryGetProperty("resolver", out JsonElement r) ? r.GetString() ?? "host" : "host";
                        string role = item.TryGetProperty("role", out JsonElement rr) ? rr.GetString() ?? "error" : "error";
                        int status = item.TryGetProperty("status", out JsonElement s) && s.TryGetInt32(out int code) ? code : -1;
                        bool authoritative = item.TryGetProperty("authoritative", out JsonElement a) && a.ValueKind == JsonValueKind.True;
                        bool authenticated = item.TryGetProperty("authenticated", out JsonElement ad) && ad.ValueKind == JsonValueKind.True;
                        string? error = item.TryGetProperty("error", out JsonElement e) && e.ValueKind == JsonValueKind.String ? e.GetString() : null;
                        IReadOnlyList<DnsAnswer> answers = ReadNativeAnswers(item, "answers", name, recordType);
                        IReadOnlyList<DnsAnswer> authority = ReadNativeAnswers(item, "authority", name, recordType);
                        parsed.Add(new DnsObservation(resolver, role,
                            new DnsQueryResult(name, recordType, status, authoritative, authenticated, answers, authority, error)));
                    }
                    return parsed;
                }
            }
            catch (JsonException) { }
        }

        var byResolver = new Dictionary<string, (string Ip, List<DnsAnswer> Answers, bool Ended)>(StringComparer.Ordinal);
        var system = new Dictionary<string, List<DnsAnswer>>(StringComparer.Ordinal);
        var errors = new List<string>();
        foreach (string raw in (output ?? "").Split('\n'))
        {
            string line = raw.Trim();
            if (!line.StartsWith("@@DNS|", StringComparison.Ordinal)) continue;
            string[] f = line.Split('|', 4);
            if (f.Length < 3) continue;
            switch (f[1])
            {
                case "NS":
                    if (f.Length >= 4 && f[2].Length > 0)
                        byResolver[f[2]] = (f[3], [], false);
                    break;
                case "ANS":
                    if (f.Length >= 4 && byResolver.TryGetValue(f[2], out var item) && f[3].Length > 0)
                        item.Answers.Add(new DnsAnswer(name, recordType, 0, f[3]));
                    break;
                case "END":
                    if (byResolver.TryGetValue(f[2], out var ended)) byResolver[f[2]] = (ended.Ip, ended.Answers, true);
                    break;
                case "ERROR":
                    if (f.Length >= 3) errors.Add(f[2]);
                    break;
                case "SYS":
                    if (f.Length >= 4 && (recordType is "A" or "AAAA") && f[3].Length > 0)
                    {
                        if (!system.TryGetValue(f[2], out List<DnsAnswer>? values))
                            system[f[2]] = values = [];
                        if (!values.Any(a => string.Equals(a.Data, f[3], StringComparison.OrdinalIgnoreCase)))
                            values.Add(new DnsAnswer(name, recordType, 0, f[3]));
                    }
                    break;
            }
        }
        var observations = new List<DnsObservation>();
        foreach ((string tool, List<DnsAnswer> answers) in system)
            observations.Add(new DnsObservation($"{tool} (host system)", "system",
                new DnsQueryResult(name, recordType, 0, false, false, answers, [])));
        foreach ((string ns, var item) in byResolver)
        {
            observations.Add(new DnsObservation($"{ns} ({item.Ip})", "authoritative",
                new DnsQueryResult(name, recordType, item.Ended ? 0 : -1, true, false, item.Answers, [], item.Ended ? null : "Authoritative response was incomplete.")));
        }
        foreach (string error in errors.Take(5))
            observations.Add(new DnsObservation("host", "error", new DnsQueryResult(name, recordType, -1, false, false, [], [], error)));
        return observations;
    }

    private static IReadOnlyList<DnsAnswer> ReadNativeAnswers(
        JsonElement item,
        string property,
        string fallbackName,
        string fallbackType)
    {
        if (!item.TryGetProperty(property, out JsonElement array)
            || array.ValueKind != JsonValueKind.Array)
            return [];
        var answers = new List<DnsAnswer>();
        foreach (JsonElement answer in array.EnumerateArray())
        {
            if (answer.ValueKind != JsonValueKind.Object) continue;
            string answerName = answer.TryGetProperty("name", out JsonElement n) && n.ValueKind == JsonValueKind.String
                ? n.GetString() ?? fallbackName : fallbackName;
            string answerType = answer.TryGetProperty("type", out JsonElement t) && t.ValueKind == JsonValueKind.String
                ? t.GetString() ?? fallbackType : fallbackType;
            int ttl = answer.TryGetProperty("ttl", out JsonElement ttlElement) && ttlElement.TryGetInt32(out int ttlValue)
                ? ttlValue : 0;
            string? data = answer.TryGetProperty("data", out JsonElement d) && d.ValueKind == JsonValueKind.String
                ? d.GetString() : null;
            if (data is not null) answers.Add(new DnsAnswer(answerName, answerType, ttl, data));
        }
        return answers;
    }

    public static IReadOnlyList<string> CompareWithPublic(DnsPropagationReport publicReport, IReadOnlyList<DnsObservation> hostObservations)
    {
        var differences = new List<string>(publicReport.Differences);
        string? publicSignature = publicReport.Observations.Where(o => o.Result.Success).Select(Signature).FirstOrDefault();
        foreach (DnsObservation host in hostObservations.Where(o => o.Result.Success))
        {
            string hostSignature = Signature(host);
            if (publicSignature is not null && !string.Equals(publicSignature, hostSignature, StringComparison.Ordinal))
                differences.Add($"{host.Resolver} differs from the public answer set (split-horizon or filtering).");
        }
        if (hostObservations.Any(o => !o.Result.Success))
            differences.Add("The host/authoritative check is incomplete.");
        return differences.Distinct(StringComparer.Ordinal).ToList();
    }
}
