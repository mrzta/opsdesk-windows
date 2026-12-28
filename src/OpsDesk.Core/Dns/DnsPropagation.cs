using System.Text.Json.Nodes;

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

    public static string ValidateType(string? type) => DnsCore.Text("propagationType", new() { ["type"] = type });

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
        IReadOnlyList<string> differences = DnsCore.Call("propagationDifferences",
            new() { ["observations"] = Node(observations) }, DnsCoreJson.Default.IReadOnlyListString)!;
        return new(name, type, observations, differences.Count == 0, differences);
    }

    public static string Normalize(string value) => DnsCore.Text("normalizeAnswer", new() { ["value"] = value });

    /// <summary>Read-only authoritative NS inventory on the selected host; never mutates DNS.</summary>
    public static string BuildHostProbe(string domain, string type) =>
        DnsCore.Text("propagationCommand", new() { ["domain"] = domain, ["type"] = type });

    /// <summary>Parses the host probe; missing or malformed rows stay unknown.</summary>
    public static IReadOnlyList<DnsObservation> ParseHostProbe(string? output, string domain, string type) =>
        DnsCore.Call("propagationParse", new() { ["output"] = output, ["domain"] = domain, ["type"] = type },
            DnsCoreJson.Default.IReadOnlyListDnsObservation)!;

    public static IReadOnlyList<string> CompareWithPublic(DnsPropagationReport publicReport, IReadOnlyList<DnsObservation> hostObservations) =>
        DnsCore.Call("propagationCompare", new()
        {
            ["differences"] = DnsCore.Strings(publicReport.Differences),
            ["observations"] = Node(publicReport.Observations),
            ["hosts"] = Node(hostObservations)
        }, DnsCoreJson.Default.IReadOnlyListString)!;

    private static JsonNode? Node(IReadOnlyList<DnsObservation> observations) =>
        DnsCore.Node(observations, DnsCoreJson.Default.IReadOnlyListDnsObservation);
}
