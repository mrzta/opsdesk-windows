namespace OpsDesk.Core.Dns;

public enum DnsIssueSeverity
{
    Info,
    Warning,
    Critical
}

public enum DnsCheckState
{
    Ok,
    Warn,
    Fail,
    Unknown
}

/// <summary>One read-only finding for a zone or a record.</summary>
public sealed record DnsZoneIssue(
    string Id,
    DnsIssueSeverity Severity,
    string Title,
    string Detail,
    IReadOnlyList<string> RecordIds,
    bool RecordLevel = false)
{
}

/// <summary>A compact status chip in the zone header.</summary>
public sealed record DnsZoneCheck(string Id, string Label, DnsCheckState State, string Detail);

/// <summary>Result of one zone's health sweep. Persisted so notifications can read it without the page open.</summary>
public sealed record DnsZoneHealth(
    DnsProviderKind Provider,
    string ZoneId,
    string ZoneName,
    DateTimeOffset CheckedAt,
    IReadOnlyList<DnsZoneCheck> Checks,
    IReadOnlyList<DnsZoneIssue> Issues)
{
    public DnsIssueSeverity? Worst => Issues.Count == 0 ? null : Issues.Max(i => i.Severity);
    public int ActionableCount => Issues.Count(i => i.Severity != DnsIssueSeverity.Info);
    public bool HasActionable => ActionableCount > 0;
    public bool HasIssues => Issues.Count > 0;

    public string Badge => ActionableCount == 0
        ? Issues.Count == 0 ? "OK" : $"{Issues.Count} info"
        : Worst == DnsIssueSeverity.Critical
            ? $"{Issues.Count(i => i.Severity == DnsIssueSeverity.Critical)} critical"
            : $"{ActionableCount} issue{(ActionableCount == 1 ? "" : "s")}";

    /// <summary>Returns a copy without issues the operator accepted as intentional.</summary>
    public DnsZoneHealth FilterAccepted(IReadOnlySet<string> accepted) =>
        accepted.Count == 0 ? this : this with { Issues = Issues.Where(i => !accepted.Contains(i.Id)).ToList() };

    public DnsCheckState Check(string id) => Checks.FirstOrDefault(c => c.Id == id)?.State ?? DnsCheckState.Unknown;
}

/// <summary>A managed host address used to annotate records and detect origin leaks.</summary>
public sealed record DnsHostAddress(string HostId, string HostName, string Address, bool Production, bool IsHistorical = false)
{
}

/// <summary>Current and recently removed host addresses. History lets a removed host's DNS record be flagged.</summary>
public sealed class DnsHostIndex
{
    private readonly Dictionary<string, DnsHostAddress> _byIp = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, DnsHostAddress> _byHostname = new(StringComparer.OrdinalIgnoreCase);

    public DnsHostIndex(IEnumerable<DnsHostAddress> current, IEnumerable<DnsHostAddress>? historical = null)
    {
        foreach (DnsHostAddress host in current)
        {
            _byIp[host.Address] = host;
            _byHostname[NormalizeHost(host.HostName)] = host;
        }

        foreach (DnsHostAddress host in historical ?? [])
        {
            if (!_byIp.ContainsKey(host.Address)) _byIp[host.Address] = host with { IsHistorical = true };
        }
    }

    public static DnsHostIndex Empty { get; } = new([]);

    public IReadOnlyCollection<DnsHostAddress> Current => _byIp.Values.Where(h => !h.IsHistorical).ToList();

    /// <summary>Current and historical addresses, one entry each.</summary>
    internal IReadOnlyList<DnsHostAddress> Addresses => _byIp.Values.ToList();

    public DnsHostAddress? FindIp(string? value) =>
        DnsZoneAnalyzer.NormalizeIp(value) is { Length: > 0 } ip && _byIp.TryGetValue(ip, out DnsHostAddress? host) ? host : null;

    public DnsHostAddress? FindHostname(string? hostname)
    {
        string name = NormalizeHost(hostname);
        return name.Length > 0 && _byHostname.TryGetValue(name, out DnsHostAddress? host) ? host : null;
    }

    private static string NormalizeHost(string? value) => (value ?? "").Trim().TrimEnd('.').ToLowerInvariant();
}

/// <summary>Live answers gathered once per zone, then evaluated by the analyzer.</summary>
public sealed record DnsZoneProbe(
    IReadOnlyList<string> PublicNameServers,
    IReadOnlyList<string>? ProviderNameServers,
    IReadOnlyList<string> Caa,
    IReadOnlyList<string> Spf,
    IReadOnlyList<string> Dmarc,
    IReadOnlyDictionary<string, IReadOnlyList<string>> Dkim,
    bool DnssecPresent,
    IReadOnlyDictionary<string, IReadOnlyList<string>> TargetAddresses,
    bool QuerySucceeded = true)
{
    public static DnsZoneProbe Empty { get; } = new([], null, [], [], [], new Dictionary<string, IReadOnlyList<string>>(), false, new Dictionary<string, IReadOnlyList<string>>(), false);
}

/// <summary>Reads SPF, DMARC and DKIM records. No network access.</summary>
public static class DnsEmailRecords
{
    public static SpfAnalysis AnalyzeSpf(IEnumerable<string> txt) =>
        DnsCore.Call("spf", new() { ["values"] = DnsCore.Strings(txt) }, DnsCoreJson.Default.SpfAnalysis)!;

    public static DmarcAnalysis AnalyzeDmarc(IEnumerable<string> txt) =>
        DnsCore.Call("dmarc", new() { ["values"] = DnsCore.Strings(txt) }, DnsCoreJson.Default.DmarcAnalysis)!;

    public static DkimAnalysis AnalyzeDkim(IEnumerable<string> txt) =>
        DnsCore.Call("dkim", new() { ["values"] = DnsCore.Strings(txt) }, DnsCoreJson.Default.DkimAnalysis)!;

    public sealed record SpfAnalysis(int Count, int Lookups, string All, bool Valid, string State);
    public sealed record DmarcAnalysis(bool Present, string Policy, string SubdomainPolicy, string State);
    public sealed record DkimAnalysis(bool Present, string KeyType, int Bits, string State);
}

/// <summary>Zone health evaluation. All network answers are supplied in <see cref="DnsZoneProbe"/>.</summary>
public static class DnsZoneAnalyzer
{
    public static DnsZoneHealth Analyze(
        DnsZoneInfo zone,
        IReadOnlyList<DnsRecordInfo> records,
        DnsHostIndex hosts,
        DnsZoneProbe? probe = null,
        DateTimeOffset? now = null)
    {
        probe ??= DnsZoneProbe.Empty;
        var data = new DnsZoneProbeData(probe.PublicNameServers, probe.ProviderNameServers, probe.Caa, probe.Spf, probe.Dmarc,
            DnsNamedValues.From(probe.Dkim), probe.DnssecPresent, DnsNamedValues.From(probe.TargetAddresses), probe.QuerySucceeded);
        DnsZoneFindings found = DnsCore.Call("zoneHealth", new()
        {
            ["zone"] = DnsCore.Node(zone, DnsCoreJson.Default.DnsZoneInfo),
            ["records"] = DnsCore.Node(records, DnsCoreJson.Default.IReadOnlyListDnsRecordInfo),
            ["hosts"] = DnsCore.Node(hosts.Addresses, DnsCoreJson.Default.IReadOnlyListDnsHostAddress),
            ["probe"] = DnsCore.Node(data, DnsCoreJson.Default.DnsZoneProbeData)
        }, DnsCoreJson.Default.DnsZoneFindings)!;
        return new(zone.Provider, zone.Id, found.ZoneName, now ?? DateTimeOffset.UtcNow, found.Checks, found.Issues);
    }

    public static string NormalizeIp(string? value) => DnsCore.Text("normalizeIp", new() { ["value"] = value });
}
