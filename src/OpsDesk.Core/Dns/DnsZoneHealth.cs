using System.Globalization;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;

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
    public string SeverityWord => Severity.ToString();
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
    public int IssueCount => Issues.Count;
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
    public bool IsIpv6 => Address.Contains(':');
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

    public DnsHostAddress? FindIp(string? value) =>
        IPAddress.TryParse((value ?? "").Trim().Trim('[', ']'), out IPAddress? ip)
        && _byIp.TryGetValue(ip.ToString(), out DnsHostAddress? host) ? host : null;

    public DnsHostAddress? FindHostname(string? hostname)
    {
        string name = NormalizeHost(hostname);
        return name.Length > 0 && _byHostname.TryGetValue(name, out DnsHostAddress? host) ? host : null;
    }

    public bool IsManagedIp(string? value) => FindIp(value) is { IsHistorical: false };
    public bool IsHistoricalIp(string? value) => FindIp(value) is { IsHistorical: true };
    public bool IsProductionIp(string? value) => FindIp(value) is { IsHistorical: false, Production: true };

    private static string NormalizeHost(string? value) => (value ?? "").Trim().TrimEnd('.').ToLowerInvariant();
}

/// <summary>Live answers gathered once per zone, then evaluated by the pure analyzer.</summary>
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

/// <summary>Small parsers shared by the analyzer, the UI and tests. No network access.</summary>
public static class DnsEmailRecords
{
    private static readonly Regex SpfVersion = new("^v=spf1(?:\\s|$)", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex DmarcVersion = new("^v=DMARC1(?:\\s|;|$)", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex DkimVersion = new("(?:^|;)\\s*v=DKIM1(?=;|\\s|$)", RegexOptions.IgnoreCase | RegexOptions.Compiled);

    public static IReadOnlyList<string> SpfRecords(IEnumerable<string> txt) =>
        txt.Select(Unquote)
            .Where(v => SpfVersion.IsMatch(v.Trim()))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

    public static SpfAnalysis AnalyzeSpf(IEnumerable<string> txt)
    {
        IReadOnlyList<string> records = SpfRecords(txt);
        if (records.Count == 0) return new(0, 0, "", false, "missing");
        if (records.Count > 1) return new(records.Count, records.Max(CountLookups), AllPolicy(records[0]), true, "multiple");
        string record = records[0];
        int lookups = CountLookups(record);
        return new(1, lookups, AllPolicy(record), lookups <= 10, lookups > 10 ? "too many lookups" : "ok");
    }

    public static int CountLookups(string record)
    {
        int lookups = 0;
        foreach (string raw in record.Split(' ', StringSplitOptions.RemoveEmptyEntries))
        {
            string term = raw.Trim().ToLowerInvariant();
            if (term.StartsWith("include:", StringComparison.Ordinal) || term.StartsWith("+include:", StringComparison.Ordinal)
                || term.StartsWith("redirect=", StringComparison.Ordinal) || term == "a" || term.StartsWith("a:", StringComparison.Ordinal) || term.StartsWith("a/", StringComparison.Ordinal)
                || term == "mx" || term.StartsWith("mx:", StringComparison.Ordinal) || term.StartsWith("mx/", StringComparison.Ordinal)
                || term.StartsWith("ptr", StringComparison.Ordinal) || term.StartsWith("exists:", StringComparison.Ordinal))
                lookups++;
        }

        return lookups;
    }

    public static string AllPolicy(string record)
    {
        foreach (string raw in record.Split(' ', StringSplitOptions.RemoveEmptyEntries))
        {
            string term = raw.Trim().ToLowerInvariant();
            if (term is "~all" or "-all" or "?all" or "+all") return term;
            if (term.EndsWith("all", StringComparison.Ordinal) && term.Length > 3) return term;
        }

        return "";
    }

    public static DmarcAnalysis AnalyzeDmarc(IEnumerable<string> txt)
    {
        string? record = txt.Select(Unquote).FirstOrDefault(v => DmarcVersion.IsMatch(v.Trim()));
        if (record is null) return new(false, "", "", "missing");
        Dictionary<string, string> tags = ParseTags(record);
        tags.TryGetValue("p", out string? policy);
        tags.TryGetValue("sp", out string? subdomain);
        return new(true, policy ?? "", subdomain ?? "", policy is "reject" or "quarantine" ? "ok" : "weak");
    }

    public static DkimAnalysis AnalyzeDkim(IEnumerable<string> txt)
    {
        string? record = txt.Select(Unquote).FirstOrDefault(v => DkimVersion.IsMatch(v));
        if (record is null) return new(false, "", 0, "missing");
        Dictionary<string, string> tags = ParseTags(record);
        string key = tags.GetValueOrDefault("k", "rsa").ToLowerInvariant();
        if (!tags.TryGetValue("p", out string? p) || p.Trim().Length == 0) return new(true, key, 0, "revoked");
        if (key == "ed25519") return new(true, key, 256, "ok");
        int bits = 0;
        try
        {
            byte[] bytes = Convert.FromBase64String(NormalizeBase64(p));
            bits = bytes.Length * 8;
        }
        catch (FormatException) { }
        return new(true, key, bits, bits >= 2048 ? "ok" : bits > 0 ? "weak" : "unknown");
    }

    public static Dictionary<string, string> ParseTags(string record)
    {
        var tags = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (string part in record.Split(';', StringSplitOptions.RemoveEmptyEntries))
        {
            int equals = part.IndexOf('=');
            if (equals <= 0) continue;
            tags[part[..equals].Trim()] = part[(equals + 1)..].Trim();
        }

        return tags;
    }

    public static string Unquote(string value)
    {
        string text = value.Trim();
        return text.Length >= 2 && text[0] == '"' && text[^1] == '"' ? text[1..^1] : text;
    }

    private static string NormalizeBase64(string value) =>
        value.Replace(" ", "", StringComparison.Ordinal)
            .Replace("\n", "", StringComparison.Ordinal)
            .Replace("\r", "", StringComparison.Ordinal)
            .Replace("\"", "", StringComparison.Ordinal)
            .Replace("\\", "", StringComparison.Ordinal);

    public sealed record SpfAnalysis(int Count, int Lookups, string All, bool Valid, string State);
    public sealed record DmarcAnalysis(bool Present, string Policy, string SubdomainPolicy, string State);
    public sealed record DkimAnalysis(bool Present, string KeyType, int Bits, string State);
}

/// <summary>Pure zone health evaluation. All network answers are supplied in <see cref="DnsZoneProbe"/>.</summary>
public static class DnsZoneAnalyzer
{
    private static readonly string[] TakeoverSuffixes =
    [
        "github.io", "herokuapp.com", "azurewebsites.net", "cloudapp.azure.com", "trafficmanager.net",
        "s3.amazonaws.com", "cloudfront.net", "firebaseapp.com", "web.app", "pages.dev", "netlify.app",
        "vercel.app", "surge.sh", "fly.dev", "ondigitalocean.app", "myshopify.com", "wordpress.com"
    ];

    public static DnsZoneHealth Analyze(
        DnsZoneInfo zone,
        IReadOnlyList<DnsRecordInfo> records,
        DnsHostIndex hosts,
        DnsZoneProbe? probe = null,
        DateTimeOffset? now = null)
    {
        probe ??= DnsZoneProbe.Empty;
        DateTimeOffset clock = now ?? DateTimeOffset.UtcNow;
        List<DnsZoneIssue> issues = [];
        List<DnsZoneCheck> checks = [];
        string zoneName = zone.Name.TrimEnd('.').ToLowerInvariant();

        // Nameservers: public answers must match the provider's assigned set when the provider exposes it.
        if (probe.ProviderNameServers is { Count: > 0 } assigned && probe.PublicNameServers.Count > 0)
        {
            HashSet<string> actual = probe.PublicNameServers.Select(NormalizeNs).ToHashSet(StringComparer.OrdinalIgnoreCase);
            HashSet<string> expected = assigned.Select(NormalizeNs).ToHashSet(StringComparer.OrdinalIgnoreCase);
            bool match = actual.SetEquals(expected);
            checks.Add(new("ns", "Nameservers", match ? DnsCheckState.Ok : DnsCheckState.Fail,
                match ? "Registrar/public NS match the provider" : $"Public NS: {Join(actual)} · assigned: {Join(expected)}"));
            if (!match)
                issues.Add(new("ns-mismatch", DnsIssueSeverity.Critical, "Nameservers do not match",
                    $"The registrar/public NS set ({Join(actual)}) differs from the provider's assigned set ({Join(expected)}).",
                    []));
        }
        else
        {
            checks.Add(new("ns", "Nameservers", DnsCheckState.Unknown,
                probe.PublicNameServers.Count > 0 ? "Public NS: " + Join(probe.PublicNameServers) : "Live NS not checked yet"));
        }

        bool dnssecPresent = probe.DnssecPresent || records.Any(r => r.Type is "DS" or "DNSKEY");
        checks.Add(new("dnssec", "DNSSEC", dnssecPresent ? DnsCheckState.Ok : DnsCheckState.Unknown,
            dnssecPresent ? "DS/DNSKEY present" : "No DS/DNSKEY answer"));
        if (!dnssecPresent)
            issues.Add(new("dnssec-off", DnsIssueSeverity.Info, "DNSSEC is not enabled", "No DS record was visible at the parent; unsigned answers can be spoofed.", []));

        List<string> caaValues = probe.Caa.Count > 0 ? probe.Caa.ToList() : records.Where(r => r.Type == "CAA").Select(r => r.Content).ToList();
        bool caaPresent = caaValues.Count > 0;
        checks.Add(new("caa", "CAA", caaPresent ? DnsCheckState.Ok : DnsCheckState.Warn,
            caaPresent ? "Allowed: " + string.Join(", ", caaValues.Take(4)) : "No CAA record"));
        if (!caaPresent)
            issues.Add(new("caa-missing", DnsIssueSeverity.Info, "CAA is missing", "Any certificate authority may issue certificates for this zone. CAA limits that to the CAs you use.", []));

        List<string> spfValues = probe.Spf.Count > 0 ? probe.Spf.ToList() : records.Where(r => r.Type == "TXT" && DnsZoneDisplay.RelativeName(r) == "@").Select(r => r.Content).ToList();
        List<string> dmarcValues = probe.Dmarc.Count > 0 ? probe.Dmarc.ToList() : records.Where(r => r.Type == "TXT" && r.Name.StartsWith("_dmarc", StringComparison.OrdinalIgnoreCase)).Select(r => r.Content).ToList();

        // SPF
        DnsEmailRecords.SpfAnalysis spf = DnsEmailRecords.AnalyzeSpf(spfValues);
        if (!spf.PresentFromRecords(probe, records))
        {
            checks.Add(new("spf", "SPF", DnsCheckState.Warn, "No SPF record"));
            issues.Add(new("spf-missing", DnsIssueSeverity.Warning, "SPF is missing", "Without SPF, receivers cannot tell which servers may send mail for this domain.", []));
        }
        else
        {
            DnsCheckState state = spf.Count > 1 || spf.Lookups > 10 ? DnsCheckState.Fail : spf.All is "-all" or "~all" ? DnsCheckState.Ok : DnsCheckState.Warn;
            checks.Add(new("spf", "SPF", state, $"{spf.Lookups} lookup(s) · {spf.All}"));
            if (spf.Count > 1)
                issues.Add(new("spf-multiple", DnsIssueSeverity.Warning, "Multiple SPF records", "Only one v=spf1 record is valid; receivers may ignore all of them.", []));
            if (spf.Lookups > 10)
                issues.Add(new("spf-lookups", DnsIssueSeverity.Warning, "SPF exceeds 10 DNS lookups", $"The record evaluates {spf.Lookups} lookup mechanisms; receivers stop after 10.", []));
            if (spf.All is not ("-all" or "~all"))
                issues.Add(new("spf-all", DnsIssueSeverity.Warning, "SPF policy is not restrictive", "The record does not end in -all or ~all, so unauthorised senders are not explicitly rejected.", []));
        }

        // DMARC
        DnsEmailRecords.DmarcAnalysis dmarc = DnsEmailRecords.AnalyzeDmarc(dmarcValues);
        if (!dmarc.Present)
        {
            checks.Add(new("dmarc", "DMARC", DnsCheckState.Warn, "No DMARC record"));
            issues.Add(new("dmarc-missing", DnsIssueSeverity.Warning, "DMARC is missing", "Add a _dmarc TXT record with p=quarantine or p=reject.", []));
        }
        else
        {
            checks.Add(new("dmarc", "DMARC", dmarc.Policy is "reject" or "quarantine" ? DnsCheckState.Ok : DnsCheckState.Warn, "p=" + (dmarc.Policy.Length == 0 ? "missing" : dmarc.Policy)));
            if (dmarc.Policy == "none")
                issues.Add(new("dmarc-none", DnsIssueSeverity.Info, "DMARC policy is p=none", "Reports are collected but failing mail is still delivered.", []));
            else if (dmarc.Policy.Length == 0)
                issues.Add(new("dmarc-policy", DnsIssueSeverity.Warning, "DMARC has no policy", "The DMARC record does not contain a p= tag.", []));
        }

        // DKIM: selectors from live probes plus provider TXT records.
        List<string> dkimSelectors = probe.Dkim.Keys.Where(k => !string.Equals(probe.Dkim[k].FirstOrDefault(), "missing", StringComparison.OrdinalIgnoreCase)).ToList();
        foreach (DnsRecordInfo record in records.Where(r => r.Type == "TXT" && r.Name.Contains("_domainkey", StringComparison.OrdinalIgnoreCase)))
        {
            string selector = record.Name.Split('.')[0];
            if (!dkimSelectors.Contains(selector, StringComparer.OrdinalIgnoreCase)) dkimSelectors.Add(selector);
        }

        int weak = 0;
        foreach (string selector in dkimSelectors.Take(20))
        {
            DnsEmailRecords.DkimAnalysis dkim = DnsEmailRecords.AnalyzeDkim(probe.Dkim.TryGetValue(selector, out IReadOnlyList<string>? values) ? values : []);
            if (!dkim.Present) continue;
            if (dkim.Bits > 0 && dkim.Bits < 2048) weak++;
        }

        checks.Add(new("dkim", "DKIM", dkimSelectors.Count > 0 ? weak > 0 ? DnsCheckState.Warn : DnsCheckState.Ok : DnsCheckState.Unknown,
            dkimSelectors.Count == 0 ? "No selector found" : string.Join(", ", dkimSelectors.Take(3)) + (weak > 0 ? $" · {weak} weak" : "")));
        if (weak > 0)
            issues.Add(new("dkim-weak", DnsIssueSeverity.Info, "DKIM key is below 2048 bits", "Some selectors use a key shorter than 2048 bits.", []));

        // MX targets must resolve to at least one A/AAAA.
        foreach (DnsRecordInfo mx in records.Where(r => r.Type == "MX"))
        {
            string target = mx.Content.Trim().TrimEnd('.');
            if (target.Length == 0) continue;
            if (probe.TargetAddresses.TryGetValue(target, out IReadOnlyList<string>? addresses) && addresses.Count == 0)
            {
                checks.Add(new("mx", "MX", DnsCheckState.Fail, "MX target has no address"));
                issues.Add(new("mx-unresolved:" + mx.Id, DnsIssueSeverity.Critical, "MX target does not resolve", $"{target} has no A/AAAA record; mail for this zone may be undeliverable.", [mx.Id], true));
            }
        }

        // CNAME dangling / takeover-prone.
        foreach (DnsRecordInfo cname in records.Where(r => r.Type == "CNAME"))
        {
            string target = cname.Content.Trim().TrimEnd('.').ToLowerInvariant();
            if (target.Length == 0) continue;
            bool known = probe.TargetAddresses.TryGetValue(target, out IReadOnlyList<string>? addresses);
            if (known && addresses!.Count == 0)
            {
                bool prone = TakeoverSuffixes.Any(s => target.EndsWith("." + s, StringComparison.OrdinalIgnoreCase) || target.Equals(s, StringComparison.OrdinalIgnoreCase));
                issues.Add(new("dangling:" + cname.Id, DnsIssueSeverity.Critical, prone ? "Dangling CNAME to a takeover-prone service" : "Dangling CNAME",
                    $"{cname.Name} points to {target}, which does not resolve. {(prone ? "A third party could claim that name." : "The record serves no target.")}", [cname.Id], true));
            }
        }

        // Origin exposure: a proxied record's origin is also published by an unproxied A/AAAA or an MX target.
        var mxAddresses = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (DnsRecordInfo mx in records.Where(r => r.Type == "MX"))
        {
            string target = mx.Content.Trim().TrimEnd('.');
            if (probe.TargetAddresses.TryGetValue(target, out IReadOnlyList<string>? addrs)) foreach (string a in addrs) mxAddresses.Add(a);
        }

        foreach (DnsRecordInfo proxied in records.Where(r => r.Proxied && r.Type is "A" or "AAAA"))
        {
            string ip = NormalizeIp(proxied.Content);
            if (ip.Length == 0) continue;
            DnsRecordInfo? unproxied = records.FirstOrDefault(r => r.Type is "A" or "AAAA" && !r.Proxied && NormalizeIp(r.Content) == ip);
            bool viaMx = mxAddresses.Contains(ip);
            if (unproxied is null && !viaMx) continue;
            DnsHostAddress? owner = hosts.FindIp(ip);
            DnsIssueSeverity severity = owner is { IsHistorical: false, Production: true } ? DnsIssueSeverity.Critical : DnsIssueSeverity.Warning;
            issues.Add(new("origin-leak:" + proxied.Id, severity, "Origin IP is exposed",
                $"{proxied.Name} is proxied, but {ip} is also published {(unproxied is null ? "by an MX target" : "by the unproxied record " + unproxied.Name)}. The proxy no longer hides the origin.",
                unproxied is null ? [proxied.Id] : [proxied.Id, unproxied.Id], true));
        }

        // Managed host matching, decommissioned hosts and A/AAAA consistency.
        Dictionary<string, List<DnsRecordInfo>> byName = records
            .Where(r => r.Type is "A" or "AAAA")
            .GroupBy(r => r.Name.TrimEnd('.').ToLowerInvariant())
            .ToDictionary(g => g.Key, g => g.ToList(), StringComparer.OrdinalIgnoreCase);
        foreach ((string name, List<DnsRecordInfo> set) in byName)
        {
            DnsHostAddress? owner = set.Select(r => hosts.FindIp(r.Content)).FirstOrDefault(h => h is not null);
            if (owner is { IsHistorical: true })
            {
                foreach (DnsRecordInfo record in set.Where(r => hosts.IsHistoricalIp(r.Content)))
                    issues.Add(new("decommissioned:" + record.Id, DnsIssueSeverity.Warning, "Points to a decommissioned host",
                        $"{record.Name} points to {record.Content}, last seen on {owner.HostName}, which is no longer managed by OpsDesk.", [record.Id], true));
            }

            if (set.Any(r => r.Type == "A") && set.Any(r => r.Type == "AAAA") && owner is { IsHistorical: false })
            {
                bool mismatch = set.Any(r => r.Type == "AAAA" && hosts.FindIp(r.Content)?.HostId != owner.HostId);
                if (mismatch)
                    issues.Add(new("a-aaaa:" + set[0].Id, DnsIssueSeverity.Warning, "A and AAAA point to different hosts",
                        $"{name} mixes address families across managed hosts. Keep both families on the same service or remove the stale one.", set.Select(r => r.Id).ToList(), true));
            }
            else if (set.All(r => r.Type == "A") && owner is { IsHistorical: false } && hosts.Current.Any(h => h.HostId == owner.HostId && h.IsIpv6) && !set.Any(r => r.Type == "AAAA"))
            {
                issues.Add(new("ipv6-missing:" + set[0].Id, DnsIssueSeverity.Info, "Host has IPv6 but no AAAA record",
                    $"{name} only publishes IPv4 even though {owner.HostName} has an IPv6 address.", [set[0].Id], true));
            }
        }

        // External addresses are informational only, never warnings.
        foreach (DnsRecordInfo record in records.Where(r => r.Type is "A" or "AAAA" && !r.Proxied))
        {
            if (hosts.FindIp(record.Content) is not null) continue;
            if (IPAddress.TryParse(record.Content, out IPAddress? ip) && DnsNames.IsPrivateOrSpecial(ip)) continue;
        }

        return new DnsZoneHealth(zone.Provider, zone.Id, zoneName, clock, checks, issues.OrderByDescending(i => i.Severity).ThenBy(i => i.Title).ToList());
    }

    public static string NormalizeIp(string? value) =>
        IPAddress.TryParse((value ?? "").Trim().Trim('[', ']'), out IPAddress? ip) ? ip.ToString() : "";

    private static string NormalizeNs(string value) => value.Trim().TrimEnd('.').ToLowerInvariant();
    private static string Join(IEnumerable<string> values) => string.Join(", ", values.OrderBy(v => v, StringComparer.OrdinalIgnoreCase));

    private static bool PresentFromRecords(this DnsEmailRecords.SpfAnalysis spf, DnsZoneProbe probe, IReadOnlyList<DnsRecordInfo> records) =>
        spf.Count > 0 || probe.Spf.Count > 0 || records.Any(r => r.Type == "TXT" && DnsZoneDisplay.RelativeName(r) == "@" && r.Content.Contains("v=spf1", StringComparison.OrdinalIgnoreCase));
}
