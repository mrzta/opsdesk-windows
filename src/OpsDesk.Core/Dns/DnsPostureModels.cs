namespace OpsDesk.Core.Dns;

/// <summary>Outcome of one read-only DNS posture check.</summary>
public enum DnsCheckStatus
{
    Pass,
    Warn,
    Fail,
    Unknown
}

/// <summary>How much a failed check matters for the overall posture score.</summary>
public enum DnsCheckSeverity
{
    Info,
    Low,
    Medium,
    High,
    Critical
}

/// <summary>
/// One audit observation. <see cref="Evidence"/> is free-form detail such as DNS
/// answers, HTTP status or parser notes; it never contains secrets.
/// </summary>
public sealed record DnsCheckResult(
    string Check,
    DnsCheckStatus Status,
    DnsCheckSeverity Severity,
    string Observed,
    string Expected,
    string? Evidence = null)
{
}

/// <summary>Stable check names shared by the audit engine and the UI.</summary>
public static class DnsCheckNames
{
    public const string SpfRecords = "SPF record count";
    public const string SpfSyntax = "SPF syntax";
    public const string SpfLookups = "SPF DNS lookups";
    public const string SpfVoids = "SPF void lookups";
    public const string SpfAll = "SPF all policy";

    public const string Dmarc = "DMARC";

    public const string Dkim = "DKIM";

    public const string MtaSts = "MTA-STS";
    public const string MtaStsPolicy = "MTA-STS policy";

    public const string TlsRpt = "TLS-RPT";

    public const string Caa = "CAA";

    public const string Dnssec = "DNSSEC (presence + AD only)";

    public const string PtrLookup = "PTR";
    public const string Dnsbl = "DNSBL";

    public const string Rdap = "RDAP";
}

/// <summary>Aggregated email authentication posture for one domain.</summary>
public sealed record DnsEmailPosture(
    bool SpfPresent,
    int SpfLookupCount,
    string? SpfAllPolicy,
    bool DmarcPresent,
    string? DmarcPolicy,
    bool DkimKeyFound,
    IReadOnlyList<string> DkimSelectors,
    bool MtaStsPresent,
    bool TlsRptPresent,
    string Summary)
{
}

/// <summary>Complete read-only DNS audit for one domain.</summary>
public sealed record DnsDomainAudit(
    string Domain,
    DateTimeOffset CheckedAt,
    IReadOnlyList<DnsCheckResult> Checks,
    int Score)
{
    /// <summary>Email-focused summary built from the same observations.</summary>
    public DnsEmailPosture? EmailPosture { get; init; }

    public int PassCount => Checks.Count(c => c.Status == DnsCheckStatus.Pass);

    public int WarnCount => Checks.Count(c => c.Status == DnsCheckStatus.Warn);

    public int FailCount => Checks.Count(c => c.Status == DnsCheckStatus.Fail);

    public int UnknownCount => Checks.Count(c => c.Status == DnsCheckStatus.Unknown);

    public DnsCheckStatus OverallStatus
    {
        get
        {
            if (Checks.Any(c => c.Status == DnsCheckStatus.Fail)) return DnsCheckStatus.Fail;
            if (Checks.Any(c => c.Status == DnsCheckStatus.Warn)) return DnsCheckStatus.Warn;
            if (Checks.Count > 0 && Checks.All(c => c.Status == DnsCheckStatus.Unknown)) return DnsCheckStatus.Unknown;
            return DnsCheckStatus.Pass;
        }
    }
}

/// <summary>Optional audit inputs. All values are validated before any query is sent.</summary>
public sealed record DnsAuditOptions
{

    public static readonly IReadOnlyList<string> DefaultDkimSelectors =
        ["default", "google", "selector1", "selector2", "k1"];

    public static readonly IReadOnlyList<string> DefaultDnsblZones =
        ["zen.spamhaus.org", "bl.spamcop.net", "b.barracudacentral.org"];

    /// <summary>Public outbound mail IP used for PTR and DNSBL checks. When absent those checks report Unknown.</summary>
    public string? MailIp { get; init; }

    public IReadOnlyList<string> DkimSelectors { get; init; } = DefaultDkimSelectors;

    public IReadOnlyList<string> DnsblZones { get; init; } = DefaultDnsblZones;

    /// <summary>RDAP registration lookup. Enabled by default; it is the only HTTP request besides MTA-STS.</summary>
    public bool IncludeRdap { get; init; } = true;
}

/// <summary>Hard limits for a single domain audit.</summary>
public static class DnsAuditLimits
{
    public const int MaxQueriesPerDomain = 100;
    public const int MaxConcurrentQueries = 8;

    public const int MaxDohResponseBytes = 256 * 1024;

    public static readonly TimeSpan QueryTimeout = TimeSpan.FromSeconds(10);
    public static readonly TimeSpan HttpTimeout = TimeSpan.FromSeconds(10);
}
