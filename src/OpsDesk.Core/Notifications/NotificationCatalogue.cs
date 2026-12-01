using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace OpsDesk.Core.Notifications;

public enum NoticeSeverity
{
    Info = 0,
    Warning = 1,
    Critical = 2
}

/// <summary>Every kind of desktop notification OpsDesk can send. Pages never toast directly; these come from the attention model and the job store.</summary>
public enum NoticeKind
{
    HostUnreachable,
    HostAuthFailed,
    HostKeyChanged,
    MonitorDown,
    SecurityFinding,
    CertificateUrgent,
    CertificateSoon,
    MetricThreshold,
    ContainersUnhealthy,
    JobFailed,
    JobCompleted,
    JobProgress,
    Recovered,
    StormSummary,
    NetworkLost,
    MonitorDegraded,
    MonitorSlow,
    MonitorSlaRisk,
    MonitorMaintenance,

    /// <summary>Toggle only: "Recovered" notices for monitors (posted with <see cref="Recovered"/> content).</summary>
    MonitorRecovered,
    CatchUp,
    BackupFailed,
    BackupStale,
    BackupRestoreFailed,
    DnsZoneIssue,
    SecurityPosture
}

/// <summary>What a toast button may do. Deliberately no "run"/"fix": buttons only navigate, acknowledge or snooze.</summary>
public enum NoticeAction
{
    Open,
    Acknowledge,
    Snooze
}

/// <summary>Where a toast leads. Id kinds: host, monitor, cert, job, finding. Page kinds: containers, fleet, jobs, alerts, network, monitors, hostkey.</summary>
public readonly record struct NoticeTarget(string Kind, string Id)
{
    public override string ToString() => Id.Length == 0 ? Kind : $"{Kind}:{Id}";
    public static NoticeTarget Page(string kind) => new(kind, string.Empty);
}

public sealed record NoticeButton(string Label, NoticeAction Action, string? SnoozeFor = null);

public sealed record CatalogueEntry(NoticeKind Kind, string Label, bool DefaultOn, NoticeSeverity Severity, IReadOnlyList<NoticeButton> Buttons)
{
    /// <summary>Kinds driven by repeated checks must persist for N checks before they toast.</summary>
    /// <remarks>Monitor kinds are not listed: their incident rules (2 failures to open) already debounce them.</remarks>
    public bool FlapProtected => Kind is NoticeKind.HostUnreachable or NoticeKind.HostAuthFailed
        or NoticeKind.MetricThreshold or NoticeKind.ContainersUnhealthy or NoticeKind.SecurityPosture;

    public bool IsMonitor => Kind is NoticeKind.MonitorDown or NoticeKind.MonitorDegraded or NoticeKind.MonitorSlow
        or NoticeKind.MonitorSlaRisk or NoticeKind.MonitorMaintenance;

    /// <summary>One-off facts that must not re-toast after a restart (remembered in the notification state file).</summary>
    public bool Remembered => Kind is NoticeKind.SecurityFinding or NoticeKind.CertificateUrgent or NoticeKind.CertificateSoon or NoticeKind.JobFailed;
}

public static class NotificationCatalogue
{
    private static readonly NoticeButton Snooze1h = new("Snooze 1h", NoticeAction.Snooze, "1h");

    public static IReadOnlyList<CatalogueEntry> Entries { get; } =
    [
        new(NoticeKind.HostUnreachable, "Host unreachable", true, NoticeSeverity.Critical, [new("Open host", NoticeAction.Open), Snooze1h]),
        new(NoticeKind.HostAuthFailed, "Host sign-in failed", true, NoticeSeverity.Critical, [new("Open host", NoticeAction.Open), Snooze1h]),
        new(NoticeKind.HostKeyChanged, "Host key changed", true, NoticeSeverity.Critical, [new("Review", NoticeAction.Open)]),
        new(NoticeKind.MonitorDown, "Monitor down", true, NoticeSeverity.Critical, [new("Open monitor", NoticeAction.Open), new("Acknowledge", NoticeAction.Acknowledge)]),
        new(NoticeKind.SecurityFinding, "New critical security finding", true, NoticeSeverity.Critical, [new("View finding", NoticeAction.Open), new("Accept risk…", NoticeAction.Open)]),
        new(NoticeKind.CertificateUrgent, "Certificate expires within 7 days or expired", true, NoticeSeverity.Critical, [new("View certificate", NoticeAction.Open)]),
        new(NoticeKind.CertificateSoon, "Certificate expires within 21 days", true, NoticeSeverity.Warning, [new("View", NoticeAction.Open), new("Snooze 1 day", NoticeAction.Snooze, "1d")]),
        new(NoticeKind.MetricThreshold, "Disk, memory or CPU over threshold", true, NoticeSeverity.Warning, [new("Open host", NoticeAction.Open), Snooze1h]),
        new(NoticeKind.ContainersUnhealthy, "Containers stopped or restarting", true, NoticeSeverity.Warning, [new("Open containers", NoticeAction.Open)]),
        new(NoticeKind.JobFailed, "Job failed", true, NoticeSeverity.Warning, [new("View results", NoticeAction.Open), new("Retry failed", NoticeAction.Open)]),
        new(NoticeKind.JobCompleted, "Job completed", true, NoticeSeverity.Info, [new("View results", NoticeAction.Open)]),
        new(NoticeKind.JobProgress, "Long job progress", true, NoticeSeverity.Info, []),
        new(NoticeKind.Recovered, "Recovered (back to normal)", true, NoticeSeverity.Info, []),
        new(NoticeKind.StormSummary, "Several problems at once (summary)", true, NoticeSeverity.Critical, [new("Open Fleet", NoticeAction.Open), new("Snooze all 1h", NoticeAction.Snooze, "1h")]),
        new(NoticeKind.NetworkLost, "This PC lost network connectivity", true, NoticeSeverity.Warning, []),
        new(NoticeKind.MonitorDegraded, "Monitor fails from one vantage only", true, NoticeSeverity.Warning, [new("Open monitor", NoticeAction.Open), Snooze1h]),
        new(NoticeKind.MonitorSlow, "Monitor latency degraded", true, NoticeSeverity.Warning, [new("Open monitor", NoticeAction.Open), Snooze1h]),
        new(NoticeKind.MonitorSlaRisk, "Monitor SLA at risk", true, NoticeSeverity.Warning, [new("Open monitor", NoticeAction.Open)]),
        new(NoticeKind.MonitorMaintenance, "Monitor maintenance started or ended", false, NoticeSeverity.Info, []),
        new(NoticeKind.MonitorRecovered, "Monitor recovered", true, NoticeSeverity.Info, []),
        new(NoticeKind.CatchUp, "Catch-up after monitoring was paused", true, NoticeSeverity.Critical, [new("Open monitors", NoticeAction.Open)]),
        new(NoticeKind.BackupFailed, "Backup failed or repository check failed", true, NoticeSeverity.Critical, [new("Open Data & Backups", NoticeAction.Open), Snooze1h]),
        new(NoticeKind.BackupStale, "Snapshot is stale", true, NoticeSeverity.Warning, [new("Open Data & Backups", NoticeAction.Open), Snooze1h]),
        new(NoticeKind.BackupRestoreFailed, "Test restore failed", true, NoticeSeverity.Critical, [new("Open Data & Backups", NoticeAction.Open)]),
        new(NoticeKind.DnsZoneIssue, "DNS zone issue", true, NoticeSeverity.Warning, [new("Open DNS zones", NoticeAction.Open), Snooze1h]),
        new(NoticeKind.SecurityPosture, "Security posture (paused protection, stale bouncer, public admin port, scan overdue)", true, NoticeSeverity.Warning, [new("Open Security", NoticeAction.Open), Snooze1h])
    ];

    public static CatalogueEntry For(NoticeKind kind) => Entries.First(e => e.Kind == kind);

    /// <summary>Kinds the user can switch off individually (the summary and network notices follow their members).</summary>
    public static IEnumerable<CatalogueEntry> UserToggleable => Entries.Where(e => e.Kind is not (NoticeKind.StormSummary or NoticeKind.NetworkLost or NoticeKind.CatchUp) && !e.IsMonitor && e.Kind != NoticeKind.MonitorRecovered);

    /// <summary>The "Uptime monitors" group in Settings › Notifications.</summary>
    public static IEnumerable<CatalogueEntry> MonitorToggleable => Entries.Where(e => e.IsMonitor || e.Kind == NoticeKind.MonitorRecovered);

    /// <summary>Windows limits tag and group to 64 characters; issue ids can be longer, so they are hashed.</summary>
    public static string TagFor(string issueId) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(issueId)))[..32];

    public static string SeverityWord(NoticeSeverity s) => s switch
    {
        NoticeSeverity.Critical => "Critical",
        NoticeSeverity.Warning => "Warning",
        _ => "Info"
    };

    public static string Ago(TimeSpan t)
    {
        if (t < TimeSpan.FromMinutes(1)) return "just now";
        if (t < TimeSpan.FromHours(1)) return $"{(int)t.TotalMinutes}m ago";
        if (t < TimeSpan.FromDays(1)) return $"{(int)t.TotalHours}h ago";
        return $"{(int)t.TotalDays}d ago";
    }
}

/// <summary>
/// Toast text may appear on the lock screen: strip private addresses, user-profile paths and anything that looks like a credential,
/// and keep it short.
/// </summary>
public static partial class ToastText
{
    [GeneratedRegex(@"\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}|127\.\d{1,3}\.\d{1,3}\.\d{1,3}|169\.254\.\d{1,3}\.\d{1,3})(:\d+)?\b")]
    private static partial Regex PrivateIpv4();

    [GeneratedRegex(@"\b(f[cd][0-9a-f]{2}|fe80):[0-9a-f:]+\b", RegexOptions.IgnoreCase)]
    private static partial Regex PrivateIpv6();

    [GeneratedRegex(@"([A-Za-z]:\\Users\\[^\\\s]+|/home/[^/\s]+|/Users/[^/\s]+)", RegexOptions.IgnoreCase)]
    private static partial Regex UserPath();

    [GeneratedRegex(@"(?i)\b(password|passwd|token|secret|api[_-]?key|authorization)\b\s*[:=]\s*\S+")]
    private static partial Regex Credential();

    [GeneratedRegex(@"://[^/\s:@]+:[^/\s@]+@")]
    private static partial Regex UrlUserInfo();

    public static string Clean(string? text, int max)
    {
        string s = (text ?? string.Empty).Replace('\r', ' ').Replace('\n', ' ').Trim();
        s = Credential().Replace(s, m => m.Value[..m.Value.IndexOfAny([':', '='])] + ": hidden");
        s = UrlUserInfo().Replace(s, "://");
        s = PrivateIpv4().Replace(s, "a private address");
        s = PrivateIpv6().Replace(s, "a private address");
        s = UserPath().Replace(s, "a user folder");
        return s.Length <= max ? s : s[..(max - 1)].TrimEnd() + "…";
    }
}

/// <summary>A toast button or body click, parsed from the activation arguments and validated. Nothing in it is ever executed.</summary>
public sealed record ToastCommand(NoticeAction Action, NoticeTarget Target, TimeSpan? SnoozeFor);

public static partial class ToastArgs
{
    private static readonly string[] GuidKinds = ["host", "monitor", "cert", "job"];
    private static readonly string[] PageKinds = ["containers", "fleet", "jobs", "alerts", "network", "monitors", "hostkey", "backups", "certs"];

    [GeneratedRegex("^[A-Za-z0-9._-]{1,64}$")]
    private static partial Regex SafeId();

    public static readonly ToastCommand Fallback = new(NoticeAction.Open, NoticeTarget.Page("alerts"), null);

    public static IReadOnlyDictionary<string, string> Build(NoticeAction action, NoticeTarget target, string? snoozeFor = null)
    {
        var d = new Dictionary<string, string>
        {
            ["action"] = action.ToString().ToLowerInvariant(),
            ["target"] = target.ToString()
        };
        if (snoozeFor is not null) d["for"] = snoozeFor;
        return d;
    }

    public static ToastCommand Parse(IReadOnlyDictionary<string, string>? args)
    {
        if (args is null || args.Count > 8) return Fallback;
        NoticeAction action = (args.GetValueOrDefault("action") ?? "open") switch
        {
            "open" => NoticeAction.Open,
            "acknowledge" => NoticeAction.Acknowledge,
            "snooze" => NoticeAction.Snooze,
            _ => (NoticeAction)(-1)
        };
        if (!Enum.IsDefined(action)) return Fallback;

        if (ParseTarget(args.GetValueOrDefault("target")) is not { } target) return Fallback;

        TimeSpan? snooze = null;
        if (action == NoticeAction.Snooze)
        {
            snooze = args.GetValueOrDefault("for") switch
            {
                "1h" => TimeSpan.FromHours(1),
                "1d" => TimeSpan.FromDays(1),
                _ => null
            };
            if (snooze is null) return new ToastCommand(NoticeAction.Open, target, null);
        }
        return new ToastCommand(action, target, snooze);
    }

    private static NoticeTarget? ParseTarget(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw) || raw.Length > 160) return null;
        int colon = raw.IndexOf(':');
        string kind = colon < 0 ? raw : raw[..colon];
        string id = colon < 0 ? string.Empty : raw[(colon + 1)..];

        if (PageKinds.Contains(kind) && id.Length == 0) return new NoticeTarget(kind, string.Empty);
        if (GuidKinds.Contains(kind) && Guid.TryParse(id, CultureInfo.InvariantCulture, out Guid g)) return new NoticeTarget(kind, g.ToString("D"));
        if (kind == "finding")
        {
            int slash = id.IndexOf('/');
            if (slash > 0 && Guid.TryParse(id[..slash], CultureInfo.InvariantCulture, out Guid host) && SafeId().IsMatch(id[(slash + 1)..]))
                return new NoticeTarget(kind, $"{host:D}/{id[(slash + 1)..]}");
        }
        return null;
    }
}
