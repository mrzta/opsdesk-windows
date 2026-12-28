using OpsDesk.Core.Alerts;
using OpsDesk.Core.Containers;
using OpsDesk.Core.Fleet;
using OpsDesk.Core.Monitoring;
using OpsDesk.Core.Security;

namespace OpsDesk.Core.Notifications;

public enum NoticeSeverity
{
    Info = 0,
    Warning = 1,
    Critical = 2
}

/// <summary>Every kind of desktop notification. The Rust core holds their texts, buttons and rules.</summary>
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

    /// <summary>Only a switch in Settings: "Recovered" for monitors.</summary>
    MonitorRecovered,
    CatchUp,
    BackupFailed,
    BackupStale,
    BackupRestoreFailed,
    DnsZoneIssue,
    SecurityPosture
}

/// <summary>What a button may do. There is no "run" or "fix": buttons only open, acknowledge or snooze.</summary>
public enum NoticeAction
{
    Open,
    Acknowledge,
    Snooze
}

/// <summary>One thing that needs attention. <see cref="Id"/> stays the same from check to check.</summary>
/// <param name="Target">What a click opens, for example "backups" or "host:" and an id.</param>
/// <param name="Source">What it is about. When that is no longer in <see cref="NoticeFacts.Sources"/>, the notification goes without a "Recovered".</param>
/// <param name="Accepted">The user chose to live with it.</param>
public sealed record NoticeIssue(
    string Id,
    NoticeKind Kind,
    NoticeSeverity Severity,
    string Group,
    string Subject,
    string Reason,
    string Target,
    DateTimeOffset DetectedAt,
    string? Environment = null,
    bool Sensitive = false,
    Guid? HostId = null,
    string? Title = null,
    string? RecoveredBody = null,
    string? Diagnosis = null,
    bool NotifyAllowed = true,
    string? Source = null,
    bool Accepted = false);

// ---- What the app knows; the core decides what of it needs attention ----

public sealed record NoticeFinding(string Id, string Title, FindingSeverity Severity, int Penalty);

/// <param name="Online">Null until the first answer.</param>
public sealed record NoticeHost(
    Guid Id,
    string Name,
    string Group,
    IReadOnlyList<string> Tags,
    bool Enabled = true,
    bool? Online = null,
    bool Unverified = false,
    IReadOnlyList<AlertRule>? Alerts = null,
    IReadOnlyList<ContainerIssue>? Containers = null,
    IReadOnlyList<SecurityIssue>? Security = null,
    IReadOnlyList<NoticeFinding>? Findings = null,
    IReadOnlyCollection<string>? Accepted = null);

public sealed record NoticeIncident(
    Guid Id, string Diagnosis, bool IsOutage, bool FailsOnHost, string FirstCause, DateTimeOffset StartUtc, DateTimeOffset? SnoozedUntilUtc);

public sealed record NoticeMonitor(
    Guid Id,
    string Name,
    Guid? HostId,
    MonitorNotifyMode Notify,
    NoticeIncident? Incident,
    bool Slow,
    int? P95Ms,
    int DegradedMs,
    double BudgetAllowed,
    double BudgetRemaining);

/// <param name="Days">Null when the last check could not read the certificate.</param>
public sealed record NoticeCertificate(Guid Id, string Domain, int? Days, int WarnDays);

public sealed record NoticeHostKey(string Host, int Port, DateTimeOffset At);

public sealed record NoticeFacts
{
    public IReadOnlyList<NoticeHost> Hosts { get; init; } = [];
    public IReadOnlyList<NoticeMonitor> Monitors { get; init; } = [];
    public IReadOnlyList<NoticeCertificate> Certificates { get; init; } = [];
    public IReadOnlyList<FailedJob> FailedJobs { get; init; } = [];
    public IReadOnlyList<NoticeHostKey> HostKeys { get; init; } = [];

    /// <summary>Problems that another part of the core already described: backups and DNS zones.</summary>
    public IReadOnlyList<NoticeIssue> Issues { get; init; } = [];

    /// <summary>The backup sets and DNS zones that are being watched. Hosts, monitors and certificates are known from the lists above.</summary>
    public IReadOnlyList<string> Sources { get; init; } = [];
}

/// <summary>What is true on this PC right now.</summary>
/// <param name="Muted">Hosts and monitors that are snoozed or in maintenance.</param>
public sealed record PlannerContext(bool Locked = false, bool NetworkDown = false, bool QuietHours = false, IReadOnlyCollection<Guid>? Muted = null);

// ---- What to do ----

public sealed record ToastButton(string Label, IReadOnlyDictionary<string, string> Arguments);

public sealed record ToastProgress(string Title, string Status, double? Value, string ValueLabel);

/// <summary>Everything a platform needs to render one notification.</summary>
public sealed record ToastSpec(
    string Tag,
    string Group,
    NoticeKind Kind,
    NoticeSeverity Severity,
    string Title,
    string Body,
    string? Attribution,
    IReadOnlyList<ToastButton> Buttons,
    IReadOnlyDictionary<string, string> ClickArguments,
    bool Urgent = false,
    bool Silent = false,
    bool SuppressPopup = false,
    ToastProgress? Progress = null,
    TimeSpan? ExpiresAfter = null);

public abstract record NotificationCommand;
public sealed record ShowToast(ToastSpec Toast) : NotificationCommand;
public sealed record UpdateProgress(string Tag, string Group, ToastProgress Progress) : NotificationCommand;
public sealed record RemoveToast(string Tag, string Group) : NotificationCommand;

/// <param name="Badge">How many problems the badge on the taskbar shows.</param>
/// <param name="Remembered">The ids to save, or null when they did not change.</param>
public sealed record NotificationRound(IReadOnlyList<NotificationCommand> Commands, int Badge, IReadOnlyList<string>? Remembered);

/// <summary>Shows notifications on this platform: Windows app notifications here, org.freedesktop.Notifications on Linux.</summary>
public interface INotificationService
{
    bool IsAvailable { get; }

    /// <summary>Null when notifications work; otherwise a short reason ("turned off for OpsDesk in Windows settings").</summary>
    string? BlockedReason { get; }

    bool SupportsUrgent { get; }
    void Execute(NotificationCommand command);
    void SetBadge(int count);
}
