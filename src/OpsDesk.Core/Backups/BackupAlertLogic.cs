using System.Text.Json.Nodes;
using OpsDesk.Core.Alerts;
using OpsDesk.Core.NativeInterop;

namespace OpsDesk.Core.Backups;

/// <summary>Health derived only from a timer observation. Unknown is never treated as a failure or a recovery.</summary>
public enum BackupHealth
{
    Unknown,
    Healthy,
    Disabled,
    Running,
    Failed,
    Stale,
    NeverRun
}

public enum BackupAlertTransition
{
    None,
    Fired,
    Resolved
}

public sealed record BackupHealthAssessment(
    string HostId,
    Guid RuleId,
    string Timer,
    BackupHealth Health,
    AlertSeverity Severity,
    bool IsAlerting,
    string Message,
    DateTimeOffset? EvidenceAt,
    TimeSpan? EvidenceAge);

/// <summary>A posture estimate, not proof of media separation, immutability, or restoreability.</summary>
public sealed record BackupPostureEstimate(
    string Label,
    int Score,
    bool HasLocalTarget,
    bool HasOffsiteTarget,
    TimeSpan? LastSuccessfulAge,
    string Explanation)
{
}

/// <summary>Backup timer classification, stable alert identity, transitions and 3-2-1 posture estimation, done by the Rust core.</summary>
public static class BackupAlertLogic
{
    /// <summary>A deterministic id for one host and timer. A null or blank timer selects the host aggregate.</summary>
    public static Guid RuleId(Guid hostId, string? timer = null) => RuleId(hostId.ToString("D"), timer);

    public static Guid RuleId(string hostId, string? timer = null) =>
        BackupCore.Call("ruleId", new() { ["hostId"] = hostId, ["timer"] = timer }, BackupCoreJson.Default.Guid);

    /// <summary>
    /// Classifies a completed inventory poll. A failed poll returns Unknown even when a previous timer
    /// looked failed or stale. Exactly 36 hours is healthy; a future evidence timestamp has zero age.
    /// </summary>
    public static BackupHealthAssessment Classify(
        Guid hostId,
        BackupTimerInfo? timer,
        DateTimeOffset nowUtc,
        bool pollSucceeded = true) =>
        Classify(hostId.ToString("D"), timer, nowUtc, pollSucceeded);

    public static BackupHealthAssessment Classify(
        string hostId,
        BackupTimerInfo? timer,
        DateTimeOffset nowUtc,
        bool pollSucceeded = true) =>
        BackupCore.Get("classify", new()
        {
            ["hostId"] = hostId,
            ["timer"] = timer is null ? null : CoreReply.Node(timer, BackupCoreJson.Default.BackupTimerInfo),
            ["now"] = BackupCore.Time(nowUtc),
            ["pollSucceeded"] = pollSucceeded
        }, BackupCoreJson.Default.BackupHealthAssessment);

    /// <summary>Failed and stale timers alert. Never-run timers stay distinct without firing the roadmap alert.</summary>
    public static bool IsAlerting(BackupHealth health) => BackupCore.Flag("isAlerting", new() { ["health"] = BackupCore.Name(health) });

    /// <summary>Compares health observations. Unknown, running, and never-run states never emit a recovery.</summary>
    public static BackupAlertTransition Transition(BackupHealth? previous, BackupHealth current) =>
        Transition(previous is { } known && IsAlerting(known), current);

    /// <summary>
    /// Compares alert applicability with caller-held state. Keep the previous boolean unchanged when this
    /// returns None, so a failed poll or a running retry cannot resolve an existing alert.
    /// </summary>
    public static BackupAlertTransition Transition(bool wasAlerting, BackupHealth current) =>
        BackupCore.Call("transition", new() { ["wasAlerting"] = wasAlerting, ["health"] = BackupCore.Name(current) },
            BackupCoreJson.Default.BackupAlertTransition);
}
