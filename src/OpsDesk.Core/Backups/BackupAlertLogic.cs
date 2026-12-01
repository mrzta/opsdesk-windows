using System.Security.Cryptography;
using System.Text;
using OpsDesk.Core.Alerts;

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
    public bool IsEstimate => true;
}

/// <summary>Pure backup timer classification, stable alert identity, transitions, and 3-2-1 posture estimation.</summary>
public static class BackupAlertLogic
{
    public static readonly TimeSpan StaleAfter = TimeSpan.FromHours(36);

    /// <summary>A deterministic id for one host and timer. A null or blank timer selects the host aggregate.</summary>
    public static Guid RuleId(Guid hostId, string? timer = null) =>
        RuleId(hostId.ToString("D"), timer);

    public static Guid RuleId(string hostId, string? timer = null)
    {
        string host = RequiredHost(hostId);
        string unit = string.IsNullOrWhiteSpace(timer) ? "<aggregate>" : timer.Trim();
        string identity = FormattableString.Invariant($"{host.Length}:{host}{unit.Length}:{unit}");
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(identity));

        // Format the digest as a deterministic RFC 4122 version-5-style GUID.
        byte[] id = hash[..16];
        id[6] = (byte)((id[6] & 0x0f) | 0x50);
        id[8] = (byte)((id[8] & 0x3f) | 0x80);
        return new Guid(id);
    }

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
        bool pollSucceeded = true)
    {
        string host = RequiredHost(hostId);
        string unit = timer?.Timer?.Trim() ?? "";
        Guid ruleId = RuleId(host, unit);
        if (!pollSucceeded)
            return Assessment(host, ruleId, unit, BackupHealth.Unknown, null, null,
                "Backup timer health is unknown because the latest poll failed.");
        if (timer is null)
            return Assessment(host, ruleId, unit, BackupHealth.NeverRun, null, null,
                "No backup timer was returned and no run has been observed.");
        if (!timer.Active)
            return Assessment(host, ruleId, unit, BackupHealth.Disabled, timer.LastRun, AgeOf(timer.LastRun, nowUtc),
                "Backup timer is disabled.");

        bool failed = !timer.Running && (timer.ExitStatus != 0 ||
            (!string.IsNullOrWhiteSpace(timer.Result) && !string.Equals(timer.Result.Trim(), "success", StringComparison.OrdinalIgnoreCase)));
        if (failed)
            return Assessment(host, ruleId, unit, BackupHealth.Failed, timer.LastRun, AgeOf(timer.LastRun, nowUtc),
                "Backup timer's last run failed.");
        if (timer.Running)
            return Assessment(host, ruleId, unit, BackupHealth.Running, timer.LastRun, AgeOf(timer.LastRun, nowUtc),
                "Backup timer is running.");
        if (timer.LastRun is null)
            return Assessment(host, ruleId, unit, BackupHealth.NeverRun, null, null,
                "Backup timer is enabled but has not run yet.");

        TimeSpan age = AgeOf(timer.LastRun, nowUtc)!.Value;
        return age > StaleAfter
            ? Assessment(host, ruleId, unit, BackupHealth.Stale, timer.LastRun, age,
                "Backup timer evidence is older than 36 hours.")
            : Assessment(host, ruleId, unit, BackupHealth.Healthy, timer.LastRun, age,
                "Backup timer is healthy.");
    }

    /// <summary>Failed and stale timers alert. Never-run timers stay distinct without firing the roadmap alert.</summary>
    public static bool IsAlerting(BackupHealth health) => health is BackupHealth.Failed or BackupHealth.Stale;

    /// <summary>Compares health observations. Unknown, running, and never-run states never emit a recovery.</summary>
    public static BackupAlertTransition Transition(BackupHealth? previous, BackupHealth current)
    {
        if (current is BackupHealth.Unknown or BackupHealth.Running or BackupHealth.NeverRun)
            return BackupAlertTransition.None;
        bool wasAlerting = previous is not null && IsAlerting(previous.Value);
        return Transition(wasAlerting, current);
    }

    /// <summary>
    /// Compares alert applicability with caller-held state. Keep the previous boolean unchanged when this
    /// returns None, so a failed poll or a running retry cannot resolve an existing alert.
    /// </summary>
    public static BackupAlertTransition Transition(bool wasAlerting, BackupHealth current)
    {
        if (current is BackupHealth.Unknown or BackupHealth.Running or BackupHealth.NeverRun)
            return BackupAlertTransition.None;
        bool alerting = IsAlerting(current);
        if (alerting == wasAlerting) return BackupAlertTransition.None;
        return alerting ? BackupAlertTransition.Fired : BackupAlertTransition.Resolved;
    }

    /// <summary>
    /// Estimates posture from explicitly classified targets and the age of the last successful backup.
    /// Negative ages clamp to zero. Two declared target classes do not prove two independent media.
    /// </summary>
    public static BackupPostureEstimate EstimatePosture(
        IEnumerable<BackupTargetKind> targetClassifications,
        TimeSpan? lastSuccessfulAge)
    {
        ArgumentNullException.ThrowIfNull(targetClassifications);
        List<BackupTargetKind> targets = [.. targetClassifications];
        foreach (BackupTargetKind target in targets)
            if (target is not (BackupTargetKind.Local or BackupTargetKind.Offsite))
                throw new ArgumentOutOfRangeException(nameof(targetClassifications), "Target classification must be Local or Offsite.");

        bool local = targets.Contains(BackupTargetKind.Local);
        bool offsite = targets.Contains(BackupTargetKind.Offsite);
        TimeSpan? age = lastSuccessfulAge < TimeSpan.Zero ? TimeSpan.Zero : lastSuccessfulAge;
        PostureBadge badge = BackupRestoreCommands.BackupPosture(local, offsite, age);
        return new BackupPostureEstimate(
            badge.Label,
            badge.Score,
            local,
            offsite,
            age,
            "Estimate from declared targets and last success only; media independence, immutability, and restores are not verified.");
    }

    private static BackupHealthAssessment Assessment(
        string hostId,
        Guid ruleId,
        string timer,
        BackupHealth health,
        DateTimeOffset? evidenceAt,
        TimeSpan? evidenceAge,
        string message) =>
        new(hostId, ruleId, timer, health,
            health is BackupHealth.Failed or BackupHealth.Stale ? AlertSeverity.Warning : AlertSeverity.Info,
            IsAlerting(health), message, evidenceAt, evidenceAge);

    private static TimeSpan? AgeOf(DateTimeOffset? evidenceAt, DateTimeOffset nowUtc)
    {
        if (evidenceAt is null) return null;
        TimeSpan age = nowUtc - evidenceAt.Value;
        return age < TimeSpan.Zero ? TimeSpan.Zero : age;
    }

    private static string RequiredHost(string hostId)
    {
        string host = (hostId ?? "").Trim();
        if (host.Length == 0) throw new ArgumentException("Host id is required.", nameof(hostId));
        return Guid.TryParse(host, out Guid id) ? id.ToString("D") : host;
    }
}
