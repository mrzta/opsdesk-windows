namespace OpsDesk.Core.Fleet;

/// <summary>Triage severity of a host, most urgent first (the enum value is the sort rank).</summary>
public enum TriageLevel
{
    Critical = 0,
    Warning = 1,
    Unverified = 2,
    Pending = 3,
    Healthy = 4
}

/// <summary>Non-metric inputs: security findings (accepted ones already excluded), scan freshness and failed jobs.</summary>
public readonly record struct AttentionFacts(
    int CriticalFindings = 0,
    string? CriticalTitle = null,
    int HighFindings = 0,
    string? HighTitle = null,
    string? ScanStaleReason = null,
    int FailedJobs = 0,
    string? FailedJobSummary = null,
    int MonitorsDown = 0,
    string? MonitorDownReason = null,
    int MonitorsDegraded = 0,
    string? MonitorDegradedReason = null);

public readonly record struct TriageInput(
    bool HasMetrics,
    bool IsOnline,
    bool IsUnverified,
    double CpuPercent,
    double MemoryPercent,
    double DiskPercent,
    AttentionFacts Extra = default,
    string? OfflineError = null,
    TimeSpan? SampleAge = null);

public readonly record struct TriageResult(TriageLevel Level, string Reason)
{
    public bool NeedsAttention => Level is TriageLevel.Critical or TriageLevel.Warning or TriageLevel.Unverified;

    /// <summary>Glyph + word, so severity never relies on colour alone. Text glyphs only: the emoji-style ones (✔ ✖ ⚠) ignore the foreground colour.</summary>
    public string Label => Level switch
    {
        TriageLevel.Critical => "✕ Critical",
        TriageLevel.Warning => "▲ Warning",
        TriageLevel.Unverified => "▲ Unverified",
        TriageLevel.Pending => "… Checking",
        _ => "✓ Healthy"
    };
}

public static class FleetTriage
{
    public const double CriticalPercent = 95;
    public const double WarningPercent = 85;
    public const double CpuWarningPercent = 90;
    public static readonly TimeSpan ScanStaleAfter = TimeSpan.FromDays(7);
    public static readonly TimeSpan StaleAfter = TimeSpan.FromSeconds(20);

    /// <summary>
    /// Attention rules: Critical finding → Critical, High → Warning, Medium/Low stay in the posture view, accepted risks are
    /// ignored, a scan older than 7 days → Warning, every unacknowledged failed job → Warning. A host that was never
    /// scanned is no problem by itself: the Security tile and page say so.
    /// </summary>
    public static AttentionFacts BuildFacts(
        Security.SecuritySummary? scan, IReadOnlySet<string> accepted, IReadOnlyList<FailedJob> failedJobs, DateTimeOffset now)
    {
        int critical = 0, high = 0;
        string? criticalTitle = null, highTitle = null;
        if (scan?.Findings is { } findings)
        {
            foreach (Security.SummaryFinding f in findings.Where(f => !accepted.Contains(f.Id)))
            {
                if (f.Severity == Security.FindingSeverity.Critical) { critical++; criticalTitle ??= f.Title; }
                else if (f.Severity == Security.FindingSeverity.High) { high++; highTitle ??= f.Title; }
            }
        }
        else if (scan is not null)
        {
            // Summary saved before findings were stored: only the combined high count is known until the next scan.
            high = scan.HighIssues;
        }

        string? stale = scan is not null && now - scan.ScannedAt > ScanStaleAfter
            ? $"Security scan is {(int)(now - scan.ScannedAt).TotalDays} days old" : null;

        string? jobSummary = failedJobs.Count == 0 ? null
            : failedJobs.Count == 1 ? $"{failedJobs[0].Job} failed"
            : $"{failedJobs[0].Job} failed (+{failedJobs.Count - 1} more)";

        return new AttentionFacts(critical, criticalTitle, high, highTitle, stale, failedJobs.Count, jobSummary);
    }

    public static TriageResult Classify(TriageInput host)
    {
        TriageResult basic = ClassifyMetrics(host);
        if (basic.Level is not (TriageLevel.Warning or TriageLevel.Healthy)) return basic;

        AttentionFacts x = host.Extra;
        // An ongoing monitor outage on a linked service is the most urgent thing about an otherwise reachable host.
        if (x.MonitorsDown > 0)
            return new(TriageLevel.Critical, x.MonitorsDown == 1 && x.MonitorDownReason is not null ? x.MonitorDownReason : $"{x.MonitorsDown} monitors down");
        if (x.CriticalFindings > 0)
            return new(TriageLevel.Critical, x.CriticalFindings == 1 && x.CriticalTitle is not null ? x.CriticalTitle : $"{x.CriticalFindings} critical security findings");
        if (basic.Level == TriageLevel.Warning) return basic;

        List<string> reasons = [];
        if (x.MonitorsDegraded > 0)
            reasons.Add(x.MonitorsDegraded == 1 && x.MonitorDegradedReason is not null ? x.MonitorDegradedReason : $"{x.MonitorsDegraded} monitors degraded");
        if (x.HighFindings > 0)
            reasons.Add(x.HighFindings == 1 && x.HighTitle is not null ? x.HighTitle : $"{x.HighFindings} high security findings");
        if (x.FailedJobs > 0)
            reasons.Add(x.FailedJobSummary ?? $"{x.FailedJobs} failed jobs");
        if (x.ScanStaleReason is not null) reasons.Add(x.ScanStaleReason);
        if (reasons.Count == 0) return basic;
        return new(TriageLevel.Warning, reasons.Count == 1 ? reasons[0] : $"{reasons[0]} (+{reasons.Count - 1} more)");
    }

    private static TriageResult ClassifyMetrics(TriageInput host)
    {
        if (!host.HasMetrics)
            return host.IsUnverified
                ? new(TriageLevel.Unverified, "Not connected yet")
                : new(TriageLevel.Pending, "Waiting for the first sample");

        if (!host.IsOnline)
        {
            Reachability why = Reachability.Classify(host.OfflineError);
            if (host.IsUnverified)
                return new(TriageLevel.Unverified, why.Cause == ReachabilityCause.Unknown
                    ? "Never connected successfully. Check host, port and credentials"
                    : $"{why.Title}. {why.Hint}");
            return why.IsTransient
                ? new(TriageLevel.Warning, why.Title)
                : new(TriageLevel.Critical, why.Title);
        }

        // The live stream samples every second; a long silence means the numbers below are old.
        if (host.SampleAge is { } age && age > StaleAfter)
            return new(TriageLevel.Warning, $"Stale · no data for {(int)age.TotalSeconds} s");

        if (host.DiskPercent >= CriticalPercent) return new(TriageLevel.Critical, $"Disk {host.DiskPercent:F0}% full");
        if (host.MemoryPercent >= CriticalPercent) return new(TriageLevel.Critical, $"Memory {host.MemoryPercent:F0}% used");
        if (host.DiskPercent >= WarningPercent) return new(TriageLevel.Warning, $"Disk {host.DiskPercent:F0}% full");
        if (host.MemoryPercent >= WarningPercent) return new(TriageLevel.Warning, $"Memory {host.MemoryPercent:F0}% used");
        if (host.CpuPercent >= CpuWarningPercent) return new(TriageLevel.Warning, $"CPU {host.CpuPercent:F0}%");

        return new(TriageLevel.Healthy, "All checks normal");
    }
}
