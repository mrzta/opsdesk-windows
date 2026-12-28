namespace OpsDesk.Core.Navigation;

public enum AttentionLevel
{
    None = 0,
    Warning = 1,
    Critical = 2
}

/// <summary>Sidebar areas that can carry an attention badge.</summary>
public enum AttentionArea
{
    Fleet,
    Alerts,
    Containers,
    Security,
    Certs,
    Data,
    Monitors
}

/// <summary>One thing that needs a look. <see cref="Count"/> is how many underlying objects the text covers.</summary>
public sealed record AttentionItem(AttentionArea Area, AttentionLevel Level, string Text, int Count = 1);

/// <summary>What one sidebar entry shows: the worst level, how many objects are affected and a short tooltip.</summary>
public sealed record AreaAttention(AttentionArea Area, AttentionLevel Level, int Count, string Summary)
{
    public bool IsActive => Level != AttentionLevel.None;
}

/// <summary>
/// Unified attention model behind the sidebar badges: background sources (host triage, alerts, security scans,
/// certificate checks, container probes) are turned into <see cref="AttentionItem"/>s and summarised per area.
/// </summary>
public static class NavAttention
{
    public const int MaxSummaryLines = 4;

    /// <summary>The sidebar entry tag an area's badge belongs to.</summary>
    public static string TagFor(AttentionArea area) => area switch
    {
        AttentionArea.Fleet => "dashboard",
        AttentionArea.Alerts => "alerts",
        AttentionArea.Containers => NavModuleCatalog.ContainersTag,
        AttentionArea.Security => NavModuleCatalog.GroupTag(NavModuleCatalog.SecurityGroup)!,
        AttentionArea.Certs => NavModuleCatalog.GroupTag(NavModuleCatalog.NetworkGroup)!,
        AttentionArea.Data => NavModuleCatalog.GroupTag(NavModuleCatalog.DataGroup)!,
        AttentionArea.Monitors => "monitors",
        _ => throw new ArgumentOutOfRangeException(nameof(area))
    };

    /// <summary>
    /// Area for an alert published by a background service, by its rule name. Metric and monitor alerts return null:
    /// host problems are already covered by fleet triage and monitors only count towards the Alerts badge.
    /// </summary>
    public static AttentionArea? AreaForAlertRule(string? ruleName) => ruleName switch
    {
        "Backup" => AttentionArea.Data,
        "DNS zone" => AttentionArea.Certs,
        "Domain expiry" or "DDNS" or "ACME" => AttentionArea.Certs,
        _ => null
    };

    /// <summary>Groups certificate expiry into at most two lines ("2 certificates expire within 7 days").</summary>
    public static IEnumerable<AttentionItem> Certificates(IEnumerable<int> daysLeft, int warnDays)
    {
        int[] days = daysLeft.ToArray();
        int expired = days.Count(d => d < 0);
        int urgent = days.Count(d => d is >= 0 and < 7);
        int soon = days.Count(d => d >= 7 && d < warnDays);
        if (expired > 0)
            yield return new(AttentionArea.Certs, AttentionLevel.Critical, $"{Plural(expired, "certificate")} {(expired == 1 ? "has" : "have")} expired", expired);
        if (urgent > 0)
            yield return new(AttentionArea.Certs, AttentionLevel.Critical, $"{Plural(urgent, "certificate")} {(urgent == 1 ? "expires" : "expire")} within 7 days", urgent);
        if (soon > 0)
            yield return new(AttentionArea.Certs, AttentionLevel.Warning, $"{Plural(soon, "certificate")} {(soon == 1 ? "expires" : "expire")} within {warnDays} days", soon);
    }

    /// <summary>Latest security scan per host: high-severity findings are critical, other actionable findings a warning.</summary>
    public static IEnumerable<AttentionItem> Security(IEnumerable<(int Issues, int HighIssues)> scans)
    {
        var list = scans.ToList();
        var high = list.Where(s => s.HighIssues > 0).ToList();
        var low = list.Where(s => s.HighIssues == 0 && s.Issues > 0).ToList();
        if (high.Count > 0)
            yield return new(AttentionArea.Security, AttentionLevel.Critical,
                $"{Plural(high.Sum(s => s.HighIssues), "high-severity finding")} on {Plural(high.Count, "host")}", high.Count);
        if (low.Count > 0)
            yield return new(AttentionArea.Security, AttentionLevel.Warning,
                $"{Plural(low.Sum(s => s.Issues), "lower-severity finding")} on {Plural(low.Count, "host")}", low.Count);
    }

    public static IReadOnlyDictionary<AttentionArea, AreaAttention> Summarize(IEnumerable<AttentionItem> items)
    {
        var result = new Dictionary<AttentionArea, AreaAttention>();
        foreach (IGrouping<AttentionArea, AttentionItem> g in items.Where(i => i.Level != AttentionLevel.None).GroupBy(i => i.Area))
        {
            List<AttentionItem> ordered = g.OrderByDescending(i => i.Level).ToList();
            List<string> lines = ordered.Take(MaxSummaryLines).Select(i => i.Text).ToList();
            if (ordered.Count > MaxSummaryLines) lines.Add($"+{ordered.Count - MaxSummaryLines} more");
            result[g.Key] = new AreaAttention(g.Key, ordered[0].Level, ordered.Sum(i => Math.Max(1, i.Count)), string.Join("\n", lines));
        }
        return result;
    }

    public static AreaAttention For(IReadOnlyDictionary<AttentionArea, AreaAttention> summary, AttentionArea area) =>
        summary.TryGetValue(area, out AreaAttention? a) ? a : new AreaAttention(area, AttentionLevel.None, 0, string.Empty);

    /// <summary>Stable string for change detection, so badges are only touched when something changed.</summary>
    public static string Signature(IReadOnlyDictionary<AttentionArea, AreaAttention> summary) =>
        string.Join("|", summary.Values.OrderBy(a => a.Area).Select(a => $"{a.Area}:{a.Level}:{a.Count}:{a.Summary}"));

    private static string Plural(int n, string noun) => n == 1 ? $"1 {noun}" : $"{n} {noun}s";
}

/// <summary>The one status-bar line every page shares: "● LIVE (1s) · 5/5 online · [last job] · [time]".</summary>
public static class StatusLine
{
    public static string Compose(string? streamState, int online, int total, string? lastJob, DateTime now)
    {
        var parts = new List<string>(4);
        if (!string.IsNullOrWhiteSpace(streamState)) parts.Add(streamState.Trim());
        if (total > 0) parts.Add($"{online}/{total} online");
        if (!string.IsNullOrWhiteSpace(lastJob)) parts.Add(lastJob.Trim());
        parts.Add("updated " + now.ToString("HH:mm:ss", System.Globalization.CultureInfo.InvariantCulture));
        return string.Join(" · ", parts);
    }
}

public enum SidebarMode
{
    /// <summary>240 px pane inline, pushing content.</summary>
    Expanded,

    /// <summary>48 px icon rail; opening it overlays the page.</summary>
    Compact,

    /// <summary>Hamburger only; the pane overlays when opened.</summary>
    Minimal
}

/// <summary>Responsive sidebar rule: ≥1400 px expanded, 1000–1399 compact rail, &lt;1000 minimal; a pinned or collapsed choice overrides above the minimal breakpoint.</summary>
public static class SidebarLayout
{
    public const double ExpandedMinWidth = 1400;
    public const double CompactMinWidth = 1000;

    public static SidebarMode Resolve(double width, bool pinned, bool collapsed)
    {
        if (width < CompactMinWidth) return SidebarMode.Minimal;
        if (pinned) return SidebarMode.Expanded;
        if (collapsed) return SidebarMode.Compact;
        return width >= ExpandedMinWidth ? SidebarMode.Expanded : SidebarMode.Compact;
    }
}
