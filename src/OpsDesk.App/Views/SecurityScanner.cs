namespace OpsDesk.App.Views;

/// <summary>Small helpers shared by the Security page, the dashboard and AI Ops.</summary>
public static class SecurityScanner
{
    /// <summary>Prefills (never sends) a prompt in AI Ops so the user can review what leaves the machine.</summary>
    public static string? PendingAiPrompt { get; set; }

    public static string AgeText(DateTimeOffset at)
    {
        TimeSpan d = DateTimeOffset.Now - at;
        return d.TotalMinutes < 1 ? "just now" : d.TotalHours < 1 ? $"{(int)d.TotalMinutes}m ago" : d.TotalDays < 1 ? $"{(int)d.TotalHours}h ago" : $"{(int)d.TotalDays}d ago";
    }
}
