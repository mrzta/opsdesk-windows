namespace OpsDesk.Core.Notifications;

/// <param name="Settings">The list in Settings where it can be switched off: "General", "Monitors", or empty when it cannot.</param>
public sealed record CatalogueEntry(NoticeKind Kind, string Label, NoticeSeverity Severity, string Settings);

/// <summary>The kinds of notifications, from the Rust core.</summary>
public static class NotificationCatalogue
{
    public static IReadOnlyList<CatalogueEntry> Entries { get; } =
        NotificationCore.Call(null, "catalogue", new(), NotificationCoreJson.Default.NoticeRequest, NotificationCoreJson.Default.IReadOnlyListCatalogueEntry)!;

    public static IEnumerable<CatalogueEntry> UserToggleable => Entries.Where(entry => entry.Settings == "General");

    /// <summary>The "Uptime monitors" group in Settings › Notifications.</summary>
    public static IEnumerable<CatalogueEntry> MonitorToggleable => Entries.Where(entry => entry.Settings == "Monitors");
}

/// <summary>A click on a notification or one of its buttons, checked by the core. Nothing in it is ever run.</summary>
/// <param name="Kind">What it is about: "host", "monitor", "cert", "job", "finding", or a page.</param>
/// <param name="Page">The page that shows it, with <paramref name="Parameter"/> as what to select there.</param>
/// <param name="Notice">Which notification a snooze is for.</param>
public sealed record ToastCommand(NoticeAction Action, string Kind, string Id, string Page, string? Parameter = null, double? SnoozeHours = null, string? Notice = null)
{
    public TimeSpan? SnoozeFor => SnoozeHours is { } hours ? TimeSpan.FromHours(hours) : null;

    /// <summary>Reads the arguments Windows hands back. Anything unknown opens the Alerts page.</summary>
    public static ToastCommand Parse(IReadOnlyDictionary<string, string> arguments) =>
        NotificationCore.Call(null, "click", new() { Arguments = arguments }, NotificationCoreJson.Default.NoticeRequest, NotificationCoreJson.Default.ToastCommand)!;
}
