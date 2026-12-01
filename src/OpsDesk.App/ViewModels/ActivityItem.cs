using OpsDesk.Core.Activity;

namespace OpsDesk.App.ViewModels;

public sealed record ActivityItem(ActivityEntry Entry)
{
    public string Host => Entry.Host;
    public string Action => Entry.Action;
    public string Glyph => Entry.Success ? "\uE73E" : "\uE783";
    public string TimeText => Entry.T.LocalDateTime.ToString("dd MMM HH:mm:ss");
    public string Result => Entry.ExitCode is { } code
        ? $"exit {code} · {Entry.DurationMs} ms"
        : Entry.Detail;
}
