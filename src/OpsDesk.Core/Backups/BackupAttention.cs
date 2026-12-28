using System.Text.Json.Nodes;
using OpsDesk.Core.NativeInterop;
using OpsDesk.Core.Notifications;

namespace OpsDesk.Core.Backups;

/// <summary>Maps backup-set facts onto the existing notification pipeline. Never includes repository URLs with credentials.</summary>
public static class BackupAttention
{
    public static IReadOnlyList<NoticeIssue> Collect(
        IEnumerable<BackupSet> sets,
        Func<Guid, BackupRunRecord?>? latestRun = null,
        DateTimeOffset? now = null)
    {
        var all = new JsonArray();
        var runs = new JsonArray();
        foreach (BackupSet set in sets)
        {
            all.Add(BackupCore.Node(set));
            runs.Add(latestRun?.Invoke(set.Id) is { } run ? CoreReply.Node(run, BackupCoreJson.Default.BackupRunRecord) : null);
        }

        JsonObject args = new() { ["sets"] = all, ["runs"] = runs, ["now"] = BackupCore.Time(now ?? DateTimeOffset.UtcNow) };
        return BackupCore.Get("notices", args, BackupCoreJson.Default.IReadOnlyListBackupNotice)
            .Select(n => new NoticeIssue(n.Id, n.Kind, n.Severity, n.Group, n.Subject, n.Reason, "backups", n.DetectedAt, HostId: n.HostId, Source: n.Source))
            .ToList();
    }
}
