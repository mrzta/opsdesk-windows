using System.Text.Json.Nodes;
using OpsDesk.Core.Models;
using OpsDesk.Core.NativeInterop;

namespace OpsDesk.Core.Backups;

/// <summary>Status file written by a host-scheduled set at the end of each run.</summary>
public sealed record BackupRunStatus(
    string Set,
    DateTimeOffset? StartedUtc,
    DateTimeOffset? FinishedUtc,
    string Result,
    IReadOnlyList<BackupRepositoryStatus> Repositories)
{
    public bool Success => string.Equals(Result, "success", StringComparison.OrdinalIgnoreCase);
    public bool Partial => string.Equals(Result, "partial", StringComparison.OrdinalIgnoreCase);
    public TimeSpan? Duration => StartedUtc is { } s && FinishedUtc is { } f ? f - s : null;
}

/// <param name="Checked">How a check in this run ended; null when the run had none.</param>
public sealed record BackupRepositoryStatus(string Name, bool Ok, bool? Checked = null);

public static class BackupStatusParser
{
    /// <summary>Parses the last complete JSON object in the status file, tolerating a partial write.</summary>
    public static BackupRunStatus? Parse(string? output) =>
        BackupCore.Call("status", new() { ["output"] = output }, BackupCoreJson.Default.BackupRunStatus);

    /// <summary>Prints the status files of the named sets. They are readable by root only.</summary>
    public static string Command(IEnumerable<string> sets, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        BackupCore.Text("statusCommand", new()
        {
            ["names"] = new JsonArray(sets.Select(name => (JsonNode?)name).ToArray()),
            ["elevation"] = (int)elevation
        });

    /// <summary>Every status in the output of <see cref="Command"/>.</summary>
    public static IReadOnlyList<BackupRunStatus> ParseAll(string? output) =>
        BackupCore.Get("statuses", new() { ["output"] = output }, BackupCoreJson.Default.IReadOnlyListBackupRunStatus);
}

/// <summary>A database, volume, path or config file discovered on a host.</summary>
public sealed record DetectedBackupItem(
    string HostId,
    string HostName,
    string Name,
    BackupSourceKind Kind,
    long? SizeBytes,
    string Container = "",
    string Database = "",
    string Path = "",
    string Volume = "",
    bool Cache = false,
    bool LegacyPlaintext = false);

/// <summary>Matches detected items to backup sets and produces the Overview rows and grade facts, done by the Rust core.</summary>
public static class BackupCoverage
{
    public static IReadOnlyList<ProtectedItem> Build(
        IEnumerable<BackupSet> sets,
        IEnumerable<DetectedBackupItem> detected,
        Func<Guid, DateTimeOffset?>? lastSnapshot = null,
        DateTimeOffset? now = null)
    {
        var all = new JsonArray();
        var snapshots = new JsonArray();
        foreach (BackupSet set in sets)
        {
            all.Add(BackupCore.Node(set));
            snapshots.Add(lastSnapshot?.Invoke(set.Id) is { } last ? BackupCore.Time(last) : null);
        }

        JsonNode?[] found = detected.Select(item => CoreReply.Node(item, BackupCoreJson.Default.DetectedBackupItem)).ToArray();
        return BackupCore.Get("coverage", new() { ["sets"] = all, ["lastSnapshots"] = snapshots, ["detected"] = new JsonArray(found) },
            BackupCoreJson.Default.IReadOnlyListProtectedItem);
    }
}
