using System.Text.Json.Nodes;

namespace OpsDesk.Core.Backups;

public sealed record RestoreStep(string Title, string Command, bool Destructive);

/// <summary>A plan the UI shows before anything runs: source, target, exact commands and safety requirements.</summary>
/// <param name="Script">All steps as one script that stops at the first failure. Empty when the plan cannot run.</param>
public sealed record RestorePlan(
    RestoreMode Mode,
    BackupSourceKind Kind,
    string SourceName,
    string SnapshotId,
    string Target,
    bool RequiresSafetySnapshot,
    bool CanRun,
    IReadOnlyList<RestoreStep> Steps,
    IReadOnlyList<string> Warnings,
    long? EstimatedBytes,
    DateTimeOffset CreatedUtc,
    string Script)
{
    public bool IsDestructive => Mode == RestoreMode.InPlace;
    public string ConfirmationToken => Mode == RestoreMode.InPlace ? Target : "";
}

/// <summary>
/// Builds test, new-target and in-place restore plans in the Rust core. In-place always demands a fresh safety snapshot first.
/// </summary>
public static class RestorePlanner
{
    private static JsonObject Args(BackupSet set, BackupRepository repo, BackupSource source, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(set);
        ArgumentNullException.ThrowIfNull(repo);
        ArgumentNullException.ThrowIfNull(source);
        return new()
        {
            ["set"] = BackupCore.Node(set),
            ["repo"] = BackupCore.Node(repo),
            ["source"] = BackupCore.Node(source),
            ["now"] = BackupCore.Time(now)
        };
    }

    public static RestorePlan Build(
        BackupSet set,
        BackupRepository repo,
        BackupSource source,
        string snapshotId,
        RestoreMode mode,
        string target,
        long? freeBytes,
        DateTimeOffset now)
    {
        JsonObject args = Args(set, repo, source, now);
        args["snapshotId"] = snapshotId;
        args["mode"] = BackupCore.Name(mode);
        args["target"] = target;
        args["freeBytes"] = freeBytes;
        return BackupCore.Get("restorePlan", args, BackupCoreJson.Default.RestorePlan);
    }
}
