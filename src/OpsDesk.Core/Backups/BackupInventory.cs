using System.Text.Json.Nodes;
using OpsDesk.Core.Models;
using OpsDesk.Core.NativeInterop;

namespace OpsDesk.Core.Backups;

public sealed record BackupToolInfo(string Name, string Version, string Path)
{
    public bool Installed => Path.Length > 0 && !string.Equals(Path, "missing", StringComparison.OrdinalIgnoreCase);
}

public sealed record BackupConfigInfo(string Kind, string Path, string Repository)
{
    public bool IsAdoptable => Repository.Length > 0;
}

public sealed record DetectedVolumeInfo(string Name, long Bytes, string Mountpoint);

public sealed record DetectedPathInfo(string Path);

public sealed record LegacyDumpInfo(string Path, long Bytes, DateTimeOffset ModifiedUtc)
{
    public string Kind => Path.Contains("postgres", StringComparison.OrdinalIgnoreCase) ? "PostgreSQL"
        : Path.Contains("maria", StringComparison.OrdinalIgnoreCase) || Path.Contains("mysql", StringComparison.OrdinalIgnoreCase) ? "MySQL/MariaDB"
        : Path.Contains("mongo", StringComparison.OrdinalIgnoreCase) ? "MongoDB"
        : Path.Contains("redis", StringComparison.OrdinalIgnoreCase) ? "Redis"
        : "Database dump";
}

/// <summary>Read-only inventory of backup tooling, configs, repositories and legacy dumps on one host.</summary>
public sealed class BackupInventory
{
    public IReadOnlyList<BackupToolInfo> Tools { get; init; } = [];
    public IReadOnlyList<BackupConfigInfo> Configs { get; init; } = [];
    public IReadOnlyList<string> Repositories { get; init; } = [];
    public IReadOnlyList<LegacyDumpInfo> LegacyDumps { get; init; } = [];
    public IReadOnlyList<DetectedVolumeInfo> Volumes { get; init; } = [];
    public IReadOnlyList<DetectedPathInfo> Paths { get; init; } = [];
    public IReadOnlyList<BackupTimerInfo> Timers { get; init; } = [];
    public string ResticVersion { get; init; } = "";
    public DateTimeOffset ProbedUtc { get; set; } = DateTimeOffset.UtcNow;

    public bool HasBorgmatic => Tools.Any(t => t.Name == "borgmatic" && t.Installed) || Configs.Any(c => c.Kind == "borgmatic");
    public bool HasResticProfile => Tools.Any(t => t.Name == "resticprofile" && t.Installed) || Configs.Any(c => c.Kind == "resticprofile");

    /// <summary>Read-only. Config files are grepped for repository lines only; passphrases and keys are never read.</summary>
    public static string Script { get; } = BackupCore.Text("discoveryScript", []);

    public static string Command(PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        BackupCore.Text("discoveryCommand", new() { ["elevation"] = (int)elevation });

    public static BackupInventory Parse(string? output, DateTimeOffset? now = null)
    {
        JsonObject args = new() { ["output"] = output };
        BackupInventory found = BackupCore.Get("inventory", args, BackupCoreJson.Default.BackupInventory);
        found.ProbedUtc = now ?? DateTimeOffset.UtcNow;
        return found;
    }

    /// <summary>Human-readable discovery summary for the page subtitle / report.</summary>
    public string Summary() =>
        BackupCore.Text("inventorySummary", new() { ["inventory"] = CoreReply.Node(this, BackupCoreJson.Default.BackupInventory) });
}

/// <summary>Formats restic/borg snapshot listings as an indented path tree for the browse dialog.</summary>
public static class BackupTreeFormatter
{
    public static IReadOnlyList<string> Format(BackupEngine engine, string? output) =>
        BackupCore.Lines("treeLines", new() { ["engine"] = BackupCore.Name(engine), ["output"] = output });
}

public static class BackupSnapshotParser
{
    public static IReadOnlyList<BackupSnapshot> Parse(BackupEngine engine, string? output) => engine == BackupEngine.Restic
        ? BackupParser.ParseSnapshots(output).Select(s => new BackupSnapshot(s.Id, s.Time, s.Host, s.Tags, Paths: s.Paths)).ToList()
        : BackupCore.Get("archives", new() { ["output"] = output }, BackupCoreJson.Default.IReadOnlyListBackupSnapshot);
}
