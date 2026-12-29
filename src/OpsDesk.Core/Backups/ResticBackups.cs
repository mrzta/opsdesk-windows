using OpsDesk.Core.Models;

namespace OpsDesk.Core.Backups;

public enum ResticRepoKind
{
    Local,
    Sftp,
    S3,
    Rest,
    B2,
    Rclone
}

/// <summary>A restic backup job that OpsDesk can install onto a Linux host as a script plus a systemd timer.</summary>
public sealed class BackupPlan
{
    public string Name { get; set; } = "";
    public ResticRepoKind Kind { get; set; } = ResticRepoKind.Local;

    /// <summary>Local: directory. Sftp: user@host:/path. S3: bucket[/prefix]. Rest: host:port/path. B2: bucket:path. Rclone: remote:path.</summary>
    public string Location { get; set; } = "";

    /// <summary>S3 only: custom endpoint such as minio.lan:9000. Empty means AWS default.</summary>
    public string Endpoint { get; set; } = "";
    public string Region { get; set; } = "";
    public bool UseHttp { get; set; }

    /// <summary>S3 access key, B2 account id or REST username.</summary>
    public string AccessKey { get; set; } = "";
    /// <summary>S3 secret key, B2 account key or REST password.</summary>
    public string SecretKey { get; set; } = "";

    /// <summary>Repository password. Empty means generate one on the server when first installed.</summary>
    public string RepoPassword { get; set; } = "";

    public List<string> Paths { get; set; } = [];
    public List<string> Excludes { get; set; } = [];
    public string Tag { get; set; } = "";

    public int KeepDaily { get; set; } = 7;
    public int KeepWeekly { get; set; } = 4;
    public int KeepMonthly { get; set; } = 6;

    /// <summary>systemd OnCalendar expression.</summary>
    public string Schedule { get; set; } = "*-*-* 02:30:00";
    public bool InstallRestic { get; set; } = true;
    public bool RunFirstBackup { get; set; }
}

public sealed record BackupTimerInfo(
    string Timer,
    string Service,
    string Description,
    bool Active,
    DateTimeOffset? Next,
    DateTimeOffset? LastRun,
    string Result,
    int ExitStatus,
    bool Running,
    TimeSpan? Every = null)
{
    public bool IsOpsDesk => Timer.StartsWith(ResticBackupBuilder.UnitPrefix, StringComparison.Ordinal);
    public bool Failed => !Running && ((Result.Length > 0 && !string.Equals(Result, "success", StringComparison.OrdinalIgnoreCase)) || ExitStatus != 0);
}

public sealed record ResticSnapshot(string Id, DateTimeOffset Time, string Host, IReadOnlyList<string> Paths, IReadOnlyList<string> Tags)
{
    public string ShortId => Id.Length > 8 ? Id[..8] : Id;
}

/// <summary>Single restic plans: validation, files, installer and commands. The logic is in the Rust core.</summary>
public static class ResticBackupBuilder
{
    public const string UnitPrefix = "opsdesk-backup-";

    private static string Plan(string operation, BackupPlan p)
    {
        ArgumentNullException.ThrowIfNull(p);
        return BackupCore.Text(operation, new() { ["plan"] = BackupCore.Node(p) });
    }

    private static string Command(string command, string planName, PrivilegeEscalationMode elevation) =>
        BackupCore.Text("planCommand", new() { ["command"] = command, ["planName"] = planName, ["elevation"] = (int)elevation });

    public static string RepositoryUrl(BackupPlan p) => Plan("planUrl", p);

    /// <summary>Returns human-readable problems; empty when the plan can be installed.</summary>
    public static IReadOnlyList<string> Validate(BackupPlan p)
    {
        ArgumentNullException.ThrowIfNull(p);
        return BackupCore.Lines("planProblems", new() { ["plan"] = BackupCore.Node(p) });
    }

    /// <summary>Environment file sourced by the backup script: repository, password file and cloud credentials.</summary>
    public static string BuildEnvFile(BackupPlan p) => Plan("planEnvFile", p);

    public static string BuildBackupScript(BackupPlan p) => Plan("planScript", p);
    public static string BuildServiceUnit(BackupPlan p) => Plan("planService", p);
    public static string BuildTimerUnit(BackupPlan p) => Plan("planTimer", p);

    /// <summary>Idempotent install script. It is staged, so its contents never reach a sudo argv.</summary>
    public static string BuildInstallScript(BackupPlan p, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        Plan("planInstall", p);

    /// <summary>Secret-free summary for the confirmation dialog.</summary>
    public static string BuildPreview(BackupPlan p) => Plan("planPreview", p);

    public static string TimerInventory { get; } = BackupCore.Text("timerScript", []);

    public static string GetTimerInventoryCommand(PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        BackupCore.Text("timerCommand", new() { ["elevation"] = (int)elevation });
}

public static class BackupParser
{
    public static (IReadOnlyList<BackupTimerInfo> Timers, string? ResticVersion) ParseInventory(string output)
    {
        BackupTimerList list = BackupCore.Get("timers", new() { ["output"] = output }, BackupCoreJson.Default.BackupTimerList);
        return (list.Timers, list.ResticVersion);
    }

    /// <summary>Parses `restic snapshots --json`, tolerating leading warning lines. Throws FormatException carrying restic's own message.</summary>
    public static IReadOnlyList<ResticSnapshot> ParseSnapshots(string? output)
    {
        try { return BackupCore.Get("snapshots", new() { ["output"] = output }, BackupCoreJson.Default.IReadOnlyListResticSnapshot); }
        catch (BackupCoreException ex) { throw new FormatException(ex.Message); }
    }
}
