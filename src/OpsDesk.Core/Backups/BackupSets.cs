namespace OpsDesk.Core.Backups;

/// <summary>The backup engine that actually writes the repository. OpsDesk only orchestrates.</summary>
public enum BackupEngine
{
    Restic,
    Borg
}

/// <summary>Where a scheduled set runs. Host schedules survive the PC being off; OpsDesk runs are ad-hoc.</summary>
public enum BackupRunLocation
{
    Host,
    OpsDesk
}

public enum BackupRepositoryKind
{
    Local,
    Sftp,
    S3,
    Azure,
    Gcs,
    Rest,
    Rclone,
    BorgSsh
}

public enum BackupSourceKind
{
    Postgres,
    MariaDb,
    MySql,
    Mongo,
    Redis,
    Sqlite,
    Volume,
    Path,
    HostConfig
}

public enum BackupSourceAuth
{
    /// <summary>Read credentials from the database container's own environment (never copied into OpsDesk).</summary>
    ContainerEnvironment,

    /// <summary>Credentials live in the OS vault and reach the host only through a root-only env file.</summary>
    Vault,

    /// <summary>Unix socket peer authentication (native PostgreSQL, local MariaDB root).</summary>
    Peer
}

public enum BackupVolumeHook
{
    None,
    Pause,
    Stop
}

public enum BackupHookWhen
{
    PreBackup,
    PostBackup,
    PreRestore,
    PostRestore
}

public enum RestoreMode
{
    /// <summary>Restore into a temporary container/directory, verify, then remove it.</summary>
    Test,

    /// <summary>Restore into a new database/volume/directory. Non-destructive default.</summary>
    NewTarget,

    /// <summary>Overwrite the live target. Requires a typed confirmation and a safety snapshot.</summary>
    InPlace
}

public enum SafetyGrade
{
    A,
    B,
    C,
    D,
    F
}

/// <summary>A source of data inside one backup set. Database sources are streamed, never written to a temp file.</summary>
public sealed class BackupSource
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public BackupSourceKind Kind { get; set; } = BackupSourceKind.Path;
    public string Name { get; set; } = "";
    public bool Enabled { get; set; } = true;

    /// <summary>Docker/Podman container for a database, volume or in-container path.</summary>
    public string Container { get; set; } = "";

    /// <summary>Database name. Empty means the container's own environment (POSTGRES_DB / MYSQL_DATABASE).</summary>
    public string Database { get; set; } = "";

    /// <summary>Native database endpoint (host[:port] or socket). Empty uses the engine default.</summary>
    public string Endpoint { get; set; } = "";

    /// <summary>Absolute host path for a path source, or the database file for SQLite.</summary>
    public string Path { get; set; } = "";

    /// <summary>Docker volume name. The mountpoint is resolved on the host at backup time.</summary>
    public string Volume { get; set; } = "";

    /// <summary>Exclude patterns for path/volume/config sources (one per line).</summary>
    public string Excludes { get; set; } = "";

    public BackupSourceAuth Auth { get; set; } = BackupSourceAuth.ContainerEnvironment;

    /// <summary>Pause or stop the container while its volume is backed up. Databases are dumped live, so default is none.</summary>
    public BackupVolumeHook VolumeHook { get; set; } = BackupVolumeHook.None;

    /// <summary>SQLite only: run PRAGMA quick_check as part of a test restore.</summary>
    public bool VerifyIntegrity { get; set; } = true;

    public long? SizeBytes { get; set; }

    public string DisplayName => Name.Length > 0 ? Name : Kind switch
    {
        BackupSourceKind.Postgres => "PostgreSQL",
        BackupSourceKind.MariaDb => "MariaDB",
        BackupSourceKind.MySql => "MySQL",
        BackupSourceKind.Mongo => "MongoDB",
        BackupSourceKind.Redis => "Redis",
        BackupSourceKind.Sqlite => "SQLite",
        BackupSourceKind.Volume => Volume,
        BackupSourceKind.HostConfig => "Host configuration",
        _ => Path
    };

    public BackupSource Copy() => (BackupSource)MemberwiseClone();
}

/// <summary>A repository OpsDesk writes to or monitors. Secret values are never stored here.</summary>
public sealed class BackupRepository
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = "";
    public BackupEngine Engine { get; set; } = BackupEngine.Restic;
    public BackupRepositoryKind Kind { get; set; } = BackupRepositoryKind.Local;

    /// <summary>Local directory, user@host:/path, bucket/prefix, remote:path or rest server path.</summary>
    public string Location { get; set; } = "";

    public string Endpoint { get; set; } = "";
    public string Region { get; set; } = "";
    public bool UseHttp { get; set; }

    /// <summary>Key into the OS vault; the secret itself never enters JSON or logs.</summary>
    public string CredentialKey { get; set; } = "";

    /// <summary>True when the repository is not on the protected host (different machine/API/provider).</summary>
    public bool Offsite { get; set; }

    /// <summary>Host that stores a local/SFTP repository, when known.</summary>
    public string StorageHostId { get; set; } = "";
    public string StorageHostName { get; set; } = "";

    /// <summary>Read-only inventory of an existing repository (borgmatic, resticprofile, manual). Manage is a separate step.</summary>
    public bool Adopted { get; set; }
    public bool ManageWithOpsDesk { get; set; }

    /// <summary>Root-only password file written by the installer for host-scheduled sets.</summary>
    public string PasswordFile { get; set; } = "";

    public long? SizeBytes { get; set; }
    public double? DedupRatio { get; set; }
    public int? SnapshotCount { get; set; }
    public DateTimeOffset? LastSuccessUtc { get; set; }
    public DateTimeOffset? LastCheckUtc { get; set; }
    public bool? LastCheckOk { get; set; }
    public DateTimeOffset? LastRestoreVerifiedUtc { get; set; }
    public bool? Reachable { get; set; }
    public bool StaleLock { get; set; }
    public DateTimeOffset? LastSeenUtc { get; set; }

    public string DisplayName => Name.Length > 0 ? Name : Kind + " " + Location;

    public BackupRepository Copy() => (BackupRepository)MemberwiseClone();
}

/// <summary>Typed pre/post hook. Commands are shown verbatim before installation or execution.</summary>
public sealed class BackupSetHook
{
    public BackupHookWhen When { get; set; } = BackupHookWhen.PreBackup;
    public string Command { get; set; } = "";
    public string Description { get; set; } = "";
}

/// <summary>A backup set: sources + repositories + schedule + retention + hooks. Stored locally; secrets live in the vault.</summary>
public sealed class BackupSet
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = "";
    public Guid HostId { get; set; }
    public string HostName { get; set; } = "";
    public BackupEngine Engine { get; set; } = BackupEngine.Restic;
    public BackupRunLocation RunLocation { get; set; } = BackupRunLocation.Host;
    public bool Enabled { get; set; } = true;

    /// <summary>systemd OnCalendar expression for host schedules, or the OpsDesk timer expression.</summary>
    public string Schedule { get; set; } = DefaultSchedule;
    public int KeepDaily { get; set; } = 7;
    public int KeepWeekly { get; set; } = 4;
    public int KeepMonthly { get; set; } = 6;
    public int KeepYearly { get; set; } = 1;
    public bool PruneWeekly { get; set; } = true;
    public bool CheckWeekly { get; set; } = true;
    public bool FullCheckMonthly { get; set; }

    /// <summary>restic: auto (v2). borg: zstd,6. Empty means the engine default.</summary>
    public string Compression { get; set; } = "";

    public BackupVolumeHook VolumeHook { get; set; } = BackupVolumeHook.None;
    public List<BackupSource> Sources { get; set; } = [];
    public List<BackupRepository> Repositories { get; set; } = [];
    public List<BackupSetHook> Hooks { get; set; } = [];
    public DateTimeOffset CreatedUtc { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? LastRunUtc { get; set; }
    public bool? LastRunOk { get; set; }
    public string LastRunSummary { get; set; } = "";
    public DateTimeOffset? LastRestoreVerifiedUtc { get; set; }

    /// <summary>Which version of the script was installed on the server. Sets from before 2.2.12 have 0.</summary>
    public int ScriptRevision { get; set; }

    /// <summary>The script on the server has known mistakes and must be replaced.</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public bool NeedsScriptUpdate => Sources.Count > 0 && ScriptRevision < BackupSetCommands.ScriptRevision;

    /// <summary>
    /// The same set for a new installation of its script. Older sets have the id of a database container, which is gone after an
    /// update of its stack; the source has the container's name.
    /// </summary>
    public BackupSet ForReinstall()
    {
        BackupSet set = Copy();
        set.ScriptRevision = BackupSetCommands.ScriptRevision;
        set.Sources = Sources.Select(source =>
        {
            BackupSource copy = source.Copy();
            if (copy.Container.Length == 64 && copy.Container.All(char.IsAsciiHexDigit) && copy.Name.Length > 0 && BackupSetCommands.IsStreamed(copy)) copy.Container = copy.Name;
            return copy;
        }).ToList();
        return set;
    }
    public bool KeyAcknowledged { get; set; }

    public const string DefaultSchedule = "*-*-* 02:30:00";

    public string Tag => "opsdesk-" + Name;

    public bool HasOffsite => Repositories.Any(r => r.Offsite);

    public int RepositoryCount => Repositories.Count;

    /// <summary>A copy to edit. The lists are still shared, so replace them instead of changing them.</summary>
    public BackupSet Copy() => (BackupSet)MemberwiseClone();
}

/// <summary>One item that should be protected: a database, volume, path or host config.</summary>
public sealed record ProtectedItem(
    string HostId,
    string HostName,
    string Name,
    BackupSourceKind Kind,
    long? SizeBytes,
    string? SetId,
    string? SetName,
    int RepositoryCount,
    bool HasOffsite,
    bool RepositoriesIndependent,
    DateTimeOffset? LastSnapshotUtc,
    TimeSpan? ScheduleEvery,
    DateTimeOffset? LastCheckUtc,
    bool? LastCheckOk,
    DateTimeOffset? LastRestoreVerifiedUtc,
    bool RetentionApplied,
    bool Encrypted,
    bool LegacyPlaintext,
    bool DetectedOver24h);

public sealed record SafetyAssessment(SafetyGrade Grade, string Reason, IReadOnlyList<string> Issues)
{
    public string Label => Grade + " · " + Reason;
}

/// <summary>Checks and labels for sets, from the Rust core.</summary>
public static class BackupSets
{
    /// <summary>1-32 lowercase letters, digits and dashes, not starting with a dash.</summary>
    public static bool IsName(string name) => BackupCore.Flag("isName", new() { ["value"] = name });

    public static IReadOnlyList<string> Validate(BackupSet set)
    {
        ArgumentNullException.ThrowIfNull(set);
        return BackupCore.Lines("setProblems", new() { ["set"] = BackupCore.Node(set) });
    }

    /// <summary>The longest time between two runs of a systemd OnCalendar expression.</summary>
    public static TimeSpan ScheduleEvery(string schedule) =>
        TimeSpan.Parse(BackupCore.Text("scheduleEvery", new() { ["schedule"] = schedule }), System.Globalization.CultureInfo.InvariantCulture);
}
