using System.Globalization;
using System.Text.RegularExpressions;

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

    public IReadOnlyList<string> ExcludeList() =>
        Excludes.Split(['\n', '\r'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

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
    public bool TestRestoreWeekly { get; set; } = true;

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
    public bool KeyAcknowledged { get; set; }

    public const string DefaultSchedule = "*-*-* 02:30:00";

    public string Tag => "opsdesk-" + Name;

    public bool HasOffsite => Repositories.Any(r => r.Offsite);

    public int RepositoryCount => Repositories.Count;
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

/// <summary>Small, pure checks shared by the UI, notifications and tests.</summary>
public static class BackupSets
{
    public static readonly Regex NameRx = new("^[a-z0-9][a-z0-9-]{0,31}$", RegexOptions.Compiled);
    private static readonly Regex CalendarRx = new(@"^[A-Za-z0-9 :*,.\-/~]{1,80}$", RegexOptions.Compiled);
    private static readonly Regex ContainerRx = new("^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$", RegexOptions.Compiled);
    private static readonly Regex DatabaseRx = new("^[A-Za-z0-9_][A-Za-z0-9_$.-]{0,62}$", RegexOptions.Compiled);

    private static bool Unsafe(char c) =>
        char.IsControl(c) || c is '\'' or '"' or '`' or '$' or '\\' or ';' or '&' or '|' or '<' or '>' or ' ';

    public static IReadOnlyList<string> Validate(BackupSet set)
    {
        ArgumentNullException.ThrowIfNull(set);
        List<string> errors = [];
        if (!NameRx.IsMatch(set.Name)) errors.Add("Name must be 1-32 chars: lowercase letters, digits and dashes.");
        if (set.HostName.Length == 0) errors.Add("Select a host.");
        if (set.Sources.Count == 0) errors.Add("Add at least one source.");
        if (set.Repositories.Count == 0) errors.Add("Add at least one repository.");
        if (!CalendarRx.IsMatch(set.Schedule)) errors.Add("Schedule must be a systemd OnCalendar expression, e.g. *-*-* 02:30:00.");
        if (set.KeepDaily < 0 || set.KeepWeekly < 0 || set.KeepMonthly < 0 || set.KeepYearly < 0)
            errors.Add("Retention values cannot be negative.");
        if (set.KeepDaily + set.KeepWeekly + set.KeepMonthly + set.KeepYearly == 0)
            errors.Add("Retention needs at least one keep value above zero.");
        if (set.Repositories.Any(r => r.Engine != set.Engine))
            errors.Add("All repositories in a set must use the same engine.");
        foreach (BackupRepository repo in set.Repositories) errors.AddRange(ValidateRepository(repo));
        foreach (BackupSource source in set.Sources) errors.AddRange(ValidateSource(source));
        foreach (BackupSetHook hook in set.Hooks)
        {
            if (hook.Command.Length == 0) errors.Add("A hook has an empty command.");
            if (hook.Command.Any(char.IsControl)) errors.Add("Hook commands cannot contain control characters.");
        }

        return errors.Distinct(StringComparer.Ordinal).ToList();
    }

    public static IReadOnlyList<string> ValidateRepository(BackupRepository repo)
    {
        List<string> errors = [];
        if (string.IsNullOrWhiteSpace(repo.Location)) errors.Add("Repository location is required.");
        else if (repo.Location.Any(Unsafe)) errors.Add("Repository location contains unsupported characters.");
        else if (repo.Kind is BackupRepositoryKind.Local && !repo.Location.StartsWith('/'))
            errors.Add("A local repository path must be absolute.");
        else if (repo.Kind is BackupRepositoryKind.Sftp or BackupRepositoryKind.BorgSsh && !repo.Location.Contains(':', StringComparison.Ordinal))
            errors.Add("An SSH repository looks like user@host:/path.");
        if (repo.Endpoint.Any(Unsafe)) errors.Add("Repository endpoint contains unsupported characters.");
        if (repo.Region.Length > 0 && !Regex.IsMatch(repo.Region, "^[a-z0-9-]{2,30}$")) errors.Add("Region looks like eu-west-2.");
        if (repo.Engine == BackupEngine.Borg && repo.Kind is BackupRepositoryKind.S3 or BackupRepositoryKind.Azure or BackupRepositoryKind.Gcs or BackupRepositoryKind.Rest)
            errors.Add("Borg supports local and SSH repositories only.");
        return errors;
    }

    public static IReadOnlyList<string> ValidateSource(BackupSource source)
    {
        List<string> errors = [];
        string name = source.DisplayName;
        if (source.Kind is BackupSourceKind.Volume && source.Volume.Length == 0) errors.Add("A volume source needs a volume name.");
        if (source.Kind is BackupSourceKind.Path && !source.Path.StartsWith('/')) errors.Add($"Path source '{name}' needs an absolute path.");
        if (source.Kind is BackupSourceKind.Sqlite && !source.Path.StartsWith('/')) errors.Add("SQLite needs an absolute database file path.");
        if (source.Container.Length > 0 && !ContainerRx.IsMatch(source.Container)) errors.Add($"Container '{source.Container}' is not a valid name.");
        if (source.Database.Length > 0 && !DatabaseRx.IsMatch(source.Database)) errors.Add($"Database '{source.Database}' is not a valid name.");
        if (source.Volume.Length > 0 && !ContainerRx.IsMatch(source.Volume)) errors.Add($"Volume '{source.Volume}' is not a valid name.");
        if (source.Path.Length > 0 && source.Path.Any(char.IsControl)) errors.Add("Path contains control characters.");
        if (source.Endpoint.Any(Unsafe)) errors.Add($"Endpoint of '{name}' contains unsupported characters.");
        return errors;
    }

    /// <summary>True when the set has at least one source of each requested kind.</summary>
    public static bool Covers(BackupSet set, BackupSourceKind kind) =>
        set.Sources.Any(s => s.Enabled && s.Kind == kind);

    public static TimeSpan ScheduleEvery(BackupSet set)
    {
        // The default daily schedule; a 02:30 daily timer. Custom calendars keep the daily estimate.
        _ = set;
        return TimeSpan.FromDays(1);
    }

    public static string FormatRetention(BackupSet set) =>
        string.Create(CultureInfo.InvariantCulture,
            $"{set.KeepDaily} daily · {set.KeepWeekly} weekly · {set.KeepMonthly} monthly · {set.KeepYearly} yearly");
}
