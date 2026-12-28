using System.Text.Json;
using System.Text.Json.Serialization;
using OpsDesk.Core.NativeInterop;

namespace OpsDesk.Core.Backups;

/// <summary>Explicit 3-2-1 target classification. Legacy plans are treated conservatively as offsite.</summary>
public enum BackupTargetKind
{
    Local,
    Offsite
}

public enum BackupDatabaseEngine
{
    PostgreSql,
    MariaDb,
    Sqlite
}

public enum BackupDumpFormat
{
    PostgresCustom,
    MariaSqlGzip,
    SqliteSnapshot
}

public enum ContainerRuntime
{
    Docker,
    Podman
}

public enum BackupHookPhase
{
    BeforeBackup,
    AfterBackup
}

/// <summary>Closed set of typed hooks. There is intentionally no arbitrary shell hook type.</summary>
public abstract record BackupHook
{
    public abstract BackupHookPhase Phase { get; }
}

/// <summary>A logical database dump completed before containers are frozen.</summary>
public sealed record DatabaseDumpHook(
    BackupDatabaseEngine Engine,
    string Target,
    BackupDumpFormat Format,
    string Destination) : BackupHook
{
    public override BackupHookPhase Phase => BackupHookPhase.BeforeBackup;
}

/// <summary>Freezes one or more validated Docker/Podman container names before the backup.</summary>
public sealed record ContainerFreezeHook(
    ContainerRuntime Runtime,
    IReadOnlyList<string> Containers) : BackupHook
{
    public override BackupHookPhase Phase => BackupHookPhase.BeforeBackup;
}

/// <summary>Generated post-backup counterpart for a successfully frozen container.</summary>
public sealed record ContainerUnfreezeHook(
    ContainerRuntime Runtime,
    string ContainerName) : BackupHook
{
    public override BackupHookPhase Phase => BackupHookPhase.AfterBackup;
}

/// <summary>Serializable hook configuration. Post hooks are derived so freeze/unfreeze cannot drift apart.</summary>
public sealed record BackupHookSet
{
    public IReadOnlyList<DatabaseDumpHook> DatabaseDumps { get; init; } = [];
    public IReadOnlyList<ContainerFreezeHook> ContainerFreezes { get; init; } = [];

    [JsonIgnore]
    public IReadOnlyList<BackupHook> PreHooks =>
        (DatabaseDumps ?? []).Cast<BackupHook>().Concat((ContainerFreezes ?? []).Cast<BackupHook>()).ToList();

    [JsonIgnore]
    public IReadOnlyList<BackupHook> PostHooks =>
        (ContainerFreezes ?? [])
            .SelectMany(h => (h.Containers ?? []).Select(name => new ContainerUnfreezeHook(h.Runtime, name)))
            .Reverse()
            .Cast<BackupHook>()
            .ToList();

    public IReadOnlyList<string> Validate() =>
        BackupCore.Lines("hookProblems", new() { ["hooks"] = CoreReply.Node(this, BackupCoreJson.Default.BackupHookSet) });
}

public sealed record BackupRetention
{
    public int KeepDaily { get; init; } = 7;
    public int KeepWeekly { get; init; } = 4;
    public int KeepMonthly { get; init; } = 6;
}

/// <summary>Presence only. Credential values have no representation in this type.</summary>
public sealed record BackupCredentialFlags
{
    public bool HasRepositoryPassword { get; init; }
    public bool HasAccessKey { get; init; }
    public bool HasSecretKey { get; init; }
    public bool HasEnvironmentFile { get; init; }
}

public sealed record BackupVerificationSettings
{
    public bool Enabled { get; init; }
    public bool ReadDataSubset { get; init; }
    public int SubsetPercent { get; init; } = 5;
    public string Schedule { get; init; } = "";
}

/// <summary>
/// Secret-free, versioned projection of an installed backup plan. Name is init-only and all collections are
/// copied when projecting a live plan. Repository credentials are represented solely by presence flags.
/// </summary>
public sealed record BackupPlanManifest
{
    public const int CurrentVersion = 1;

    public int Version { get; init; } = CurrentVersion;
    public string Name { get; init; } = "";
    public ResticRepoKind RepoKind { get; init; } = ResticRepoKind.Local;
    public string Location { get; init; } = "";
    public string Endpoint { get; init; } = "";
    public string Region { get; init; } = "";
    public bool UseHttp { get; init; }
    public BackupCredentialFlags Credentials { get; init; } = new();
    public IReadOnlyList<string> Paths { get; init; } = [];
    public IReadOnlyList<string> Excludes { get; init; } = [];
    public string Tag { get; init; } = "";
    public BackupRetention Retention { get; init; } = new();
    public string Schedule { get; init; } = "*-*-* 02:30:00";
    public bool InstallRestic { get; init; } = true;
    public BackupTargetKind Target { get; init; } = BackupTargetKind.Offsite;
    public BackupHookSet Hooks { get; init; } = new();
    public BackupVerificationSettings Verification { get; init; } = new();

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Converters = { new JsonStringEnumConverter() }
    };

    /// <summary>Returns safe field-level problems without echoing credential values.</summary>
    public IReadOnlyList<string> Validate() =>
        BackupCore.Lines("manifestProblems", new() { ["manifest"] = CoreReply.Node(this, BackupCoreJson.Default.BackupPlanManifest) });

    internal void EnsureValid()
    {
        IReadOnlyList<string> errors = Validate();
        if (errors.Count > 0)
            throw new ArgumentException("Invalid backup manifest: " + string.Join(" ", errors), "manifest");
    }

    /// <summary>Serializes only this secret-free type; unknown credential fields cannot be round-tripped.</summary>
    public string ToJson()
    {
        EnsureValid();
        return JsonSerializer.Serialize(this, JsonOptions).Replace("\r\n", "\n", StringComparison.Ordinal) + "\n";
    }
}
