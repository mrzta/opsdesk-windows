using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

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

    public IReadOnlyList<string> Validate()
    {
        List<string> errors = [];
        foreach (DatabaseDumpHook? hook in DatabaseDumps ?? [])
        {
            if (hook is null)
            {
                errors.Add("Database dump hooks cannot be null.");
                continue;
            }
            errors.AddRange(BackupPlanSafety.ValidateDatabaseDump(hook));
        }

        foreach (ContainerFreezeHook? hook in ContainerFreezes ?? [])
        {
            if (hook is null)
            {
                errors.Add("Container freeze hooks cannot be null.");
                continue;
            }
            errors.AddRange(BackupPlanSafety.ValidateContainerFreeze(hook));
        }
        return errors.Distinct(StringComparer.Ordinal).ToList();
    }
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

    public static BackupPlanManifest FromPlan(
        BackupPlan plan,
        BackupTargetKind? target = null,
        BackupHookSet? hooks = null,
        BackupVerificationSettings? verification = null)
    {
        ArgumentNullException.ThrowIfNull(plan);
        BackupPlanManifest manifest = new()
        {
            Version = CurrentVersion,
            Name = plan.Name,
            RepoKind = plan.Kind,
            Location = plan.Location,
            Endpoint = plan.Endpoint,
            Region = plan.Region,
            UseHttp = plan.UseHttp,
            Credentials = new BackupCredentialFlags
            {
                HasRepositoryPassword = !string.IsNullOrWhiteSpace(plan.RepoPassword),
                HasAccessKey = !string.IsNullOrWhiteSpace(plan.AccessKey),
                HasSecretKey = !string.IsNullOrWhiteSpace(plan.SecretKey),
                HasEnvironmentFile = true
            },
            Paths = [.. plan.Paths],
            Excludes = [.. plan.Excludes],
            Tag = ResticBackupBuilder.EffectiveTag(plan),
            Retention = new BackupRetention
            {
                KeepDaily = plan.KeepDaily,
                KeepWeekly = plan.KeepWeekly,
                KeepMonthly = plan.KeepMonthly
            },
            Schedule = plan.Schedule,
            InstallRestic = plan.InstallRestic,
            Target = target ?? (plan.Kind == ResticRepoKind.Local ? BackupTargetKind.Local : BackupTargetKind.Offsite),
            Hooks = hooks is null
                ? new BackupHookSet()
                : new BackupHookSet
                {
                    DatabaseDumps = [.. (hooks.DatabaseDumps ?? [])],
                    ContainerFreezes = [.. (hooks.ContainerFreezes ?? [])]
                },
            Verification = verification ?? new BackupVerificationSettings()
        };
        manifest.EnsureValid();
        return manifest;
    }

    /// <summary>Returns safe field-level problems without echoing credential values.</summary>
    public IReadOnlyList<string> Validate()
    {
        List<string> errors = [];
        if (Version != CurrentVersion) errors.Add("Manifest version is not supported.");
        if (!BackupPlanSafety.IsPlanName(Name)) errors.Add("Manifest name must be 1-32 lowercase letters, digits or dashes.");
        if (!Enum.IsDefined(RepoKind)) errors.Add("Repository kind is not supported.");
        if (!BackupPlanSafety.IsRepositoryLocation(Location, RepoKind, UseHttp))
            errors.Add("Repository location is missing or contains unsupported characters.");
        if (!string.IsNullOrEmpty(Endpoint) && !BackupPlanSafety.IsEndpoint(Endpoint))
            errors.Add("Repository endpoint is invalid.");
        if (!string.IsNullOrEmpty(Region) && !BackupPlanSafety.IsRegion(Region))
            errors.Add("Repository region is invalid.");
        if (Paths is null || Paths.Count == 0) errors.Add("Manifest needs at least one backup path.");
        else if (Paths.Any(path => !BackupPlanSafety.IsSafePath(path))) errors.Add("Manifest contains an unsafe backup path.");
        if (Excludes is not null && Excludes.Any(path => !BackupPlanSafety.IsSafePath(path)))
            errors.Add("Manifest contains an unsafe exclude path.");
        if (!string.IsNullOrEmpty(Tag) && !BackupPlanSafety.IsTag(Tag)) errors.Add("Manifest tag is invalid.");
        if (Retention is null || !BackupPlanSafety.IsRetentionValid(Retention)) errors.Add("Manifest retention is invalid.");
        if (!BackupPlanSafety.IsSchedule(Schedule)) errors.Add("Manifest schedule is invalid.");
        if (!Enum.IsDefined(Target)) errors.Add("Manifest target must be Local or Offsite.");
        if (Credentials is null) errors.Add("Manifest credential flags are missing.");
        if (Hooks is null) errors.Add("Manifest hooks are missing.");
        else errors.AddRange(Hooks.Validate());
        if (Verification is null) errors.Add("Manifest verification settings are missing.");
        else if (Verification.Enabled && !BackupPlanSafety.IsSchedule(Verification.Schedule))
            errors.Add("Verification schedule is invalid.");
        else if (Verification.Enabled && Verification.SubsetPercent is < 1 or > 100)
            errors.Add("Verification read-data subset must be 1-100 percent.");
        return errors.Distinct(StringComparer.Ordinal).ToList();
    }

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

    /// <summary>Projects back to the existing builder model without inventing or copying credential values.</summary>
    public BackupPlan ToPlan() => new()
    {
        Name = Name,
        Kind = RepoKind,
        Location = Location,
        Endpoint = Endpoint,
        Region = Region,
        UseHttp = UseHttp,
        Paths = [.. Paths],
        Excludes = [.. Excludes],
        Tag = Tag,
        KeepDaily = Retention.KeepDaily,
        KeepWeekly = Retention.KeepWeekly,
        KeepMonthly = Retention.KeepMonthly,
        Schedule = Schedule,
        InstallRestic = InstallRestic
    };
}

internal static class BackupPlanSafety
{
    internal const string DatabaseDumpRoot = "/var/backups/opsdesk/databases";
    internal const int MaxPathLength = 4096;
    internal const int MaxCollectionItems = 4096;

    private static readonly Regex PlanNameRx = new("^[a-z0-9][a-z0-9-]{0,31}\\z", RegexOptions.Compiled | RegexOptions.CultureInvariant);
    private static readonly Regex IdentifierRx = new("^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\\z", RegexOptions.Compiled | RegexOptions.CultureInvariant);
    private static readonly Regex TagRx = new("^[A-Za-z0-9._-]{1,48}\\z", RegexOptions.Compiled | RegexOptions.CultureInvariant);
    private static readonly Regex RegionRx = new("^[a-z0-9-]{2,30}\\z", RegexOptions.Compiled | RegexOptions.CultureInvariant);
    private static readonly Regex ScheduleRx = new("^[A-Za-z0-9 :*,.\\-/~]{1,80}\\z", RegexOptions.Compiled | RegexOptions.CultureInvariant);
    private static readonly Regex PathRx = new("^/[A-Za-z0-9._/@:+%+=, -]*\\z", RegexOptions.Compiled | RegexOptions.CultureInvariant);
    private static readonly Regex RemoteTokenRx = new("^[A-Za-z0-9._:/@%+=,-]+\\z", RegexOptions.Compiled | RegexOptions.CultureInvariant);

    internal static bool IsPlanName(string? value) => value is not null && PlanNameRx.IsMatch(value);
    internal static bool IsIdentifier(string? value) => value is not null && IdentifierRx.IsMatch(value);
    internal static bool IsTag(string? value) => value is not null && TagRx.IsMatch(value);
    internal static bool IsRegion(string? value) => value is not null && RegionRx.IsMatch(value);
    internal static bool IsSchedule(string? value) => value is not null && ScheduleRx.IsMatch(value);

    internal static bool IsSafePath(string? value)
    {
        if (value is null || value.Length > MaxPathLength || !PathRx.IsMatch(value)) return false;
        return !value.Split('/').Any(segment => segment == "..");
    }

    internal static bool IsDumpDestination(string? value) =>
        IsSafePath(value)
        && value!.StartsWith(DatabaseDumpRoot + "/", StringComparison.Ordinal)
        && value.Length > DatabaseDumpRoot.Length + 1;

    internal static bool IsRepositoryLocation(string value, ResticRepoKind kind, bool useHttp)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Any(char.IsControl)) return false;
        if (kind == ResticRepoKind.Local) return IsSafePath(value);
        if (!RemoteTokenRx.IsMatch(value)) return false;
        return kind switch
        {
            ResticRepoKind.Sftp => SftpLocation(value),
            ResticRepoKind.Rest => IsHttpLocation(value, useHttp),
            ResticRepoKind.S3 or ResticRepoKind.B2 or ResticRepoKind.Rclone => true,
            _ => false
        };
    }

    private static bool SftpLocation(string value)
    {
        int colon = value.IndexOf(':', StringComparison.Ordinal);
        if (colon <= 1 || colon >= value.Length - 1) return false;
        string userHost = value[..colon];
        string path = value[(colon + 1)..];
        int at = userHost.IndexOf('@', StringComparison.Ordinal);
        return at > 0
            && at < userHost.Length - 1
            && IsIdentifier(userHost[..at])
            && IsIdentifier(userHost[(at + 1)..])
            && path.StartsWith('/')
            && IsSafePath(path);
    }

    private static bool IsHttpLocation(string value, bool useHttp)
    {
        string candidate = value.Contains("://", StringComparison.Ordinal) ? value : (useHttp ? "http://" : "https://") + value;
        return Uri.TryCreate(candidate, UriKind.Absolute, out Uri? uri)
            && uri.Scheme is "http" or "https"
            && !string.IsNullOrWhiteSpace(uri.Host)
            && uri.UserInfo.Length == 0
            && uri.Query.Length == 0
            && uri.Fragment.Length == 0;
    }

    internal static bool IsEndpoint(string value)
    {
        if (string.IsNullOrWhiteSpace(value) || !RemoteTokenRx.IsMatch(value)) return false;
        return !value.Contains("://", StringComparison.Ordinal) || IsHttpLocation(value, useHttp: false);
    }

    internal static bool IsRetentionValid(BackupRetention retention) =>
        retention.KeepDaily is >= 0 and <= 10000
        && retention.KeepWeekly is >= 0 and <= 10000
        && retention.KeepMonthly is >= 0 and <= 10000
        && retention.KeepDaily + retention.KeepWeekly + retention.KeepMonthly > 0;

    internal static IReadOnlyList<string> ValidateDatabaseDump(DatabaseDumpHook hook)
    {
        List<string> errors = [];
        bool formatMatches = hook.Engine switch
        {
            BackupDatabaseEngine.PostgreSql => hook.Format == BackupDumpFormat.PostgresCustom && IsIdentifier(hook.Target),
            BackupDatabaseEngine.MariaDb => hook.Format == BackupDumpFormat.MariaSqlGzip && IsIdentifier(hook.Target),
            BackupDatabaseEngine.Sqlite => hook.Format == BackupDumpFormat.SqliteSnapshot && IsSafePath(hook.Target),
            _ => false
        };
        if (!formatMatches) errors.Add("Database dump engine, target or format is invalid.");
        if (!IsDumpDestination(hook.Destination))
            errors.Add($"Database dump destination must be under {DatabaseDumpRoot}/.");
        return errors;
    }

    internal static IReadOnlyList<string> ValidateContainerFreeze(ContainerFreezeHook hook)
    {
        List<string> errors = [];
        if (!Enum.IsDefined(hook.Runtime)) errors.Add("Container runtime must be Docker or Podman.");
        if (hook.Containers is null || hook.Containers.Count is 0 or > 64)
            errors.Add("A container freeze hook needs 1-64 container names.");
        else
        {
            foreach (string? name in hook.Containers)
                if (!IsIdentifier(name)) errors.Add("Container name contains unsupported characters.");
            if (hook.Containers.Distinct(StringComparer.Ordinal).Count() != hook.Containers.Count)
                errors.Add("Container freeze hook contains duplicate names.");
        }
        return errors;
    }
}
