namespace OpsDesk.Core.Databases;

public enum DatabaseProbeStatus
{
    Healthy,
    Degraded,
    Unreachable,
    PermissionDenied,
    Unsupported,
    Unknown
}

public enum DatabaseSourceKind
{
    Host,
    Container,
    File
}

public enum DatabaseRuntime
{
    Native,
    Docker,
    Podman
}

/// <summary>Stable, secret-free identity for one host daemon, container or SQLite file.</summary>
public sealed record DatabaseTarget(
    string Id,
    DbKind Kind,
    string Name,
    DatabaseSourceKind Source,
    DatabaseRuntime Runtime,
    string? ContainerId = null,
    string? ServiceUnit = null,
    string? Endpoint = null,
    string? Database = null,
    string? FilePath = null);

public sealed record ConnectionMetrics(
    int? Connected = null,
    int? Active = null,
    int? Maximum = null,
    int? Available = null)
{
    public double? Utilization => Maximum is > 0 && Connected.HasValue ? Connected.Value / (double)Maximum.Value : null;
}

public sealed record ReplicationMetrics(
    string Role = "unknown",
    string State = "unknown",
    long? LagBytes = null,
    double? LagSeconds = null,
    string? Source = null,
    string? LastError = null);

public sealed record CacheMetrics(
    long? Hits = null,
    long? Misses = null,
    double? Ratio = null,
    string Source = "");

public sealed record DatabaseStorageItem(string Name, long Bytes, long? IndexBytes = null, long? DeadTuples = null);

public sealed record StorageMetrics(
    long? DatabaseBytes = null,
    long? TableBytes = null,
    long? IndexBytes = null,
    long? FreeBytes = null,
    IReadOnlyList<DatabaseStorageItem>? Items = null)
{
    public IReadOnlyList<DatabaseStorageItem> TopItems => Items ?? [];
}

public sealed record MaintenanceMetrics(
    long? DeadTuples = null,
    double? DeadTupleRatio = null,
    DateTimeOffset? LastVacuum = null,
    DateTimeOffset? LastAnalyze = null,
    double? FreePageRatio = null,
    string Notes = "");

public sealed record QueryActivityItem(
    string Id,
    string? User,
    string State,
    double? AgeSeconds,
    string? WaitEvent,
    IReadOnlyList<string> Blockers);

public sealed record RedisMemoryMetrics(
    long? UsedBytes = null,
    long? RssBytes = null,
    long? PeakBytes = null,
    long? LimitBytes = null,
    string Policy = "",
    double? Fragmentation = null,
    long? EvictedKeys = null,
    bool PersistenceEnabled = false);

/// <summary>Typed result from a bounded, read-only database probe.</summary>
public sealed record DatabaseProbeResult(
    DatabaseTarget Target,
    DatabaseProbeStatus Status,
    DateTimeOffset ProbedAt,
    string Version = "",
    string? Error = null)
{
    public TimeSpan? Uptime { get; init; }
    public ConnectionMetrics Connections { get; init; } = new();
    public ReplicationMetrics Replication { get; init; } = new();
    public CacheMetrics Cache { get; init; } = new();
    public StorageMetrics Storage { get; init; } = new();
    public MaintenanceMetrics Maintenance { get; init; } = new();
    public IReadOnlyList<QueryActivityItem> LongQueries { get; init; } = [];
    public RedisMemoryMetrics? Redis { get; init; }
}

public enum DatabaseDumpFormat
{
    PostgresCustom,
    MariaSqlGzip,
    SqliteSnapshot,
    RedisRdb,
    MongoArchive
}

/// <summary>Metadata-only result of an atomic host-side dump. Never contains credentials or command bodies.</summary>
public sealed record DatabaseDumpResult(
    bool Success,
    DatabaseDumpFormat Format,
    string? RemotePath = null,
    long? Bytes = null,
    string? Sha256 = null,
    string? Error = null);
