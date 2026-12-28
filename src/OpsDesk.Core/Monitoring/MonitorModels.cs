using System.Text.Json;
using System.Text.Json.Serialization;

namespace OpsDesk.Core.Monitoring;

public enum MonitorKind
{
    Http,
    Keyword,
    Tcp,
    Ping,

    /// <summary>Legacy: certificate expiry now lives in Certs &amp; DNS. Kept so old monitors.json files load and migrate.</summary>
    Certificate,

    /// <summary>Resolve a name, optionally matching an expected value.</summary>
    Dns
}

/// <summary>Where a check ran.</summary>
public enum CheckVantage
{
    Pc = 0,
    Host = 1
}

/// <summary>Per-monitor notification override.</summary>
public enum MonitorNotifyMode
{
    Default = 0,
    CriticalOnly = 1,
    Off = 2
}

public enum MaintenanceRecurrence
{
    None = 0,
    Daily = 1,
    Weekly = 2
}

/// <summary>Planned work: checks still run, but results are tagged and excluded from uptime, SLA, attention and notifications.</summary>
public sealed class MaintenanceWindow
{
    public Guid Id { get; set; } = Guid.NewGuid();

    /// <summary>Applies to one monitor, or to every monitor linked to <see cref="HostId"/>.</summary>
    public Guid? MonitorId { get; set; }
    public Guid? HostId { get; set; }
    public DateTimeOffset StartUtc { get; set; }
    public int DurationMinutes { get; set; } = 60;
    public MaintenanceRecurrence Recurrence { get; set; }
    public string Note { get; set; } = string.Empty;

    public bool AppliesTo(Guid monitorId, Guid? hostId) =>
        (MonitorId is { } m && m == monitorId) || (MonitorId is null && HostId is { } h && hostId == h);

    /// <summary>The occurrence covering <paramref name="now"/>, if any.</summary>
    public (DateTimeOffset Start, DateTimeOffset End)? ActiveAt(DateTimeOffset now)
    {
        TimeSpan length = TimeSpan.FromMinutes(Math.Max(1, DurationMinutes));
        if (now < StartUtc) return null;
        TimeSpan period = Recurrence switch
        {
            MaintenanceRecurrence.Daily => TimeSpan.FromDays(1),
            MaintenanceRecurrence.Weekly => TimeSpan.FromDays(7),
            _ => TimeSpan.Zero
        };
        DateTimeOffset start = StartUtc;
        if (period > TimeSpan.Zero) start = StartUtc + TimeSpan.FromTicks((now - StartUtc).Ticks / period.Ticks * period.Ticks);
        return now < start + length ? (start, start + length) : null;
    }

    public bool IsExpired(DateTimeOffset now) => Recurrence == MaintenanceRecurrence.None && now >= StartUtc + TimeSpan.FromMinutes(Math.Max(1, DurationMinutes));
}

public enum MonitorStatus
{
    Pending,
    Up,
    Down,
    Paused
}

public sealed class MonitorDefinition
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = string.Empty;
    public MonitorKind Kind { get; set; } = MonitorKind.Http;

    /// <summary>URL for Http/Keyword, host name or address for Tcp/Ping/Certificate.</summary>
    public string Target { get; set; } = string.Empty;
    public int Port { get; set; }
    public int IntervalSeconds { get; set; } = 60;
    public int TimeoutSeconds { get; set; } = 10;

    /// <summary>Consecutive failed checks tolerated before the monitor is declared down.</summary>
    public int Retries { get; set; } = 1;
    public string Keyword { get; set; } = string.Empty;

    /// <summary>0 accepts any 2xx or 3xx status.</summary>
    public int ExpectedStatus { get; set; }
    public int CertWarnDays { get; set; } = 14;
    public bool Enabled { get; set; } = true;

    /// <summary>HTTP method for Http/Keyword monitors (GET or HEAD).</summary>
    public string Method { get; set; } = "GET";
    public bool FollowRedirects { get; set; } = true;

    /// <summary>Keyword monitors: true means the check passes when the keyword is absent.</summary>
    public bool KeywordAbsent { get; set; }

    /// <summary>Dns monitors: optional value one of the answers must equal (address or name).</summary>
    public string DnsExpected { get; set; } = string.Empty;

    /// <summary>Managed host this monitor belongs to (drives grouping, attention and the host-side check).</summary>
    public Guid? HostId { get; set; }
    public string? ContainerName { get; set; }

    /// <summary>Run the equivalent check over SSH on the linked host as well. Null = default (on when linked).</summary>
    public bool? AlsoCheckFromHost { get; set; }
    public double SlaTarget { get; set; } = 99.9;
    public int DegradedP95Ms { get; set; } = 1000;
    public MonitorNotifyMode Notify { get; set; }

    [JsonIgnore]
    public bool DualVantage => HostId is not null && (AlsoCheckFromHost ?? true) && Kind is not (MonitorKind.Ping or MonitorKind.Certificate);

    public MonitorDefinition Clone() => (MonitorDefinition)MemberwiseClone();

    public string Describe() => Kind switch
    {
        MonitorKind.Http => SafeTarget(Target),
        MonitorKind.Keyword => $"{SafeTarget(Target)} contains \"{Keyword}\"",
        MonitorKind.Tcp => $"{Target}:{Port}",
        MonitorKind.Ping => $"ping {Target}",
        MonitorKind.Certificate => $"{Target}:{(Port == 0 ? 443 : Port)} certificate",
        MonitorKind.Dns => string.IsNullOrWhiteSpace(DnsExpected) ? $"resolve {Target}" : $"resolve {Target} = {DnsExpected}",
        _ => Target
    };

    /// <summary>Removes URL userinfo (user:password@) so descriptions shown in the UI, alerts and logs never carry credentials.</summary>
    public static string SafeTarget(string? target)
    {
        string t = target ?? "";
        int scheme = t.IndexOf("://", StringComparison.Ordinal);
        if (scheme < 0) return t;
        int authStart = scheme + 3;
        int authEnd = t.IndexOfAny(['/', '?', '#'], authStart);
        if (authEnd < 0) authEnd = t.Length;
        int at = t.LastIndexOf('@', authEnd - 1, authEnd - authStart);
        return at < 0 ? t : t[..authStart] + t[(at + 1)..];
    }
}

/// <summary>
/// One check. <see cref="Message"/> is the cause on failure. <see cref="Skipped"/> marks a host-side check that could not run
/// (host unreachable): it is neither up nor down. <see cref="Maintenance"/> results are excluded from uptime and SLA.
/// </summary>
public sealed record CheckResult(
    DateTimeOffset TimeUtc,
    bool Success,
    int LatencyMs,
    string Message,
    int? CertDaysLeft = null,
    CheckVantage Vantage = CheckVantage.Pc,
    int? HttpStatus = null,
    bool Skipped = false,
    bool Maintenance = false,
    string? Detail = null);

public sealed class MonitorSettings
{
    public List<MonitorDefinition> Monitors { get; set; } = [];
    public List<MaintenanceWindow> Maintenance { get; set; } = [];

    /// <summary>Set once the certificate/SSH tidy-up ran (see MonitorMigration).</summary>
    public int MigrationVersion { get; set; }

    /// <summary>Backup the last migration wrote, for Undo; cleared when the banner is dismissed.</summary>
    public string? MigrationBackupPath { get; set; }
    public string? MigrationSummary { get; set; }
}

public enum MonitorTransition
{
    None,
    WentDown,
    Recovered
}

/// <summary>Mutable per-monitor state advanced by <see cref="MonitorLogic.Apply"/>.</summary>
public sealed class MonitorRuntime
{
    public MonitorStatus Status { get; set; } = MonitorStatus.Pending;
    public int ConsecutiveFailures { get; set; }
    public DateTimeOffset? DownSinceUtc { get; set; }
    public DateTimeOffset? LastCheckUtc { get; set; }
}

public static class MonitorLogic
{
    public static MonitorTransition Apply(MonitorRuntime rt, CheckResult result, int retries)
    {
        var native = NativeInterop.RustCore.ApplyMonitor(
            (int)rt.Status, rt.ConsecutiveFailures, rt.DownSinceUtc?.UtcTicks,
            rt.LastCheckUtc?.UtcTicks, result.TimeUtc.UtcTicks, result.Success, retries);
        rt.Status = (MonitorStatus)native.Status;
        rt.ConsecutiveFailures = native.Failures;
        rt.DownSinceUtc = native.DownSinceTicks is { } down ? new DateTimeOffset(down, TimeSpan.Zero) : null;
        rt.LastCheckUtc = new DateTimeOffset(native.LastCheckTicks, TimeSpan.Zero);
        return (MonitorTransition)native.Transition;
    }

    public static bool IsDue(MonitorDefinition def, MonitorRuntime rt, DateTimeOffset now) =>
        NativeInterop.RustCore.MonitorIsDue(def.Enabled, def.IntervalSeconds, rt.LastCheckUtc?.UtcTicks, now.UtcTicks);

    public static double? UptimePercent(IEnumerable<CheckResult> results, DateTimeOffset since)
    {
        var rows = results.Select(r => new { time_ticks = r.TimeUtc.UtcTicks, success = r.Success }).ToArray();
        double value = NativeInterop.RustCore.MonitorUptimePercent(JsonSerializer.Serialize(rows), since.UtcTicks);
        return value < 0 ? null : value;
    }

    public static int? AverageLatency(IEnumerable<CheckResult> results, DateTimeOffset since)
    {
        var rows = results.Select(r => new { time_ticks = r.TimeUtc.UtcTicks, success = r.Success, latency_ms = r.LatencyMs }).ToArray();
        int value = NativeInterop.RustCore.MonitorAverageLatency(JsonSerializer.Serialize(rows), since.UtcTicks);
        return value < 0 ? null : value;
    }
}

[JsonSourceGenerationOptions(WriteIndented = true, PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase, UseStringEnumConverter = true)]
[JsonSerializable(typeof(MonitorSettings))]
internal sealed partial class MonitorSettingsJsonContext : JsonSerializerContext;

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
[JsonSerializable(typeof(CheckResult))]
internal sealed partial class CheckResultJsonContext : JsonSerializerContext;

public sealed class MonitorStore
{
    // Append, retention rewrite and delete share one lock so a rewrite cannot drop a concurrent append.
    internal static readonly object HistoryLock = new();
    private readonly string _root;

    public MonitorStore(string? root = null)
    {
        _root = root ?? AppDataPaths.Root;
    }

    private string SettingsPath => Path.Combine(_root, "monitors.json");
    private string HistoryDir => Path.Combine(_root, "monitor-history");

    public MonitorSettings Load()
    {
        try
        {
            if (File.Exists(SettingsPath))
            {
                try
                {
                    return JsonSerializer.Deserialize(OpsDesk.Core.Storage.AtomicFile.ReadAllText(SettingsPath), MonitorSettingsJsonContext.Default.MonitorSettings) ?? new MonitorSettings();
                }
                catch (JsonException)
                {
                    CorruptFile.Quarantine(SettingsPath);
                }
            }
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException or InvalidDataException) { }

        return new MonitorSettings();
    }

    public void Save(MonitorSettings settings)
    {
        try
        {
            Directory.CreateDirectory(_root);
            OpsDesk.Core.Storage.AtomicFile.WriteAllText(SettingsPath, JsonSerializer.Serialize(settings, MonitorSettingsJsonContext.Default.MonitorSettings));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            OpsDesk.Core.Logging.AppLog.Warn("monitors", OpsDesk.Core.Logging.LogEvents.ActionFailed, "Could not save monitors.json: " + ex.Message);
        }
    }

    public void Append(Guid id, CheckResult result)
    {
        try
        {
            lock (HistoryLock)
            {
                Directory.CreateDirectory(HistoryDir);
                File.AppendAllText(Path.Combine(HistoryDir, id + ".jsonl"), JsonSerializer.Serialize(result, CheckResultJsonContext.Default.CheckResult) + Environment.NewLine);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }

    /// <summary>Returns every result newer than <paramref name="retention"/> (oldest first), rewriting the file when older entries are dropped.</summary>
    public List<CheckResult> LoadRetained(Guid id, TimeSpan retention)
    {
        string path = Path.Combine(HistoryDir, id + ".jsonl");
        List<CheckResult> kept = [];
        try
        {
            lock (HistoryLock)
            {
                if (!File.Exists(path)) return kept;
                DateTimeOffset cutoff = DateTimeOffset.UtcNow - retention;
                bool rewrite = false;
                var rows = new List<object>();
                foreach (string line in File.ReadLines(path))
                {
                    if (string.IsNullOrWhiteSpace(line)) continue;
                    try
                    {
                        if (JsonSerializer.Deserialize(line, CheckResultJsonContext.Default.CheckResult) is not { } r) { rewrite = true; continue; }
                        rows.Add(new { time_ticks = r.TimeUtc.UtcTicks, line });
                        if (r.TimeUtc < cutoff) rewrite = true;
                    }
                    catch (JsonException) { rewrite = true; }
                }

                string native = NativeInterop.RustCore.MonitorFilterRetained(JsonSerializer.Serialize(rows), cutoff.UtcTicks);
                using JsonDocument doc = JsonDocument.Parse(native);
                foreach (JsonElement retained in doc.RootElement.EnumerateArray())
                {
                    string? line = retained.GetString();
                    if (string.IsNullOrEmpty(line)) continue;
                    try
                    {
                        if (JsonSerializer.Deserialize(line, CheckResultJsonContext.Default.CheckResult) is { } r)
                            kept.Add(r);
                    }
                    catch (JsonException) { rewrite = true; }
                }
                if (rewrite)
                    OpsDesk.Core.Storage.AtomicFile.WriteAllLines(path, kept.Select(r => JsonSerializer.Serialize(r, CheckResultJsonContext.Default.CheckResult)));
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }

        return kept;
    }

    public long DiskBytes()
    {
        try { return Directory.Exists(HistoryDir) ? Directory.EnumerateFiles(HistoryDir, "*.jsonl").Sum(f => new FileInfo(f).Length) : 0; } // raw + buckets
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return 0; }
    }

    public void DeleteHistory(Guid id)
    {
        try
        {
            lock (HistoryLock)
            {
                File.Delete(Path.Combine(HistoryDir, id + ".jsonl"));
                File.Delete(Path.Combine(HistoryDir, id + ".buckets.jsonl"));
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }
}

/// <summary>Moves an unreadable data file aside so the next save cannot overwrite what the user could still recover.</summary>
internal static class CorruptFile
{
    public static void Quarantine(string path)
    {
        try
        {
            string target = path + ".corrupt";
            if (File.Exists(target)) target = $"{path}.{DateTime.UtcNow:yyyyMMddHHmmss}.corrupt";
            File.Move(path, target);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }
}
