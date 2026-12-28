using System.Text.Json;
using System.Text.Json.Serialization;

namespace OpsDesk.Core.Monitoring;

public enum Diagnosis
{
    Normal,
    ServiceDown,
    NetworkPath,
    LocalBinding,

    /// <summary>Only this PC checks (no host link, or the host is unreachable): a PC failure cannot be told apart.</summary>
    DownFromPc
}

public enum MonitorHealth
{
    Pending,
    Up,
    Degraded,
    Down,
    Paused,
    Maintenance
}

public static class MonitorDiagnosis
{
    /// <summary>
    /// The dual-vantage matrix. <paramref name="hostOk"/> is null when there is no host result (not linked, or the host is unreachable).
    /// PC ✕ / host ✓ → network path; PC ✕ / host ✕ → service down; PC ✓ / host ✕ → localhost binding.
    /// </summary>
    public static Diagnosis Of(bool pcOk, bool? hostOk) => (pcOk, hostOk) switch
    {
        (true, false) => Diagnosis.LocalBinding,
        (true, _) => Diagnosis.Normal,
        (false, true) => Diagnosis.NetworkPath,
        (false, false) => Diagnosis.ServiceDown,
        (false, null) => Diagnosis.DownFromPc
    };

    public static string Label(Diagnosis d) => d switch
    {
        Diagnosis.ServiceDown => "Service down",
        Diagnosis.NetworkPath => "Network, DNS or proxy issue",
        Diagnosis.LocalBinding => "Unexpected: check the service's localhost binding",
        Diagnosis.DownFromPc => "Down from this PC",
        _ => "Normal"
    };

    /// <summary>Failing from every available vantage is an outage; failing from one only is degraded.</summary>
    public static bool IsOutage(Diagnosis d) => d is Diagnosis.ServiceDown or Diagnosis.DownFromPc;
}

/// <summary>A failure episode: opens after 2 consecutive failures from a vantage, closes after 2 consecutive successes from all.</summary>
public sealed class Incident
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid MonitorId { get; set; }
    public DateTimeOffset StartUtc { get; set; }
    public DateTimeOffset? EndUtc { get; set; }
    public string FirstCause { get; set; } = string.Empty;
    public string DetectedFrom { get; set; } = "This PC";
    public Diagnosis Diagnosis { get; set; } = Diagnosis.DownFromPc;
    public int PeakLatencyMs { get; set; }
    public DateTimeOffset? AcknowledgedUtc { get; set; }
    public DateTimeOffset? SnoozedUntilUtc { get; set; }
    public string Note { get; set; } = string.Empty;

    [JsonIgnore] public bool IsOpen => EndUtc is null;
    [JsonIgnore] public bool IsOutage => MonitorDiagnosis.IsOutage(Diagnosis);

    public TimeSpan Duration(DateTimeOffset now) => (EndUtc ?? now) - StartUtc;
}

public enum IncidentChange
{
    None,
    Opened,
    Updated,
    Closed
}

/// <summary>Per-monitor incident state machine over PC and host results. Pure: the caller persists incidents.</summary>
public sealed class IncidentTracker
{
    public const int OpenAfter = 2;
    public const int CloseAfter = 2;

    private readonly NativeInterop.RustCore.IncidentTrackerHandle _native;
    public bool? LastHostOk { get; private set; }
    public bool LastPcOk { get; private set; } = true;
    public string LastPcCause { get; private set; } = string.Empty;
    public string LastHostCause { get; private set; } = string.Empty;
    public Incident? Open { get; private set; }

    /// <summary>An incident restored from disk must see 2 successes from every vantage before it closes.</summary>
    public IncidentTracker(Incident? open = null)
    {
        Open = open is { IsOpen: true } ? open : null;
        string? openJson = Open is null ? null : JsonSerializer.Serialize(new
        {
            id = Open.Id,
            monitor_id = Open.MonitorId,
            start_ticks = Open.StartUtc.UtcTicks,
            first_cause = Open.FirstCause,
            detected_from = Open.DetectedFrom,
            diagnosis = (int)Open.Diagnosis,
            peak_latency_ms = Open.PeakLatencyMs,
            end_ticks = (long?)null
        });
        _native = NativeInterop.RustCore.IncidentTrackerNew(openJson);
    }

    public IncidentChange Apply(Guid monitorId, CheckResult r)
    {
        if (r.Maintenance) return IncidentChange.None;
        string? result = NativeInterop.RustCore.IncidentTrackerApply(
            _native, monitorId, r.Vantage == CheckVantage.Host ? 1 : 0,
            r.Success, r.Skipped, r.Maintenance, r.LatencyMs, r.Message, r.TimeUtc.UtcTicks);
        if (string.IsNullOrEmpty(result)) return IncidentChange.None;
        using JsonDocument doc = JsonDocument.Parse(result);
        JsonElement root = doc.RootElement;
        int change = root.GetProperty("change").GetInt32();
        if (r.Vantage == CheckVantage.Host)
        {
            LastHostOk = r.Skipped ? null : r.Success;
            if (!r.Success && !r.Skipped) LastHostCause = r.Message;
        }
        else
        {
            LastPcOk = r.Success;
            if (!r.Success) LastPcCause = r.Message;
        }
        JsonElement open = root.GetProperty("open");
        if (open.ValueKind == JsonValueKind.Object)
        {
            // Update the open incident in place: callers hold it, and it carries the user's note and acknowledgement.
            Incident now = ParseIncident(open);
            if (Open is null) Open = now;
            else (Open.Diagnosis, Open.DetectedFrom, Open.PeakLatencyMs) = (now.Diagnosis, now.DetectedFrom, now.PeakLatencyMs);
        }
        else
        {
            if (Open is not null) Open.EndUtc = r.TimeUtc;
            Open = null;
        }
        return (IncidentChange)change;
    }

    private static Incident ParseIncident(JsonElement open)
    {
        Guid monitorId = open.TryGetProperty("monitor_id", out JsonElement mid) && Guid.TryParse(mid.GetString(), out Guid m) ? m : Guid.Empty;
        return new Incident
        {
            MonitorId = monitorId,
            StartUtc = new DateTimeOffset(open.GetProperty("start_ticks").GetInt64(), TimeSpan.Zero),
            FirstCause = open.TryGetProperty("first_cause", out JsonElement fc) ? fc.GetString() ?? string.Empty : string.Empty,
            DetectedFrom = open.TryGetProperty("detected_from", out JsonElement df) ? df.GetString() ?? "This PC" : "This PC",
            Diagnosis = (Diagnosis)open.GetProperty("diagnosis").GetInt32(),
            PeakLatencyMs = open.TryGetProperty("peak_latency_ms", out JsonElement peak) ? peak.GetInt32() : 0
        };
    }
}

/// <summary>Monitoring was not running (or results do not count): app closed, PC asleep, network lost, paused, maintenance.</summary>
public sealed record MonitorGap(DateTimeOffset StartUtc, DateTimeOffset EndUtc, string Reason, Guid? MonitorId = null)
{
    public bool Covers(DateTimeOffset t) => t >= StartUtc && t < EndUtc;
}

/// <summary>5-minute aggregate kept after raw results age out.</summary>
public sealed record MonitorBucket(
    DateTimeOffset StartUtc,
    CheckVantage Vantage,
    int Up,
    int Down,
    int Degraded,
    int NoData,
    int Maintenance,
    int MinMs,
    int AvgMs,
    int P95Ms,
    int MaxMs);

public static class MonitorStats
{
    public static readonly TimeSpan BucketSize = TimeSpan.FromMinutes(5);

    /// <summary>
    /// Uptime % = up / (up + down). Maintenance results, skipped host checks and anything inside a gap are excluded from both
    /// sides, so no-data never counts as downtime. Null when nothing counts.
    /// </summary>
    public static double? Uptime(IEnumerable<CheckResult> raw, IEnumerable<MonitorBucket> buckets, IReadOnlyCollection<MonitorGap> gaps,
        DateTimeOffset since, CheckVantage vantage = CheckVantage.Pc)
    {
        var input = new
        {
            vantage=(int)vantage,
            since_ticks=since.UtcTicks,
            raw=raw.Select(r=>new { vantage=(int)r.Vantage,time_ticks=r.TimeUtc.UtcTicks,success=r.Success,maintenance=r.Maintenance,skipped=r.Skipped }),
            buckets=buckets.Select(b=>new { vantage=(int)b.Vantage,start_ticks=b.StartUtc.UtcTicks,up=b.Up,down=b.Down,degraded=b.Degraded }),
            gaps=gaps.Select(g=>new { start_ticks=g.StartUtc.UtcTicks,end_ticks=g.EndUtc.UtcTicks })
        };
        double value=NativeInterop.RustCore.MonitorUptime(JsonSerializer.Serialize(input));
        return value<0?null:value;
    }

    public static int? Percentile(IEnumerable<int> values, double p)
    {
        int value=NativeInterop.RustCore.MonitorPercentile(JsonSerializer.Serialize(values),p);
        return value<0?null:value;
    }

    /// <summary>Latency percentile of successful, counted PC results since a time.</summary>
    public static int? LatencyPercentile(IEnumerable<CheckResult> raw, DateTimeOffset since, double p, CheckVantage vantage = CheckVantage.Pc) =>
        Percentile(raw.Where(r => r.Vantage == vantage && r.Success && !r.Skipped && !r.Maintenance && r.TimeUtc >= since).Select(r => r.LatencyMs), p);

    /// <summary>Degraded by latency: p95 over the threshold across the last 15 minutes (with at least 3 samples).</summary>
    public static bool IsSlow(IEnumerable<CheckResult> raw, int thresholdMs, DateTimeOffset now)
    {
        var window=raw.Where(r=>r.Vantage==CheckVantage.Pc&&r.Success&&!r.Maintenance&&r.TimeUtc>=now-TimeSpan.FromMinutes(15)).Select(r=>new { vantage=(int)r.Vantage,success=r.Success,maintenance=r.Maintenance,time_ticks=r.TimeUtc.UtcTicks,latency_ms=r.LatencyMs });
        return NativeInterop.RustCore.MonitorIsSlow(JsonSerializer.Serialize(window),thresholdMs,(now-TimeSpan.FromMinutes(15)).UtcTicks);
    }

    /// <summary>
    /// SLA error budget over 30 days: allowed downtime = (1 − target) × counted time; consumed = outage incident time
    /// (minus gaps). Returns minutes allowed, consumed and remaining (never negative).
    /// </summary>
    public static (double AllowedMin, double ConsumedMin, double RemainingMin) ErrorBudget(
        double slaTarget, IEnumerable<Incident> incidents, IReadOnlyCollection<MonitorGap> gaps, DateTimeOffset now, TimeSpan? window = null)
    {
        TimeSpan w = window ?? TimeSpan.FromDays(30);
        var input=new { sla_target=slaTarget,now_ticks=now.UtcTicks,window_ticks=w.Ticks,gaps=gaps.Select(g=>new {start_ticks=g.StartUtc.UtcTicks,end_ticks=g.EndUtc.UtcTicks}),incidents=incidents.Select(i=>new {diagnosis=(int)i.Diagnosis,start_ticks=i.StartUtc.UtcTicks,end_ticks=i.EndUtc?.UtcTicks,is_open=i.IsOpen}) };
        var native=NativeInterop.RustCore.MonitorErrorBudget(JsonSerializer.Serialize(input));
        return(native.Allowed,native.Consumed,native.Remaining);
    }

    private static DateTimeOffset Max(DateTimeOffset a, DateTimeOffset b) => a > b ? a : b;
    private static DateTimeOffset Min(DateTimeOffset a, DateTimeOffset b) => a < b ? a : b;

    private static TimeSpan Overlap(DateTimeOffset a1, DateTimeOffset a2, DateTimeOffset b1, DateTimeOffset b2)
    {
        DateTimeOffset s = Max(a1, b1), e = Min(a2, b2);
        return e > s ? e - s : TimeSpan.Zero;
    }

    public static DateTimeOffset BucketStart(DateTimeOffset t) =>
        new(t.UtcTicks - t.UtcTicks % BucketSize.Ticks, TimeSpan.Zero);

    /// <summary>Aggregates raw results into 5-minute buckets per vantage (degraded = successful but slower than <paramref name="slowMs"/>).</summary>
    public static List<MonitorBucket> Downsample(IEnumerable<CheckResult> raw, int slowMs, IReadOnlyCollection<MonitorGap>? gaps = null)
    {
        var rows=raw.Select(r=>new {time_ticks=r.TimeUtc.UtcTicks,vantage=(int)r.Vantage,success=r.Success,latency_ms=r.LatencyMs,maintenance=r.Maintenance,skipped=r.Skipped});
        var gapRows=(gaps??[]).Select(g=>new {start_ticks=g.StartUtc.UtcTicks,end_ticks=g.EndUtc.UtcTicks});
        string json=NativeInterop.RustCore.MonitorDownsample(JsonSerializer.Serialize(rows),slowMs,JsonSerializer.Serialize(gapRows));
        using JsonDocument doc=JsonDocument.Parse(json);var result=new List<MonitorBucket>();
        foreach(JsonElement b in doc.RootElement.EnumerateArray()){result.Add(new MonitorBucket(new DateTimeOffset(b.GetProperty("start_ticks").GetInt64(),TimeSpan.Zero),(CheckVantage)b.GetProperty("vantage").GetInt32(),b.GetProperty("up").GetInt32(),b.GetProperty("down").GetInt32(),b.GetProperty("degraded").GetInt32(),b.GetProperty("no_data").GetInt32(),b.GetProperty("maintenance").GetInt32(),b.GetProperty("min_ms").GetInt32(),b.GetProperty("avg_ms").GetInt32(),b.GetProperty("p95_ms").GetInt32(),b.GetProperty("max_ms").GetInt32()));}
        return result;
    }
}
