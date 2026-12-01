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

    private int _pcFails, _hostFails, _pcOks, _hostOks;
    private bool _hostSeen;
    public bool? LastHostOk { get; private set; }
    public bool LastPcOk { get; private set; } = true;
    public string LastPcCause { get; private set; } = string.Empty;
    public string LastHostCause { get; private set; } = string.Empty;
    public Incident? Open { get; private set; }

    private bool _pcInvolved, _hostInvolved;

    /// <summary>An incident restored from disk must see 2 successes from every vantage before it closes.</summary>
    public IncidentTracker(Incident? open = null)
    {
        Open = open is { IsOpen: true } ? open : null;
        _pcInvolved = _hostInvolved = Open is not null;
    }

    public IncidentChange Apply(Guid monitorId, CheckResult r)
    {
        if (r.Maintenance) return IncidentChange.None;
        if (r.Vantage == CheckVantage.Host)
        {
            if (r.Skipped) { LastHostOk = null; _hostFails = _hostOks = 0; return Reevaluate(monitorId, r); }
            _hostSeen = true;
            LastHostOk = r.Success;
            if (r.Success) { _hostOks++; _hostFails = 0; }
            else { _hostFails++; _hostOks = 0; LastHostCause = r.Message; }
        }
        else
        {
            LastPcOk = r.Success;
            if (r.Success) { _pcOks++; _pcFails = 0; }
            else { _pcFails++; _pcOks = 0; LastPcCause = r.Message; }
        }
        return Reevaluate(monitorId, r);
    }

    private IncidentChange Reevaluate(Guid monitorId, CheckResult r)
    {
        bool pcFailing = _pcFails >= OpenAfter;
        bool hostFailing = _hostSeen && LastHostOk is not null && _hostFails >= OpenAfter;
        bool? hostView = hostFailing ? false : LastHostOk;

        if (Open is null)
        {
            if (!pcFailing && !hostFailing) return IncidentChange.None;
            _pcInvolved = pcFailing;
            _hostInvolved = hostFailing;
            Open = new Incident
            {
                MonitorId = monitorId,
                StartUtc = r.TimeUtc,
                FirstCause = pcFailing ? LastPcCause : LastHostCause,
                DetectedFrom = pcFailing && hostFailing ? "This PC and host" : pcFailing ? "This PC" : "Host",
                Diagnosis = MonitorDiagnosis.Of(!pcFailing, hostView),
                PeakLatencyMs = r.LatencyMs
            };
            return IncidentChange.Opened;
        }

        Open.PeakLatencyMs = Math.Max(Open.PeakLatencyMs, r.LatencyMs);
        _pcInvolved |= pcFailing;
        _hostInvolved |= hostFailing;
        bool pcHealthy = _pcFails == 0 && (!_pcInvolved || _pcOks >= CloseAfter);
        bool hostHealthy = LastHostOk is null || (_hostFails == 0 && (!_hostInvolved || _hostOks >= CloseAfter));
        if (pcHealthy && hostHealthy)
        {
            Open.EndUtc = r.TimeUtc;
            Open = null;
            _pcInvolved = _hostInvolved = false;
            return IncidentChange.Closed;
        }

        if (!pcFailing && !hostFailing) return IncidentChange.None; // recovering
        bool fromBoth = pcFailing && hostFailing && Open.DetectedFrom != "This PC and host";
        if (fromBoth) Open.DetectedFrom = "This PC and host";
        Diagnosis now = MonitorDiagnosis.Of(!pcFailing, hostView);
        if (now == Open.Diagnosis) return fromBoth ? IncidentChange.Updated : IncidentChange.None;
        Open.Diagnosis = now;
        if (pcFailing && hostFailing) Open.DetectedFrom = "This PC and host";
        return IncidentChange.Updated;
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
        long up = 0, down = 0;
        DateTimeOffset rawFrom = DateTimeOffset.MaxValue;
        foreach (CheckResult r in raw)
        {
            if (r.Vantage != vantage) continue;
            if (r.TimeUtc < rawFrom) rawFrom = r.TimeUtc;
            if (r.TimeUtc < since || r.Maintenance || r.Skipped || gaps.Any(g => g.Covers(r.TimeUtc))) continue;
            if (r.Success) up++; else down++;
        }
        foreach (MonitorBucket b in buckets)
        {
            // Buckets only cover time before the oldest raw result, so nothing is counted twice.
            if (b.Vantage != vantage || b.StartUtc < since || b.StartUtc >= rawFrom) continue;
            up += b.Up + b.Degraded;
            down += b.Down;
        }
        return up + down == 0 ? null : up * 100.0 / (up + down);
    }

    public static int? Percentile(IEnumerable<int> values, double p)
    {
        int[] sorted = values.OrderBy(v => v).ToArray();
        if (sorted.Length == 0) return null;
        int index = (int)Math.Ceiling(p / 100.0 * sorted.Length) - 1;
        return sorted[Math.Clamp(index, 0, sorted.Length - 1)];
    }

    /// <summary>Latency percentile of successful, counted PC results since a time.</summary>
    public static int? LatencyPercentile(IEnumerable<CheckResult> raw, DateTimeOffset since, double p, CheckVantage vantage = CheckVantage.Pc) =>
        Percentile(raw.Where(r => r.Vantage == vantage && r.Success && !r.Skipped && !r.Maintenance && r.TimeUtc >= since).Select(r => r.LatencyMs), p);

    /// <summary>Degraded by latency: p95 over the threshold across the last 15 minutes (with at least 3 samples).</summary>
    public static bool IsSlow(IEnumerable<CheckResult> raw, int thresholdMs, DateTimeOffset now)
    {
        var window = raw.Where(r => r.Vantage == CheckVantage.Pc && r.Success && !r.Maintenance && r.TimeUtc >= now - TimeSpan.FromMinutes(15)).Select(r => r.LatencyMs).ToList();
        return window.Count >= 3 && Percentile(window, 95) > thresholdMs;
    }

    /// <summary>
    /// SLA error budget over 30 days: allowed downtime = (1 − target) × counted time; consumed = outage incident time
    /// (minus gaps). Returns minutes allowed, consumed and remaining (never negative).
    /// </summary>
    public static (double AllowedMin, double ConsumedMin, double RemainingMin) ErrorBudget(
        double slaTarget, IEnumerable<Incident> incidents, IReadOnlyCollection<MonitorGap> gaps, DateTimeOffset now, TimeSpan? window = null)
    {
        TimeSpan w = window ?? TimeSpan.FromDays(30);
        DateTimeOffset from = now - w;
        double gapMin = gaps.Sum(g => Overlap(g.StartUtc, g.EndUtc, from, now).TotalMinutes);
        double counted = Math.Max(0, w.TotalMinutes - gapMin);
        double allowed = Math.Max(0, (100 - Math.Clamp(slaTarget, 0, 100)) / 100.0 * counted);
        double consumed = 0;
        foreach (Incident i in incidents.Where(i => i.IsOutage))
        {
            DateTimeOffset end = i.EndUtc ?? now;
            double minutes = Overlap(i.StartUtc, end, from, now).TotalMinutes;
            minutes -= gaps.Sum(g => Overlap(Max(g.StartUtc, i.StartUtc), Min(g.EndUtc, end), from, now).TotalMinutes);
            consumed += Math.Max(0, minutes);
        }
        return (allowed, consumed, Math.Max(0, allowed - consumed));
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
        var result = new List<MonitorBucket>();
        foreach (var g in raw.GroupBy(r => (BucketStart(r.TimeUtc), r.Vantage)).OrderBy(g => g.Key.Item1).ThenBy(g => g.Key.Vantage))
        {
            int up = 0, down = 0, degraded = 0, noData = 0, maint = 0;
            var lat = new List<int>();
            foreach (CheckResult r in g)
            {
                if (r.Maintenance) { maint++; continue; }
                if (r.Skipped || (gaps?.Any(x => x.Covers(r.TimeUtc)) ?? false)) { noData++; continue; }
                if (!r.Success) { down++; continue; }
                lat.Add(r.LatencyMs);
                if (r.LatencyMs > slowMs) degraded++; else up++;
            }
            result.Add(new MonitorBucket(g.Key.Item1, g.Key.Vantage, up, down, degraded, noData, maint,
                lat.Count == 0 ? 0 : lat.Min(), lat.Count == 0 ? 0 : (int)lat.Average(), Percentile(lat, 95) ?? 0, lat.Count == 0 ? 0 : lat.Max()));
        }
        return result;
    }
}
