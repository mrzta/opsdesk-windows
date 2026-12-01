using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using OpsDesk.Core.Storage;

namespace OpsDesk.Core.Monitoring;

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase, UseStringEnumConverter = true)]
[JsonSerializable(typeof(List<Incident>))]
[JsonSerializable(typeof(MonitorGap))]
[JsonSerializable(typeof(MonitorBucket))]
internal sealed partial class MonitorHistoryJsonContext : JsonSerializerContext;

/// <summary>
/// Incidents (monitor-incidents.json), monitoring gaps (monitor-gaps.jsonl), 5-minute buckets ({id}.buckets.jsonl) and the
/// liveness heartbeat used to detect that OpsDesk was closed or the PC slept. Raw results stay in <see cref="MonitorStore"/>.
/// </summary>
public sealed class MonitorHistoryStore
{
    public static readonly TimeSpan RawKeep = TimeSpan.FromDays(7);
    private static readonly object Gate = new();
    private readonly string _root;

    public MonitorHistoryStore(string? root = null) => _root = root ?? AppDataPaths.Root;

    private string IncidentsPath => Path.Combine(_root, "monitor-incidents.json");
    private string GapsPath => Path.Combine(_root, "monitor-gaps.jsonl");
    private string HeartbeatPath => Path.Combine(_root, "monitor-heartbeat.txt");
    private string HistoryDir => Path.Combine(_root, "monitor-history");
    private string BucketPath(Guid id) => Path.Combine(HistoryDir, id + ".buckets.jsonl");
    private string RawPath(Guid id) => Path.Combine(HistoryDir, id + ".jsonl");

    public List<Incident> LoadIncidents()
    {
        try
        {
            lock (Gate)
                if (File.Exists(IncidentsPath))
                    return JsonSerializer.Deserialize(AtomicFile.ReadAllText(IncidentsPath), MonitorHistoryJsonContext.Default.ListIncident) ?? [];
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException or InvalidDataException) { }
        return [];
    }

    /// <summary>Saves incidents, dropping closed ones that ended before <paramref name="keepSince"/>.</summary>
    public void SaveIncidents(IEnumerable<Incident> incidents, DateTimeOffset keepSince)
    {
        var keep = incidents.Where(i => i.IsOpen || i.EndUtc >= keepSince).OrderBy(i => i.StartUtc).ToList();
        Write(IncidentsPath, JsonSerializer.Serialize(keep, MonitorHistoryJsonContext.Default.ListIncident));
    }

    public void AppendGap(MonitorGap gap)
    {
        try
        {
            lock (Gate)
            {
                Directory.CreateDirectory(_root);
                File.AppendAllText(GapsPath, JsonSerializer.Serialize(gap, MonitorHistoryJsonContext.Default.MonitorGap) + Environment.NewLine);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }

    public List<MonitorGap> LoadGaps(DateTimeOffset since)
    {
        var gaps = new List<MonitorGap>();
        try
        {
            lock (Gate)
            {
                if (!File.Exists(GapsPath)) return gaps;
                bool drop = false;
                foreach (string line in File.ReadLines(GapsPath))
                {
                    if (string.IsNullOrWhiteSpace(line)) continue;
                    try
                    {
                        if (JsonSerializer.Deserialize(line, MonitorHistoryJsonContext.Default.MonitorGap) is { } g)
                        {
                            if (g.EndUtc >= since) gaps.Add(g); else drop = true;
                        }
                    }
                    catch (JsonException) { drop = true; }
                }
                if (drop) AtomicFile.WriteAllLines(GapsPath, gaps.Select(g => JsonSerializer.Serialize(g, MonitorHistoryJsonContext.Default.MonitorGap)));
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        return gaps;
    }

    /// <summary>Writes "now" so the next start can tell how long monitoring was off.</summary>
    public void Beat(DateTimeOffset now) => Write(HeartbeatPath, now.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture));

    public DateTimeOffset? LastBeat()
    {
        try
        {
            if (File.Exists(HeartbeatPath) && long.TryParse(AtomicFile.ReadAllText(HeartbeatPath).Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out long s))
                return DateTimeOffset.FromUnixTimeSeconds(s);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        return null;
    }

    public List<MonitorBucket> LoadBuckets(Guid id, DateTimeOffset since)
    {
        var list = new List<MonitorBucket>();
        try
        {
            lock (Gate)
            {
                string path = BucketPath(id);
                if (!File.Exists(path)) return list;
                foreach (string line in File.ReadLines(path))
                {
                    if (string.IsNullOrWhiteSpace(line)) continue;
                    try
                    {
                        if (JsonSerializer.Deserialize(line, MonitorHistoryJsonContext.Default.MonitorBucket) is { } b && b.StartUtc >= since) list.Add(b);
                    }
                    catch (JsonException) { }
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        return list;
    }

    /// <summary>
    /// Background compaction: raw results older than 7 days become 5-minute buckets; buckets older than <paramref name="bucketKeep"/> go.
    /// Returns how many raw results were folded.
    /// </summary>
    public int Compact(Guid id, int slowMs, TimeSpan bucketKeep, DateTimeOffset now, IReadOnlyCollection<MonitorGap> gaps)
    {
        try
        {
            lock (MonitorStore.HistoryLock)
            lock (Gate)
            {
                string raw = RawPath(id);
                if (!File.Exists(raw)) return 0;
                DateTimeOffset rawCutoff = MonitorStats.BucketStart(now - RawKeep);
                var keep = new List<string>();
                var old = new List<CheckResult>();
                foreach (string line in File.ReadLines(raw))
                {
                    if (string.IsNullOrWhiteSpace(line)) continue;
                    CheckResult? r;
                    try { r = JsonSerializer.Deserialize(line, CheckResultJsonContext.Default.CheckResult); }
                    catch (JsonException) { continue; }
                    if (r is null) continue;
                    if (r.TimeUtc < rawCutoff) old.Add(r); else keep.Add(line);
                }

                string bucketPath = BucketPath(id);
                var buckets = new List<MonitorBucket>();
                if (File.Exists(bucketPath))
                    foreach (string line in File.ReadLines(bucketPath))
                    {
                        try
                        {
                            if (!string.IsNullOrWhiteSpace(line) && JsonSerializer.Deserialize(line, MonitorHistoryJsonContext.Default.MonitorBucket) is { } b) buckets.Add(b);
                        }
                        catch (JsonException) { }
                    }
                int before = buckets.Count;
                buckets.AddRange(MonitorStats.Downsample(old, slowMs, gaps));
                buckets.RemoveAll(b => b.StartUtc < now - bucketKeep);
                if (old.Count > 0) AtomicFile.WriteAllLines(raw, keep);
                if (old.Count > 0 || buckets.Count != before)
                    AtomicFile.WriteAllLines(bucketPath, buckets.OrderBy(b => b.StartUtc).Select(b => JsonSerializer.Serialize(b, MonitorHistoryJsonContext.Default.MonitorBucket)));
                return old.Count;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return 0; }
    }

    public void DeleteBuckets(Guid id)
    {
        try { lock (Gate) File.Delete(BucketPath(id)); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }

    private void Write(string path, string text)
    {
        try
        {
            lock (Gate)
            {
                Directory.CreateDirectory(Path.GetDirectoryName(path)!);
                AtomicFile.WriteAllText(path, text);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }
}
