using System.Text.Json;
using System.Text.Json.Serialization;
using OpsDesk.Core.Models;

namespace OpsDesk.Core.History;

public sealed record MetricSample(DateTimeOffset T, double Cpu, double Mem, double Disk, double Rx, double Tx, double Load1, bool Online);

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
[JsonSerializable(typeof(MetricSample))]
internal sealed partial class HistoryJsonContext : JsonSerializerContext;

/// <summary>Keeps one downsampled metric sample per host per interval, persisted as JSON lines (EFS-encrypted best effort) and pruned by age.</summary>
public sealed class MetricHistoryStore
{
    private readonly string _dir;
    private readonly TimeSpan _interval;
    private readonly Func<TimeSpan> _retention;
    private readonly Lock _gate = new();
    private readonly Dictionary<Guid, List<MetricSample>> _cache = [];
    private DateTimeOffset _lastPrune = DateTimeOffset.UtcNow;

    /// <param name="retention">Read on every prune, so changing the setting applies without a restart. Defaults to 30 days.</param>
    public MetricHistoryStore(string? directory = null, TimeSpan? interval = null, Func<TimeSpan>? retention = null)
    {
        _dir = directory ?? AppDataPaths.Combine("history");
        _interval = interval ?? TimeSpan.FromSeconds(60);
        _retention = retention ?? (() => TimeSpan.FromDays(30));
    }

    /// <summary>Drops samples older than the retention period from memory and disk. Returns how many were removed.</summary>
    public int Prune()
    {
        lock (_gate)
        {
            _lastPrune = DateTimeOffset.UtcNow;
            int removed = 0;
            if (!Directory.Exists(_dir)) return 0;
            foreach (string file in Directory.EnumerateFiles(_dir, "*.jsonl"))
            {
                if (Guid.TryParseExact(Path.GetFileNameWithoutExtension(file), "N", out Guid id))
                    removed += PruneHost(id);
            }

            return removed;
        }
    }

    public long DiskBytes()
    {
        try { return Directory.Exists(_dir) ? Directory.EnumerateFiles(_dir, "*.jsonl").Sum(f => new FileInfo(f).Length) : 0; }
        catch (IOException) { return 0; }
    }

    private int PruneHost(Guid hostId)
    {
        List<MetricSample> list = Load(hostId);
        DateTimeOffset cutoff = DateTimeOffset.UtcNow - _retention();
        int removed = list.RemoveAll(s => s.T < cutoff);
        if (removed > 0)
        {
            try { OpsDesk.Core.Storage.AtomicFile.WriteAllLines(PathFor(hostId), list.Select(s => JsonSerializer.Serialize(s, HistoryJsonContext.Default.MetricSample))); }
            catch (IOException) { }
        }

        return removed;
    }

    public void Record(HostMetrics m)
    {
        lock (_gate)
        {
            List<MetricSample> list = Load(m.HostId);
            // The app can run for months in the tray, so prune periodically rather than only at load.
            if (DateTimeOffset.UtcNow - _lastPrune > TimeSpan.FromHours(6)) Prune();
            if (list.Count > 0 && m.TimestampUtc - list[^1].T < _interval) return;

            MetricSample sample = new(
                m.TimestampUtc,
                Math.Round(m.CpuUsagePercent, 1),
                Math.Round(m.MemoryUsagePercent, 1),
                Math.Round(m.Disks.Count > 0 ? m.Disks.Max(d => d.UsagePercent) : 0, 1),
                Math.Round(m.NetworkRxBytesPerSec),
                Math.Round(m.NetworkTxBytesPerSec),
                m.LoadAverage1,
                m.IsOnline);

            list.Add(sample);
            try
            {
                Directory.CreateDirectory(_dir);
                string file = PathFor(m.HostId);
                if (!File.Exists(file)) TryEncryptNew(file);
                File.AppendAllText(file, JsonSerializer.Serialize(sample, HistoryJsonContext.Default.MetricSample) + "\n");
            }
            catch (IOException) { }
        }
    }

    // Empty new file is EFS-encrypted before data is written (best effort; not DataVault/AES-256-GCM).
    private static void TryEncryptNew(string file)
    {
        if (!OperatingSystem.IsWindows()) return;
        try
        {
            File.WriteAllBytes(file, []);
            File.Encrypt(file);
        }
        catch { }
    }

    public IReadOnlyList<MetricSample> Query(Guid hostId, TimeSpan window)
    {
        lock (_gate)
        {
            DateTimeOffset since = DateTimeOffset.UtcNow - window;
            return Load(hostId).Where(s => s.T >= since).ToList();
        }
    }

    private List<MetricSample> Load(Guid hostId)
    {
        if (_cache.TryGetValue(hostId, out List<MetricSample>? cached)) return cached;

        List<MetricSample> list = [];
        string path = PathFor(hostId);
        bool needsRewrite = false;
        DateTimeOffset cutoff = DateTimeOffset.UtcNow - _retention();
        if (File.Exists(path))
        {
            try
            {
                foreach (string line in File.ReadLines(path))
                {
                    if (string.IsNullOrWhiteSpace(line)) continue;
                    try
                    {
                        MetricSample? s = JsonSerializer.Deserialize(line, HistoryJsonContext.Default.MetricSample);
                        if (s is null) continue;
                        if (s.T < cutoff) { needsRewrite = true; continue; }
                        list.Add(s);
                    }
                    catch (JsonException) { needsRewrite = true; }
                }
            }
            catch (IOException)
            {
                // Unreadable right now (locked/transient): don't cache or rewrite a partial view of the file.
                return list;
            }

            if (needsRewrite)
            {
                try { OpsDesk.Core.Storage.AtomicFile.WriteAllLines(path, list.Select(s => JsonSerializer.Serialize(s, HistoryJsonContext.Default.MetricSample))); }
                catch (IOException) { }
            }
        }

        _cache[hostId] = list;
        return list;
    }

    private string PathFor(Guid hostId) => Path.Combine(_dir, hostId.ToString("N") + ".jsonl");
}
