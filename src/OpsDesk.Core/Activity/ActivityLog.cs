using System.Text.Json;
using System.Text.Json.Serialization;
using OpsDesk.Core.Logging;

namespace OpsDesk.Core.Activity;

public sealed record ActivityEntry(DateTimeOffset T, string Host, string Action, bool Success, int? ExitCode, long DurationMs, string Detail);

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
[JsonSerializable(typeof(ActivityEntry))]
internal sealed partial class ActivityJsonContext : JsonSerializerContext;

/// <summary>Append-only audit trail of every action OpsDesk runs against a host.</summary>
public sealed class ActivityLog
{
    private readonly string _path;
    private readonly int _maxEntries;
    private readonly Func<TimeSpan> _retention;
    private readonly Lock _gate = new();
    private List<ActivityEntry>? _cache;
    private DateTimeOffset _lastPrune = DateTimeOffset.UtcNow;

    public event Action<ActivityEntry>? Added;

    /// <param name="retention">Entries older than this are dropped (default 30 days); <paramref name="maxEntries"/> is only a safety cap.</param>
    public ActivityLog(string? path = null, int maxEntries = 100_000, Func<TimeSpan>? retention = null)
    {
        _path = path ?? AppDataPaths.Combine("activity.jsonl");
        _maxEntries = maxEntries;
        _retention = retention ?? (() => TimeSpan.FromDays(30));
    }

    /// <summary>Removes entries older than the retention period. Returns how many were dropped.</summary>
    public int Prune()
    {
        lock (_gate)
        {
            _lastPrune = DateTimeOffset.UtcNow;
            List<ActivityEntry> list = Load();
            if (_cache is null) return 0;
            DateTimeOffset cutoff = DateTimeOffset.UtcNow - _retention();
            int removed = list.RemoveAll(e => e.T < cutoff);
            if (removed > 0) Rewrite(list);
            return removed;
        }
    }

    public long DiskBytes()
    {
        try { return File.Exists(_path) ? new FileInfo(_path).Length : 0; }
        catch (IOException) { return 0; }
    }

    private void Rewrite(List<ActivityEntry> list)
    {
        try
        {
            string tmp = _path + ".tmp";
            File.WriteAllLines(tmp, list.Select(e => JsonSerializer.Serialize(e, ActivityJsonContext.Default.ActivityEntry)));
            File.Move(tmp, _path, overwrite: true);
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }

    public void Append(ActivityEntry entry)
    {
        entry = entry with
        {
            Action = LogRedactor.Redact(entry.Action ?? ""),
            Detail = LogRedactor.Redact(entry.Detail ?? "")
        };
        lock (_gate)
        {
            List<ActivityEntry> list = Load();
            bool loadedOk = _cache is not null;
            list.Add(entry);
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
                bool overCap = list.Count > _maxEntries;
                if (overCap) list.RemoveRange(0, list.Count - _maxEntries);
                if (loadedOk && (overCap || DateTimeOffset.UtcNow - _lastPrune > TimeSpan.FromHours(6)))
                {
                    _lastPrune = DateTimeOffset.UtcNow;
                    list.RemoveAll(e => e.T < DateTimeOffset.UtcNow - _retention());
                    Rewrite(list);
                }
                else
                {
                    File.AppendAllText(_path, JsonSerializer.Serialize(entry, ActivityJsonContext.Default.ActivityEntry) + "\n");
                }
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }

        Added?.Invoke(entry);
    }

    public IReadOnlyList<ActivityEntry> Recent(int count = 200)
    {
        lock (_gate)
        {
            List<ActivityEntry> list = Load();
            return list.TakeLast(count).Reverse().ToList();
        }
    }

    private List<ActivityEntry> Load()
    {
        if (_cache is not null) return _cache;
        List<ActivityEntry> loaded = [];
        if (!File.Exists(_path)) return _cache = loaded;

        DateTimeOffset cutoff = DateTimeOffset.UtcNow - _retention();
        bool stale = false;
        try
        {
            foreach (string line in File.ReadLines(_path))
            {
                if (string.IsNullOrWhiteSpace(line)) continue;
                try
                {
                    ActivityEntry? e = JsonSerializer.Deserialize(line, ActivityJsonContext.Default.ActivityEntry);
                    if (e is null) continue;
                    if (e.T < cutoff) stale = true;
                    else loaded.Add(e);
                }
                catch (JsonException) { }
            }
        }
        catch (IOException)
        {
            // Transient failure: don't cache a partial list (a later rewrite would wipe the file).
            return loaded;
        }

        _cache = loaded;
        if (stale) Rewrite(_cache);
        return _cache;
    }
}
