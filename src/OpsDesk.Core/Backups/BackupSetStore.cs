using System.Text.Json;
using System.Text.Json.Serialization;
using OpsDesk.Core.Storage;

namespace OpsDesk.Core.Backups;

/// <summary>One run of a backup set, kept locally for history and attention. Secret-free.</summary>
public sealed class BackupRunRecord
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid SetId { get; set; }
    public string SetName { get; set; } = "";
    public string HostId { get; set; } = "";
    public string HostName { get; set; } = "";
    public string Kind { get; set; } = "backup";
    public DateTimeOffset StartedUtc { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? FinishedUtc { get; set; }
    public bool? Success { get; set; }
    public long? DataAdded { get; set; }
    public long? FilesNew { get; set; }
    public long? FilesChanged { get; set; }
    public int RepositoriesOk { get; set; }
    public int RepositoriesFailed { get; set; }
    public string Summary { get; set; } = "";
    public string Trigger { get; set; } = "schedule";

    public TimeSpan? Duration => FinishedUtc is { } f ? f - StartedUtc : null;
}

[JsonSourceGenerationOptions(
    WriteIndented = true,
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    UseStringEnumConverter = true)]
[JsonSerializable(typeof(List<BackupSet>))]
[JsonSerializable(typeof(List<BackupRunRecord>))]
internal sealed partial class BackupSetsJsonContext : JsonSerializerContext;

/// <summary>Local store for backup sets and their run history. Secrets are not serialized (vault references only).</summary>
public sealed class BackupSetStore
{
    private readonly string _setsPath;
    private readonly string _runsPath;
    private readonly Func<DateTimeOffset> _now;
    private readonly Func<TimeSpan> _retention;
    private readonly Lock _gate = new();
    private List<BackupSet>? _sets;
    private List<BackupRunRecord>? _runs;
    private DateTimeOffset _lastPrune = DateTimeOffset.MinValue;

    public BackupSetStore(string? setsPath = null, string? runsPath = null, Func<DateTimeOffset>? now = null, Func<TimeSpan>? retention = null)
    {
        _setsPath = setsPath ?? AppDataPaths.Combine("backup-sets.json");
        _runsPath = runsPath ?? AppDataPaths.Combine("backup-runs.json");
        _now = now ?? (() => DateTimeOffset.UtcNow);
        _retention = retention ?? (() => TimeSpan.FromDays(30));
    }

    public IReadOnlyList<BackupSet> List()
    {
        lock (_gate)
        {
            EnsureLoaded();
            return _sets!.OrderBy(s => s.HostName, StringComparer.OrdinalIgnoreCase).ThenBy(s => s.Name, StringComparer.Ordinal).ToList();
        }
    }

    public BackupSet? Get(Guid id)
    {
        lock (_gate)
        {
            EnsureLoaded();
            return _sets!.FirstOrDefault(s => s.Id == id);
        }
    }

    public void Upsert(BackupSet set)
    {
        ArgumentNullException.ThrowIfNull(set);
        lock (_gate)
        {
            EnsureLoaded();
            int index = _sets!.FindIndex(s => s.Id == set.Id);
            if (index >= 0) _sets[index] = set;
            else _sets.Add(set);
            SaveSets();
        }
    }

    public bool Remove(Guid id)
    {
        lock (_gate)
        {
            EnsureLoaded();
            bool removed = _sets!.RemoveAll(s => s.Id == id) > 0;
            if (removed) SaveSets();
            return removed;
        }
    }

    public IReadOnlyList<BackupRunRecord> Runs(Guid? setId = null)
    {
        lock (_gate)
        {
            EnsureRuns();
            PruneRuns();
            return (setId is { } id ? _runs!.Where(r => r.SetId == id) : _runs!)
                .OrderByDescending(r => r.StartedUtc)
                .ToList();
        }
    }

    public void RecordRun(BackupRunRecord run)
    {
        ArgumentNullException.ThrowIfNull(run);
        lock (_gate)
        {
            EnsureRuns();
            _runs!.Add(run);
            if (_runs.Count > 2000) _runs.RemoveRange(0, _runs.Count - 2000);
            SaveRuns();
        }
    }

    /// <summary>When a run last wrote a complete backup to at least one repository. A failed run is not a backup.</summary>
    public DateTimeOffset? LastBackupUtc(Guid setId)
    {
        lock (_gate)
        {
            EnsureLoaded();
            EnsureRuns();
            BackupSet? set = _sets!.FirstOrDefault(s => s.Id == setId);
            if (set?.LastRunOk != false) return set?.LastRunUtc;
            return _runs!.Where(r => r.SetId == setId && r.Kind == "backup" && (r.Success == true || r.RepositoriesOk > 0))
                .Max(r => r.FinishedUtc ?? (DateTimeOffset?)r.StartedUtc);
        }
    }

    public BackupRunRecord? LatestRun(Guid setId)
    {
        lock (_gate)
        {
            EnsureRuns();
            return _runs!.Where(r => r.SetId == setId).OrderByDescending(r => r.StartedUtc).FirstOrDefault();
        }
    }

    private void EnsureLoaded()
    {
        if (_sets is not null) return;
        _sets = Read<List<BackupSet>>(_setsPath) ?? [];
        // Defensive: never load a malformed duplicate id twice.
        _sets = _sets.GroupBy(s => s.Id).Select(g => g.First()).ToList();
    }

    private void EnsureRuns()
    {
        if (_runs is not null) return;
        _runs = Read<List<BackupRunRecord>>(_runsPath) ?? [];
        _lastPrune = _now();
    }

    private void PruneRuns()
    {
        DateTimeOffset now = _now();
        if (now - _lastPrune < TimeSpan.FromHours(6)) return;
        _lastPrune = now;
        TimeSpan retention = _retention();
        int removed = _runs!.RemoveAll(r => now - r.StartedUtc > retention);
        if (removed > 0) SaveRuns();
    }

    private static T? Read<T>(string path)
    {
        if (!File.Exists(path)) return default;
        try
        {
            string json = AtomicFile.ReadAllText(path);
            return JsonSerializer.Deserialize(json, typeof(T), BackupSetsJsonContext.Default) is T value ? value : default;
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException or InvalidDataException)
        {
            DataVault.KeepBeforeOverwriting(path);
            return default;
        }
    }

    private void SaveSets() =>
        AtomicFile.WriteAllText(_setsPath, JsonSerializer.Serialize(_sets, BackupSetsJsonContext.Default.ListBackupSet));

    private void SaveRuns() =>
        AtomicFile.WriteAllText(_runsPath, JsonSerializer.Serialize(_runs, BackupSetsJsonContext.Default.ListBackupRunRecord));
}
