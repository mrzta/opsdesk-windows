using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using OpsDesk.Core.Storage;

namespace OpsDesk.Core.Fleet;

/// <summary>A background job that failed on a host. One entry per host and job; a later failure replaces it.</summary>
public sealed record FailedJob(Guid Id, Guid HostId, string HostName, string Job, string Detail, DateTimeOffset At);

/// <summary>A security finding the operator chose to live with. It no longer drives attention but stays in the posture view.</summary>
public sealed record AcceptedRisk(Guid HostId, string FindingId, string Title, DateTimeOffset At);

public sealed class AttentionState
{
    public List<FailedJob> FailedJobs { get; set; } = [];
    public List<AcceptedRisk> AcceptedRisks { get; set; } = [];
}

[JsonSourceGenerationOptions(WriteIndented = true, PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
[JsonSerializable(typeof(AttentionState))]
internal sealed partial class AttentionJsonContext : JsonSerializerContext;

/// <summary>
/// Persisted inputs to the Fleet attention model that are not live metrics: failed jobs (until acknowledged or the same
/// job later succeeds) and accepted security risks. Stored in <c>attention.json</c>; never holds script bodies or secrets.
/// </summary>
public sealed class AttentionStore
{
    private readonly string _path;
    private readonly Lock _gate = new();
    private readonly AttentionState _state = new();

    public event Action? Changed;

    public AttentionStore(string? path = null)
    {
        _path = path ?? AppDataPaths.Combine("attention.json");
        try
        {
            if (File.Exists(_path))
                _state = JsonSerializer.Deserialize(AtomicFile.ReadAllText(_path), AttentionJsonContext.Default.AttentionState) ?? new();
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException or InvalidDataException) { }
    }

    /// <summary>Stable id for a host+job pair so alerts and entries can be matched across runs.</summary>
    /// MD5 is only an identity hash here (UUID v3 style, not security); kept so persisted ids stay stable.
#pragma warning disable CA5351
    public static Guid JobId(Guid hostId, string job) =>
        new(MD5.HashData(Encoding.UTF8.GetBytes($"{hostId:N}|{job.Trim().ToLowerInvariant()}")));
#pragma warning restore CA5351

    public FailedJob RecordFailure(Guid hostId, string hostName, string job, string detail, DateTimeOffset? at = null)
    {
        var entry = new FailedJob(JobId(hostId, job), hostId, hostName, job, Truncate(detail, 240), at ?? DateTimeOffset.UtcNow);
        lock (_gate)
        {
            _state.FailedJobs.RemoveAll(j => j.Id == entry.Id);
            _state.FailedJobs.Add(entry);
            Save();
        }
        Changed?.Invoke();
        return entry;
    }

    /// <summary>The same job finished cleanly: its failure clears itself.</summary>
    public FailedJob? RecordSuccess(Guid hostId, string job) => Remove(j => j.Id == JobId(hostId, job)).FirstOrDefault();

    public IReadOnlyList<FailedJob> Acknowledge(Guid hostId) => Remove(j => j.HostId == hostId);

    public IReadOnlyList<FailedJob> FailedFor(Guid hostId)
    {
        lock (_gate) return _state.FailedJobs.Where(j => j.HostId == hostId).OrderByDescending(j => j.At).ToList();
    }

    public IReadOnlyList<FailedJob> AllFailed()
    {
        lock (_gate) return _state.FailedJobs.OrderByDescending(j => j.At).ToList();
    }

    public bool AcceptRisk(Guid hostId, string findingId, string title)
    {
        lock (_gate)
        {
            if (_state.AcceptedRisks.Any(r => r.HostId == hostId && r.FindingId == findingId)) return false;
            _state.AcceptedRisks.Add(new AcceptedRisk(hostId, findingId, title, DateTimeOffset.UtcNow));
            Save();
        }
        Changed?.Invoke();
        return true;
    }

    public bool RevokeRisk(Guid hostId, string findingId)
    {
        bool removed;
        lock (_gate)
        {
            removed = _state.AcceptedRisks.RemoveAll(r => r.HostId == hostId && r.FindingId == findingId) > 0;
            if (removed) Save();
        }
        if (removed) Changed?.Invoke();
        return removed;
    }

    public IReadOnlySet<string> AcceptedIds(Guid hostId)
    {
        lock (_gate) return _state.AcceptedRisks.Where(r => r.HostId == hostId).Select(r => r.FindingId).ToHashSet();
    }

    /// <summary>Forgets everything about a removed host and returns the failures that were dropped.</summary>
    public IReadOnlyList<FailedJob> RemoveHost(Guid hostId)
    {
        List<FailedJob> dropped;
        bool risks;
        lock (_gate)
        {
            dropped = _state.FailedJobs.Where(j => j.HostId == hostId).ToList();
            _state.FailedJobs.RemoveAll(j => j.HostId == hostId);
            risks = _state.AcceptedRisks.RemoveAll(r => r.HostId == hostId) > 0;
            if (dropped.Count > 0 || risks) Save();
        }
        if (dropped.Count > 0 || risks) Changed?.Invoke();
        return dropped;
    }

    private List<FailedJob> Remove(Predicate<FailedJob> match)
    {
        List<FailedJob> removed;
        lock (_gate)
        {
            removed = _state.FailedJobs.Where(j => match(j)).ToList();
            if (removed.Count == 0) return removed;
            _state.FailedJobs.RemoveAll(match);
            Save();
        }
        Changed?.Invoke();
        return removed;
    }

    private static string Truncate(string s, int max) => s.Length <= max ? s : s[..(max - 1)] + "…";

    private void Save()
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
            AtomicFile.WriteAllText(_path, JsonSerializer.Serialize(_state, AttentionJsonContext.Default.AttentionState));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }
}
