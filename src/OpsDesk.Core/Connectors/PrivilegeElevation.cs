using OpsDesk.Core.Models;
using OpsDesk.Core.NativeInterop;
using OpsDesk.Core.Secrets;

namespace OpsDesk.Core.Connectors;

/// <summary>
/// Wraps shell scripts with non-root privilege elevation (sudo -n, sudo -S, or doas -n) while remaining a no-op if already root.
/// </summary>
public static class PrivilegeElevation
{
    public static string Wrap(string command, PrivilegeEscalationMode mode)
    {
        return RustCore.Elevate(command, (int)mode);
    }

    // Matches only the exact shape Wrap() emits, so user text that merely mentions sudo never receives the password.
    public static bool NeedsSudoStdin(string command, PrivilegeEscalationMode mode) =>
        RustCore.NeedsSudoStdin(command, (int)mode);

    /// <summary>
    /// For scripts that embed secrets. The connector sends the body over stdin into a 0600 temp file and only
    /// runs <c>bash &lt;file&gt;</c> (elevated when needed), so the secrets never appear in exec/sudo/doas command lines.
    /// Staged for every mode, including <see cref="PrivilegeEscalationMode.None"/>.
    /// </summary>
    public static string WrapStaged(string script, PrivilegeEscalationMode mode) =>
        RustCore.WrapStaged(script);

    public static bool IsStaged(string command) => RustCore.IsStaged(command);

    public static string StagedBody(string command) => RustCore.StagedBody(command);

    public static string StageCommand(int byteCount) => RustCore.StageCommand(byteCount);

    public static string BuildStagedRunCommand(string remotePath, PrivilegeEscalationMode mode)
        => RustCore.BuildStagedRunCommand(remotePath, (int)mode);

    public static bool IsSudoAuthFailure(int exitCode, string? stderr)
        => RustCore.IsSudoAuthFailure(exitCode, stderr);
}

/// <summary>
/// Session-only in-memory cache for sudo -S passwords with a 15-minute sliding TTL. Never persisted or logged.
/// Entries are bound to an endpoint scope so editing a host's address/user invalidates the cached password.
/// </summary>
public sealed class SudoPasswordCache
{
    private readonly Dictionary<Guid, (SecretBuffer Password, string? Scope, DateTimeOffset ExpiresAt)> _cache = new();
    private readonly object _gate = new();
    private readonly Func<DateTimeOffset> _clock;
    private readonly TimeSpan _ttl;

    public SudoPasswordCache(TimeSpan? ttl = null, Func<DateTimeOffset>? clock = null)
    {
        _ttl = ttl ?? TimeSpan.FromMinutes(15);
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
    }

    public static string ScopeOf(HostConfig h) =>
        $"{h.Hostname?.Trim().ToLowerInvariant()}|{(h.Port > 0 ? h.Port : 22)}|{h.Username?.Trim()}|{h.ProxyJump?.Trim()}";

    public string? Get(Guid hostId, string? scope = null)
    {
        lock (_gate)
        {
            DateTimeOffset now = _clock();
            PurgeExpired(now);
            if (!_cache.TryGetValue(hostId, out var entry)) return null;
            if (scope is not null && entry.Scope != scope)
            {
                Remove(hostId);
                return null;
            }

            _cache[hostId] = (entry.Password, entry.Scope, now.Add(_ttl));
            return entry.Password.Reveal();
        }
    }

    public void Set(Guid hostId, string password, string? scope = null)
    {
        if (string.IsNullOrEmpty(password)) return;
        lock (_gate)
        {
            DateTimeOffset now = _clock();
            PurgeExpired(now);
            Remove(hostId);
            _cache[hostId] = (SecretBuffer.From(password), scope, now.Add(_ttl));
        }
    }

    public void Clear(Guid hostId)
    {
        lock (_gate) Remove(hostId);
    }

    public void ClearAll()
    {
        lock (_gate)
        {
            foreach (var e in _cache.Values) e.Password.Dispose();
            _cache.Clear();
        }
    }

    private void Remove(Guid hostId)
    {
        if (_cache.Remove(hostId, out var e)) e.Password.Dispose();
    }

    private void PurgeExpired(DateTimeOffset now)
    {
        foreach (Guid key in _cache.Where(kv => now >= kv.Value.ExpiresAt).Select(kv => kv.Key).ToList())
            Remove(key);
    }
}
