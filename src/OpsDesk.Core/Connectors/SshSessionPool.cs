using System.Collections.Concurrent;
using System.Net.Sockets;
using Renci.SshNet;
using Renci.SshNet.Common;

namespace OpsDesk.Core.Connectors;

public enum SshSessionState { Idle, Connecting, Connected, Reconnecting, Failed }

public sealed record SshSessionInfo(
    Guid HostId,
    SshSessionState State,
    DateTimeOffset? ConnectedSince,
    int Reconnects,
    string? LastError);

/// <summary>The connection was lost after a command had started. It may have finished on the server, so it is never sent again by itself.</summary>
public sealed class CommandInterruptedException(Exception inner)
    : Exception("The connection was lost while the command ran. It may still have finished on the server: check there before you run it again.", inner);

/// <summary>
/// Keeps one SSH connection per host (and any associated ProxyJump tunnel chain) and reuses it for short commands.
/// A dropped connection is detected on use and silently re-established once before the caller sees an error.
/// </summary>
public sealed class SshSessionPool : IDisposable
{
    /// <summary>A connected client plus its tunnel; disposed only once retired and no caller still holds a lease.</summary>
    private sealed class Slot(SshClient client, IDisposable? tunnel)
    {
        public readonly SshClient Client = client;
        private readonly IDisposable? _tunnel = tunnel;
        private int _leases;
        private bool _retired;
        private bool _disposed;

        public bool Lease()
        {
            lock (this)
            {
                if (_retired || _disposed) return false;
                _leases++;
                return true;
            }
        }

        public void Release()
        {
            lock (this)
            {
                _leases--;
                DisposeIfIdle();
            }
        }

        public void Retire()
        {
            lock (this)
            {
                _retired = true;
                DisposeIfIdle();
            }
        }

        private void DisposeIfIdle()
        {
            if (!_retired || _leases > 0 || _disposed) return;
            _disposed = true;
            try { if (Client.IsConnected) Client.Disconnect(); } catch { }
            try { Client.Dispose(); } catch { }
            try { _tunnel?.Dispose(); } catch { }
        }
    }

    private sealed class Entry
    {
        public readonly SemaphoreSlim Lock = new(1, 1);
        public Slot? Current;
        public string Key = string.Empty;
        public SshSessionState State = SshSessionState.Idle;
        public DateTimeOffset? ConnectedSince;
        public int Reconnects;
        public bool EverConnected;
        public string? LastError;
        public int RetireRequests;
    }

    private static readonly TimeSpan LockWait = TimeSpan.FromSeconds(2);

    private readonly ConcurrentDictionary<Guid, Entry> _entries = new();
    private readonly object _disposeGate = new();
    private bool _disposed;

    public event Action<SshSessionInfo>? Changed;

    public SshSessionInfo? Get(Guid hostId) =>
        _entries.TryGetValue(hostId, out Entry? e) ? Snapshot(hostId, e) : null;

    public Task<T> RunAsync<T>(
        Guid hostId,
        string key,
        string expectedHost,
        int expectedPort,
        Func<ConnectionInfo> buildInfo,
        Func<SshClient, T> work,
        CancellationToken ct) =>
        RunAsync(
            hostId,
            key,
            async token =>
            {
                SshClient client = new(buildInfo()) { KeepAliveInterval = TimeSpan.FromSeconds(15) };
                HostKeyGuard.Attach(client, expectedHost, expectedPort);
                try
                {
                    await client.ConnectAsync(token).ConfigureAwait(false);
                    return (client, (IDisposable?)null);
                }
                catch
                {
                    client.Dispose();
                    throw;
                }
            },
            work,
            ct);

    public async Task<T> RunAsync<T>(
        Guid hostId,
        string key,
        Func<CancellationToken, Task<(SshClient Client, IDisposable? Tunnel)>> clientFactory,
        Func<SshClient, T> work,
        CancellationToken ct)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed), this);
        Entry entry = _entries.GetOrAdd(hostId, _ => new Entry());

        for (int attempt = 0; ; attempt++)
        {
            (Slot slot, bool reused) = await AcquireAsync(hostId, entry, key, clientFactory, ct);
            bool deferRelease = false;
            try
            {
                ct.ThrowIfCancellationRequested();
                Task<T> running = Task.Run(() => work(slot.Client));
                try
                {
                    return await running.WaitAsync(ct);
                }
                catch (OperationCanceledException) when (!running.IsCompleted)
                {
                    // The work cannot be interrupted: keep the lease until it really finishes.
                    deferRelease = true;
                    _ = running.ContinueWith(_ => ReleaseSlot(slot), TaskScheduler.Default);
                    throw;
                }
            }
            catch (Exception ex) when (MayRetry(attempt, reused, ex) && !ct.IsCancellationRequested)
            {
                await InvalidateAsync(hostId, entry, slot, ex.Message);
            }
            catch (Exception ex) when (IsConnectionFailure(ex))
            {
                await InvalidateAsync(hostId, entry, slot, ex.Message);
                throw;
            }
            finally
            {
                if (!deferRelease) ReleaseSlot(slot);
            }
        }
    }

    private void ReleaseSlot(Slot slot)
    {
        slot.Release();
        if (Volatile.Read(ref _disposed)) slot.Retire();
    }

    public async Task DisconnectAsync(Guid hostId)
    {
        if (!_entries.TryGetValue(hostId, out Entry? entry)) return;
        Interlocked.Increment(ref entry.RetireRequests);
        if (!await entry.Lock.WaitAsync(LockWait))
        {
            // A connect holds the lock; it honours RetireRequests when it finishes.
            return;
        }
        try
        {
            RetireCurrent(entry);
            entry.State = SshSessionState.Idle;
            entry.ConnectedSince = null;
            Enqueue(Snapshot(hostId, entry));
        }
        finally { entry.Lock.Release(); }
    }

    /// <summary>Only a session that turns out to be dead before anything ran is replaced quietly. A command that started is never repeated.</summary>
    internal static bool MayRetry(int attempt, bool reused, Exception ex) =>
        attempt == 0 && reused && ex is not CommandInterruptedException && IsConnectionFailure(ex);

    public static bool IsConnectionFailure(Exception ex) =>
        ex is SshConnectionException or SocketException or ObjectDisposedException or System.IO.IOException
        || ex is InvalidOperationException { Message: var m } && m.Contains("not connected", StringComparison.OrdinalIgnoreCase)
        || ex.InnerException is not null && IsConnectionFailure(ex.InnerException);

    private async Task<(Slot Slot, bool Reused)> AcquireAsync(
        Guid hostId,
        Entry entry,
        string key,
        Func<CancellationToken, Task<(SshClient Client, IDisposable? Tunnel)>> clientFactory,
        CancellationToken ct)
    {
        await entry.Lock.WaitAsync(ct);
        try
        {
            if (Volatile.Read(ref _disposed))
            {
                RetireCurrent(entry);
                throw new ObjectDisposedException(nameof(SshSessionPool));
            }

            if (entry.Current is { Client.IsConnected: true } live && entry.Key == key && live.Lease())
            {
                return (live, true);
            }

            bool replacing = entry.Current is not null;
            RetireCurrent(entry);
            entry.Key = key;
            entry.State = entry.EverConnected ? SshSessionState.Reconnecting : SshSessionState.Connecting;
            Enqueue(Snapshot(hostId, entry));

            int retireSeen = Volatile.Read(ref entry.RetireRequests);
            SshClient client;
            IDisposable? tunnel;
            try
            {
                (client, tunnel) = await clientFactory(ct).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                entry.State = SshSessionState.Failed;
                entry.LastError = ex.Message;
                Enqueue(Snapshot(hostId, entry));
                throw;
            }

            Slot slot = new(client, tunnel);
            if (Volatile.Read(ref _disposed))
            {
                slot.Retire();
                throw new ObjectDisposedException(nameof(SshSessionPool));
            }

            client.ErrorOccurred += (_, e) =>
            {
                if (!ReferenceEquals(entry.Current, slot)) return;
                entry.State = SshSessionState.Failed;
                entry.LastError = e.Exception.Message;
                Enqueue(Snapshot(hostId, entry));
            };

            if (entry.EverConnected || replacing) entry.Reconnects++;
            entry.EverConnected = true;
            entry.Current = slot;
            entry.State = SshSessionState.Connected;
            entry.ConnectedSince = DateTimeOffset.UtcNow;
            entry.LastError = null;
            Enqueue(Snapshot(hostId, entry));
            slot.Lease();
            if (Volatile.Read(ref entry.RetireRequests) != retireSeen)
            {
                // Disconnect was requested while connecting: serve this caller, then drop the session.
                entry.Current = null;
                entry.State = SshSessionState.Idle;
                entry.ConnectedSince = null;
                slot.Retire();
                Enqueue(Snapshot(hostId, entry));
            }
            return (slot, false);
        }
        finally
        {
            entry.Lock.Release();
        }
    }

    private async Task InvalidateAsync(Guid hostId, Entry entry, Slot failed, string error)
    {
        SshSessionInfo info;
        if (!await entry.Lock.WaitAsync(LockWait))
        {
            // The entry is busy reconnecting; the stale slot is dropped once its callers finish.
            failed.Retire();
            return;
        }
        try
        {
            if (ReferenceEquals(entry.Current, failed))
            {
                RetireCurrent(entry);
                entry.State = SshSessionState.Failed;
                entry.ConnectedSince = null;
                entry.LastError = error;
            }
            if (Volatile.Read(ref _disposed)) RetireCurrent(entry);
            info = Snapshot(hostId, entry);
            Enqueue(info);
        }
        finally { entry.Lock.Release(); }
    }

    private static void RetireCurrent(Entry entry)
    {
        Slot? s = entry.Current;
        entry.Current = null;
        s?.Retire();
    }

    private readonly Queue<SshSessionInfo> _events = new();
    private bool _draining;

    // Single ordered dispatcher: handlers never run under an entry lock and arrive in the order they were produced.
    private void Enqueue(SshSessionInfo info)
    {
        lock (_events)
        {
            _events.Enqueue(info);
            if (_draining) return;
            _draining = true;
        }
        ThreadPool.QueueUserWorkItem(_ => Drain());
    }

    private void Drain()
    {
        while (true)
        {
            SshSessionInfo next;
            lock (_events)
            {
                if (!_events.TryDequeue(out next!))
                {
                    _draining = false;
                    return;
                }
            }
            Raise(next);
        }
    }

    private void Raise(SshSessionInfo info)
    {
        try { Changed?.Invoke(info); } catch { }
    }

    private static SshSessionInfo Snapshot(Guid hostId, Entry e) =>
        new(hostId, e.State, e.ConnectedSince, e.Reconnects, e.LastError);

    public void Dispose()
    {
        lock (_disposeGate)
        {
            if (_disposed) return;
            _disposed = true;
        }

        // Entry locks are intentionally never disposed: in-flight Acquire/Invalidate/Disconnect may still use them.
        // A holder of a busy lock retires its own slot (Acquire checks _disposed; RunAsync retires after release).
        foreach (Entry e in _entries.Values)
        {
            if (!e.Lock.Wait(0)) continue;
            try { RetireCurrent(e); }
            finally { e.Lock.Release(); }
        }
    }
}
