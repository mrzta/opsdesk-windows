using System.Collections.Concurrent;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.Logging;
using OpsDesk.Core.Models;
using Renci.SshNet;

namespace OpsDesk.Core.Tunnels;

/// <summary>
/// Manages persistent local (-L) and remote (-R) SSH port forwards over dedicated SSH sessions
/// with automatic reconnect on transport drop and live request tracking.
/// </summary>
public sealed class SshTunnelManager : IDisposable
{
    private sealed class ActiveTunnelRunner : IDisposable
    {
        public TunnelConfig Config { get; }
        public HostConfig Host { get; }
        public CancellationTokenSource Cts { get; } = new();
        public Task? LoopTask { get; set; }
        public TaskCompletionSource<TunnelRuntimeState> FirstAttempt { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public ActiveTunnelRunner(TunnelConfig config, HostConfig host)
        {
            Config = config.Clone();
            Host = host.Clone();
        }

        private int _stopped;

        public bool IsStopped => Volatile.Read(ref _stopped) != 0;

        // Only cancels: the CTS is disposed by the run loop itself once it has finished using the token.
        public void Dispose()
        {
            Interlocked.Exchange(ref _stopped, 1);
            try { Cts.Cancel(); } catch { }
        }

        public void ReleaseCts()
        {
            try { Cts.Dispose(); } catch { }
        }
    }

    private readonly TunnelStore _store;
    private readonly Func<HostConfig, CancellationToken, Task<SshDedicatedSession>> _openSession;
    private readonly ConcurrentDictionary<Guid, ActiveTunnelRunner> _runners = new();
    private readonly ConcurrentDictionary<Guid, TunnelRuntimeState> _states = new();
    private int _disposed;

    public event Action<TunnelRuntimeState>? StateChanged;

    public SshTunnelManager(TunnelStore store, Func<HostConfig, CancellationToken, Task<SshDedicatedSession>> openSession)
    {
        _store = store;
        _openSession = openSession;
    }

    public IReadOnlyList<TunnelConfig> Saved => _store.Load();

    public void SaveTunnel(TunnelConfig config)
    {
        ArgumentNullException.ThrowIfNull(config);
        _store.Upsert(config);
    }

    public async Task DeleteTunnelAsync(Guid tunnelId)
    {
        await StopAsync(tunnelId).ConfigureAwait(false);
        _store.Delete(tunnelId);
        _states.TryRemove(tunnelId, out _);
    }

    public TunnelRuntimeState GetState(Guid tunnelId) =>
        _states.TryGetValue(tunnelId, out TunnelRuntimeState? state)
            ? state
            : TunnelRuntimeState.Stopped(tunnelId);

    public IReadOnlyList<TunnelRuntimeState> GetAllStates() => _states.Values.ToArray();

    public static string? Validate(TunnelConfig cfg) => TunnelRules.Validate(cfg);

    public static string? BuildBrowserUrl(TunnelConfig cfg, int boundPort) => TunnelRules.BuildBrowserUrl(cfg, boundPort);

    public async Task<TunnelRuntimeState> StartAsync(TunnelConfig cfg, HostConfig host, CancellationToken ct = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (Validate(cfg) is { } err)
            throw new ArgumentException(err, nameof(cfg));
        if (TunnelRules.CheckBindAcknowledged(cfg) is { } ackErr)
            throw new InvalidOperationException(ackErr);

        await StopAsync(cfg.Id).ConfigureAwait(false);

        TunnelConfig? clash = TunnelRules.FindConflict(cfg, _runners.Values.Select(r => r.Config));
        if (clash is not null)
            throw new InvalidOperationException(TunnelRules.ConflictMessage(cfg, clash));
        if (cfg.Direction != TunnelDirection.Remote && !TunnelRules.IsLocalPortFree(cfg.BindAddress, cfg.LocalPort))
            throw new InvalidOperationException($"Local port {cfg.LocalPort} is already in use by another program. Pick a different port or use 0 for automatic.");

        ActiveTunnelRunner runner = new(cfg, host);
        if (!_runners.TryAdd(cfg.Id, runner))
        {
            runner.ReleaseCts();
            throw new InvalidOperationException("Tunnel is already starting.");
        }

        UpdateState(new TunnelRuntimeState(cfg.Id, TunnelStatus.Starting, 0, null, 0, 0, null));
        runner.LoopTask = Task.Run(() => RunLoopAsync(runner), CancellationToken.None);

        try
        {
            using CancellationTokenRegistration reg = ct.Register(() => runner.FirstAttempt.TrySetCanceled(ct));
            return await runner.FirstAttempt.Task.ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            // Caller gave up while the first connect was pending: stop the loop and free the port/id.
            _runners.TryRemove(new KeyValuePair<Guid, ActiveTunnelRunner>(cfg.Id, runner));
            runner.Dispose();
            UpdateState(TunnelRuntimeState.Stopped(cfg.Id));
            throw;
        }
    }

    public async Task StopAsync(Guid tunnelId)
    {
        if (_runners.TryRemove(tunnelId, out ActiveTunnelRunner? runner))
        {
            runner.Dispose();
            runner.FirstAttempt.TrySetResult(TunnelRuntimeState.Stopped(tunnelId));
            if (runner.LoopTask is not null)
            {
                try { await runner.LoopTask.WaitAsync(TimeSpan.FromSeconds(3)).ConfigureAwait(false); } catch { }
            }
        }

        UpdateState(TunnelRuntimeState.Stopped(tunnelId));
    }

    public void StopAll()
    {
        foreach (Guid id in _runners.Keys.ToArray())
        {
            if (_runners.TryRemove(id, out ActiveTunnelRunner? runner))
            {
                runner.Dispose();
                runner.FirstAttempt.TrySetResult(TunnelRuntimeState.Stopped(id));
            }
            UpdateState(TunnelRuntimeState.Stopped(id));
        }
    }

    private async Task RunLoopAsync(ActiveTunnelRunner runner)
    {
        try
        {
            await RunLoopCoreAsync(runner).ConfigureAwait(false);
        }
        finally
        {
            // A finished loop (gave up / auto-reconnect off / cancelled) must not keep the id or port reserved.
            _runners.TryRemove(new KeyValuePair<Guid, ActiveTunnelRunner>(runner.Config.Id, runner));
            runner.FirstAttempt.TrySetResult(GetState(runner.Config.Id));
            runner.ReleaseCts();
        }
    }

    private async Task RunLoopCoreAsync(ActiveTunnelRunner runner)
    {
        TunnelConfig cfg = runner.Config;
        HostConfig host = runner.Host;
        CancellationToken ct = runner.Cts.Token;

        int reconnectCount = 0;
        long requestCount = 0;
        int failures = 0;

        // Callbacks and loop updates that arrive after teardown must not overwrite the Stopped state.
        void UpdateState(TunnelRuntimeState s) => UpdateStateFor(runner, s);

        while (!ct.IsCancellationRequested)
        {
            SshDedicatedSession? session = null;
            ForwardedPort? forwardedPort = null;
            var disconnected = new TaskCompletionSource<string?>(TaskCreationOptions.RunContinuationsAsynchronously);

            try
            {
                session = await _openSession(host, ct).ConfigureAwait(false);
                SshClient client = session.Client;

                string bindAddr = TunnelRules.NormalizeBind(cfg.BindAddress);
                string remoteHost = string.IsNullOrWhiteSpace(cfg.RemoteHost) ? "127.0.0.1" : cfg.RemoteHost.Trim();

                forwardedPort = cfg.Direction switch
                {
                    TunnelDirection.Local => new ForwardedPortLocal(bindAddr, (uint)cfg.LocalPort, remoteHost, (uint)cfg.RemotePort),
                    TunnelDirection.Dynamic => new ForwardedPortDynamic(bindAddr, (uint)cfg.LocalPort),
                    _ => new ForwardedPortRemote(bindAddr, (uint)cfg.RemotePort, remoteHost, (uint)cfg.LocalPort)
                };

                forwardedPort.RequestReceived += (_, _) =>
                {
                    if (runner.IsStopped) return;
                    long updatedCount = Interlocked.Increment(ref requestCount);
                    // Compare-and-swap so a concurrent Stopped/Error state is never overwritten with a stale Active one.
                    for (int i = 0; i < 8; i++)
                    {
                        if (runner.IsStopped) break;
                        if (!_states.TryGetValue(cfg.Id, out TunnelRuntimeState? current) || current.Status != TunnelStatus.Active) break;
                        if (_states.TryUpdate(cfg.Id, current with { RequestCount = updatedCount }, current))
                        {
                            try { StateChanged?.Invoke(_states[cfg.Id]); } catch { }
                            break;
                        }
                    }
                };
                // One failed proxied connection (e.g. refused upstream) must not tear the whole tunnel down;
                // real transport loss is reported via client.ErrorOccurred / IsConnected below.
                forwardedPort.Exception += (_, e) =>
                    AppLog.Warn("Tunnels", LogEvents.ActionFailed, $"Tunnel '{cfg.Name}' connection error: {e.Exception.Message}");
                client.ErrorOccurred += (_, e) => disconnected.TrySetResult(e.Exception.Message);

                client.AddForwardedPort(forwardedPort);
                forwardedPort.Start();

                int boundPort = forwardedPort switch
                {
                    ForwardedPortLocal local => (int)local.BoundPort,
                    ForwardedPortDynamic dyn => (int)dyn.BoundPort,
                    ForwardedPortRemote remote => (int)remote.BoundPort,
                    _ => cfg.LocalPort
                };

                DateTimeOffset activeSince = DateTimeOffset.UtcNow;
                TunnelRuntimeState activeState = new(
                    cfg.Id,
                    TunnelStatus.Active,
                    boundPort,
                    DateTimeOffset.UtcNow,
                    reconnectCount,
                    Interlocked.Read(ref requestCount),
                    null);

                UpdateState(activeState);
                runner.FirstAttempt.TrySetResult(activeState);
                AppLog.Info("Tunnels", LogEvents.ActionOk, $"Tunnel '{cfg.Name}' ({cfg.DisplaySpec(boundPort)}) active on host '{host.Name}'.");

                using CancellationTokenRegistration cancelWait = ct.Register(() => disconnected.TrySetResult(null));
                while (!ct.IsCancellationRequested && !disconnected.Task.IsCompleted && client.IsConnected && forwardedPort.IsStarted)
                {
                    await Task.WhenAny(disconnected.Task, Task.Delay(1000, ct)).ConfigureAwait(false);
                }

                string? dropReason = disconnected.Task.IsCompleted ? await disconnected.Task.ConfigureAwait(false) : "SSH session disconnected.";
                if (ct.IsCancellationRequested) break;

                if (!cfg.AutoReconnect)
                {
                    UpdateState(new TunnelRuntimeState(cfg.Id, TunnelStatus.Error, 0, null, reconnectCount, Interlocked.Read(ref requestCount), dropReason ?? "Tunnel closed."));
                    break;
                }

                // Only a session that stayed up for a while resets the backoff; rapid connect/drop cycles keep counting.
                if (DateTimeOffset.UtcNow - activeSince > TimeSpan.FromSeconds(30)) failures = 0;
                reconnectCount++;
                failures++;
                if (TunnelRules.ShouldGiveUp(failures))
                {
                    UpdateState(new TunnelRuntimeState(cfg.Id, TunnelStatus.Error, 0, null, reconnectCount, Interlocked.Read(ref requestCount),
                        $"Gave up after {failures} rapid disconnects: {dropReason ?? "SSH session disconnected."}"));
                    break;
                }

                TimeSpan delay = TunnelRules.BackoffDelay(failures);
                UpdateState(new TunnelRuntimeState(
                    cfg.Id,
                    TunnelStatus.Reconnecting,
                    0,
                    null,
                    reconnectCount,
                    Interlocked.Read(ref requestCount),
                    dropReason ?? "Reconnecting…",
                    failures,
                    DateTimeOffset.UtcNow + delay));
                AppLog.Warn("Tunnels", LogEvents.ActionFailed, $"Tunnel '{cfg.Name}' dropped ({dropReason ?? "disconnected"}); reconnecting in {(int)delay.TotalSeconds}s.");
                // Free the local port and SSH session before waiting out the backoff.
                ReleasePortAndSession(ref forwardedPort, ref session);
                await Task.Delay(delay, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                AppLog.Warn("Tunnels", LogEvents.ActionFailed, $"Tunnel '{cfg.Name}' error: {ex.Message}");
                failures++;
                bool retry = cfg.AutoReconnect && !TunnelRules.ShouldGiveUp(failures) && !ct.IsCancellationRequested;
                TimeSpan delay = TunnelRules.BackoffDelay(failures);
                string message = !cfg.AutoReconnect || retry
                    ? ex.Message
                    : $"Gave up after {failures} failed attempts: {ex.Message}";
                TunnelRuntimeState errState = new(
                    cfg.Id,
                    retry ? TunnelStatus.Reconnecting : TunnelStatus.Error,
                    0,
                    null,
                    reconnectCount,
                    Interlocked.Read(ref requestCount),
                    message,
                    failures,
                    retry ? DateTimeOffset.UtcNow + delay : null);
                UpdateState(errState);
                runner.FirstAttempt.TrySetResult(errState);

                if (!retry)
                    break;

                reconnectCount++;
                ReleasePortAndSession(ref forwardedPort, ref session);
                try { await Task.Delay(delay, ct).ConfigureAwait(false); }
                catch (OperationCanceledException) { break; }
            }
            finally
            {
                ReleasePortAndSession(ref forwardedPort, ref session);
            }
        }
    }

    private static void ReleasePortAndSession(ref ForwardedPort? port, ref SshDedicatedSession? session)
    {
        if (port is not null)
        {
            try { if (port.IsStarted) port.Stop(); } catch { }
            try { port.Dispose(); } catch { }
            port = null;
        }
        session?.Dispose();
        session = null;
    }

    private readonly object _stateGate = new();

    private void UpdateStateFor(ActiveTunnelRunner owner, TunnelRuntimeState state)
    {
        lock (_stateGate)
        {
            if (owner.IsStopped) return;
            _states[state.TunnelId] = state;
        }

        try { StateChanged?.Invoke(state); } catch { }
    }

    private void UpdateState(TunnelRuntimeState state)
    {
        lock (_stateGate) _states[state.TunnelId] = state;
        try { StateChanged?.Invoke(state); } catch { }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        StopAll();
    }
}
