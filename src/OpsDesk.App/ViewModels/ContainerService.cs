using OpsDesk.Core.Abstractions;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.Containers;
using OpsDesk.Core.Logging;

namespace OpsDesk.App.ViewModels;

/// <summary>Per-host container state: one batched SSH call per refresh, short in-memory history, attention issues and image-update results.</summary>
public sealed class HostContainers
{
    public ContainerInventory Inventory { get; set; } = ContainerInventory.Empty;
    public DiskUsageScan Disk { get; set; } = DiskUsageScan.Empty;
    public ContainerTracker Tracker { get; } = new();
    public IReadOnlyList<ContainerIssue> Issues { get; set; } = [];
    public Dictionary<string, UpdateStatus> Updates { get; } = new(StringComparer.Ordinal);
    public DateTimeOffset? UpdatesCheckedAt { get; set; }
    public bool Loaded { get; set; }
    public string? DemoLabel { get; set; }
}

public sealed class ContainerService
{
    private static readonly TimeSpan Steady = TimeSpan.FromSeconds(90);
    private readonly Dictionary<Guid, HostContainers> _hosts = [];
    private readonly object _gate = new();
    private readonly SemaphoreSlim _refreshAll = new(1, 1);
    private readonly ImageUpdateChecker _checker = new();
    private CancellationTokenSource? _cts;

    public event Action? Changed;

    public HostContainers For(Guid hostId)
    {
        lock (_gate)
        {
            if (!_hosts.TryGetValue(hostId, out HostContainers? s)) _hosts[hostId] = s = new HostContainers();
            return s;
        }
    }

    public IReadOnlyList<ContainerIssue> IssuesFor(Guid hostId)
    {
        lock (_gate) return _hosts.TryGetValue(hostId, out HostContainers? s) ? s.Issues : [];
    }

    public void Start()
    {
        if (_cts is not null) return;
        _cts = new CancellationTokenSource();
        CancellationToken ct = _cts.Token;
        _ = Task.Run(async () =>
        {
            await Task.Delay(TimeSpan.FromSeconds(20), ct).ConfigureAwait(false);
            using var timer = new PeriodicTimer(Steady);
            do
            {
                try { await RefreshAllAsync(ct).ConfigureAwait(false); }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    AppLog.Warn("Docker", LogEvents.ActionFailed, "Container refresh failed: " + ex.Message);
                }
            }
            while (await timer.WaitForNextTickAsync(ct).ConfigureAwait(false));
        }, ct).ContinueWith(_ => { }, TaskScheduler.Default);
    }

    public void Stop()
    {
        _cts?.Cancel();
        _cts = null;
    }

    public async Task RefreshAllAsync(CancellationToken ct = default)
    {
        if (!await _refreshAll.WaitAsync(0, ct).ConfigureAwait(false)) return;
        try
        {
            List<HostCardViewModel> hosts = App.ViewModel.AllHosts.Where(h => h.Config.Enabled && !h.Config.HideFromContainers && !h.IsUnverified && h.IsOnline).ToList();
            using var concurrency = new SemaphoreSlim(3);
            await Task.WhenAll(hosts.Select(async h =>
            {
                await concurrency.WaitAsync(ct).ConfigureAwait(false);
                try { await RefreshAsync(h, ct).ConfigureAwait(false); }
                finally { concurrency.Release(); }
            })).ConfigureAwait(false);
        }
        finally { _refreshAll.Release(); }
    }

    public async Task RefreshAsync(HostCardViewModel host, CancellationToken ct = default)
    {
        HostContainers state = For(host.Id);
        if (state.DemoLabel is not null) return;
        ContainerInventory inv;
        try
        {
            CommandExecutionResult r = await PageKit_Quiet(host, ContainerProbe.Inventory, 45, ct).ConfigureAwait(false);
            inv = ContainerProbe.Parse(r.StdOut, r.StdErr, DateTimeOffset.UtcNow);
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex)
        {
            inv = ContainerInventory.Empty with { Error = InventoryError.Other, ErrorText = ex.Message, CapturedAt = DateTimeOffset.UtcNow };
        }

        Apply(host.Id, inv);
    }

    private static Task<CommandExecutionResult> PageKit_Quiet(HostCardViewModel host, string script, int seconds, CancellationToken ct) =>
        App.ConnectorRegistry.ExecuteCommandAsync(
            host.Config.Clone(), RemoteActionCommands.Elevate(script, host.Config.ElevationMode), TimeSpan.FromSeconds(seconds), ct);

    private void Apply(Guid hostId, ContainerInventory inv)
    {
        HostContainers state = For(hostId);
        // A failed read keeps the last good inventory so rows don't flash empty; the error still shows.
        bool keep = !inv.Ok && state.Inventory.Ok && inv.Error is InventoryError.Other or InventoryError.DaemonDown;
        if (!keep) state.Inventory = inv;
        state.Loaded = true;
        DateTimeOffset now = DateTimeOffset.UtcNow;
        state.Tracker.Record(state.Inventory, now);
        state.Issues = ContainerAssessment.Assess(inv.Ok || inv.Error == InventoryError.NeedsElevation ? inv : state.Inventory, state.Tracker, now);
        Changed?.Invoke();
    }

    public async Task ScanDiskAsync(HostCardViewModel host, CancellationToken ct = default)
    {
        HostContainers state = For(host.Id);
        if (state.DemoLabel is not null) return;
        CommandExecutionResult r = await PageKit_Quiet(host, ContainerProbe.DiskScan, 90, ct).ConfigureAwait(false);
        state.Disk = ContainerProbe.ParseDisk(r.StdOut);
        Changed?.Invoke();
    }

    /// <summary>Compares each running image's local digest with its registry digest (6 h cache, capped, rate-limit friendly).</summary>
    public async Task CheckUpdatesAsync(HostCardViewModel host, bool force, CancellationToken ct = default)
    {
        HostContainers state = For(host.Id);
        if (state.DemoLabel is not null || !state.Inventory.Ok) return;
        DateTimeOffset now = DateTimeOffset.UtcNow;
        List<string> images = state.Inventory.Containers.Select(c => c.Image).Where(i => i.Length > 0 && !i.StartsWith("sha256:", StringComparison.Ordinal)).Distinct().ToList();
        List<string> todo = images.Where(i => force || !_checker.IsFresh(host.Id + "|" + i, now)).ToList();
        if (todo.Count > 0)
        {
            CommandExecutionResult r = await PageKit_Quiet(host, ImageUpdateChecker.Script(todo), 180, ct).ConfigureAwait(false);
            IReadOnlyDictionary<string, string> remote = _checker.ParseRemote(r.StdOut);
            foreach (string image in todo)
            {
                ImageInfo? local = state.Inventory.Images.FirstOrDefault(i => state.Inventory.Containers.Any(c => c.Image == image && c.ImageId == i.Id));
                UpdateStatus s = remote.TryGetValue(image, out string? digest) && local is not null
                    ? ImageUpdateChecker.Compare(digest, local.Digests)
                    : UpdateStatus.Unknown;
                _checker.Store(host.Id + "|" + image, s, now);
            }
        }

        foreach (string image in images) state.Updates[image] = _checker.Cached(host.Id + "|" + image, now);
        state.UpdatesCheckedAt = now;
        Changed?.Invoke();
    }

    public void CheckUpdatesQuiet(HostCardViewModel host) => _ = Task.Run(async () =>
    {
        try { await CheckUpdatesAsync(host, true).ConfigureAwait(false); }
        catch (Exception ex) { AppLog.Info("Docker", LogEvents.ActionFailed, $"Update re-check for {host.Name}: {ex.Message}"); }
    });

    public UpdateStatus UpdateFor(Guid hostId, ContainerInfo c) =>
        For(hostId).Updates.TryGetValue(c.Image, out UpdateStatus s) ? s : UpdateStatus.Unknown;

    public int UpdatesAvailable(Guid hostId)
    {
        HostContainers s = For(hostId);
        return s.Inventory.Containers.Count(c => s.Updates.TryGetValue(c.Image, out UpdateStatus u) && u == UpdateStatus.Available);
    }

    /// <summary>Replaces a host's state with a synthetic one (DEBUG tooling). Never touches the host.</summary>
    public void SetDemo(Guid hostId, string label, ContainerInventory inv, IEnumerable<string>? updatedImages = null)
    {
        HostContainers state = For(hostId);
        state.DemoLabel = label;
        state.Inventory = inv;
        state.Loaded = true;
        state.Updates.Clear();
        foreach (string i in updatedImages ?? []) state.Updates[i] = UpdateStatus.Available;
        state.Tracker.Record(inv, DateTimeOffset.UtcNow);
        state.Issues = ContainerAssessment.Assess(inv, state.Tracker, DateTimeOffset.UtcNow);
        Changed?.Invoke();
    }

    public void ClearDemo(Guid hostId)
    {
        HostContainers state = For(hostId);
        state.DemoLabel = null;
        state.Loaded = false;
        state.Inventory = ContainerInventory.Empty;
        state.Issues = [];
        Changed?.Invoke();
    }
}
