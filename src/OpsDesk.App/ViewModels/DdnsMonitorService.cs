using Microsoft.UI.Xaml;
using OpsDesk.Core.Alerts;
using OpsDesk.Core.Certificates;
using OpsDesk.Core.Dns;
using OpsDesk.Core.Logging;

namespace OpsDesk.App.ViewModels;

/// <summary>
/// Polls configured DDNS watches in the background and publishes AlertCenter transitions.
/// Unknown WAN/DNS results never resolve an existing alert. No WAN endpoint means no lookup at all.
/// </summary>
public sealed class DdnsMonitorService : IDisposable
{
    private readonly DdnsSettingsStore _store;
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromMinutes(1) };
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly DohDnsClient _dns = new();
    private readonly DdnsWanIpProbe _wanProbe = new();
    private readonly DdnsMonitor _monitor;
    private bool _started;

    public DdnsMonitorService(DdnsSettingsStore? store = null)
    {
        _store = store ?? new DdnsSettingsStore();
        _monitor = new DdnsMonitor(_dns, _wanProbe);
    }

    public void Start()
    {
        if (_started) return;
        _started = true;
        _timer.Tick += (_, _) => UiSafe.Fire(PollAsync(), "DdnsMonitorTick");
        _timer.Start();
        UiSafe.Fire(PollAsync(), "DdnsMonitorStart");
    }

    public void Stop()
    {
        _timer.Stop();
        _started = false;
    }

    public async Task PollAsync()
    {
        if (!await _gate.WaitAsync(0)) return;
        try
        {
            DdnsSettings settings = _store.Load();
            var activeIds = settings.Watches.Select(w => w.Id).ToHashSet();
            foreach (Guid removed in settings.States.Keys.Where(id => !activeIds.Contains(id)).ToList())
            {
                App.Alerts.ClearExternal(removed);
                settings.States.Remove(removed);
            }

            if (settings.Watches.Count == 0) return;
            if (string.IsNullOrWhiteSpace(settings.WanIpEndpoint))
            {
                // No explicit endpoint means no WAN lookup. State stays unknown and alerts are untouched.
                return;
            }

            DateTimeOffset now = DateTimeOffset.UtcNow;
            List<DdnsWatch> due = settings.Watches
                .Where(w => w.Enabled)
                .Where(w => !settings.States.TryGetValue(w.Id, out DdnsWatchState? state)
                    || state.LastCheckedAt is null
                    || now - state.LastCheckedAt >= w.Interval)
                .ToList();
            if (due.Count == 0) return;

            using SemaphoreSlim concurrency = new(3);
            var transitions = new List<(DdnsWatch Watch, DdnsEvaluation Evaluation)>();
            await Task.WhenAll(due.Select(async watch =>
            {
                await concurrency.WaitAsync();
                try
                {
                    settings.States.TryGetValue(watch.Id, out DdnsWatchState? previous);
                    DdnsEvaluation evaluation = await _monitor.PollAsync(watch, settings.WanIpEndpoint, previous, now);
                    lock (transitions) transitions.Add((watch, evaluation));
                }
                catch (Exception ex)
                {
                    AppLog.Warn("Certificates", LogEvents.ActionFailed, $"DDNS poll failed for {watch.Hostname}: {ex.Message}");
                }
                finally
                {
                    concurrency.Release();
                }
            }));

            HashSet<Guid> watched = _store.Load().Watches.Select(w => w.Id).ToHashSet();
            transitions.RemoveAll(t => !watched.Contains(t.Watch.Id));
            foreach ((DdnsWatch watch, DdnsEvaluation evaluation) in transitions)
            {
                if (evaluation.Transition == DdnsAlertTransition.None) continue;
                bool fired = evaluation.Transition == DdnsAlertTransition.Fired;
                App.Alerts.Publish(new AlertEvent(
                    watch.Id,
                    "DDNS",
                    watch.Id,
                    watch.Hostname,
                    fired ? AlertEventKind.Fired : AlertEventKind.Resolved,
                    0,
                    fired ? evaluation.Message : $"{watch.Hostname}: DDNS address matches again.",
                    evaluation.ObservedAt,
                    evaluation.State.LastHealth is DdnsHealth.Mismatch ? AlertSeverity.Warning : AlertSeverity.Critical));
                if (fired) AppLog.Warn("Certificates", LogEvents.AlertFired, evaluation.Message);
            }

            _store.Update(latest =>
            {
                foreach (Guid removed in latest.States.Keys.Where(id => !watched.Contains(id)).ToList()) latest.States.Remove(removed);
                foreach ((DdnsWatch watch, DdnsEvaluation evaluation) in transitions) latest.States[watch.Id] = evaluation.State;
            });
        }
        catch (Exception ex)
        {
            AppLog.Warn("Certificates", LogEvents.ActionFailed, "DDNS monitor poll failed: " + ex.Message);
        }
        finally
        {
            _gate.Release();
        }
    }

    public void Dispose()
    {
        Stop();
        _monitor.Dispose();
        _dns.Dispose();
        _wanProbe.Dispose();
        _gate.Dispose();
    }
}
