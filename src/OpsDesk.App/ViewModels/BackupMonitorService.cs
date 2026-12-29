using Microsoft.UI.Xaml;
using OpsDesk.Core.Abstractions;
using OpsDesk.Core.Alerts;
using OpsDesk.Core.Backups;
using OpsDesk.Core.Logging;

namespace OpsDesk.App.ViewModels;

/// <summary>Polls backup timers out of process of the page and publishes an aggregate alert per host on transitions.</summary>
public sealed class BackupMonitorService
{
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromMinutes(10) };
    private readonly Dictionary<Guid, BackupHealth> _last = [];
    private readonly SemaphoreSlim _gate = new(1, 1);
    private bool _started;

    public void Start()
    {
        if (_started) return;
        _started = true;
        _timer.Tick += (_, _) => UiSafe.Fire(PollAsync(), "BackupMonitorTick");
        _timer.Start();
        UiSafe.Fire(PollAsync(), "BackupMonitorStart");
    }

    public void Stop()
    {
        _timer.Stop();
        _started = false;
    }

    private async Task PollAsync()
    {
        if (!await _gate.WaitAsync(0)) return;
        try
        {
            IReadOnlyList<HostCardViewModel> hosts = App.ViewModel.AllHosts.Where(h => h.Config.Enabled && !h.IsUnverified).ToList();
            var currentIds = hosts.Select(h => h.Id).ToHashSet();
            foreach (Guid removed in _last.Keys.Where(id => !currentIds.Contains(id)).ToList())
            {
                App.Alerts.ClearExternal(removed);
                _last.Remove(removed);
            }

            using SemaphoreSlim concurrency = new(3);
            await Task.WhenAll(hosts.Select(async host =>
            {
                await concurrency.WaitAsync();
                try
                {
                    await PollHostAsync(host);
                }
                finally
                {
                    concurrency.Release();
                }
            }));
        }
        catch (Exception ex)
        {
            AppLog.Warn("Backup", LogEvents.ActionFailed, "Backup monitor poll failed: " + ex.Message);
        }
        finally
        {
            _gate.Release();
        }
    }

    private async Task PollHostAsync(HostCardViewModel host)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        CommandExecutionResult result;
        try
        {
            result = await App.Ssh.ExecuteCommandAsync(
                host.Config.Clone(),
                ResticBackupBuilder.GetTimerInventoryCommand(host.Config.ElevationMode),
                TimeSpan.FromSeconds(60));
            await BackupStatusReader.UpdateAsync(host);
        }
        catch (Exception ex)
        {
            // Unknown is not a recovery: keep the previous alert state.
            AppLog.Warn("Backup", LogEvents.ActionFailed, $"Backup poll failed for {host.Name}: {ex.Message}");
            return;
        }

        (IReadOnlyList<BackupTimerInfo> timers, _) = BackupParser.ParseInventory(result.StdOut);
        if (!result.Success && timers.Count == 0) return;
        List<BackupTimerInfo> managed = timers.Where(t => t.IsOpsDesk).ToList();
        // OpsDesk-managed backup sets live in the local store but report exactly like a timer for aggregation.
        managed.AddRange(App.BackupSets.List()
            .Where(s => s.HostId == host.Id)
            .Select(s => new BackupTimerInfo(
                "set:" + s.Name,
                "",
                s.LastRunSummary,
                s.Enabled,
                null,
                s.LastRunUtc,
                s.LastRunOk == false ? "failed" : s.LastRunOk == true ? "success" : "",
                s.LastRunOk == false ? 1 : 0,
                false,
                BackupSets.ScheduleEvery(s.Schedule))));
        if (managed.Count == 0)
        {
            if (_last.TryGetValue(host.Id, out BackupHealth previous) && BackupAlertLogic.IsAlerting(previous))
                App.Alerts.Publish(Resolved(host, now));
            _last[host.Id] = BackupHealth.NeverRun;
            return;
        }

        BackupHealth aggregate = Aggregate(host.Id, managed, now);
        _last.TryGetValue(host.Id, out BackupHealth old);
        bool wasAlerting = BackupAlertLogic.IsAlerting(old);
        bool isAlerting = BackupAlertLogic.IsAlerting(aggregate);
        if (isAlerting && !wasAlerting)
            App.Alerts.Publish(Fired(host, aggregate, managed, now));
        else if (!isAlerting && wasAlerting)
            App.Alerts.Publish(Resolved(host, now));
        _last[host.Id] = aggregate;
    }

    private static BackupHealth Aggregate(Guid hostId, IReadOnlyList<BackupTimerInfo> timers, DateTimeOffset now)
    {
        BackupHealth[] states = timers
            .Select(t => BackupAlertLogic.Classify(hostId, t, now).Health)
            .ToArray();
        if (states.Contains(BackupHealth.Failed)) return BackupHealth.Failed;
        if (states.Contains(BackupHealth.Stale)) return BackupHealth.Stale;
        if (states.Contains(BackupHealth.Running)) return BackupHealth.Running;
        if (states.Contains(BackupHealth.Healthy)) return BackupHealth.Healthy;
        if (states.All(s => s == BackupHealth.Disabled)) return BackupHealth.Disabled;
        return BackupHealth.NeverRun;
    }

    private static AlertEvent Fired(HostCardViewModel host, BackupHealth health, IReadOnlyList<BackupTimerInfo> timers, DateTimeOffset now)
    {
        string[] bad = timers
            .Select(t => (t, BackupAlertLogic.Classify(host.Id, t, now).Health))
            .Where(x => BackupAlertLogic.IsAlerting(x.Item2))
            .Select(x => x.t.Timer)
            .Take(6)
            .ToArray();
        string message = health == BackupHealth.Failed
            ? $"{host.Name}: backup failed ({string.Join(", ", bad)})"
            : $"{host.Name}: a backup did not run when it should have ({string.Join(", ", bad)})";
        return new AlertEvent(
            BackupAlertLogic.RuleId(host.Id),
            "Backup",
            host.Id,
            host.Name,
            AlertEventKind.Fired,
            0,
            message,
            now,
            health == BackupHealth.Failed ? AlertSeverity.Critical : AlertSeverity.Warning);
    }

    private static AlertEvent Resolved(HostCardViewModel host, DateTimeOffset now) =>
        new(
            BackupAlertLogic.RuleId(host.Id),
            "Backup",
            host.Id,
            host.Name,
            AlertEventKind.Resolved,
            0,
            $"{host.Name}: backup is healthy again.",
            now,
            AlertSeverity.Warning);
}
