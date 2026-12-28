using System.Collections.Concurrent;
using OpsDesk.Core.Models;

namespace OpsDesk.App.ViewModels;

public sealed partial class MainViewModel
{
    private readonly ConcurrentDictionary<Guid, List<CancellationTokenSource>> _audits = new();

    public async Task RunAuditAsync(HostCardViewModel hostVm, CancellationToken ct = default)
    {
        if (hostVm.IsUnverified)
        {
            SetActivity($"{hostVm.Name}: not verified yet; the audit runs after the first successful connection");
            return;
        }

        RunningTask task = BeginTask("Audit", $"Deep audit · {hostVm.Name}", hostVm.Config.Hostname);
        using CancellationTokenSource cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(TimeSpan.FromMinutes(3));
        _audits.AddOrUpdate(hostVm.Id, _ => [cts], (_, list) => { lock (list) list.Add(cts); return list; });
        try
        {
            await RunAuditCoreAsync(hostVm, cts.Token);
        }
        finally
        {
            if (_audits.TryGetValue(hostVm.Id, out List<CancellationTokenSource>? l)) lock (l) l.Remove(cts);
            EndTask(task);
        }
    }

    private void CancelAudit(Guid hostId)
    {
        if (!_audits.TryRemove(hostId, out List<CancellationTokenSource>? list)) return;
        lock (list)
        {
            foreach (CancellationTokenSource c in list)
            {
                try { c.Cancel(); } catch (ObjectDisposedException) { }
            }
        }
    }

    private async Task RunAuditCoreAsync(HostCardViewModel hostVm, CancellationToken ct)
    {
        HostConfig configSnapshot = hostVm.Config.Clone();
        RunOnUi(() => hostVm.IsAuditing = true);
        SetActivity($"Running deep audit on {hostVm.Name}…");

        HostAuditSnapshot audit;
        try
        {
            audit = await _connectors.CollectAuditAsync(configSnapshot, ct);
        }
        catch (OperationCanceledException)
        {
            RunOnUi(() => hostVm.IsAuditing = false);
            return;
        }
        catch (Exception ex)
        {
            Log($"Audit error for {configSnapshot.Hostname}: {ex}");
            audit = HostAuditSnapshot.Failed(configSnapshot.Id, ex.Message);
        }

        Log(audit.Success
            ? $"Audited {configSnapshot.Hostname} ({audit.DurationMs}ms): {audit.Containers.Count} containers, {audit.BackupJobs.Count} backup units, {audit.Timers.Count} timers, {audit.CronJobs.Count} cron jobs, {audit.HealthWarnings.Count} warning(s)"
            : $"Audit failed for {configSnapshot.Hostname}: {audit.ErrorMessage}");

        await RunOnUiAsync(() =>
        {
            hostVm.ApplyAudit(audit);
            hostVm.IsAuditing = false;
        });

        SetActivity(audit.Success
            ? $"Audit complete for {hostVm.Name} ({audit.DurationMs} ms)"
            : $"Audit failed for {hostVm.Name}: {audit.ErrorMessage}");
    }
}
