using Microsoft.UI.Xaml;
using OpsDesk.Core.Abstractions;
using OpsDesk.Core.Docker;
using OpsDesk.Core.Logging;

namespace OpsDesk.App.ViewModels;

/// <summary>Quietly counts running/stopped containers on every online verified host so the Fleet home does not depend on a deep audit.</summary>
public sealed class ContainerCountService
{
    private static readonly TimeSpan Steady = TimeSpan.FromSeconds(60);
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromSeconds(6) };
    private readonly SemaphoreSlim _gate = new(1, 1);
    private int _ticks;
    private bool _started;

    public void Start()
    {
        if (_started) return;
        _started = true;
        _timer.Tick += (_, _) =>
        {
            // Hosts come online as their first samples land, so poll quickly a couple of times, then settle.
            if (++_ticks == 3) _timer.Interval = Steady;
            UiSafe.Fire(PollAsync(), "ContainerCountTick");
        };
        _timer.Start();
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
            List<HostCardViewModel> hosts = App.ViewModel.AllHosts.Where(h => h.Config.Enabled && !h.IsUnverified && h.IsOnline).ToList();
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
            AppLog.Warn("Docker", LogEvents.ActionFailed, "Container count poll failed: " + ex.Message);
        }
        finally
        {
            _gate.Release();
        }
    }

    private static async Task PollHostAsync(HostCardViewModel host)
    {
        try
        {
            CommandExecutionResult result = await App.ConnectorRegistry.ExecuteCommandAsync(
                host.Config.Clone(),
                ContainerCountProbe.Command(host.Config.ElevationMode),
                TimeSpan.FromSeconds(20));
            ContainerCounts? counts = ContainerCountProbe.Parse(result.StdOut);
            // A failed probe keeps the previous numbers rather than flashing zeros.
            if (counts is not null) host.SetContainerCounts(counts);
        }
        catch (Exception ex)
        {
            AppLog.Info("Docker", LogEvents.ActionFailed, $"Container count failed for {host.Name}: {ex.Message}");
        }
    }
}
