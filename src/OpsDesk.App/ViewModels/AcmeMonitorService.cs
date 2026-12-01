using Microsoft.UI.Xaml;
using OpsDesk.Core.Abstractions;
using OpsDesk.Core.Alerts;
using OpsDesk.Core.Certificates;
using OpsDesk.Core.Logging;

namespace OpsDesk.App.ViewModels;

/// <summary>
/// Polls read-only ACME renewal inventory in the background and publishes per-unit alert transitions.
/// Failed or partial polls stay Unknown and never resolve an existing alert.
/// </summary>
public sealed class AcmeMonitorService : IDisposable
{
    private const int MaxHostConcurrency = 3;
    private readonly AcmeMonitorStateStore _store;
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromMinutes(15) };
    private readonly SemaphoreSlim _gate = new(1, 1);
    private bool _started;

    public AcmeMonitorService(AcmeMonitorStateStore? store = null) => _store = store ?? new AcmeMonitorStateStore();

    public void Start()
    {
        if (_started) return;
        _started = true;
        _timer.Tick += OnTick;
        _timer.Start();
        UiSafe.Fire(PollAsync(), "AcmeMonitorStart");
    }

    public void Stop()
    {
        _timer.Stop();
        _timer.Tick -= OnTick;
        _started = false;
    }

    private void OnTick(object? sender, object e) => UiSafe.Fire(PollAsync(), "AcmeMonitorTick");

    /// <summary>Runs one poll for an explicit refresh. Concurrent calls are skipped.</summary>
    public async Task PollAsync()
    {
        if (!await _gate.WaitAsync(0)) return;
        try
        {
            AcmeMonitorSettings settings = _store.Load();
            List<HostCardViewModel> hosts = App.ViewModel.AllHosts.Where(host => host.Config.Enabled && !host.IsUnverified).ToList();
            HashSet<string> enabledHostIds = hosts.Select(host => host.Id.ToString("D")).ToHashSet(StringComparer.Ordinal);

            foreach (AcmeMonitorState removed in settings.States
                         .Where(state => !enabledHostIds.Contains(state.HostId))
                         .ToList())
            {
                App.Alerts.ClearExternal(removed.RuleId);
                settings.States.Remove(removed);
            }

            if (hosts.Count == 0)
            {
                _store.Save(settings);
                return;
            }

            Dictionary<string, List<AcmeMonitorState>> priorByHost = settings.States
                .GroupBy(state => state.HostId, StringComparer.Ordinal)
                .ToDictionary(group => group.Key, group => group.ToList(), StringComparer.Ordinal);
            using SemaphoreSlim concurrency = new(MaxHostConcurrency, MaxHostConcurrency);
            AcmeHostPollResult[] results = await Task.WhenAll(hosts.Select(host =>
                PollHostAsync(
                    host,
                    priorByHost.TryGetValue(host.Id.ToString("D"), out List<AcmeMonitorState>? prior) ? prior : [],
                    concurrency)));

            foreach (AcmeHostPollResult result in results)
            {
                string hostId = result.Host.Id.ToString("D");
                List<AcmeMonitorState> oldStates = priorByHost.TryGetValue(hostId, out List<AcmeMonitorState>? prior)
                    ? prior
                    : [];
                HashSet<Guid> currentRules = result.Evaluations.Select(evaluation => evaluation.State.RuleId).ToHashSet();
                settings.States.RemoveAll(state => string.Equals(state.HostId, hostId, StringComparison.Ordinal));

                foreach (AcmeMonitorState removed in oldStates.Where(state => !currentRules.Contains(state.RuleId)))
                    App.Alerts.ClearExternal(removed.RuleId);

                foreach (AcmeMonitorEvaluation evaluation in result.Evaluations)
                {
                    settings.States.Add(evaluation.State);
                    if (evaluation.Transition != AcmeAlertTransition.None)
                        Publish(result.Host, evaluation);
                }
            }

            _store.Save(settings);
        }
        catch (Exception ex)
        {
            AppLog.Warn("Certificates", LogEvents.ActionFailed,
                $"ACME monitor poll failed ({ex.GetType().Name}).");
        }
        finally
        {
            _gate.Release();
        }
    }

    private static async Task<AcmeHostPollResult> PollHostAsync(
        HostCardViewModel host,
        IReadOnlyList<AcmeMonitorState> previous,
        SemaphoreSlim concurrency)
    {
        await concurrency.WaitAsync();
        try
        {
            CommandExecutionResult result = await App.ConnectorRegistry.ExecuteCommandAsync(
                host.Config.Clone(),
                AcmeRenewalCommands.BuildInventoryCommand(host.Config.ElevationMode),
                TimeSpan.FromSeconds(60));
            bool pollSucceeded = result.Success;
            string? error = pollSucceeded ? null : $"Inventory command exited with code {result.ExitCode}.";
            AcmeInventory inventory = AcmeInventoryParser.ParseInventory(result.StdOut, pollSucceeded);
            if (!pollSucceeded)
            {
                inventory = inventory with { Error = error };
                AppLog.Warn("Certificates", LogEvents.ActionFailed,
                    $"ACME inventory poll failed for {host.Name} (exit {result.ExitCode}).");
            }

            IReadOnlyList<AcmeMonitorEvaluation> evaluations = AcmeMonitorLogic.Evaluate(
                host.Id.ToString("D"), inventory, previous, DateTimeOffset.UtcNow, pollSucceeded, error);
            return new AcmeHostPollResult(host, evaluations);
        }
        catch (Exception ex)
        {
            const string error = "ACME inventory command failed.";
            AppLog.Warn("Certificates", LogEvents.ActionFailed,
                $"ACME inventory poll failed for {host.Name} ({ex.GetType().Name}).");
            AcmeInventory inventory = new() { PollSucceeded = false, Error = error };
            IReadOnlyList<AcmeMonitorEvaluation> evaluations = AcmeMonitorLogic.Evaluate(
                host.Id.ToString("D"), inventory, previous, DateTimeOffset.UtcNow, pollSucceeded: false, error);
            return new AcmeHostPollResult(host, evaluations);
        }
        finally
        {
            concurrency.Release();
        }
    }

    private static void Publish(HostCardViewModel host, AcmeMonitorEvaluation evaluation)
    {
        AcmeMonitorState state = evaluation.State;
        bool fired = evaluation.Transition == AcmeAlertTransition.Fired;
        string scope = string.IsNullOrWhiteSpace(state.Unit)
            ? $"{state.Agent} aggregate"
            : $"{state.Agent} ({state.Unit})";
        string message = fired
            ? $"{host.Name}: ACME renewal {scope}: {state.Message}"
            : $"{host.Name}: ACME renewal alert cleared for {scope}.";

        // The per-unit rule id is also the external alert source id, so removing one unit does not
        // clear a sibling unit. The actual host id remains in AcmeMonitorState and the event host name.
        App.Alerts.Publish(new AlertEvent(
            state.RuleId,
            "ACME",
            state.RuleId,
            host.Name,
            fired ? AlertEventKind.Fired : AlertEventKind.Resolved,
            0,
            message,
            state.LastCheckedAt ?? DateTimeOffset.UtcNow,
            AlertSeverity.Warning));
    }

    public void Dispose()
    {
        Stop();
        _gate.Dispose();
    }

    private sealed record AcmeHostPollResult(
        HostCardViewModel Host,
        IReadOnlyList<AcmeMonitorEvaluation> Evaluations);
}
