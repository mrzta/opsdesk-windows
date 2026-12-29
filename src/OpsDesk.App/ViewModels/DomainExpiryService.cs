using Microsoft.UI.Xaml;
using OpsDesk.Core.Alerts;
using OpsDesk.Core.Certificates;
using OpsDesk.Core.Logging;

namespace OpsDesk.App.ViewModels;

/// <summary>
/// Polls RDAP registration expiry for tracked domains and publishes only real alert transitions.
/// A failed or unsupported RDAP lookup is unknown and never resolves an existing alert.
/// </summary>
public sealed class DomainExpiryService : IDisposable
{
    private readonly DomainExpiryStore _store;
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromHours(6) };
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly RdapExpiryClient _rdap = new();
    private bool _started;

    public DomainExpiryService(DomainExpiryStore? store = null) => _store = store ?? new DomainExpiryStore();

    public void Start()
    {
        if (_started) return;
        _started = true;
        _timer.Tick += (_, _) => UiSafe.Fire(PollAsync(), "DomainExpiryTick");
        _timer.Start();
        UiSafe.Fire(PollAsync(), "DomainExpiryStart");
    }

    public void Stop()
    {
        _timer.Stop();
        _started = false;
    }

    /// <summary>Runs one poll; the UI can call this for an explicit refresh. Concurrent calls are skipped.</summary>
    public async Task PollAsync()
    {
        await _gate.WaitAsync();
        try
        {
            DomainExpirySettings settings = _store.Load();
            var enabled = settings.Domains.Where(d => d.Enabled && d.Domain.Length > 0).ToList();
            var enabledIds = enabled.Select(d => d.Id).ToHashSet();
            var snapshots = new System.Collections.Concurrent.ConcurrentDictionary<string, DomainExpirySnapshot>(
                settings.Snapshots
                    .GroupBy(s => DomainExpiryLogic.Normalize(s.Domain), StringComparer.OrdinalIgnoreCase)
                    .ToDictionary(g => g.Key, g => g.OrderByDescending(s => s.CheckedAt).First(), StringComparer.OrdinalIgnoreCase),
                StringComparer.OrdinalIgnoreCase);

            foreach (TrackedDomain removed in settings.Domains.Where(d => !enabledIds.Contains(d.Id)))
            {
                App.Alerts.ClearExternal(removed.Id);
                string key = DomainExpiryLogic.Normalize(removed.Domain);
                if (snapshots.TryGetValue(key, out DomainExpirySnapshot? stale) && stale.Alerting)
                    snapshots[key] = stale with { Alerting = false };
            }

            using SemaphoreSlim concurrency = new(2);
            await Task.WhenAll(enabled.Select(async domain =>
            {
                await concurrency.WaitAsync();
                try
                {
                    DateTimeOffset now = DateTimeOffset.UtcNow;
                    string key = DomainExpiryLogic.Normalize(domain.Domain);
                    snapshots.TryGetValue(key, out DomainExpirySnapshot? previous);
                    if (previous?.RetryAt is { } retryAt && retryAt > now) return;
                    RdapExpiryResult result = await _rdap.LookupAsync(domain.Domain);
                    DomainExpirySnapshot next = DomainExpiryLogic.Classify(
                        domain, result, now, settings.WarnDays, settings.CriticalDays);

                    bool wasAlerting = previous?.Alerting == true;
                    if (!result.Success)
                        next = next with { Alerting = wasAlerting };
                    else
                        next = next with { Alerting = DomainExpiryLogic.IsAlerting(next.State) };

                    snapshots[key] = next;
                    if (DomainExpiryLogic.ShouldPublish(wasAlerting, next.State) || (wasAlerting && !next.Alerting))
                        Publish(domain, next, wasAlerting);
                }
                finally
                {
                    concurrency.Release();
                }
            }));

            _store.Update(latest =>
            {
                // A domain that was removed during the check takes its result with it.
                var tracked = latest.Domains.Select(d => DomainExpiryLogic.Normalize(d.Domain)).ToHashSet(StringComparer.OrdinalIgnoreCase);
                latest.Snapshots = snapshots.Values.Where(s => tracked.Contains(DomainExpiryLogic.Normalize(s.Domain))).OrderBy(s => s.Domain, StringComparer.OrdinalIgnoreCase).ToList();
            });
        }
        catch (Exception ex)
        {
            AppLog.Warn("Certificates", LogEvents.ActionFailed, "Domain expiry poll failed: " + ex.Message);
        }
        finally
        {
            _gate.Release();
        }
    }

    private static void Publish(TrackedDomain domain, DomainExpirySnapshot snapshot, bool wasAlerting)
    {
        bool alerting = snapshot.Alerting;
        int days = snapshot.DaysLeft ?? 0;
        var alert = new AlertEvent(
            DomainExpiryLogic.RuleId(domain.Domain),
            "Domain expiry",
            domain.Id,
            domain.Domain,
            alerting ? AlertEventKind.Fired : AlertEventKind.Resolved,
            days,
            alerting ? snapshot.Message : $"{domain.Domain}: registration expiry is healthy again.",
            DateTimeOffset.UtcNow,
            alerting ? DomainExpiryLogic.Severity(snapshot.State) : AlertSeverity.Warning);
        App.Alerts.Publish(alert);
        if (alerting)
            AppLog.Warn("Certificates", LogEvents.AlertFired, snapshot.Message);
        else if (wasAlerting)
            AppLog.Info("Certificates", LogEvents.AlertFired, $"{domain.Domain}: registration expiry recovered.");
    }

    public void Dispose()
    {
        Stop();
        _rdap.Dispose();
        _gate.Dispose();
    }
}
