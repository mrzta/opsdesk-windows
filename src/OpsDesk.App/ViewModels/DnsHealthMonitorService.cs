using Microsoft.UI.Xaml;
using OpsDesk.Core.Alerts;
using OpsDesk.Core.Dns;
using OpsDesk.Core.Logging;

namespace OpsDesk.App.ViewModels;

/// <summary>Staggered 30-minute read-only health sweep for every zone from every provider.</summary>
public sealed class DnsHealthMonitorService
{
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromMinutes(30) };
    private readonly DnsProviderStore _store = new(App.CertsProtector);
    private readonly DnsZoneHealthStore _health = App.DnsHealth;
    private readonly DnsZoneSettingsStore _settings = App.DnsZoneSettings;
    private readonly HashSet<string> _alerted = new(StringComparer.OrdinalIgnoreCase);
    private bool _started;
    private bool _busy;

    public void Start()
    {
        if (_started) return;
        _started = true;
        _timer.Tick += (_, _) => UiSafe.Fire(RunOnceAsync(), "DnsHealthTimer");
        _timer.Start();
        UiSafe.Fire(RunOnceAsync(), "DnsHealthStart");
    }

    public void Stop()
    {
        _timer.Stop();
        _started = false;
    }

    /// <summary>One full pass over all configured providers. Safe to call from the page's Sync button.</summary>
    public async Task RunOnceAsync(CancellationToken ct = default)
    {
        if (_busy) return;
        _busy = true;
        try
        {
            DnsProviderSettings settings = _store.Load();
            if (settings.Providers.Count == 0) return;
            DnsHostIndex hosts = await DnsHostIndexBuilder.BuildAsync(ct: ct);
            foreach (DnsProviderCredential credential in settings.Providers)
            {
                ct.ThrowIfCancellationRequested();
                string? token = _store.Token(credential);
                string? secret = _store.Secret(credential);
                string? session = _store.SessionToken(credential);
                if (string.IsNullOrWhiteSpace(token) || credential.HasUnreadableSecrets) continue;
                try
                {
                    using IDnsProviderClient client = DnsProviderClients.Create(credential.Kind, token, secret, credential.Region, sessionToken: session);
                    IReadOnlyList<DnsZoneInfo> zones = await client.ListZonesAsync(ct);
                    foreach (DnsZoneInfo zone in zones)
                    {
                        ct.ThrowIfCancellationRequested();
                        try
                        {
                            IReadOnlyList<DnsRecordInfo> records = await client.ListRecordsAsync(zone.Id, zone.Name, ct);
                            using var dns = new DohDnsClient();
                            DnsZoneProbe probe = await DnsZoneProbeBuilder.BuildAsync(zone, records, dns, ct);
                            DnsZoneHealth health = DnsZoneAnalyzer.Analyze(zone, records, hosts, probe, DateTimeOffset.UtcNow);
                            _health.Save(new[] { health });
                            DnsZoneConfig config = _settings.For(zone);
                            config.LastSyncUtc = DateTimeOffset.UtcNow;
                            config.LastHealthUtc = DateTimeOffset.UtcNow;
                            Publish(health);
                        }
                        catch (Exception ex) when (ex is DnsProviderException or HttpRequestException or TaskCanceledException)
                        {
                            AppLog.Warn("DNS", LogEvents.ActionFailed, $"DNS health skipped for {zone.Name}: {ex.Message}");
                        }

                        // Stagger so a large account never bursts every zone at the same moment.
                        await Task.Delay(TimeSpan.FromSeconds(2), ct);
                    }
                }
                catch (Exception ex) when (ex is DnsProviderException or HttpRequestException or TaskCanceledException)
                {
                    AppLog.Warn("DNS", LogEvents.ActionFailed, $"DNS provider sweep failed for {credential.Kind}: {ex.Message}");
                }
            }

            _settings.Save(_settings.Load());
            AppLog.Info("DNS", LogEvents.ActionOk, $"Background DNS health sweep completed for {settings.Providers.Count} provider(s).");
        }
        catch (OperationCanceledException) { }
        catch (Exception ex)
        {
            AppLog.Warn("DNS", LogEvents.ActionFailed, "DNS health sweep failed: " + ex.Message);
        }
        finally
        {
            _busy = false;
        }
    }

    private void Publish(DnsZoneHealth health)
    {
        string key = health.Provider + "|" + health.ZoneId;
        IReadOnlySet<string> accepted = App.Attention.AcceptedIds(DnsZoneAttention.RuleId(health.Provider, health.ZoneId));
        DnsZoneHealth effective = health.FilterAccepted(accepted);
        if (effective.HasActionable)
        {
            AlertEvent? alert = DnsZoneAttention.Alert(effective, DateTimeOffset.UtcNow);
            if (alert is not null)
            {
                App.Alerts.Publish(alert);
                _alerted.Add(key);
            }
        }
        else if (_alerted.Remove(key))
        {
            App.Alerts.Publish(DnsZoneAttention.Resolved(effective, DateTimeOffset.UtcNow));
        }
    }
}
