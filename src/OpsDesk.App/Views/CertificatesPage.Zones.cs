using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Net;
using System.Net.Http;
using System.Runtime.CompilerServices;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using OpsDesk.Core.Activity;
using OpsDesk.Core.Alerts;
using OpsDesk.Core.Dns;
using OpsDesk.Core.Logging;
using OpsDesk.App.ViewModels;
using OpsDesk.Core.Models;
using OpsDesk.Core.Monitoring;

namespace OpsDesk.App.Views;

/// <summary>Two-pane DNS zones view: provider connections, zone health, records, drift and provider management.</summary>
public sealed partial class CertificatesPage
{
    private readonly DnsProviderStore _dnsStore = new(App.CertsProtector);
    private readonly DnsZoneSettingsStore _zoneSettings = App.DnsZoneSettings;
    private readonly DnsHostHistoryStore _hostHistory = new();
    private readonly DnsZoneHealthStore _healthStore = App.DnsHealth;
    private readonly ObservableCollection<DnsRecordRow> _recordRows = [];
    private readonly List<DnsZoneItem> _zoneItems = [];
    private readonly Dictionary<string, List<DnsRecordInfo>> _zoneRecords = new();
    private readonly Dictionary<string, DnsZoneHealth> _zoneHealth = new();
    private readonly HashSet<string> _alertedZones = new(StringComparer.OrdinalIgnoreCase);

    private DnsProviderSettings _dnsSettings = new();
    private DnsZoneItem? _selectedZone;
    private DnsHostIndex _hostIndex = DnsHostIndex.Empty;
    private IReadOnlyDictionary<string, string> _driftByRecord = new Dictionary<string, string>();
    private string _zoneQuery = "";
    private string _recordQuery = "";
    private string _recordType = "All";
    private bool _zonesBuilt;
    private bool _zonesBusy;
    private bool _legacyMigrationDone;
    private bool _fakeProviderConnected;
    private DispatcherTimer? _dnsSyncTimer;
    private ListView? _recordList;
    private StackPanel? _issuesPanel;

    private sealed class DnsZoneItem
    {
        public required DnsZoneInfo Zone { get; init; }
        public required string ProviderLabel { get; init; }
        public required string AccountHint { get; init; }
        public string Key => Zone.Provider + "|" + Zone.Id;
        public int RecordCount { get; set; }
        public DateTimeOffset? LastSync { get; set; }
        public string? Error { get; set; }
        public DnsZoneHealth? Health { get; set; }
    }

    public sealed class DnsRecordRow : INotifyPropertyChanged
    {
        private bool _expanded;
        public required DnsRecordInfo Record { get; init; }
        public string Type => Record.Type;
        public string Name { get; init; } = "";
        public string Fqdn { get; init; } = "";
        public string Content { get; init; } = "";
        public string FullContent { get; init; } = "";
        public string Ttl { get; init; } = "";
        public string Proxy => DnsZoneDisplay.ProxySymbol(Record);
        public string Notes { get; init; } = "";
        public string HostChip { get; init; } = "";
        public string HostId { get; init; } = "";
        public Visibility HostVisibility { get; init; } = Visibility.Collapsed;
        public string ExpandGlyph => Expanded ? "▾" : "▸";
        public Visibility ExpandVisibility { get; init; } = Visibility.Collapsed;
        public int MaxLines => Expanded ? 0 : 1;
        public Brush? RowBackground { get; init; }
        public string Drift { get; init; } = "";

        public bool Expanded
        {
            get => _expanded;
            set
            {
                if (_expanded == value) return;
                _expanded = value;
                OnPropertyChanged();
                OnPropertyChanged(nameof(MaxLines));
                OnPropertyChanged(nameof(ExpandGlyph));
            }
        }

        public event PropertyChangedEventHandler? PropertyChanged;
        private void OnPropertyChanged([CallerMemberName] string? name = null) => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
    }

    private void BuildDnsZonesPanel()
    {
        if (_zonesBuilt) return;
        _zonesBuilt = true;
        _dnsSettings = _dnsStore.Load();
        if (!_legacyMigrationDone)
        {
            _legacyMigrationDone = true;
            DnsLegacyMigration.Outcome migration = DnsLegacyMigration.Migrate(_settings, _store, _dnsSettings, _dnsStore, App.CertsProtector);
            if (migration.Changed)
            {
                App.Activity.Append(new ActivityEntry(DateTimeOffset.UtcNow, "DNS", "Migrated legacy Cloudflare token", true, 0, 0, migration.Message));
                AppLog.Info("DNS", LogEvents.ActionOk, migration.Message);
            }
        }

        ZoneList.ItemsSource = null;
        ZoneList.SelectionChanged -= OnZoneSelected;
        ZoneList.SelectionChanged += OnZoneSelected;

        _dnsSyncTimer = new DispatcherTimer { Interval = TimeSpan.FromMinutes(15) };
        _dnsSyncTimer.Tick += (_, _) => UiSafe.Fire(RefreshZonesAsync(silent: true), "DnsSyncTimer");
        _dnsSyncTimer.Start();
        _healthStore.Changed += OnHealthChanged;

        UiSafe.Fire(RefreshZonesAsync(), "DnsZonesLoaded");
    }

    private void DisposeProviderClient()
    {
        _dnsSyncTimer?.Stop();
        _dnsSyncTimer = null;
        _healthStore.Changed -= OnHealthChanged;
    }

    private void OnHealthChanged()
    {
        if (DispatcherQueue is null) return;
        DispatcherQueue.TryEnqueue(() =>
        {
            foreach (DnsZoneItem item in _zoneItems)
            {
                DnsZoneHealth? stored = _healthStore.Get(item.Zone.Provider, item.Zone.Id);
                if (stored is not null) item.Health = Effective(stored);
            }
            RenderZoneList();
            if (_selectedZone is { } selected)
            {
                DnsZoneHealth? stored = _healthStore.Get(selected.Zone.Provider, selected.Zone.Id);
                if (stored is not null)
                {
                    _zoneHealth[selected.Key] = Effective(stored);
                    selected.Health = _zoneHealth[selected.Key];
                    RenderZoneDetail(selected, null);
                }
            }
        });
    }

    private DnsZoneHealth Effective(DnsZoneHealth health) =>
        health.FilterAccepted(App.Attention.AcceptedIds(DnsZoneAttention.RuleId(health.Provider, health.ZoneId)));

    private string? DebugState => Environment.GetEnvironmentVariable("OPSDESK_DNS_DEBUG");

    private async Task RefreshZonesAsync(bool silent = false)
    {
        if (_zonesBusy) return;
        _zonesBusy = true;
        int generation = ++_providerGen;
        _dnsSettings = _dnsStore.Load();
        _zoneItems.Clear();
        _zoneRecords.Clear();
        _zoneHealth.Clear();
        _alertedZones.Clear();
        if (!silent) RenderZoneDetail(null, "Reading zones from configured providers…");

        try
        {
            string? debug = DebugState;
            if (_fakeProviderConnected)
            {
                await LoadDebugZonesAsync("ConnectTest", generation);
                return;
            }

            if (string.Equals(debug, "Empty", StringComparison.OrdinalIgnoreCase) || (_dnsSettings.Providers.Count == 0 && string.IsNullOrWhiteSpace(debug)))
            {
                RenderZoneList();
                RenderZoneDetail(null, null);
                return;
            }

            if (!string.IsNullOrWhiteSpace(debug))
            {
                await LoadDebugZonesAsync(debug, generation);
                return;
            }

            List<(DnsProviderKind Kind, DnsProviderCredential Credential, IDnsProviderClient Client)> clients = [];
            foreach (DnsProviderCredential credential in _dnsSettings.Providers.ToList())
            {
                string? token = _dnsStore.Token(credential);
                string? secret = _dnsStore.Secret(credential);
                string? session = _dnsStore.SessionToken(credential);
                if (string.IsNullOrWhiteSpace(token) || credential.HasUnreadableSecrets)
                {
                    _zoneItems.Add(new DnsZoneItem
                    {
                        Zone = new DnsZoneInfo(credential.Kind, "", "", "auth"),
                        ProviderLabel = DnsProviderCatalog.For(credential.Kind).Label,
                        AccountHint = credential.AccountHint ?? "",
                        Error = "Saved credentials cannot be decrypted. Re-enter them in Manage providers."
                    });
                    continue;
                }

                try
                {
                    IDnsProviderClient client = DnsProviderClients.Create(credential.Kind, token, secret, credential.Region, sessionToken: session);
                    IReadOnlyList<DnsZoneInfo> zones = await client.ListZonesAsync();
                    if (generation != _providerGen) { client.Dispose(); return; }
                    foreach (DnsZoneInfo zone in zones)
                    {
                        DnsZoneItem item = new()
                        {
                            Zone = zone,
                            ProviderLabel = DnsProviderCatalog.For(zone.Provider).Label,
                            AccountHint = credential.AccountHint ?? "",
                            RecordCount = zone.RecordCount,
                            LastSync = _zoneSettings.For(zone).LastSyncUtc
                        };
                        DnsZoneHealth? storedHealth = _healthStore.Get(zone.Provider, zone.Id);
                        item.Health = storedHealth is null ? null : Effective(storedHealth);
                        _zoneItems.Add(item);
                    }
                    clients.Add((credential.Kind, credential, client));
                }
                catch (DnsProviderException ex)
                {
                    _zoneItems.Add(new DnsZoneItem
                    {
                        Zone = new DnsZoneInfo(credential.Kind, "", "", "error"),
                        ProviderLabel = DnsProviderCatalog.For(credential.Kind).Label,
                        AccountHint = credential.AccountHint ?? "",
                        Error = ex.IsAuthenticationFailure ? "Authentication failed. Re-enter the read-only credential."
                            : ex.IsRateLimited ? "Rate limited by the provider. Try again later."
                            : "Provider error: " + ex.Message
                    });
                }
                catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or ArgumentException)
                {
                    _zoneItems.Add(new DnsZoneItem
                    {
                        Zone = new DnsZoneInfo(credential.Kind, "", "", "error"),
                        ProviderLabel = DnsProviderCatalog.For(credential.Kind).Label,
                        AccountHint = credential.AccountHint ?? "",
                        Error = "Provider unreachable: " + ex.Message
                    });
                }
            }

            RenderZoneList();
            DnsZoneItem? firstIssue = _zoneItems.Where(z => z.Zone.Id.Length > 0 && z.Health is { HasIssues: true }).OrderByDescending(z => z.Health!.Worst).FirstOrDefault();
            DnsZoneItem? select = firstIssue ?? _zoneItems.Where(z => z.Zone.Id.Length > 0).OrderBy(z => z.Zone.Name, StringComparer.OrdinalIgnoreCase).FirstOrDefault();
            if (select is not null) SelectZone(select);

            // Record counts and static health for badges. Bounded to avoid hammering provider APIs.
            if (!silent)
                UiSafe.Fire(LoadBadgesAsync(clients, generation), "DnsZoneBadges");
            else
                foreach (var c in clients) c.Client.Dispose();
        }
        finally
        {
            _zonesBusy = false;
        }
    }

    private async Task LoadBadgesAsync(List<(DnsProviderKind Kind, DnsProviderCredential Credential, IDnsProviderClient Client)> clients, int generation)
    {
        try
        {
            using SemaphoreSlim gate = new(3);
            var tasks = _zoneItems.Where(z => z.Zone.Id.Length > 0).Take(24).Select(async item =>
            {
                await gate.WaitAsync();
                try
                {
                    var client = clients.FirstOrDefault(c => c.Kind == item.Zone.Provider).Client;
                    if (client is null) return;
                    IReadOnlyList<DnsRecordInfo> records = await client.ListRecordsAsync(item.Zone.Id, item.Zone.Name);
                    if (generation != _providerGen) return;
                    _zoneRecords[item.Key] = records.ToList();
                    item.RecordCount = records.Count;
                    item.LastSync = DateTimeOffset.UtcNow;
                    DnsZoneConfig config = _zoneSettings.For(item.Zone);
                    config.LastSyncUtc = item.LastSync;
                    item.Health = _healthStore.Get(item.Zone.Provider, item.Zone.Id) is { } stored ? Effective(stored) : null;
                    if (item.Health is not null) _zoneHealth[item.Key] = item.Health;
                }
                catch { /* a badge failure must not blank the whole list */ }
                finally { gate.Release(); }
            });
            await Task.WhenAll(tasks);
            if (generation != _providerGen) return;
            _zoneSettings.Save(_zoneSettings.Load());
            RenderZoneList();
            if (_selectedZone is { } selected && selected.Zone.Id.Length > 0 && _zoneRecords.ContainsKey(selected.Key))
            {
                selected.Health = _zoneHealth.GetValueOrDefault(selected.Key) ?? selected.Health;
                RenderZoneDetail(selected, null);
            }
        }
        finally
        {
            foreach (var c in clients) c.Client.Dispose();
        }
    }

    private async Task LoadDebugZonesAsync(string state, int generation)
    {
        await Task.CompletedTask;
        DnsZoneInfo zone = new(DnsProviderKind.Cloudflare, "debug-zone", "example.com", "active", false, 8, new[] { "ada.ns.cloudflare.com", "bob.ns.cloudflare.com" });
        var item = new DnsZoneItem { Zone = zone, ProviderLabel = "Cloudflare", AccountHint = "example@example.com", RecordCount = 8, LastSync = DateTimeOffset.UtcNow };
        if (state.Equals("AuthFailed", StringComparison.OrdinalIgnoreCase))
        {
            item.Error = "Authentication failed. Re-enter the read-only credential.";
        }
        else if (state.Equals("RateLimited", StringComparison.OrdinalIgnoreCase))
        {
            item.Error = "Rate limited by Cloudflare. Retry after 15:40.";
        }
        else
        {
            List<DnsRecordInfo> records = DebugRecords();
            _zoneRecords[item.Key] = records;
            DnsZoneProbe probe = new(new[] { "ada.ns.cloudflare.com", "bob.ns.cloudflare.com" }, zone.NameServers,
                new[] { "0 issue \"letsencrypt.org\"" }, new[] { "v=spf1 include:_spf.example.net ~all" }, new[] { "v=DMARC1; p=none" },
                new Dictionary<string, IReadOnlyList<string>> { ["default"] = new[] { "v=DKIM1; k=rsa; p=" + Convert.ToBase64String(new byte[128]) } },
                false,
                new Dictionary<string, IReadOnlyList<string>> { ["mail.example.com"] = new[] { "203.0.113.10" }, ["old.github.io"] = Array.Empty<string>() });
            DnsZoneHealth debugHealth = DnsZoneAnalyzer.Analyze(zone, records, new DnsHostIndex(new[] { new DnsHostAddress("demo-host", "Demo web", "203.0.113.10", true) }, Array.Empty<DnsHostAddress>()), probe, DateTimeOffset.UtcNow);
            _healthStore.Save(new[] { debugHealth });
            item.Health = Effective(debugHealth);
            _zoneHealth[item.Key] = item.Health;
            if (state.Equals("Drift", StringComparison.OrdinalIgnoreCase))
            {
                _driftByRecord = new Dictionary<string, string> { [records[0].Id] = "Differs from Terraform", [records[1].Id] = "Not in Terraform" };
            }
        }

        _zoneItems.Add(item);
        RenderZoneList();
        SelectZone(item);
        if (generation != _providerGen) return;
    }

    private static List<DnsRecordInfo> DebugRecords() =>
    [
        new(DnsProviderKind.Cloudflare, "debug-zone", "example.com", "r1", "A", "app.example.com", "203.0.113.10", 300, null, true),
        new(DnsProviderKind.Cloudflare, "debug-zone", "example.com", "r2", "A", "origin.example.com", "203.0.113.10", 300),
        new(DnsProviderKind.Cloudflare, "debug-zone", "example.com", "r3", "CNAME", "blog.example.com", "old.github.io", 300),
        new(DnsProviderKind.Cloudflare, "debug-zone", "example.com", "r4", "MX", "example.com", "mail.example.com", 300, 10),
        new(DnsProviderKind.Cloudflare, "debug-zone", "example.com", "r5", "TXT", "example.com", "v=spf1 include:_spf.example.net ~all", 300),
        new(DnsProviderKind.Cloudflare, "debug-zone", "example.com", "r6", "TXT", "_dmarc.example.com", "v=DMARC1; p=none", 300),
        new(DnsProviderKind.Cloudflare, "debug-zone", "example.com", "r7", "TXT", "default._domainkey.example.com", "v=DKIM1; k=rsa; p=" + Convert.ToBase64String(new byte[128]), 300),
        new(DnsProviderKind.Cloudflare, "debug-zone", "example.com", "r8", "CAA", "example.com", "0 issue \"letsencrypt.org\"", 300)
    ];

    private void RenderZoneList()
    {
        ZoneList.Items.Clear();
        IEnumerable<DnsZoneItem> zones = _zoneItems;
        if (_zoneQuery.Length > 0)
            zones = zones.Where(z => z.Zone.Name.Contains(_zoneQuery, StringComparison.OrdinalIgnoreCase)
                || z.ProviderLabel.Contains(_zoneQuery, StringComparison.OrdinalIgnoreCase)
                || z.AccountHint.Contains(_zoneQuery, StringComparison.OrdinalIgnoreCase));
        foreach (DnsZoneItem item in zones.OrderBy(z => z.Error is null ? 0 : 1).ThenBy(z => z.Zone.Name, StringComparer.OrdinalIgnoreCase))
        {
            var panel = new StackPanel { Spacing = 1, Padding = new Thickness(4, 4, 4, 4) };
            var head = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 5 };
            head.Children.Add(PageKit.Text(item.ProviderLabel, 9, true, PageKit.Muted, wrap: false));
            head.Children.Add(PageKit.Text(item.Zone.Name.Length > 0 ? item.Zone.Name : item.ProviderLabel, 13, true, wrap: false));
            panel.Children.Add(head);
            string detail = item.Error ?? $"{item.RecordCount} records" + (item.Zone.IsPrivate ? " · private" : "");
            panel.Children.Add(PageKit.Text(detail, 10, fg: item.Error is null ? PageKit.Muted : PageKit.Bad, wrap: false));
            if (item.Health is { HasActionable: true } health)
            {
                Brush color = health.Worst == DnsIssueSeverity.Critical ? PageKit.Bad : PageKit.Warn;
                panel.Children.Add(PageKit.Text($"▲ {health.Badge}", 10, true, color, wrap: false));
            }
            else if (item.Health is { HasIssues: true } infoHealth)
            {
                panel.Children.Add(PageKit.Text("○ " + infoHealth.Badge, 10, true, PageKit.Muted, wrap: false));
            }
            else if (item.Health is not null)
            {
                panel.Children.Add(PageKit.Text("✔ clean", 10, true, PageKit.Good, wrap: false));
            }

            var listItem = new ListViewItem { Content = panel, Tag = item, HorizontalContentAlignment = HorizontalAlignment.Stretch };
            listItem.Tapped += (_, _) => SelectZone(item);
            ZoneList.Items.Add(listItem);
        }

        if (ZoneList.Items.Count == 0 && _dnsSettings.Providers.Count > 0)
            ZoneList.Items.Add(new ListViewItem { Content = PageKit.Text("No zones match the filter.", 11, fg: PageKit.Muted), IsEnabled = false });
    }

    private void SelectZone(DnsZoneItem item)
    {
        _selectedZone = item;
        foreach (ListViewItem listItem in ZoneList.Items.OfType<ListViewItem>())
            listItem.IsSelected = ReferenceEquals(listItem.Tag, item);
        if (item.Error is not null || item.Zone.Id.Length == 0)
        {
            RenderZoneDetail(item, item.Error);
            return;
        }
        UiSafe.Fire(LoadZoneAsync(item), "DnsZoneLoad");
    }

    private void OnZoneFilterChanged(object sender, TextChangedEventArgs e)
    {
        _zoneQuery = ZoneFilterBox.Text.Trim();
        RenderZoneList();
    }

    private void OnZoneSelected(object sender, SelectionChangedEventArgs e)
    {
        if (_filling || ZoneList.SelectedItem is not ListViewItem { Tag: DnsZoneItem item }) return;
        _selectedZone = item;
        if (item.Zone.Id.Length > 0 && item.Error is null) UiSafe.Fire(LoadZoneAsync(item), "DnsZoneSelected");
        else RenderZoneDetail(item, item.Error);
    }

    private async Task LoadZoneAsync(DnsZoneItem item, bool silent = false)
    {
        int generation = ++_providerRecordsGen;
        if (!silent) RenderZoneDetail(item, "Reading records from " + item.ProviderLabel + "…");
        if (item.Zone.Id == "debug-zone")
        {
            RenderZoneDetail(item, null);
            return;
        }
        try
        {
            DnsProviderCredential? credential = _dnsStore.Find(_dnsSettings, item.Zone.Provider);
            if (credential is null)
            {
                RenderZoneDetail(item, "No credential is stored for " + item.ProviderLabel + ".");
                return;
            }
            string? token = _dnsStore.Token(credential);
            string? secret = _dnsStore.Secret(credential);
            string? session = _dnsStore.SessionToken(credential);
            if (string.IsNullOrWhiteSpace(token) || credential.HasUnreadableSecrets)
            {
                RenderZoneDetail(item, "The saved credential cannot be decrypted. Re-enter it in Manage providers.");
                return;
            }

            using var client = (IDisposable)DnsProviderClients.Create(item.Zone.Provider, token, secret, credential.Region, sessionToken: session);
            IDnsProviderClient readClient = (IDnsProviderClient)client;
            IReadOnlyList<DnsRecordInfo> records = _zoneRecords.GetValueOrDefault(item.Key) ?? await readClient.ListRecordsAsync(item.Zone.Id, item.Zone.Name);
            if (generation != _providerRecordsGen) return;
            _zoneRecords[item.Key] = records.ToList();
            item.RecordCount = records.Count;
            item.LastSync = DateTimeOffset.UtcNow;
            DnsZoneConfig config = _zoneSettings.For(item.Zone);
            config.LastSyncUtc = item.LastSync;
            config.LastHealthUtc = item.LastSync;
            _zoneSettings.Save(_zoneSettings.Load());

            _hostIndex = await BuildHostIndexAsync();
            using var dns = new DohDnsClient();
            DnsZoneProbe probe = await DnsZoneProbeBuilder.BuildAsync(item.Zone, records, dns);
            if (generation != _providerRecordsGen) return;
            DnsZoneHealth health = DnsZoneAnalyzer.Analyze(item.Zone, records, _hostIndex, probe, DateTimeOffset.UtcNow);
            _healthStore.Save(new[] { health });
            DnsZoneHealth effective = Effective(health);
            item.Health = effective;
            _zoneHealth[item.Key] = effective;
            PublishHealth(health);

            if (config.TerraformEnabled && config.TerraformPath.Length > 0)
            {
                (IReadOnlyList<DnsTerraformRecord> state, string? error) = await DnsTerraformRunner.LoadAsync(config.TerraformPath);
                if (error is null && state.Count > 0)
                {
                    DnsTerraformDriftReport report = DnsTerraformDrift.Compare(records, state, item.Zone.Name);
                    _driftByRecord = report.Rows.Where(r => r.Live is not null && r.IsDrift)
                        .GroupBy(r => r.Live!.Id).ToDictionary(g => g.Key, g => g.First().State);
                }
                else _driftByRecord = new Dictionary<string, string>();
            }
            else
            {
                _driftByRecord = new Dictionary<string, string>();
            }

            RenderZoneDetail(item, silent ? null : "");
            if (item.Health is { } h)
                SetStatus("DNS zone", $"{item.Zone.Name}: {h.Badge}.", h.HasActionable ? InfoBarSeverity.Warning : h.HasIssues ? InfoBarSeverity.Informational : InfoBarSeverity.Success);
        }
        catch (DnsProviderException ex)
        {
            item.Error = ex.IsAuthenticationFailure ? "Authentication failed. Re-enter the read-only credential."
                : ex.IsRateLimited ? "Rate limited by the provider. Try again later."
                : "Provider error: " + ex.Message;
            RenderZoneDetail(item, item.Error);
            SetStatus("DNS zone", item.Error, InfoBarSeverity.Error);
        }
        catch (OperationCanceledException) { }
        catch (Exception ex)
        {
            RenderZoneDetail(item, "Could not read the zone: " + ex.Message);
            SetStatus("DNS zone", "Could not read the zone: " + ex.Message, InfoBarSeverity.Error);
        }
    }

    private void PublishHealth(DnsZoneHealth health)
    {
        health = Effective(health);
        bool alerting = health.Issues.Any(i => i.Severity != DnsIssueSeverity.Info);
        if (alerting)
        {
            AlertEvent? alert = DnsZoneAttention.Alert(health, DateTimeOffset.UtcNow);
            if (alert is not null)
            {
                App.Alerts.Publish(alert);
                _alertedZones.Add(health.ZoneName);
            }
        }
        else if (_alertedZones.Remove(health.ZoneName))
        {
            App.Alerts.Publish(DnsZoneAttention.Resolved(health, DateTimeOffset.UtcNow));
        }
    }

    private Task<DnsHostIndex> BuildHostIndexAsync() => DnsHostIndexBuilder.BuildAsync(_hostHistory);

    private void RenderZoneDetail(DnsZoneItem? item, string? status)
    {
        ZoneDetailPanel.Children.Clear();
        _issuesPanel = null;
        if (item is null)
        {
            if (_dnsSettings.Providers.Count == 0 || string.Equals(DebugState, "Empty", StringComparison.OrdinalIgnoreCase))
            {
                var empty = new StackPanel { Spacing = 10, Padding = new Thickness(24) };
                empty.Children.Add(PageKit.Text("No DNS providers connected", 18, true));
                empty.Children.Add(PageKit.Text("Connect Cloudflare, Route 53, Hetzner, Porkbun, deSEC, DigitalOcean or Bunny to list zones, inspect records and run read-only health checks. OpsDesk never changes DNS records; those changes belong in Terraform.", 13, fg: PageKit.Muted));
                var connect = new Button { Content = "Connect provider", Style = (Style)Application.Current.Resources["AccentButtonStyle"], HorizontalAlignment = HorizontalAlignment.Left };
                connect.Click += (_, _) => UiSafe.Fire(ShowConnectProviderAsync(null), "DnsConnectEmpty");
                empty.Children.Add(connect);
                ZoneDetailPanel.Children.Add(PageKit.Card(empty));
            }
            else
            {
                ZoneDetailPanel.Children.Add(PageKit.Card(PageKit.Text(status ?? "Select a zone to inspect its records.", 12, fg: PageKit.Muted)));
            }
            return;
        }

        var head = new Grid { ColumnSpacing = 8 };
        head.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        head.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        head.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        head.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        var title = new StackPanel { Spacing = 1 };
        title.Children.Add(PageKit.Text(item.Zone.Name.Length > 0 ? item.Zone.Name : item.ProviderLabel, 22, true));
        title.Children.Add(PageKit.Text($"{item.ProviderLabel} · {item.RecordCount} records · last synced {Ago(item.LastSync)}", 11, fg: PageKit.Muted));
        head.Children.Add(title);
        var sync = new Button { Content = "Sync", VerticalAlignment = VerticalAlignment.Center };
        sync.Click += (_, _) => UiSafe.Fire(LoadZoneAsync(item), "DnsZoneSync");
        Grid.SetColumn(sync, 1);
        head.Children.Add(sync);
        var open = new Button { Content = "Open in provider ↗", VerticalAlignment = VerticalAlignment.Center };
        open.Click += (_, _) => UiSafe.Fire(OpenProviderAsync(item), "DnsOpenProvider");
        Grid.SetColumn(open, 2);
        head.Children.Add(open);
        var more = new Button { Content = "⋯", VerticalAlignment = VerticalAlignment.Center, MinWidth = 32 };
        AutomationProperties.SetName(more, "Zone actions");
        more.Flyout = BuildZoneMenu(item);
        Grid.SetColumn(more, 3);
        head.Children.Add(more);
        ZoneDetailPanel.Children.Add(head);

        if (!string.IsNullOrWhiteSpace(status)) ZoneDetailPanel.Children.Add(PageKit.Card(PageKit.Text(status, 12, fg: PageKit.Muted)));
        if (item.Error is not null)
        {
            ZoneDetailPanel.Children.Add(PageKit.Card(PageKit.Text(item.Error, 13, true, PageKit.Bad)));
            return;
        }

        DnsZoneHealth? health = _zoneHealth.GetValueOrDefault(item.Key) ?? item.Health;
        if (health is not null)
        {
            ZoneDetailPanel.Children.Add(BuildChecks(health));
            if (health.Issues.Count > 0) ZoneDetailPanel.Children.Add(BuildIssues(item, health));
            if (item.LastSync is { } last && DateTimeOffset.UtcNow - last > TimeSpan.FromHours(24))
                ZoneDetailPanel.Children.Add(PageKit.Card(PageKit.Text("This zone has not synced for more than 24 hours. Sync to confirm the live records.", 12, true, PageKit.Warn)));
        }

        ZoneDetailPanel.Children.Add(BuildRecordsSection(item));
    }

    private Border BuildChecks(DnsZoneHealth health)
    {
        var panel = new StackPanel { Spacing = 6 };
        var row = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
        foreach (string id in new[] { "ns", "dnssec", "caa", "spf", "dkim", "dmarc" })
        {
            DnsZoneCheck? check = health.Checks.FirstOrDefault(c => c.Id == id);
            if (check is null) continue;
            Brush color = check.State switch { DnsCheckState.Ok => PageKit.Good, DnsCheckState.Warn => PageKit.Warn, DnsCheckState.Fail => PageKit.Bad, _ => PageKit.Muted };
            string glyph = check.State switch { DnsCheckState.Ok => "✔", DnsCheckState.Warn => "▲", DnsCheckState.Fail => "✕", _ => "○" };
            var chip = new StackPanel { Spacing = 0 };
            chip.Children.Add(PageKit.Text($"{glyph} {check.Label}", 10, true, color, wrap: false));
            chip.Children.Add(PageKit.Text(check.Detail, 10, fg: PageKit.Muted, wrap: false));
            var border = new Border { Child = chip, Padding = new Thickness(8, 4, 8, 4), CornerRadius = new CornerRadius(6), Background = (Brush)Application.Current.Resources["SubtleFillColorSecondaryBrush"] };
            row.Children.Add(border);
        }
        panel.Children.Add(new ScrollViewer { Content = row, HorizontalScrollBarVisibility = ScrollBarVisibility.Auto, HorizontalScrollMode = ScrollMode.Auto, VerticalScrollMode = ScrollMode.Disabled });
        var links = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 12 };
        links.Children.Add(PageKit.LinkButton("Email posture & audit →", () => SelectTab("Posture & audit")));
        links.Children.Add(PageKit.LinkButton("Propagation →", () => SelectTab("Propagation")));
        panel.Children.Add(links);
        return PageKit.Card(panel);
    }

    private Border BuildIssues(DnsZoneItem item, DnsZoneHealth health)
    {
        var panel = new StackPanel { Spacing = 6 };
        panel.Children.Add(PageKit.Text($"{health.Issues.Count} issue(s) · worst {health.Worst?.ToString() ?? "none"}", 11, true, health.Worst == DnsIssueSeverity.Critical ? PageKit.Bad : PageKit.Warn));
        _issuesPanel = new StackPanel { Spacing = 4 };
        foreach (DnsZoneIssue issue in health.Issues)
        {
            Brush color = issue.Severity switch { DnsIssueSeverity.Critical => PageKit.Bad, DnsIssueSeverity.Warning => PageKit.Warn, _ => PageKit.Muted };
            var body = new StackPanel { Spacing = 2 };
            body.Children.Add(PageKit.Text($"{issue.Severity.ToString().ToUpperInvariant()} · {issue.Title}", 12, true, color));
            body.Children.Add(PageKit.Text(issue.Detail, 11, fg: PageKit.Muted));
            var actions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 10 };
            if (issue.RecordIds.Count > 0)
                actions.Children.Add(PageKit.LinkButton("Show affected record(s)", () => FilterToRecords(issue)));
            if (issue.Id.StartsWith("ipv6-missing:", StringComparison.Ordinal))
                actions.Children.Add(PageKit.LinkButton("Intentional (IPv4-only mail)…", () => UiSafe.Fire(AcceptIpv6RiskAsync(item, issue), "DnsAcceptIpv6Risk")));
            if (issue.Id is "caa-missing" or "dmarc-none")
                actions.Children.Add(PageKit.LinkButton("Copy as Terraform", () => UiSafe.Fire(CopyTerraformFixAsync(item, issue), "DnsCopyTerraformFix")));
            if (actions.Children.Count > 0) body.Children.Add(actions);
            _issuesPanel.Children.Add(new Border { Child = body, Padding = new Thickness(8, 5, 8, 5), CornerRadius = new CornerRadius(5), Background = (Brush)Application.Current.Resources["SubtleFillColorSecondaryBrush"] });
        }
        panel.Children.Add(_issuesPanel);
        return PageKit.Card(panel);
    }

    private async Task AcceptIpv6RiskAsync(DnsZoneItem item, DnsZoneIssue issue)
    {
        var dlg = new ContentDialog
        {
            XamlRoot = XamlRoot,
            Title = "Intentional IPv4-only mail?",
            Content = PageKit.Text("IPv6 mail needs a matching PTR record and usually a separate sending reputation. If this host intentionally sends mail over IPv4 only, accept the risk and OpsDesk will stop flagging it. The finding remains in the DNS audit history.", 12),
            PrimaryButtonText = "Accept risk",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Close
        };
        if (await DialogGate.ShowAsync(dlg) != ContentDialogResult.Primary) return;
        App.Attention.AcceptRisk(DnsZoneAttention.RuleId(item.Zone), issue.Id, issue.Title);
        App.Activity.Append(new ActivityEntry(DateTimeOffset.UtcNow, "DNS", "Accepted DNS risk", true, 0, 0, $"{item.Zone.Name}: {issue.Title}"));
        if (_healthStore.Get(item.Zone.Provider, item.Zone.Id) is { } stored)
        {
            DnsZoneHealth effective = Effective(stored);
            item.Health = effective;
            _zoneHealth[item.Key] = effective;
        }
        RenderZoneList();
        RenderZoneDetail(item, "Accepted: " + issue.Title);
        SetStatus("DNS zone", "Accepted risk: " + issue.Title, InfoBarSeverity.Informational);
    }

    private Task CopyTerraformFixAsync(DnsZoneItem item, DnsZoneIssue issue)
    {
        string? snippet = DnsZoneFixes.RecommendedFor(issue, item.Zone, _zoneRecords.GetValueOrDefault(item.Key) ?? []);
        if (snippet is null) return Task.CompletedTask;
        ClipboardHelper.Copy(snippet, isSecret: false);
        SetStatus("Terraform", "Copied the recommended cloudflare_record snippet. Review it and add it to your Terraform repository; OpsDesk does not change DNS.", InfoBarSeverity.Success);
        return Task.CompletedTask;
    }

    private void FilterToRecords(DnsZoneIssue issue)
    {
        _recordType = "All";
        _recordQuery = "";
        RenderRecords(_selectedZone);
        if (_recordList is not null && issue.RecordIds.Count > 0)
        {
            DnsRecordRow? row = _recordRows.FirstOrDefault(r => issue.RecordIds.Contains(r.Record.Id));
            if (row is not null) _recordList.ScrollIntoView(row);
        }
    }

    private UIElement BuildRecordsSection(DnsZoneItem item)
    {
        var section = new StackPanel { Spacing = 6 };
        IReadOnlyList<DnsRecordInfo> records = _zoneRecords.GetValueOrDefault(item.Key) ?? [];
        if (records.Count == 0)
        {
            section.Children.Add(PageKit.Card(PageKit.Text("This zone has no records. Check the provider, or create records in Terraform.", 12, fg: PageKit.Muted)));
            return section;
        }

        section.Children.Add(PageKit.Text("RECORDS", 10, true, PageKit.Muted));
        var filters = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 4 };
        foreach (string type in new[] { "All", "A/AAAA", "CNAME", "MX", "TXT", "Other", "Issues only" })
        {
            var chip = new Button { Content = type, FontSize = 11, Padding = new Thickness(8, 2, 8, 2), Tag = type };
            chip.Click += (_, _) => { _recordType = type; RenderRecords(item); };
            filters.Children.Add(chip);
        }
        var search = new TextBox { PlaceholderText = "Search name or content", Text = _recordQuery, FontSize = 11, Width = 240 };
        search.TextChanged += (_, _) => { _recordQuery = search.Text.Trim(); RenderRecords(item); };
        filters.Children.Add(search);
        section.Children.Add(new ScrollViewer { Content = filters, HorizontalScrollBarVisibility = ScrollBarVisibility.Auto, HorizontalScrollMode = ScrollMode.Auto, VerticalScrollMode = ScrollMode.Disabled });

        var header = BuildRecordHeader();
        section.Children.Add(header);
        _recordList = new ListView
        {
            ItemTemplate = (DataTemplate)Resources["DnsRecordTemplate"],
            ItemsSource = _recordRows,
            SelectionMode = ListViewSelectionMode.None,
            IsItemClickEnabled = false,
            Height = 560,
            MinWidth = 600,
            HorizontalContentAlignment = HorizontalAlignment.Stretch,
            Padding = new Thickness(0)
        };
        section.Children.Add(_recordList);
        RenderRecords(item);
        return section;
    }

    private static Grid BuildRecordHeader()
    {
        var grid = new Grid { ColumnSpacing = 8, Padding = new Thickness(2, 4, 2, 4), MinWidth = 600 };
        foreach (double width in new[] { 42d, 140d }) grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(width) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star), MinWidth = 140 });
        foreach (double width in new[] { 34d, 48d, 100d, 30d }) grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(width) });
        string[] labels = ["Type", "Name", "Content", "Proxy", "TTL", "Notes", ""];
        for (int i = 0; i < labels.Length; i++)
        {
            TextBlock text = PageKit.Text(labels[i].ToUpperInvariant(), 9, true, PageKit.Muted, wrap: false);
            Grid.SetColumn(text, i);
            grid.Children.Add(text);
        }
        return grid;
    }

    private void RenderRecords(DnsZoneItem? item)
    {
        _recordRows.Clear();
        if (item is null) return;
        IReadOnlyList<DnsRecordInfo> records = _zoneRecords.GetValueOrDefault(item.Key) ?? [];
        DnsZoneHealth? health = _zoneHealth.GetValueOrDefault(item.Key);
        HashSet<string> issueRecords = health is null ? [] : health.Issues.SelectMany(i => i.RecordIds).ToHashSet(StringComparer.OrdinalIgnoreCase);
        IEnumerable<DnsRecordInfo> rows = records;
        if (_recordType == "A/AAAA") rows = rows.Where(r => r.Type is "A" or "AAAA");
        else if (_recordType == "Other") rows = rows.Where(r => r.Type is not ("A" or "AAAA" or "CNAME" or "MX" or "TXT"));
        else if (_recordType == "Issues only") rows = rows.Where(r => issueRecords.Contains(r.Id));
        else if (_recordType != "All") rows = rows.Where(r => string.Equals(r.Type, _recordType, StringComparison.OrdinalIgnoreCase));
        if (_recordQuery.Length > 0)
            rows = rows.Where(r => DnsZoneDisplay.RelativeName(r).Contains(_recordQuery, StringComparison.OrdinalIgnoreCase)
                || r.Content.Contains(_recordQuery, StringComparison.OrdinalIgnoreCase));
        foreach (DnsRecordInfo record in rows.OrderBy(r => r.Type, StringComparer.OrdinalIgnoreCase).ThenBy(r => DnsZoneDisplay.RelativeName(r), StringComparer.OrdinalIgnoreCase))
        {
            DnsHostAddress? host = _hostIndex.FindIp(record.Content) ?? (record.Type == "CNAME" ? _hostIndex.FindHostname(record.Content) : null);
            string label = DnsZoneDisplay.Label(record);
            string semantic = label is "SPF" or "DKIM" or "DMARC" or "MTA-STS" or "TLS-RPT"
                ? label + (label == "DKIM" && DnsZoneDisplay.DkimBits(record).Length > 0 ? " " + DnsZoneDisplay.DkimBits(record) : "")
                : "";
            string unmanaged = record.Type is "A" or "AAAA" && host is null && IPAddress.TryParse(record.Content, out IPAddress? publicIp) && !DnsNames.IsPrivateOrSpecial(publicIp) ? "external" : "";
            string notes = _driftByRecord.GetValueOrDefault(record.Id)
                ?? (issueRecords.Contains(record.Id) ? "issue" : semantic.Length > 0 ? semantic : unmanaged);
            string content = record.Type == "MX" && record.Priority is { } priority ? priority + " " + record.Content : record.Content;
            _recordRows.Add(new DnsRecordRow
            {
                Record = record,
                Name = DnsZoneDisplay.RelativeName(record),
                Fqdn = DnsZoneDisplay.Fqdn(record),
                Content = content,
                FullContent = record.Content,
                Ttl = record.Ttl == 1 ? "auto" : DnsZoneDisplay.Ttl(record.Ttl),
                Notes = notes,
                HostChip = host is null ? "" : host.IsHistorical ? "→ " + host.HostName + " (removed)" : "→ " + host.HostName,
                HostId = host?.HostId ?? "",
                HostVisibility = host is null ? Visibility.Collapsed : Visibility.Visible,
                ExpandVisibility = DnsZoneDisplay.IsLong(record) ? Visibility.Visible : Visibility.Collapsed,
                RowBackground = _driftByRecord.ContainsKey(record.Id) ? PageKit.Brush(251, 191, 36, 40) : null,
                Drift = _driftByRecord.GetValueOrDefault(record.Id) ?? "",
                Expanded = false
            });
        }
    }

    private void OnRecordHostClick(object sender, RoutedEventArgs e)
    {
        if (sender is HyperlinkButton { DataContext: DnsRecordRow row } && row.HostId.Length > 0)
            App.MainWindowInstance?.NavigateTo("hostdetail", "overview:" + row.HostId);
    }

    private void OnRecordMenuClick(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { DataContext: DnsRecordRow row } button) return;
        var menu = new MenuFlyout();
        AddMenu(menu, "Copy FQDN", () => ClipboardHelper.Copy(row.Fqdn, isSecret: false));
        AddMenu(menu, "Copy value", () => ClipboardHelper.Copy(row.Content, isSecret: false));
        AddMenu(menu, "Check propagation", () => OpenPropagation(row));
        AddMenu(menu, "Watch certificate", () => UiSafe.Fire(WatchCertificateAsync(row), "DnsWatchCertificate"));
        AddMenu(menu, "Create uptime monitor", () => UiSafe.Fire(CreateMonitorAsync(row), "DnsCreateMonitor"));
        AddMenu(menu, "Open in provider", () => { if (_selectedZone is { } zone) UiSafe.Fire(OpenProviderAsync(zone), "DnsOpenProvider"); });
        menu.ShowAt(button);
    }

    private static void AddMenu(MenuFlyout menu, string label, Action action)
    {
        var item = new MenuFlyoutItem { Text = label };
        item.Click += (_, _) => action();
        menu.Items.Add(item);
    }

    private void OpenPropagation(DnsRecordRow row)
    {
        EnsureTabLoaded("Propagation");
        SelectTab("Propagation");
        if (_propagationDomain is not null) _propagationDomain.Text = row.Fqdn.TrimEnd('.');
        if (_propagationType is not null) _propagationType.SelectedItem = row.Record.Type;
        UiSafe.Fire(RunPropagationAsync(), "DnsPropagationFromRecord");
    }

    private async Task WatchCertificateAsync(DnsRecordRow row)
    {
        string name = row.Fqdn.TrimEnd('.');
        int added = AddTargets(new[] { name });
        if (added > 0)
        {
            await CheckAllAsync();
            SetStatus("Certificates", $"Watching the certificate for {name}.", InfoBarSeverity.Success);
        }
        else SetStatus("Certificates", $"{name} is already watched.", InfoBarSeverity.Informational);
    }

    private async Task CreateMonitorAsync(DnsRecordRow row)
    {
        string name = row.Fqdn.TrimEnd('.');
        string url = "https://" + name;
        if (App.Monitors.Items.Any(i => i.Definition.Kind == MonitorKind.Http && string.Equals(i.Definition.Target, url, StringComparison.OrdinalIgnoreCase)))
        {
            SetStatus("Monitors", $"{name} already has an HTTP monitor.", InfoBarSeverity.Informational);
            return;
        }
        App.Monitors.Add(new MonitorDefinition { Name = name, Kind = MonitorKind.Http, Target = url, IntervalSeconds = 300, TimeoutSeconds = 10 });
        App.Activity.Append(new ActivityEntry(DateTimeOffset.UtcNow, "DNS", "Created uptime monitor", true, 0, 0, name));
        SetStatus("Monitors", $"Created an HTTP uptime monitor for {name}.", InfoBarSeverity.Success);
        await Task.CompletedTask;
    }

    private MenuFlyout BuildZoneMenu(DnsZoneItem item)
    {
        var menu = new MenuFlyout();
        AddMenu(menu, "Add web hostnames as cert targets", () => UiSafe.Fire(AddZoneHostnamesAsync(item), "DnsAddZoneHostnames"));
        AddMenu(menu, "Terraform drift…", () => UiSafe.Fire(ShowTerraformDialogAsync(item), "DnsTerraform"));
        AddMenu(menu, "Copy zone name", () => ClipboardHelper.Copy(item.Zone.Name, isSecret: false));
        return menu;
    }

    private async Task AddZoneHostnamesAsync(DnsZoneItem item)
    {
        IReadOnlyList<DnsRecordInfo> records = _zoneRecords.GetValueOrDefault(item.Key) ?? [];
        int added = AddTargets(records.Where(r => r.IsWebHost).Select(r => DnsZoneDisplay.Fqdn(r).TrimEnd('.')).Distinct(StringComparer.OrdinalIgnoreCase));
        if (added > 0) await CheckAllAsync();
        SetStatus("Certificates", added == 0 ? "No new web hostnames to add." : $"Added {added} hostname(s) to certificate checks.", added == 0 ? InfoBarSeverity.Informational : InfoBarSeverity.Success);
    }

    private async Task ShowTerraformDialogAsync(DnsZoneItem item)
    {
        if (_selectedZone is null) return;
        DnsZoneConfig config = _zoneSettings.For(item.Zone);
        var panel = new StackPanel { Spacing = 10, MinWidth = 520 };
        var enabled = new CheckBox { Content = "Enable read-only Terraform drift for this zone", IsChecked = config.TerraformEnabled };
        var path = new TextBox { Header = "State file or working directory", PlaceholderText = "C:\\terraform\\prod or C:\\terraform\\terraform.tfstate", Text = config.TerraformPath };
        var working = new TextBox { Header = "Working directory (optional, for terraform show -json)", PlaceholderText = "C:\\terraform\\prod", Text = config.TerraformWorkingDirectory };
        var result = new TextBlock { TextWrapping = TextWrapping.Wrap, FontSize = 12 };
        panel.Children.Add(PageKit.Text("Local, read-only comparison. OpsDesk never runs plan or apply and never changes DNS.", 11, fg: PageKit.Muted));
        panel.Children.Add(enabled);
        panel.Children.Add(path);
        panel.Children.Add(working);
        var test = new Button { Content = "Compare now" };
        test.Click += (_, _) =>
        {
            UiSafe.Fire(((Func<Task>)(async () =>
            {
                string target = path.Text.Trim().Length > 0 ? path.Text.Trim() : working.Text.Trim();
                (IReadOnlyList<DnsTerraformRecord> state, string? error) = await DnsTerraformRunner.LoadAsync(target);
                if (error is not null) { result.Text = error; return; }
                IReadOnlyList<DnsRecordInfo> records = _zoneRecords.GetValueOrDefault(item.Key) ?? [];
                DnsTerraformDriftReport report = DnsTerraformDrift.Compare(records, state, item.Zone.Name);
                result.Text = report.Summary;
            }))(), "DnsTerraformCompare");
        };
        panel.Children.Add(test);
        panel.Children.Add(result);
        var dlg = new ContentDialog
        {
            XamlRoot = XamlRoot,
            Title = "Terraform drift — " + item.Zone.Name,
            Content = new ScrollViewer { Content = panel, MaxHeight = 460 },
            PrimaryButtonText = "Save",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Primary
        };
        if (await DialogGate.ShowAsync(dlg) != ContentDialogResult.Primary) return;
        config.TerraformEnabled = enabled.IsChecked == true;
        config.TerraformPath = path.Text.Trim();
        config.TerraformWorkingDirectory = working.Text.Trim();
        _zoneSettings.Save(_zoneSettings.Load());
        await LoadZoneAsync(item);
    }

    private async Task OpenProviderAsync(DnsZoneItem item)
    {
        string url = DnsProviderCatalog.ProviderUrl(item.Zone.Provider, item.Zone);
        if (url.Length == 0) return;
        await Windows.System.Launcher.LaunchUriAsync(new Uri(url));
    }

    private void SelectTab(string header)
    {
        foreach (PivotItem tab in PageTabs.Items.OfType<PivotItem>())
            if (string.Equals(tab.Tag?.ToString(), header, StringComparison.OrdinalIgnoreCase)
                || string.Equals(tab.Header?.ToString(), header, StringComparison.OrdinalIgnoreCase)) { PageTabs.SelectedItem = tab; return; }
    }

    private static string Ago(DateTimeOffset? value)
    {
        if (value is null) return "never";
        TimeSpan age = DateTimeOffset.UtcNow - value.Value;
        if (age < TimeSpan.FromMinutes(1)) return "just now";
        if (age < TimeSpan.FromHours(1)) return $"{(int)age.TotalMinutes}m ago";
        if (age < TimeSpan.FromDays(1)) return $"{(int)age.TotalHours}h ago";
        return $"{(int)age.TotalDays}d ago";
    }

    private void OnManageProvidersClick(object sender, RoutedEventArgs e) => UiSafe.Fire(ShowManageProvidersAsync(), nameof(OnManageProvidersClick));
    private void OnConnectProviderClick(object sender, RoutedEventArgs e) => UiSafe.Fire(ShowConnectProviderAsync(null), nameof(OnConnectProviderClick));

    private async Task ShowManageProvidersAsync()
    {
        var panel = new StackPanel { Spacing = 8, MinWidth = 560 };
        panel.Children.Add(PageKit.Text("Read-only connections. OpsDesk stores secrets encrypted for this Windows user and never shows them again.", 11, fg: PageKit.Muted));
        if (_dnsSettings.Providers.Count == 0)
            panel.Children.Add(PageKit.Text("No providers connected yet.", 12, fg: PageKit.Muted));
        ContentDialog dlg = new()
        {
            XamlRoot = XamlRoot,
            Title = "DNS providers",
            CloseButtonText = "Close",
            DefaultButton = ContentDialogButton.Close
        };
        foreach (DnsProviderCredential credential in _dnsSettings.Providers.ToList())
        {
            DnsProviderProfile profile = DnsProviderCatalog.For(credential.Kind);
            string? token = _dnsStore.Token(credential);
            string masked = credential.HasUnreadableSecrets ? "saved (unreadable)" : token is null ? "missing" : "•••• " + (token.Length >= 4 ? token[^4..] : token);
            int zones = _zoneItems.Count(z => z.Zone.Provider == credential.Kind && z.Zone.Id.Length > 0);
            var row = new StackPanel { Spacing = 1 };
            row.Children.Add(PageKit.Text($"{profile.Label} · {masked}", 13, true));
            row.Children.Add(PageKit.Text($"{zones} zone(s) · updated {credential.UpdatedAt.ToLocalTime():dd MMM HH:mm} · {profile.TokenUrl}", 10, fg: PageKit.Muted));
            var actions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
            var reconnect = new Button { Content = "Reconnect", FontSize = 11, Padding = new Thickness(7, 2, 7, 2) };
            reconnect.Click += (_, _) => { dlg.Hide(); UiSafe.Fire(ShowConnectProviderAsync(credential.Kind), "DnsReconnect"); };
            actions.Children.Add(reconnect);
            var forget = new Button { Content = "Forget", FontSize = 11, Padding = new Thickness(7, 2, 7, 2) };
            forget.Click += (_, _) =>
            {
                _dnsSettings.Providers.RemoveAll(p => p.Kind == credential.Kind);
                _dnsStore.Save(_dnsSettings);
                App.Activity.Append(new ActivityEntry(DateTimeOffset.UtcNow, "DNS", "Removed provider credential", true, 0, 0, profile.Label));
                dlg.Hide();
                UiSafe.Fire(RefreshZonesAsync(), "DnsForgetProvider");
            };
            actions.Children.Add(forget);
            row.Children.Add(actions);
            panel.Children.Add(PageKit.Card(row));
        }
        var connect = new Button { Content = "Connect provider", Style = (Style)Application.Current.Resources["AccentButtonStyle"], HorizontalAlignment = HorizontalAlignment.Left };
        connect.Click += (_, _) => { dlg.Hide(); UiSafe.Fire(ShowConnectProviderAsync(null), "DnsConnectManage"); };
        panel.Children.Add(connect);
        dlg.Content = new ScrollViewer { Content = panel, MaxHeight = 540 };
        await DialogGate.ShowAsync(dlg);
    }

    private async Task ShowConnectProviderAsync(DnsProviderKind? existing)
    {
        var provider = new ComboBox { Header = "Provider", HorizontalAlignment = HorizontalAlignment.Stretch };
        foreach (DnsProviderProfile profile in DnsProviderCatalog.All) provider.Items.Add(new ComboBoxItem { Content = profile.Label, Tag = profile.Kind });
        int fakeIndex = -1;
        if (Environment.GetEnvironmentVariable("OPSDESK_DNS_FAKE") == "1")
        {
            fakeIndex = provider.Items.Count;
            provider.Items.Add(new ComboBoxItem { Content = "DEBUG fake provider (no credentials)", Tag = "debug" });
        }
        provider.SelectedIndex = existing is { } kind ? DnsProviderCatalog.All.ToList().FindIndex(p => p.Kind == kind) : fakeIndex >= 0 ? fakeIndex : 0;

        var fields = new StackPanel { Spacing = 8 };
        var info = new TextBlock { TextWrapping = TextWrapping.Wrap, FontSize = 12 };
        var link = new HyperlinkButton { FontSize = 11 };
        var result = new TextBlock { TextWrapping = TextWrapping.Wrap, FontSize = 11, Foreground = PageKit.Muted };
        var token = new PasswordBox();
        var secret = new PasswordBox();
        var session = new PasswordBox();
        var region = new TextBox { Text = "us-east-1" };
        var save = new ContentDialog
        {
            XamlRoot = XamlRoot,
            Title = existing is null ? "Connect DNS provider" : "Reconnect DNS provider",
            PrimaryButtonText = "Save",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Primary
        };

        void ApplyProfile()
        {
            if (provider.SelectedItem is ComboBoxItem { Tag: "debug" })
            {
                token.Visibility = Visibility.Collapsed;
                secret.Visibility = Visibility.Collapsed;
                session.Visibility = Visibility.Collapsed;
                region.Visibility = Visibility.Collapsed;
                info.Text = "DEBUG only: no token, secret or zone request leaves this PC. The fake provider returns one demo zone so the Connect → Test → Save flow can be exercised.";
                link.Content = "";
                link.Visibility = Visibility.Collapsed;
                result.Text = "Ready to test the fake provider.";
                return;
            }
            link.Visibility = Visibility.Visible;
            token.Visibility = Visibility.Visible;
            DnsProviderProfile profile = DnsProviderCatalog.For(provider.SelectedItem is ComboBoxItem { Tag: DnsProviderKind k } ? k : DnsProviderKind.Cloudflare);
            DnsProviderCredential? credential = _dnsStore.Find(_dnsSettings, profile.Kind);
            token.Header = profile.TokenLabel;
            token.PlaceholderText = credential?.ProtectedToken is not null ? "saved — leave blank to keep" : profile.TokenPlaceholder;
            secret.Header = profile.SecretLabel;
            secret.Visibility = profile.NeedsSecret ? Visibility.Visible : Visibility.Collapsed;
            secret.PlaceholderText = credential?.ProtectedSecret is not null ? "saved — leave blank to keep" : "second credential";
            session.Visibility = profile.NeedsSessionToken ? Visibility.Visible : Visibility.Collapsed;
            session.Header = "AWS session token (optional)";
            region.Visibility = profile.NeedsRegion ? Visibility.Visible : Visibility.Collapsed;
            info.Text = profile.ScopeHint;
            link.Content = profile.TokenUrl;
            link.NavigateUri = new Uri(profile.TokenUrl);
            fields.Children.Clear();
            fields.Children.Add(token);
            fields.Children.Add(secret);
            fields.Children.Add(session);
            fields.Children.Add(region);
            result.Text = credential is null ? "Not connected." : credential.HasUnreadableSecrets ? "Saved credential cannot be decrypted; re-enter it." : "Saved credential found.";
        }

        provider.SelectionChanged += (_, _) => ApplyProfile();
        ApplyProfile();
        var test = new Button { Content = "Test (list zones)" };
        test.Click += (_, _) =>
        {
            UiSafe.Fire(((Func<Task>)(async () =>
            {
                try
                {
                    if (provider.SelectedItem is ComboBoxItem { Tag: "debug" })
                    {
                        result.Text = "✔ Connected (DEBUG). 1 zone visible: example.com. No credential was used.";
                        return;
                    }
                    DnsProviderKind kind = provider.SelectedItem is ComboBoxItem { Tag: DnsProviderKind k } ? k : DnsProviderKind.Cloudflare;
                    DnsProviderCredential? existingCredential = _dnsStore.Find(_dnsSettings, kind);
                    string? tokenValue = token.Password.Length > 0 ? token.Password : _dnsStore.Token(existingCredential);
                    string? secretValue = secret.Password.Length > 0 ? secret.Password : _dnsStore.Secret(existingCredential);
                    string? sessionValue = session.Password.Length > 0 ? session.Password : _dnsStore.SessionToken(existingCredential);
                    if (string.IsNullOrWhiteSpace(tokenValue)) { result.Text = "Enter the " + DnsProviderCatalog.For(kind).TokenLabel + "."; return; }
                    using var client = (IDisposable)DnsProviderClients.Create(kind, tokenValue, secretValue, region.Text.Trim(), sessionToken: sessionValue);
                    IReadOnlyList<DnsZoneInfo> zones = await ((IDnsProviderClient)client).ListZonesAsync();
                    result.Text = $"✔ Connected. {zones.Count} zone(s) visible: {string.Join(", ", zones.Take(4).Select(z => z.Name))}";
                }
                catch (DnsProviderException ex) { result.Text = ex.IsAuthenticationFailure ? "✕ Authentication failed. Check the token and scope." : "✕ " + ex.Message; }
                catch (Exception ex) { result.Text = "✕ " + ex.Message; }
            }))(), "DnsProviderTest");
        };

        var content = new StackPanel { Spacing = 10, MinWidth = 540 };
        content.Children.Add(provider);
        content.Children.Add(info);
        content.Children.Add(link);
        content.Children.Add(fields);
        content.Children.Add(test);
        content.Children.Add(result);
        save.Content = new ScrollViewer { Content = content, MaxHeight = 520 };
        save.PrimaryButtonClick += (_, args) =>
        {
            if (provider.SelectedItem is ComboBoxItem { Tag: "debug" })
            {
                _fakeProviderConnected = true;
                App.Activity.Append(new ActivityEntry(DateTimeOffset.UtcNow, "DNS", "DEBUG fake provider connected", true, 0, 0, "No credential stored"));
                UiSafe.Fire(RefreshZonesAsync(), "DnsFakeProviderSave");
                return;
            }
            DnsProviderKind kind = provider.SelectedItem is ComboBoxItem { Tag: DnsProviderKind k } ? k : DnsProviderKind.Cloudflare;
            DnsProviderProfile profile = DnsProviderCatalog.For(kind);
            DnsProviderCredential? credential = _dnsStore.Find(_dnsSettings, kind);
            string? tokenValue = token.Password.Length > 0 ? token.Password : _dnsStore.Token(credential);
            string? secretValue = secret.Password.Length > 0 ? secret.Password : _dnsStore.Secret(credential);
            string? sessionValue = session.Password.Length > 0 ? session.Password : _dnsStore.SessionToken(credential);
            if (string.IsNullOrWhiteSpace(tokenValue)) { args.Cancel = true; result.Text = "Enter the " + profile.TokenLabel + "."; return; }
            if (profile.NeedsSecret && string.IsNullOrWhiteSpace(secretValue)) { args.Cancel = true; result.Text = "Enter the " + profile.SecretLabel + "."; return; }
            _dnsStore.Upsert(_dnsSettings, kind, tokenValue, secretValue, region.Text.Trim(), sessionValue);
            _dnsStore.Save(_dnsSettings);
            App.Activity.Append(new ActivityEntry(DateTimeOffset.UtcNow, "DNS", "Saved provider credential", true, 0, 0, profile.Label));
            AppLog.Info("DNS", LogEvents.ActionOk, "Saved read-only DNS credential for " + profile.Label);
            UiSafe.Fire(RefreshZonesAsync(), "DnsProviderSaved");
        };
        await DialogGate.ShowAsync(save);
    }
}
