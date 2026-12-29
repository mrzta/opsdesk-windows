using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Navigation;
using OpsDesk.App.ViewModels;
using OpsDesk.Core.Certificates;
using OpsDesk.Core.Logging;
using OpsDesk.Core.Monitoring;

namespace OpsDesk.App.Views;

public sealed partial class CertificatesPage : Page
{
    private readonly CertSettingsStore _store = new();
    private CertSettings _settings = new();
    private readonly Dictionary<Guid, CertInfo> _results = [];
    private bool _filling;
    private int _gen;
    private Guid? _navHostId;
    private int _postureGen, _propagationGen, _providerGen, _providerRecordsGen, _resolverGen, _acmeGen, _ddnsGen, _domainGen;
    private CancellationTokenSource? _postureCts, _propagationCts, _resolverCts, _acmeCts, _ddnsCts;
    private readonly HashSet<string> _builtTabs = new(StringComparer.Ordinal);

    public CertificatesPage()
    {
        InitializeComponent();
        Loaded += (_, _) => UiSafe.Fire(OnLoadedCore(), "CertificatesLoaded");
        Unloaded += (_, _) =>
        {
            CancelDnsOperations();
            DisposeProviderClient();
        };
    }

    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        _navHostId = HostNav.Parse(e.Parameter);
    }

    private Task<OpsDesk.Core.Abstractions.CommandExecutionResult> Quiet(HostCardViewModel host, string command, int seconds = 30, CancellationToken ct = default) =>
        PageKit.Quiet(host, command, seconds, ct);

    private HostCardViewModel? Host => PageKit.SelectedHost(HostCombo);

    private void OnHostChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_filling) return;
        CancelDnsOperations();
        PageKit.PopulateContextNav(ContextNavHost, "certs", XamlRoot, Host?.Id);
    }

    private void OnTabChanged(object? sender, EventArgs e)
    {
        if (_filling || PageTabs.SelectedItem is not { } tab) return;
        EnsureTabLoaded(tab.Tag as string ?? tab.Header);
    }

    private void EnsureTabLoaded(string tab)
    {
        if (!_builtTabs.Add(tab)) return;
        switch (tab)
        {
            case "DNS zones":
                BuildDnsZonesPanel();
                break;
            case "Posture & audit":
                BuildDnsPanels();
                BuildDomainExpiryPanel();
                break;
            case "Propagation":
                BuildDnsPanels();
                break;
            case "Resolvers & ACME":
                BuildOperationsPanels();
                break;
        }
    }

    private (int Generation, CancellationToken Token) BeginDnsRequest(ref int generation, ref CancellationTokenSource? cts)
    {
        cts?.Cancel();
        cts?.Dispose();
        generation++;
        cts = new CancellationTokenSource();
        return (generation, cts.Token);
    }

    private static bool IsCurrentDnsRequest(int generation, int currentGeneration, CancellationToken ct) =>
        generation == currentGeneration && !ct.IsCancellationRequested;

    private void CancelDnsOperations()
    {
        _postureGen++;
        _propagationGen++;
        _providerGen++;
        _providerRecordsGen++;
        _resolverGen++;
        _acmeGen++;
        _ddnsGen++;
        _domainGen++;
        _postureCts?.Cancel();
        _propagationCts?.Cancel();
        _resolverCts?.Cancel();
        _acmeCts?.Cancel();
        _ddnsCts?.Cancel();
    }

    private void SetStatus(string title, string message, InfoBarSeverity severity)
    {
        StatusBar.Title = title;
        StatusBar.Message = message;
        StatusBar.Severity = severity;
        StatusBar.IsOpen = true;
    }

    private async Task OnLoadedCore()
    {
        _settings = _store.Load();
        _filling = true;
        PageKit.FillHostPicker(HostCombo);
        HostNav.Select(HostCombo, _navHostId);
        _filling = false;
        PageKit.PopulateContextNav(ContextNavHost, "certs", XamlRoot, Host?.Id);
        RenderCerts();
        await CheckAllAsync();
    }

    private void OnCheckAllClick(object sender, RoutedEventArgs e) => UiSafe.Fire(CheckAllAsync(), nameof(OnCheckAllClick));

    private void OnRefreshClick(object sender, RoutedEventArgs e) => UiSafe.Fire(RefreshAllAsync(), nameof(OnRefreshClick));

    private async Task RefreshAllAsync()
    {
        CancelDnsOperations();
        BuildDnsZonesPanel();
        BuildDnsPanels();
        BuildDomainExpiryPanel();
        BuildOperationsPanels();
        await CheckAllAsync();
        RenderTrackedDomains();
        await RefreshOperationsAsync();
    }

    private async Task CheckAllAsync()
    {
        int gen = ++_gen;
        Busy.Visibility = Visibility.Visible;
        try
        {
            using var gate = new SemaphoreSlim(6);
            var fresh = new System.Collections.Concurrent.ConcurrentDictionary<Guid, CertInfo>();
            await Task.WhenAll(_settings.Targets.ToList().Select(async t =>
            {
                await gate.WaitAsync();
                try { fresh[t.Id] = await CertProbe.ProbeAsync(t.Host, t.Port); }
                finally { gate.Release(); }
            }));

            if (gen != _gen) return;
            foreach (KeyValuePair<Guid, CertInfo> kv in fresh)
            {
                _results[kv.Key] = kv.Value;
                if (_settings.Targets.FirstOrDefault(t => t.Id == kv.Key) is { } seen) App.CertWatch.Report(seen, kv.Value, _settings.WarnDays);
            }
            RenderCerts();

            int bad = _results.Values.Count(r => r.State(_settings.WarnDays) != CertState.Ok);
            SubText.Text = $"{_settings.Targets.Count} domain(s) · {bad} need attention · checked {DateTime.Now:HH:mm:ss}";
            foreach (CertInfo r in _results.Values.Where(r => r.State(_settings.WarnDays) is CertState.Critical or CertState.Expired))
                AppLog.Warn("Certificates", LogEvents.AlertFired, $"{r.Host}:{r.Port} certificate {(r.DaysLeft < 0 ? "expired" : $"expires in {r.DaysLeft} day(s)")}");
        }
        finally
        {
            Busy.Visibility = Visibility.Collapsed;
        }
    }

    private void RenderCerts()
    {
        CertPanel.Children.Clear();
        List<UIElement> fromMonitors = BuildMonitorWatched();
        if (_settings.Targets.Count == 0 && fromMonitors.Count == 0)
        {
            SubText.Text = "No domains yet";
            CertPanel.Children.Add(PageKit.Card(PageKit.Text("Add domains to watch their TLS certificates, or load your Cloudflare zone below and add its hostnames in one click.", 12, fg: PageKit.Muted)));
            return;
        }

        IEnumerable<CertTarget> ordered = _settings.Targets.OrderBy(t => _results.TryGetValue(t.Id, out CertInfo? r) ? r.DaysLeft ?? int.MinValue : int.MaxValue);
        foreach (CertTarget t in ordered) CertPanel.Children.Add(BuildCert(t));
        foreach (UIElement e in fromMonitors) CertPanel.Children.Add(e);
    }

    /// <summary>Every domain an HTTPS uptime monitor watches is listed too (source "From uptime monitor"), so the two pages never disagree.</summary>
    private List<UIElement> BuildMonitorWatched()
    {
        var rows = new List<UIElement>();
        var seen = new HashSet<string>(_settings.Targets.Select(t => $"{t.Host.ToLowerInvariant()}:{t.Port}"));
        foreach (var m in App.Monitors.Items.ToList())
        {
            if (m.Definition.Kind is not (MonitorKind.Http or MonitorKind.Keyword) || !Uri.TryCreate(m.Definition.Target, UriKind.Absolute, out Uri? u) || u.Scheme != "https") continue;
            if (!seen.Add($"{u.Host.ToLowerInvariant()}:{u.Port}")) continue;
            int? days = m.CertDays;
            (string label, Brush color) = days is null ? ("Not checked yet", PageKit.Muted) : days < 0 ? ("Expired", PageKit.Bad) : days < 7 ? ("Expiring", PageKit.Bad) : days < _settings.WarnDays ? ("Expiring", PageKit.Warn) : ("OK", PageKit.Good);
            var head = new Grid { ColumnSpacing = 12 };
            head.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            head.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            head.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            head.Children.Add(PageKit.Text(label, 10, true, color, wrap: false));
            TextBlock host = PageKit.Text(u.Port == 443 ? u.Host : $"{u.Host}:{u.Port}", 14, true, wrap: false);
            host.TextTrimming = TextTrimming.CharacterEllipsis;
            Grid.SetColumn(host, 1);
            head.Children.Add(host);
            if (days is { } d)
            {
                TextBlock left = PageKit.Text(d < 0 ? $"expired {-d} day(s) ago" : $"{d} day(s) left", 12, true, color, wrap: false);
                Grid.SetColumn(left, 2);
                head.Children.Add(left);
            }
            var body = new StackPanel { Spacing = 4 };
            body.Children.Add(head);
            body.Children.Add(PageKit.Text($"From uptime monitor: {m.Definition.Name} (read during its HTTPS checks)", 12, fg: PageKit.Muted));
            var actions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
            var watch = new Button { Content = "Watch here" };
            ToolTipService.SetToolTip(watch, "Add this domain to the watched list for full certificate details");
            string h = u.Host; int port = u.Port;
            watch.Click += (_, _) => { AddTargets(new[] { port == 443 ? h : $"{h}:{port}" }); };
            var open = new Button { Content = "Open monitor" };
            Guid id = m.Definition.Id;
            open.Click += (_, _) => App.MainWindowInstance?.NavigateTo("monitors", id);
            actions.Children.Add(watch);
            actions.Children.Add(open);
            body.Children.Add(actions);
            rows.Add(PageKit.Card(body));
        }
        return rows;
    }

    private async Task RecheckAsync(CertTarget t)
    {
        _results[t.Id] = await CertProbe.ProbeAsync(t.Host, t.Port);
        App.CertWatch.Report(t, _results[t.Id], _settings.WarnDays);
        RenderCerts();
    }

    private UIElement BuildCert(CertTarget t)
    {
        _results.TryGetValue(t.Id, out CertInfo? info);
        (string label, Brush color) = info is null ? ("Checking", PageKit.Muted) : info.State(_settings.WarnDays) switch
        {
            CertState.Ok => ("OK", PageKit.Good),
            CertState.Warning => ("Expiring", PageKit.Warn),
            CertState.Critical => ("Expiring", PageKit.Bad),
            CertState.Expired => ("Expired", PageKit.Bad),
            CertState.Invalid => ("Invalid", PageKit.Bad),
            _ => ("Unreachable", PageKit.Bad)
        };

        var head = new Grid { ColumnSpacing = 12 };
        head.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        head.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        head.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        head.Children.Add(PageKit.Text(label, 10, true, color, wrap: false));
        TextBlock hostText = PageKit.Text(t.Port == 443 ? t.Host : $"{t.Host}:{t.Port}", 14, true, wrap: false);
        hostText.TextTrimming = TextTrimming.CharacterEllipsis;
        Grid.SetColumn(hostText, 1);
        head.Children.Add(hostText);
        if (info?.DaysLeft is { } d)
        {
            TextBlock days = PageKit.Text(d < 0 ? $"expired {-d} day(s) ago" : $"{d} day(s) left", 12, true, color, wrap: false);
            Grid.SetColumn(days, 2);
            head.Children.Add(days);
        }

        var body = new StackPanel { Spacing = 4 };
        body.Children.Add(head);
        if (info is { Reachable: true, NotAfter: { } na })
        {
            body.Children.Add(PageKit.Text($"expires {na.ToLocalTime():dd MMM yyyy HH:mm}  ·  issuer {info.Issuer}  ·  {info.LatencyMs} ms", 12, fg: PageKit.Muted));
            if (info.Names.Count > 0) body.Children.Add(PageKit.Text("covers " + string.Join(", ", info.Names.Take(6)) + (info.Names.Count > 6 ? $" +{info.Names.Count - 6} more" : ""), 11, fg: PageKit.Muted));
        }

        if (info?.Problem is { } p) body.Children.Add(PageKit.Text(p, 12, fg: PageKit.Bad));

        var actions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
        var recheck = new Button { Content = "Recheck" };
        recheck.Click += (_, _) => UiSafe.Fire(RecheckAsync(t), "CertRecheck");
        var monitor = new Button { Content = "Monitor" };
        ToolTipService.SetToolTip(monitor, "Add an uptime monitor for this site (its certificate stays watched here)");
        monitor.Click += (_, _) => AddMonitor(t);
        var remove = new Button { Content = "Remove" };
        remove.Click += (_, _) => { _settings.Targets.Remove(t); _results.Remove(t.Id); App.CertWatch.Forget(t.Id); _store.Save(_settings); RenderCerts(); };
        actions.Children.Add(recheck);
        actions.Children.Add(monitor);
        actions.Children.Add(remove);
        body.Children.Add(actions);
        return PageKit.Card(body);
    }

    private void EnsureCertificateMonitor(string host, int port)
    {
        if (App.Monitors.Items.Any(i => i.Definition.Kind == MonitorKind.Certificate
            && string.Equals(i.Definition.Target, host, StringComparison.OrdinalIgnoreCase)
            && i.Definition.Port == port)) return;
        App.Monitors.Add(new MonitorDefinition
        {
            Name = $"{host} certificate",
            Kind = MonitorKind.Certificate,
            Target = host,
            Port = port,
            IntervalSeconds = 3600,
            CertWarnDays = _settings.WarnDays
        });
    }

    private void EnsureHttpMonitor(string host, int port)
    {
        string scheme = port == 80 ? "http" : "https";
        string authority = (scheme == "https" && port == 443) || (scheme == "http" && port == 80)
            ? host
            : $"{host}:{port}";
        string url = $"{scheme}://{authority}";
        if (App.Monitors.Items.Any(i => i.Definition.Kind == MonitorKind.Http
            && string.Equals(i.Definition.Target, url, StringComparison.OrdinalIgnoreCase))) return;
        App.Monitors.Add(new MonitorDefinition
        {
            Name = $"{host} HTTP",
            Kind = MonitorKind.Http,
            Target = url,
            Port = port,
            IntervalSeconds = 300,
            TimeoutSeconds = 10
        });
    }

    // Certificate expiry is watched here; the Monitors page checks that the site itself answers.
    private void AddMonitor(CertTarget t)
    {
        string url = t.Port == 443 ? $"https://{t.Host}" : $"https://{t.Host}:{t.Port}";
        if (App.Monitors.Items.Any(i => i.Definition.Kind == MonitorKind.Http && string.Equals(i.Definition.Target.TrimEnd('/'), url, StringComparison.OrdinalIgnoreCase)))
        {
            SubText.Text = $"{t.Host} already has an uptime monitor.";
            return;
        }
        EnsureHttpMonitor(t.Host, t.Port);
        SubText.Text = $"Uptime monitor added for {url}. Its certificate stays watched here.";
    }

    private void OnAddClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnAddClickCore(sender, e), nameof(OnAddClick));

    private async Task OnAddClickCore(object sender, RoutedEventArgs e)
    {
        var box = new TextBox { AcceptsReturn = true, MinHeight = 100, PlaceholderText = "example.com\napp.example.com:8443", Header = "Domains (one per line, optional :port)" };
        var dlg = new ContentDialog { XamlRoot = XamlRoot, Title = "Add domains", Content = box, PrimaryButtonText = "Add", CloseButtonText = "Cancel", DefaultButton = ContentDialogButton.Primary };
        PageKit.Require(dlg, box);
        if (await DialogGate.ShowAsync(dlg) != ContentDialogResult.Primary) return;
        AddTargets(box.Text.Split('\n').Select(l => l.Trim()).Where(l => l.Length > 0));
        await CheckAllAsync();
    }

    private int AddTargets(IEnumerable<string> entries)
    {
        int added = 0;
        foreach (string raw in entries)
        {
            string s = raw.Replace("https://", "", StringComparison.OrdinalIgnoreCase).Split('/')[0];
            int port = 443;
            int colon = s.LastIndexOf(':');
            if (colon > 0 && int.TryParse(s[(colon + 1)..], out int pp) && pp is > 0 and < 65536) { port = pp; s = s[..colon]; }
            if (s.Length == 0 || s.Any(c => !(char.IsLetterOrDigit(c) || c is '.' or '-'))) continue;
            if (_settings.Targets.Any(t => string.Equals(t.Host, s, StringComparison.OrdinalIgnoreCase) && t.Port == port)) continue;
            _settings.Targets.Add(new CertTarget { Host = s, Port = port });
            EnsureCertificateMonitor(s, port);
            added++;
        }

        if (added > 0) _store.Save(_settings);
        RenderCerts();
        return added;
    }
}
