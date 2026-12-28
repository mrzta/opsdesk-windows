using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using OpsDesk.App.ViewModels;
using OpsDesk.Core.Models;
using OpsDesk.Core.Security;
using static OpsDesk.App.Views.RowKit;

namespace OpsDesk.App.Views;

/// <summary>
/// Security of all hosts. This page draws what the Rust core says and runs what the user confirms. Grades, findings, fixes and wording come
/// from the core; scanning and reading is done by <see cref="SecurityService"/>.
/// </summary>
public sealed partial class SecurityPage : Page
{
    private static Guid? _lastScope;

    private readonly DispatcherTimer _refresh = new() { Interval = TimeSpan.FromMinutes(5) };
    private readonly DispatcherQueueTimer _redraw;
    private IReadOnlyList<HostCardViewModel> _hosts = [];
    private SecurityView? _view;
    private Guid? _navHostId;
    private bool _filling;

    public SecurityPage()
    {
        InitializeComponent();
        _redraw = DispatcherQueue.CreateTimer();
        _redraw.Interval = TimeSpan.FromMilliseconds(250);
        _redraw.IsRepeating = false;
        _redraw.Tick += (_, _) => Render();
        _refresh.Tick += (_, _) => UiSafe.Fire(App.Security.ReadAsync(_hosts), "SecurityRefresh");
        Loaded += OnLoaded;
        Unloaded += (_, _) =>
        {
            _refresh.Stop();
            _redraw.Stop();
            App.Security.Changed -= OnChanged;
            App.SecurityPosture.Changed -= OnChanged;
        };
    }

    protected override void OnNavigatedTo(Microsoft.UI.Xaml.Navigation.NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        _navHostId = HostNav.Parse(e.Parameter);
        if (e.Parameter is string text && text.StartsWith("findings:", StringComparison.Ordinal)) Tabs.SelectedItem = FindingsTab;
    }

    private void OnLoaded(object sender, RoutedEventArgs e)
    {
        ApplyDemoFromEnvironment();
        FillScope();
        App.Security.Changed += OnChanged;
        App.SecurityPosture.Changed += OnChanged;
        _refresh.Start();
        ShowScope();
    }

    // The service answers on background threads, often for several hosts at once: draw once for all of them.
    private void OnChanged() => DispatcherQueue.TryEnqueue(() => _redraw.Start());

    // ---- Hosts ----

    private void FillScope()
    {
        _filling = true;
        Guid? wanted = _navHostId ?? _lastScope;
        ScopeCombo.Items.Clear();
        ScopeCombo.Items.Add(new ComboBoxItem { Content = "All hosts" });
        ScopeCombo.SelectedIndex = 0;
        foreach (HostCardViewModel host in App.ViewModel.AllHosts.Where(h => h.Config.Enabled))
        {
            ScopeCombo.Items.Add(new ComboBoxItem { Content = host.Name, Tag = host });
            if (host.Id == wanted) ScopeCombo.SelectedIndex = ScopeCombo.Items.Count - 1;
        }
        _filling = false;
    }

    private void OnScopeChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_filling) return;
        _navHostId = null;
        _lastScope = PageKit.SelectedHost(ScopeCombo)?.Id;
        ShowScope();
    }

    private void ShowScope()
    {
        HostCardViewModel? one = PageKit.SelectedHost(ScopeCombo);
        _hosts = one is not null ? [one] : App.ViewModel.AllHosts.Where(h => h.Config.Enabled).ToList();
        ScanButton.Content = one is not null ? "Scan" : "Scan all";
        ScanButton.IsEnabled = _hosts.Count > 0;
        ContextNavHost.Children.Clear();
        if (PageKit.BuildPrerequisiteBanner("security", XamlRoot, one?.Id) is { } banner) ContextNavHost.Children.Add(banner);
        ContextNavHost.Visibility = ContextNavHost.Children.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        Render();
        UiSafe.Fire(App.Security.ReadAsync(_hosts), "SecurityRead");
    }

    private void OnScanClick(object sender, RoutedEventArgs e) => UiSafe.Fire(ScanAsync(_hosts), nameof(OnScanClick));

    private async Task ScanAsync(IReadOnlyList<HostCardViewModel> hosts)
    {
        ScanButton.IsEnabled = false;
        Busy.Visibility = Visibility.Visible;
        try { await App.Security.ScanAsync(hosts); }
        finally
        {
            ScanButton.IsEnabled = true;
            Busy.Visibility = Visibility.Collapsed;
            Render();
        }
    }

    // ---- Drawing ----

    private void Render()
    {
        Body.Visibility = _hosts.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        WarningPanel.Children.Clear();
        if (_hosts.Count == 0)
        {
            SubText.Text = "Finds weak settings, open ports, attacks and SSH keys on your servers, and helps you fix them.";
            return;
        }

        _view = SecurityView.Create(_hosts.Select(App.Security.Describe), KeyBox.Text, DateTimeOffset.Now);
        SubText.Text = _view.Headline;
        RenderWarnings();
        RenderTiles();
        RenderHosts();
        RenderFindings();
        RenderAttacks();
        RenderPorts();
        RenderKeys();
        RenderAccess();
    }

    private void RenderWarnings()
    {
        foreach (SecurityWarning warning in _view!.Warnings)
        {
            HostCardViewModel host = _hosts[warning.Host];
            WarningPanel.Children.Add(new InfoBar
            {
                IsOpen = true,
                IsClosable = false,
                Severity = warning.Paused ? InfoBarSeverity.Warning : InfoBarSeverity.Error,
                Message = warning.Text,
                ActionButton = Action("Turn blocking on", () => ResumeAsync(host), $"Turn blocking on for {host.Name}")
            });
        }
    }

    private void RenderTiles()
    {
        TilePanel.Children.Clear();
        foreach (SecurityTile tile in _view!.Tiles)
        {
            var content = new StackPanel();
            content.Children.Add(PageKit.Text(tile.Value, 22, true, Brush(tile.Tone), wrap: false));
            content.Children.Add(PageKit.Text(tile.Label, 12, wrap: false));
            var button = new Button
            {
                Content = content,
                Margin = new Thickness(0, 0, 8, 8),
                HorizontalAlignment = HorizontalAlignment.Stretch,
                VerticalAlignment = VerticalAlignment.Stretch,
                HorizontalContentAlignment = HorizontalAlignment.Left
            };
            AutomationProperties.SetName(button, $"{tile.Label}: {tile.Value}");
            button.Click += (_, _) =>
            {
                if (tile.Id == SecuritySection.Findings) FindingFilter.SelectedIndex = 1;
                Tabs.SelectedItem = tile.Id switch { SecuritySection.Findings => FindingsTab, SecuritySection.Ports => PortsTab, SecuritySection.Attacks => AttacksTab, _ => HostsTab };
            };
            TilePanel.Children.Add(button);
        }
    }

    private void OnTabChanged(SelectorBar sender, SelectorBarSelectionChangedEventArgs e)
    {
        if (AccessView is null) return;
        foreach ((SelectorBarItem tab, UIElement view) in new (SelectorBarItem, UIElement)[]
            { (HostsTab, HostsView), (FindingsTab, FindingsView), (AttacksTab, AttacksView), (PortsTab, PortsView), (AccessTab, AccessView) })
            view.Visibility = sender.SelectedItem == tab ? Visibility.Visible : Visibility.Collapsed;
    }

    /// <summary>A card with a heading and its rows.</summary>
    private static Border Section(string title, IEnumerable<UIElement> rows)
    {
        var body = new StackPanel { Spacing = 12 };
        body.Children.Add(PageKit.Text(title, 14, true, wrap: false));
        foreach (UIElement row in rows) body.Children.Add(row);
        return PageKit.Card(body);
    }

    private void RenderHosts()
    {
        HostsView.Children.Clear();
        foreach (SecurityHostRow row in _view!.Hosts)
        {
            HostCardViewModel host = _hosts[row.Host];
            var menu = new MenuFlyout();
            if (row.Checks.Count > 0) Add(menu, "What was checked", () => ShowChecksAsync(host, row));
            if (_view.Findings.Any(f => f.Host == row.Host)) Add(menu, "What to fix", () => { FindingFilter.SelectedIndex = 0; Tabs.SelectedItem = FindingsTab; });
            Add(menu, "Open terminal", () => App.MainWindowInstance?.NavigateToTerminal(host.Id));
            HostsView.Children.Add(PageKit.Card(Line(row.Tone, Lines(host.Name, row.Status, row.Tone, row.Details),
                Action("Scan", () => ScanAsync(new[] { host }), $"Scan {host.Name}"), menu, host.Name)));
        }
    }

    private Task ShowChecksAsync(HostCardViewModel host, SecurityHostRow row)
    {
        var panel = new StackPanel { Spacing = 12, MinWidth = 420 };
        foreach (SecurityCheck check in row.Checks) panel.Children.Add(Line(check.Tone, Lines(check.Name, check.Detail, check.Tone, ""), null, new MenuFlyout(), check.Name));
        return ShowTextAsync(XamlRoot, "Checks on " + host.Name, panel);
    }

    private void OnFilterChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_view is not null) RenderFindings();
    }

    private void RenderFindings()
    {
        FindingsPanel.Children.Clear();
        List<SecurityFindingRow> rows = _view!.Findings.Where(row => FindingFilter.SelectedIndex switch
        {
            1 => row.Open && row.Severity >= FindingSeverity.High,
            2 => row.Accepted,
            _ => !row.Accepted
        }).ToList();
        if (rows.Count == 0)
        {
            bool scanned = _hosts.Any(h => App.SecurityPosture.GetSummary(h.Id) is not null);
            string failed = string.Join("\n", _hosts.Select(h => (h.Name, Why: App.Security.ScanError(h.Id))).Where(h => h.Why.Length > 0).Select(h => $"{h.Name}: {h.Why}"));
            FindingsPanel.Children.Add(scanned ? Empty(FindingFilter.SelectedIndex == 2 ? "No accepted risks" : "Nothing to fix here", "")
                : failed.Length > 0 ? Empty("The scan did not work", failed, Action("Scan again", () => ScanAsync(_hosts), "Scan again"))
                : Empty("Not scanned yet", "A scan reads the settings of your hosts and lists what to improve. It changes nothing.", Action("Scan now", () => ScanAsync(_hosts), "Scan now")));
        }
        // The worst comes first, whichever host it is on.
        foreach (IGrouping<FindingSeverity, SecurityFindingRow> group in rows.GroupBy(row => row.Severity))
            FindingsPanel.Children.Add(Section(group.Key == FindingSeverity.Info ? "Good to know" : group.Key.ToString(), group.Select(BuildFinding)));
    }

    private Grid BuildFinding(SecurityFindingRow row)
    {
        HostCardViewModel host = _hosts[row.Host];
        SecurityFinding? full = row.Finding >= 0 ? App.SecurityPosture.GetReport(host.Id)?.Findings.ElementAtOrDefault(row.Finding) : null;
        Button? action = null;
        if (row.Finding < 0) action = Action("Scan", () => ScanAsync(new[] { host }), $"Scan {host.Name}");
        else if (full?.Fixes.Count == 1) action = Action("Fix…", () => ApplyFixAsync(host, full.Fixes[0]), $"Fix {row.Title} on {host.Name}");
        else if (full?.Fixes.Count > 1)
        {
            var fixes = new MenuFlyout();
            foreach (Remediation fix in full.Fixes) Add(fixes, fix.Title + "…", () => ApplyFixAsync(host, fix));
            action = new Button { Content = "Fix…", Flyout = fixes, VerticalAlignment = VerticalAlignment.Center };
            AutomationProperties.SetName(action, $"Fix {row.Title} on {host.Name}");
        }

        var menu = new MenuFlyout();
        if (row.Accepted) Add(menu, "Count it again", () => RevokeRisk(host, row));
        else if (row.Open) Add(menu, "Accept this risk…", () => AcceptRiskAsync(host, row));
        Add(menu, "Ask AI about it", () => AskAi(host, row));
        return Line(row.Tone, Lines(row.Title, "", row.Tone, _hosts.Count > 1 ? $"{host.Name} · {row.Detail}" : row.Detail), action, menu, row.Title);
    }

    private void RenderPorts()
    {
        PortsView.Children.Clear();
        if (_hosts.All(h => App.SecurityPosture.GetReport(h.Id) is null))
        {
            PortsView.Children.Add(Empty("Not scanned yet", "A scan finds the ports that other computers can reach on each host.", Action("Scan now", () => ScanAsync(_hosts), "Scan now")));
            return;
        }
        List<SecurityPortRow> unclear = _view!.Ports.Where(port => port.Tone != Tone.Good).ToList();
        if (unclear.Count == 0) PortsView.Children.Add(Empty("No unexpected open ports", ""));
        foreach (IGrouping<int, SecurityPortRow> group in unclear.GroupBy(port => port.Host))
            PortsView.Children.Add(Section(_hosts[group.Key].Name, group.Select(BuildPort)));
        List<SecurityPortRow> expected = _view.Ports.Where(port => port.Tone == Tone.Good).ToList();
        if (expected.Count == 0) return;
        var rows = new StackPanel { Spacing = 12 };
        foreach (SecurityPortRow port in expected) rows.Children.Add(BuildPort(port with { Title = $"{_hosts[port.Host].Name} · {port.Title}" }));
        PortsView.Children.Add(new Expander
        {
            Header = expected.Count == 1 ? "1 port that is expected to be open" : $"{expected.Count} ports that are expected to be open",
            Content = rows,
            HorizontalAlignment = HorizontalAlignment.Stretch,
            HorizontalContentAlignment = HorizontalAlignment.Stretch
        });
    }

    private Grid BuildPort(SecurityPortRow port)
    {
        var menu = new MenuFlyout();
        if (port.Risky) Add(menu, "Reach it through a tunnel instead", () => App.MainWindowInstance?.NavigateToTunnels(_hosts[port.Host].Id));
        return Line(port.Tone, Lines(port.Title, port.Status, port.Tone, port.Details), null, menu, port.Title);
    }

    private void ShowStatus(string title, string message, InfoBarSeverity severity)
    {
        StatusBar.Title = title;
        StatusBar.Message = message;
        StatusBar.Severity = severity;
        StatusBar.IsOpen = true;
    }
}
