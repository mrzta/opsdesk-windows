using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using OpsDesk.App.Theming;
using OpsDesk.App.ViewModels;
using OpsDesk.Core.Security;

namespace OpsDesk.App.Views;

public sealed partial class SecurityPage : Page
{
    private static Guid? _lastScope;
    private static string _lastTab = "overview";

    private Guid? _scope;
    private bool _filling;
    private string _tab = "overview";
    private Guid? _navHostId;
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromSeconds(60) };
    private DispatcherQueueTimer? _rebuildTimer;

    public SecurityPage()
    {
        InitializeComponent();
        Loaded += OnLoaded;
        Unloaded += OnUnloaded;
        _timer.Tick += (_, _) => UiSafe.Fire(RefreshAsync(), "SecurityTick");
    }

    protected override void OnNavigatedTo(Microsoft.UI.Xaml.Navigation.NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        _navHostId = HostNav.Parse(e.Parameter);
    }

    private void OnLoaded(object sender, RoutedEventArgs e)
    {
#if DEBUG
        ApplyDemoFromEnvironment();
#endif
        FillScope();
        App.Security.Changed += OnServiceChanged;
        App.SecurityPosture.Changed += OnServiceChanged;
        _timer.Start();
        SelectTab(_lastTab);
        Rebuild();
        UiSafe.Fire(RefreshAsync(), "SecurityLoaded");
    }

    private void OnUnloaded(object sender, RoutedEventArgs e)
    {
        _timer.Stop();
        App.Security.Changed -= OnServiceChanged;
        App.SecurityPosture.Changed -= OnServiceChanged;
        _lastScope = _scope;
        _lastTab = _tab;
    }

    // Both sources raise from background threads; coalesce so several hosts finishing together rebuild once.
    private void OnServiceChanged() => DispatcherQueue.TryEnqueue(() =>
    {
        if (_rebuildTimer is null)
        {
            _rebuildTimer = DispatcherQueue.CreateTimer();
            _rebuildTimer.Interval = TimeSpan.FromMilliseconds(250);
            _rebuildTimer.IsRepeating = false;
            _rebuildTimer.Tick += (_, _) => Rebuild();
        }

        _rebuildTimer.Stop();
        _rebuildTimer.Start();
    });

    private void FillScope()
    {
        _filling = true;
        ScopeCombo.Items.Clear();
        ScopeCombo.Items.Add(new ComboBoxItem { Content = "All hosts", Tag = null });
        foreach (HostCardViewModel h in App.ViewModel.AllHosts.Where(h => h.Config.Enabled))
            ScopeCombo.Items.Add(new ComboBoxItem { Content = h.Name, Tag = h });
        Guid? want = _navHostId ?? _scope ?? _lastScope;
        int idx = 0;
        for (int i = 1; i < ScopeCombo.Items.Count; i++)
            if (want is { } w && ((ComboBoxItem)ScopeCombo.Items[i]).Tag is HostCardViewModel hv && hv.Id == w) idx = i;
        ScopeCombo.SelectedIndex = idx;
        _scope = idx == 0 ? null : ((HostCardViewModel)((ComboBoxItem)ScopeCombo.Items[idx]).Tag!).Id;
        _filling = false;
    }

    private void OnScopeChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_filling) return;
        _scope = (ScopeCombo.SelectedItem as ComboBoxItem)?.Tag is HostCardViewModel h ? h.Id : null;
        CloseSide();
        Rebuild();
        UiSafe.Fire(RefreshAsync(), "SecurityScope");
    }

    private List<HostCardViewModel> ScopeHosts() =>
        App.ViewModel.AllHosts.Where(h => h.Config.Enabled && (_scope is null || h.Id == _scope)).ToList();

    private async Task RefreshAsync()
    {
        List<HostCardViewModel> hosts = ScopeHosts();
        await App.Security.RefreshAllAsync(hosts);
    }

    private void OnScanAllClick(object sender, RoutedEventArgs e) => UiSafe.Fire(ScanAllAsync(), "SecurityScanAll");

    private async Task ScanAllAsync()
    {
        List<HostCardViewModel> hosts = ScopeHosts();
        ScanButton.IsEnabled = false;
        Busy.Visibility = Visibility.Visible;
        Busy.IsActive = true;
        try
        {
            var gate = new SemaphoreSlim(3);
            await Task.WhenAll(hosts.Select(async h =>
            {
                await gate.WaitAsync();
                try { await SecurityScanner.ScanAsync(h); }
                catch (Exception ex) { OpsDesk.Core.Logging.AppLog.Warn("Security", OpsDesk.Core.Logging.LogEvents.ActionFailed, "Scan failed: " + ex.GetType().Name); }
                finally { gate.Release(); }
            }));
            await App.Security.RefreshAllAsync(hosts);
        }
        finally
        {
            Busy.IsActive = false;
            Busy.Visibility = Visibility.Collapsed;
            ScanButton.IsEnabled = true;
            Rebuild();
        }
    }

    // ---- tabs ----

    private void SelectTab(string tag)
    {
        foreach (SelectorBarItem item in Tabs.Items)
            if ((string)item.Tag == tag) { Tabs.SelectedItem = item; break; }
        _tab = tag;
    }

    private void OnTabChanged(SelectorBar sender, SelectorBarSelectionChangedEventArgs args)
    {
        if (sender.SelectedItem?.Tag is not string tag || tag == _tab) return;
        _tab = tag;
        CloseSide();
        Rebuild();
    }

    private void OnCloseSide(object sender, RoutedEventArgs e) => CloseSide();

    private void CloseSide()
    {
        SidePanel.Visibility = Visibility.Collapsed;
        SideColumn.Width = new GridLength(0);
        SideBody.Children.Clear();
    }

    private void ShowSide(string title, params UIElement[] content)
    {
        SideTitle.Text = title;
        SideBody.Children.Clear();
        foreach (UIElement c in content) SideBody.Children.Add(c);
        SidePanel.Visibility = Visibility.Visible;
        SideColumn.Width = GridLength.Auto;
    }

    // ---- per-host data ----

    private sealed record HostView(HostCardViewModel Host, SecurityReport? Report, SecuritySummary? Summary, HostSecurityDeep Deep, DateTimeOffset? ScannedAt, bool Probed)
    {
        public bool Scanned => Report is not null || Summary is not null;
        public int Score => Report?.Score ?? Summary?.Score ?? 0;
        public string Grade => Report?.Grade ?? Summary?.Grade ?? "–";
    }

    private HostView View(HostCardViewModel h)
    {
        SecurityReport? r = App.SecurityPosture.GetReport(h.Id);
        SecuritySummary? s = App.SecurityPosture.GetSummary(h.Id);
        SecurityEntry? e = App.Security.Get(h.Id);
        return new HostView(h, r, s, e?.Deep ?? HostSecurityDeep.Empty, r?.ScannedAt ?? s?.ScannedAt, e is not null);
    }

    private sealed record Finding(HostCardViewModel Host, string Id, FindingSeverity Severity, string Title, SecurityFinding? Full, bool Accepted, DateTimeOffset? At);

    private List<Finding> Findings(IEnumerable<HostView> views)
    {
        var list = new List<Finding>();
        foreach (HostView v in views)
        {
            IReadOnlySet<string> accepted = App.Attention.AcceptedIds(v.Host.Id);
            if (v.Report is not null)
                list.AddRange(v.Report.Findings.Where(f => f.Penalty > 0).Select(f => new Finding(v.Host, f.Id, f.Severity, f.Title, f, accepted.Contains(f.Id), v.ScannedAt)));
            else if (v.Summary?.Findings is { } sf)
                list.AddRange(sf.Select(f => new Finding(v.Host, f.Id, f.Severity, f.Title, null, accepted.Contains(f.Id), v.ScannedAt)));
        }

        return list.OrderByDescending(f => f.Severity).ThenBy(f => f.Host.Name, StringComparer.OrdinalIgnoreCase).ToList();
    }

    // ---- header, banners, strip ----

    private void Rebuild()
    {
        DateTimeOffset now = DateTimeOffset.Now;
        List<HostView> views = ScopeHosts().Select(View).ToList();
        List<Finding> findings = Findings(views);
        int open = findings.Count(f => !f.Accepted);
        int high = findings.Count(f => !f.Accepted && f.Severity >= FindingSeverity.High);
        int atRisk = views.Count(v => v.Scanned && (v.Score < 80 || findings.Any(f => f.Host.Id == v.Host.Id && !f.Accepted && f.Severity >= FindingSeverity.High)));
        SubText.Text = views.Count == 0
            ? "No hosts yet"
            : $"{views.Count} host{(views.Count == 1 ? "" : "s")} · {atRisk} at risk · {open} finding{(open == 1 ? "" : "s")} ({high} high)";
        DateTimeOffset[] scans = views.Where(v => v.ScannedAt is not null).Select(v => v.ScannedAt!.Value).ToArray();
        LastScanText.Text = scans.Length == 0 ? "Not scanned yet" : "Last scan " + SecurityScanner.AgeText(scans.Max());

        BuildBanners(views, now);
        BuildStrip(views, findings, now);
        BuildTab(views, findings, now);
    }

    private void BuildBanners(List<HostView> views, DateTimeOffset now)
    {
        BannerPanel.Children.Clear();
        foreach (HostView v in views)
        {
            PauseWindow pause = App.Security.PauseOf(v.Host.Id);
            bool paused = pause.State == PauseState.Paused;
            if (!paused && !v.Deep.Cs.EnforcementStopped) continue;
            string text = paused
                ? $"Enforcement is paused on {v.Host.Name}. It resumes automatically {(pause.ResumeAt is { } r ? "in " + Rel(r - now) : "soon")}."
                : $"The CrowdSec firewall bouncer is stopped on {v.Host.Name}. Attacks are detected but not blocked.";
            var row = new Grid { ColumnSpacing = 8 };
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            var msg = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
            msg.Children.Add(new FontIcon { Glyph = "\uE7BA", FontSize = 14, Foreground = new SolidColorBrush(StatusColors.Critical) });
            msg.Children.Add(PageKit.Text("Critical · " + text, 12, true, PageKit.Bad));
            row.Children.Add(msg);
            HostCardViewModel host = v.Host;
            var resume = new Button { Content = "Resume enforcement now" };
            AutomationProperties.SetName(resume, $"Resume enforcement on {host.Name}");
            resume.Click += (_, _) => UiSafe.Fire(ResumeAsync(host), "SecurityResume");
            Grid.SetColumn(resume, 1);
            row.Children.Add(resume);
            BannerPanel.Children.Add(new Border
            {
                Child = row,
                Padding = new Thickness(12, 8, 12, 8),
                CornerRadius = new CornerRadius(6),
                BorderThickness = new Thickness(1),
                BorderBrush = new SolidColorBrush(StatusColors.Critical)
            });
        }

        BannerPanel.Visibility = BannerPanel.Children.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    private static string Rel(TimeSpan d) =>
        d.TotalSeconds < 60 ? "under a minute" : d.TotalMinutes < 60 ? $"{(int)d.TotalMinutes} min" : $"{(int)d.TotalHours} h {d.Minutes} min";

    private void BuildStrip(List<HostView> views, List<Finding> findings, DateTimeOffset now)
    {
        StripGrid.Children.Clear();
        StripGrid.ColumnDefinitions.Clear();
        var scanned = views.Where(v => v.Scanned).ToList();
        int avg = scanned.Count == 0 ? 0 : (int)Math.Round(scanned.Average(v => v.Score));
        string grade = scanned.Count == 0 ? "–" : SecurityChecklist.GradeOf(avg);
        int crit = findings.Count(f => !f.Accepted && f.Severity == FindingSeverity.Critical);
        int hi = findings.Count(f => !f.Accepted && f.Severity == FindingSeverity.High);
        int med = findings.Count(f => !f.Accepted && f.Severity == FindingSeverity.Medium);
        int low = findings.Count(f => !f.Accepted && f.Severity <= FindingSeverity.Low);
        int attacks = views.Sum(v => v.Deep.Cs.Alerts.Where(a => a.Stop >= now.AddHours(-24)).Sum(a => Math.Max(1, a.Events)));
        int exposed = ExposureRows(views).Count(x => x.A.Level >= ExposureLevel.Warning);

        AddTile(0, "Fleet grade", scanned.Count == 0 ? "Not scanned" : $"{grade} · {avg}/100", $"{scanned.Count} of {views.Count} hosts scanned",
            scanned.Count == 0 ? StatusColors.Neutral : avg >= 80 ? StatusColors.Ok : avg >= 65 ? StatusColors.Warning : StatusColors.Critical, "overview");
        AddTile(1, "Open findings", findings.Count(f => !f.Accepted).ToString(), $"{crit} critical · {hi} high · {med} medium · {low} low",
            crit > 0 ? StatusColors.Critical : hi > 0 ? StatusColors.Warning : StatusColors.Ok, "findings");
        AddTile(2, "Attacks blocked (24h, local)", attacks.ToString("N0"), "From your own CrowdSec alerts", StatusColors.Neutral, "prevention");
        AddTile(3, "Exposed services", exposed.ToString(), exposed == 0 ? "No risky public listeners" : "Admin or database ports reachable publicly",
            exposed == 0 ? StatusColors.Ok : StatusColors.Warning, "exposure");
    }

    private void AddTile(int col, string title, string value, string sub, Windows.UI.Color color, string tab)
    {
        StripGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star), MinWidth = 160 });
        var panel = new StackPanel { Spacing = 2 };
        panel.Children.Add(PageKit.Text(title, 11, false, PageKit.Muted, false));
        var vr = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
        vr.Children.Add(new FontIcon { Glyph = color == StatusColors.Critical ? "\uE7BA" : color == StatusColors.Warning ? "\uE7BA" : color == StatusColors.Ok ? "\uE73E" : "\uE946", FontSize = 13, Foreground = new SolidColorBrush(color), VerticalAlignment = VerticalAlignment.Center });
        vr.Children.Add(PageKit.Text(value, 15, true, null, false));
        panel.Children.Add(vr);
        TextBlock st = PageKit.Text(sub, 11, false, PageKit.Muted, false);
        st.TextTrimming = TextTrimming.CharacterEllipsis;
        panel.Children.Add(st);
        var b = new Button { Content = panel, HorizontalAlignment = HorizontalAlignment.Stretch, HorizontalContentAlignment = HorizontalAlignment.Left, Padding = new Thickness(12, 8, 12, 8) };
        AutomationProperties.SetName(b, $"{title}: {value}. {sub}. Open the {tab} tab");
        ToolTipService.SetToolTip(b, $"{value} · {sub}");
        b.Click += (_, _) => SelectTab(tab);
        Grid.SetColumn(b, col);
        StripGrid.Children.Add(b);
    }
}
