using System.Collections.ObjectModel;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Controls.Primitives;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Navigation;
using OpsDesk.App.ViewModels;
using OpsDesk.Core.Monitoring;
using Windows.System;

namespace OpsDesk.App.Views;

public sealed partial class MonitorsPage : Page
{
    private enum GroupBy { Host, Type, None }
    private enum SortBy { Problems, Name, Uptime, Latency }

    private static MonitorService Service => App.Monitors;
    private readonly ObservableCollection<object> _rows = [];
    private readonly DispatcherTimer _refresh = new() { Interval = TimeSpan.FromSeconds(15) };
    private MonitorItem? _expanded;
    private GroupBy _group = GroupBy.Host;
    private SortBy _sort = SortBy.Problems;
    private readonly HashSet<string> _filters = [];
    private bool _incidentFilter;
    private string _search = string.Empty;
    private readonly TextBox _searchBox = new() { PlaceholderText = "Search monitors  /", Width = 170 };
    private bool _rebuildQueued;

    public static Brush StatusBrush(MonitorHealth h) => new SolidColorBrush(h switch
    {
        MonitorHealth.Down => Theming.StatusColors.Critical,
        MonitorHealth.Degraded or MonitorHealth.Failing => Theming.StatusColors.Warning,
        MonitorHealth.Up => Theming.StatusColors.Ok,
        _ => Theming.StatusColors.Neutral
    });

    public MonitorsPage()
    {
        InitializeComponent();
        NavigationCacheMode = NavigationCacheMode.Required;
        MonitorList.ItemsSource = _rows;
        BuildToolbar();
        MonitorColumns.Apply(ColumnHeader);
        BuildColumnHeader();
        _refresh.Tick += (_, _) => Rebuild();
        Loaded += (_, _) =>
        {
            Service.Changed += QueueRebuild;
            MonitorRowView.ActionRequested += OnRowAction;
            _refresh.Start();
            Rebuild();
        };
        Unloaded += (_, _) =>
        {
            // The service is long-lived; detach so a cached page does not keep rebuilding off-screen.
            Service.Changed -= QueueRebuild;
            MonitorRowView.ActionRequested -= OnRowAction;
            _refresh.Stop();
        };
        // Measure the list itself: the editor panel can take 420 px of the page.
        ColumnHeader.SizeChanged += (_, e) =>
        {
            bool narrow = e.NewSize.Width < 1080;
            if (narrow == MonitorColumns.Narrow) return;
            MonitorColumns.Narrow = narrow;
            MonitorColumns.Apply(ColumnHeader);
            BuildColumnHeader();
            _rows.Clear();
            Rebuild();
        };
    }

    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        // A notification or link names a monitor: open its row expanded.
        if (e.Parameter is Guid id && Service.Items.FirstOrDefault(i => i.Definition.Id == id) is { } item)
        {
            _filters.Clear();
            _incidentFilter = false;
            _search = string.Empty;
            _searchBox.Text = string.Empty;
            _expanded = item;
            Rebuild();
            MonitorList.SelectedItem = item;
            // After layout, so the inserted detail row does not push the monitor row out of view.
            DispatcherQueue.TryEnqueue(Microsoft.UI.Dispatching.DispatcherQueuePriority.Low, () => MonitorList.ScrollIntoView(item, ScrollIntoViewAlignment.Leading));
        }
    }

    private void QueueRebuild()
    {
        if (_rebuildQueued) return;
        _rebuildQueued = true;
        DispatcherQueue.TryEnqueue(Microsoft.UI.Dispatching.DispatcherQueuePriority.Low, () => { _rebuildQueued = false; Rebuild(); });
    }

    // ---------------- List ----------------

    private IEnumerable<MonitorItem> Visible()
    {
        IEnumerable<MonitorItem> items = Service.Items;
        if (_search.Length > 0)
            items = items.Where(i => i.Definition.Name.Contains(_search, StringComparison.OrdinalIgnoreCase) || i.TargetText.Contains(_search, StringComparison.OrdinalIgnoreCase));
        if (_filters.Count > 0)
            items = items.Where(i => (_filters.Contains("Down") && i.Health == MonitorHealth.Down) || (_filters.Contains("Degraded") && i.Health == MonitorHealth.Degraded)
                || (_filters.Contains("Paused") && i.Health == MonitorHealth.Paused) || (_filters.Contains("Maintenance") && i.Health == MonitorHealth.Maintenance));
        if (_incidentFilter)
        {
            DateTimeOffset since = DateTimeOffset.UtcNow.AddDays(-7);
            var withIncidents = Service.Incidents.Where(x => x.IsOpen || x.EndUtc > since).Select(x => x.MonitorId).ToHashSet();
            items = items.Where(i => withIncidents.Contains(i.Definition.Id));
        }
        return _sort switch
        {
            SortBy.Name => items.OrderBy(i => i.Definition.Name, StringComparer.CurrentCultureIgnoreCase),
            SortBy.Uptime => items.OrderBy(i => i.Uptime30 ?? 101),
            SortBy.Latency => items.OrderByDescending(i => i.P95 ?? -1),
            _ => items.OrderBy(i => i.SortRank).ThenBy(i => i.Definition.Name, StringComparer.CurrentCultureIgnoreCase)
        };
    }

    private void Rebuild()
    {
        UpdateHeader();
        UpdateSummary();
        UpdateBanner();
        List<MonitorItem> visible = Visible().ToList();
        var next = new List<object>();
        if (_group == GroupBy.None)
            AddItems(next, visible);
        else
        {
            var groups = visible.GroupBy(GroupKey)
                .OrderBy(g => g.Min(i => i.SortRank))
                .ThenBy(g => g.Key == "Not linked to a host" ? 1 : 0)
                .ThenBy(g => g.Key, StringComparer.CurrentCultureIgnoreCase);
            foreach (var g in groups)
            {
                int problems = g.Count(i => i.Health is MonitorHealth.Down or MonitorHealth.Degraded);
                next.Add(new MonitorGroupRow(problems > 0 ? $"{g.Key} · {problems} problem{(problems == 1 ? "" : "s")}" : g.Key));
                AddItems(next, g);
            }
        }

        // Keep row containers (and their scroll position) when only data changed.
        bool same = next.Count == _rows.Count && next.Zip(_rows).All(p => p.First is MonitorGroupRow a && p.Second is MonitorGroupRow b ? a.Title == b.Title : ReferenceEquals(Key(p.First), Key(p.Second)));
        if (!same)
        {
            object? selected = MonitorList.SelectedItem;
            _rows.Clear();
            foreach (object o in next) _rows.Add(o);
            if (selected is MonitorItem s && _rows.Contains(s)) MonitorList.SelectedItem = s;
        }
        bool empty = Service.Items.Count == 0;
        EmptyHost.Visibility = empty ? Visibility.Visible : Visibility.Collapsed;
        MonitorList.Visibility = empty ? Visibility.Collapsed : Visibility.Visible;
        ColumnHeader.Visibility = Visibility.Visible;
        ColumnHeader.Opacity = empty ? 0 : 1;
        if (empty) EmptyHost.Content ??= BuildEmptyState();
        else if (visible.Count == 0 && _rows.Count == 0) _rows.Add(new MonitorGroupRow("No monitors match the filters"));
    }

    private static object Key(object o) => o is MonitorDetailRow d ? d.Item.Definition : o is MonitorItem m ? m.Definition : o;

    private void AddItems(List<object> rows, IEnumerable<MonitorItem> items)
    {
        foreach (MonitorItem i in items)
        {
            rows.Add(i);
            if (ReferenceEquals(i, _expanded)) rows.Add(_rows.OfType<MonitorDetailRow>().FirstOrDefault(d => d.Item == i) ?? new MonitorDetailRow(i));
        }
    }

    private string GroupKey(MonitorItem i) => _group switch
    {
        GroupBy.Type => i.TypeName,
        _ => i.Definition.HostId is { } h ? App.ViewModel.AllHosts.FirstOrDefault(x => x.Id == h)?.Name ?? "Removed host" : "Not linked to a host"
    };

    private void ToggleExpanded(MonitorItem item)
    {
        _expanded = ReferenceEquals(_expanded, item) ? null : item;
        Rebuild();
        if (_expanded is not null) MonitorList.ScrollIntoView(_expanded);
    }

    private void OnRowClick(object sender, ItemClickEventArgs e)
    {
        if (e.ClickedItem is MonitorItem m) ToggleExpanded(m);
    }

    private MonitorItem? Selected => MonitorList.SelectedItem as MonitorItem ?? (MonitorList.SelectedItem as MonitorDetailRow)?.Item;

    // ---------------- Header, summary, banner ----------------

    private void UpdateHeader()
    {
        var items = Service.Items;
        int up = items.Count(i => i.Health == MonitorHealth.Up), down = items.Count(i => i.Health == MonitorHealth.Down);
        int deg = items.Count(i => i.Health == MonitorHealth.Degraded), paused = items.Count(i => i.Health == MonitorHealth.Paused);
        int maint = items.Count(i => i.Health == MonitorHealth.Maintenance), failing = items.Count(i => i.Health == MonitorHealth.Failing);
        // The empty page has the same buttons, with an explanation.
        ImportButton.Visibility = AddButton.Visibility = Toolbar.Visibility = items.Count == 0 ? Visibility.Collapsed : Visibility.Visible;
        CountsText.Text = items.Count == 0 ? "Nothing monitored yet" : $"{up} up · {down} down · {deg} degraded · {paused} paused" + (failing > 0 ? $" · {failing} being checked again" : "") + (maint > 0 ? $" · {maint} in maintenance" : "");
    }

    private void UpdateSummary()
    {
        SummaryGrid.Children.Clear();
        SummaryGrid.ColumnDefinitions.Clear();
        if (Service.Items.Count == 0) { VantageText.Text = string.Empty; return; }
        DateTimeOffset now = DateTimeOffset.UtcNow;
        var counted = Service.Items.Where(i => i.Uptime30 is not null && i.Definition.Enabled).ToList();
        double? overall = counted.Count == 0 ? null : counted.Average(i => i.Uptime30!.Value);
        double sla = counted.Count == 0 ? 99.9 : counted.Max(i => i.Definition.SlaTarget);
        var incidents = Service.Incidents.Where(i => i.IsOpen || i.EndUtc > now.AddDays(-7)).ToList();
        TimeSpan downtime = TimeSpan.FromMinutes(incidents.Where(i => i.IsOutage).Sum(i => i.Duration(now).TotalMinutes));
        MonitorItem? slowest = Service.Items.Where(i => i.P95 is not null).OrderByDescending(i => i.P95).FirstOrDefault();
        (string Name, int Days)? cert = Service.Items.Where(i => i.CertDays is not null).Select(i => (Name: MonitorMigration.HostOf(i.Definition), Days: i.CertDays!.Value))
            .Concat(App.CertWatch.Snapshot().Where(c => c.DaysLeft is not null).Select(c => (Name: c.Host, Days: c.DaysLeft!.Value)))
            .OrderBy(x => x.Days).Cast<(string, int)?>().FirstOrDefault();

        AddTile(0, "Uptime 30 d", MonitorItem.Pct(overall), overall is null ? "No data yet" : $"SLA {sla:0.###}% · {(overall >= sla ? "met" : "missed")}",
            overall is null ? MonitorHealth.Pending : overall >= sla ? MonitorHealth.Up : MonitorHealth.Down, null, "Average 30-day uptime of all monitors; gaps and maintenance are not counted");
        AddTile(1, "Incidents 7 d", incidents.Count.ToString(System.Globalization.CultureInfo.InvariantCulture), incidents.Count == 0 ? "None" : $"{MonitorFormat.Duration(downtime)} of downtime",
            incidents.Any(i => i.IsOpen && i.IsOutage) ? MonitorHealth.Down : incidents.Count > 0 ? MonitorHealth.Degraded : MonitorHealth.Up,
            () => { _incidentFilter = !_incidentFilter; Rebuild(); }, _incidentFilter ? "Showing monitors with incidents; click to show all" : "Click to show only monitors with incidents");
        AddTile(2, "Slowest · p95 24 h", slowest is null ? "—" : slowest.P95Text, slowest?.Definition.Name ?? "No successful checks",
            slowest?.IsSlow == true ? MonitorHealth.Degraded : MonitorHealth.Up, slowest is null ? null : () => { _expanded = slowest; Rebuild(); MonitorList.ScrollIntoView(slowest); }, "Highest 95th-percentile response time over 24 hours");
        AddTile(3, "Next certificate expiry", cert is { } c ? (c.Item2 < 0 ? "Expired" : $"{c.Item2} days") : "—", cert?.Item1 ?? "No HTTPS certificates seen",
            cert is { } cc ? cc.Item2 < 7 ? MonitorHealth.Down : cc.Item2 < 21 ? MonitorHealth.Degraded : MonitorHealth.Up : MonitorHealth.Pending,
            () => App.MainWindowInstance?.NavigateTo("certs"), "Open Certs & DNS");

        int dual = Service.Items.Count(i => i.Definition.DualVantage);
        MonitorGap? gap = Service.LastGap;
        VantageText.Text = "Checks run from This PC" + (dual > 0 ? $" · {dual} also check from host" : "")
            + (gap is null ? " · No monitoring gaps recorded" : $" · Last monitoring gap {gap.StartUtc.LocalDateTime:t}–{gap.EndUtc.LocalDateTime:t} ({gap.Reason.ToLowerInvariant()}), shown grey, never counted as downtime");
        ToolTipService.SetToolTip(VantageText, gap is null ? null : $"{gap.StartUtc.LocalDateTime:G} – {gap.EndUtc.LocalDateTime:G}");
    }

    private void AddTile(int col, string label, string value, string sub, MonitorHealth tone, Action? click, string tip)
    {
        SummaryGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        var body = new StackPanel { Spacing = 2 };
        body.Children.Add(new TextBlock { Text = label, Style = (Style)Application.Current.Resources["CaptionTextStyle"] });
        var line = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
        line.Children.Add(new FontIcon { Glyph = tone switch { MonitorHealth.Down => "", MonitorHealth.Degraded => "", MonitorHealth.Up => "", _ => "" }, FontSize = 14, Foreground = StatusBrush(tone), VerticalAlignment = VerticalAlignment.Center });
        line.Children.Add(new TextBlock { Text = value, FontSize = 20, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold });
        body.Children.Add(line);
        body.Children.Add(new TextBlock { Text = sub, FontSize = 12, Foreground = PageKit.Muted, TextTrimming = TextTrimming.CharacterEllipsis });
        FrameworkElement tile;
        if (click is null)
            tile = new Border { Child = body, Style = (Style)Application.Current.Resources["CardBorderStyle"], Padding = new Thickness(14, 10, 14, 10) };
        else
        {
            var b = new Button { Content = body, HorizontalAlignment = HorizontalAlignment.Stretch, HorizontalContentAlignment = HorizontalAlignment.Left, Padding = new Thickness(14, 10, 14, 10) };
            b.Click += (_, _) => click();
            AutomationProperties.SetName(b, $"{label}: {value}, {sub}");
            tile = b;
        }
        ToolTipService.SetToolTip(tile, tip);
        Grid.SetColumn(tile, col);
        SummaryGrid.Children.Add(tile);
    }

    private void UpdateBanner()
    {
        if (Service.MigrationSummary is not { } summary) { MigrationBar.IsOpen = false; return; }
        MigrationBar.Title = summary;
        MigrationBar.Message = "Certificate expiry is watched in Certs & DNS; host reachability comes from Fleet.";
        if (MigrationBar.ActionButton is null)
        {
            var actions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
            var undo = new Button { Content = "Undo" };
            undo.Click += (_, _) => UiSafe.Fire(UndoMigrationAsync(), "MonitorUndo");
            var details = new HyperlinkButton { Content = "Details" };
            details.Click += (_, _) => UiSafe.Fire(ShowMigrationDetailsAsync(), "MonitorMigrationDetails");
            actions.Children.Add(undo);
            actions.Children.Add(details);
            MigrationBar.Content = actions;
        }
        MigrationBar.IsOpen = true;
    }

    private void OnMigrationBarClosed(InfoBar sender, object args) => Service.DismissMigrationBanner();

    private async Task UndoMigrationAsync()
    {
        var dialog = new ContentDialog
        {
            XamlRoot = XamlRoot,
            Title = "Undo the monitor tidy-up?",
            Content = "Restores the certificate and SSH monitors, and the Certs & DNS list, from the backup made before the tidy-up. Results checked since then are kept.",
            PrimaryButtonText = "Undo tidy-up",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Close
        };
        if (await DialogGate.ShowAsync(dialog) != ContentDialogResult.Primary) return;
        if (Service.UndoMigration() is { } error)
            await DialogGate.ShowAsync(new ContentDialog { XamlRoot = XamlRoot, Title = "Could not undo", Content = error, CloseButtonText = "Close" });
    }

    private async Task ShowMigrationDetailsAsync()
    {
        string backup = Service.Settings.MigrationBackupPath ?? "";
        var text = new TextBlock
        {
            Text = $"{Service.MigrationSummary}\n\nCertificate monitors became watched domains in Certs & DNS. TCP monitors on a Fleet host's SSH address and port were removed because Fleet already checks that every second. Monitors whose address matches a host were linked to it, which turns on the host-side check.\n\nBackup (monitors, certificates and history): {backup}",
            TextWrapping = TextWrapping.Wrap,
            IsTextSelectionEnabled = true
        };
        await DialogGate.ShowAsync(new ContentDialog { XamlRoot = XamlRoot, Title = "Monitor tidy-up", Content = text, CloseButtonText = "Close" });
    }

    // ---------------- Toolbar ----------------

    private void BuildToolbar()
    {
        _searchBox.TextChanged += (_, _) => { _search = _searchBox.Text.Trim(); Rebuild(); };
        AutomationProperties.SetName(_searchBox, "Search monitors");
        Toolbar.Children.Add(_searchBox);

        var group = new ComboBox { Width = 130, ItemsSource = new[] { "Group: Host", "Group: Type", "Group: None" }, SelectedIndex = 0 };
        AutomationProperties.SetName(group, "Group monitors by");
        group.SelectionChanged += (_, _) => { _group = (GroupBy)group.SelectedIndex; Rebuild(); };
        Toolbar.Children.Add(group);

        foreach (string f in new[] { "Down", "Degraded", "Paused", "Maintenance" })
        {
            var chip = new ToggleButton { Content = f, Padding = new Thickness(10, 3, 10, 3) };
            AutomationProperties.SetName(chip, $"Show only {f.ToLowerInvariant()} monitors");
            chip.Click += (_, _) => { if (chip.IsChecked == true) _filters.Add(f); else _filters.Remove(f); Rebuild(); };
            Toolbar.Children.Add(chip);
        }

        var sort = new ComboBox { Width = 170, ItemsSource = new[] { "Sort: Problems first", "Sort: Name", "Sort: Uptime", "Sort: Latency" }, SelectedIndex = 0 };
        AutomationProperties.SetName(sort, "Sort monitors by");
        sort.SelectionChanged += (_, _) => { _sort = (SortBy)sort.SelectedIndex; Rebuild(); };
        Toolbar.Children.Add(sort);

#if DEBUG
        var demo = new DropDownButton { Content = "Debug state" };
        var flyout = new MenuFlyout();
        foreach ((string label, string state) in new[] { ("Normal", "normal"), ("Down", "down"), ("Degraded", "degraded"), ("One vantage failing", "onevantage"), ("Latency degraded", "slow"), ("SLA at risk", "sla"), ("Monitoring gap", "gap"), ("Maintenance", "maintenance"), ("Storm", "storm"), ("Empty", "empty"), ("Import results", "import") })
        {
            var item = new MenuFlyoutItem { Text = "State: " + label };
            item.Click += (_, _) =>
            {
                if (state == "import") { UiSafe.Fire(ShowImportAsync(demo: true), "MonitorImportDemo"); return; }
                EmptyHost.Content = null;
                Service.LoadDemo(state);
                _expanded = state is "down" or "onevantage" or "slow" or "sla" ? Service.Items.FirstOrDefault(i => i.Health != MonitorHealth.Up) ?? Service.Items.FirstOrDefault() : null;
                Rebuild();
            };
            flyout.Items.Add(item);
        }
        demo.Flyout = flyout;
        ToolTipService.SetToolTip(demo, "Debug builds only: synthetic monitors, not saved. Restart OpsDesk to return to real data.");
        Toolbar.Children.Add(demo);
#endif
    }

    private void BuildColumnHeader()
    {
        ColumnHeader.Children.Clear();
        for (int c = 0; c < MonitorColumns.Headers.Length; c++)
        {
            var t = new TextBlock { Text = MonitorColumns.Headers[c], FontSize = 11, Foreground = PageKit.Muted, TextTrimming = TextTrimming.CharacterEllipsis, Margin = new Thickness(0, 0, 0, 4) };
            Grid.SetColumn(t, c);
            ColumnHeader.Children.Add(t);
        }
    }

    // ---------------- Empty state ----------------

    private UIElement BuildEmptyState()
    {
        var body = new StackPanel { Spacing = 12, MaxWidth = 640, HorizontalAlignment = HorizontalAlignment.Left, Margin = new Thickness(0, 8, 0, 0) };
        body.Children.Add(new TextBlock { Text = "Know when a site or service stops answering", FontSize = 20, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold, TextWrapping = TextWrapping.Wrap });
        body.Children.Add(PageKit.Text("Monitors check your web sites, ports and DNS names every minute, keep a history, open an incident after two failures and tell you through Windows notifications. Linked to a host, each check also runs on the server itself, so OpsDesk can tell \"service down\" from \"network problem\".", 13));
        var actions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        var import = new Button { Content = "Import from hosts", Style = (Style)Application.Current.Resources["AccentButtonStyle"] };
        import.Click += (_, _) => UiSafe.Fire(ShowImportAsync(), "MonitorImport");
        var add = new Button { Content = "Add monitor" };
        add.Click += (_, _) => OpenEditor(null);
        actions.Children.Add(import);
        actions.Children.Add(add);
        body.Children.Add(actions);
        body.Children.Add(PageKit.Text("Import reads your hosts' nginx, Apache and Caddy sites, Traefik labels and published container ports over SSH (read-only) and proposes HTTP and TCP monitors. Checks run from this PC while OpsDesk is open; time when it is closed or the PC sleeps is shown as a grey gap, not downtime.", 12, fg: PageKit.Muted));
        var card = PageKit.Card(body);
        card.VerticalAlignment = VerticalAlignment.Top;
        return card;
    }

    // ---------------- Actions ----------------

    private void OnAddClick(object sender, RoutedEventArgs e) => OpenEditor(null);

    private void OnImportClick(object sender, RoutedEventArgs e) => UiSafe.Fire(ShowImportAsync(), "MonitorImport");

    private void OnRowAction(MonitorItem item, string action)
    {
        if (action == "check") { Service.CheckNow(item); return; }
        if (!action.StartsWith("menu:", StringComparison.Ordinal)) return;
        MonitorRowView? row = FindRow(item);
        ShowMenu(item, row?.MoreButton ?? (FrameworkElement)MonitorList);
    }

    private MonitorRowView? FindRow(MonitorItem item) =>
        MonitorList.ContainerFromItem(item) is ListViewItem c ? FindChild<MonitorRowView>(c) : null;

    private static T? FindChild<T>(DependencyObject root) where T : DependencyObject
    {
        for (int i = 0; i < VisualTreeHelper.GetChildrenCount(root); i++)
        {
            DependencyObject child = VisualTreeHelper.GetChild(root, i);
            if (child is T t) return t;
            if (FindChild<T>(child) is { } deeper) return deeper;
        }
        return null;
    }

    private void ShowMenu(MonitorItem item, FrameworkElement anchor)
    {
        var menu = new MenuFlyout();
        void Add(string text, string glyph, Action a)
        {
            var mi = new MenuFlyoutItem { Text = text, Icon = new FontIcon { Glyph = glyph } };
            mi.Click += (_, _) => a();
            menu.Items.Add(mi);
        }
        Add(item.Definition.Enabled ? "Pause" : "Resume", item.Definition.Enabled ? "" : "", () => Service.SetEnabled(item, !item.Definition.Enabled));
        Add("Edit", "", () => OpenEditor(item));
        Add("Duplicate", "", () => Service.Duplicate(item));
        Add("Add maintenance window…", "", () => UiSafe.Fire(AddMaintenanceAsync(item), "MonitorMaintenance"));
        var notify = new MenuFlyoutSubItem { Text = "Notifications", Icon = new FontIcon { Glyph = "" } };
        foreach ((string label, MonitorNotifyMode mode) in new[] { ("Default", MonitorNotifyMode.Default), ("Critical only", MonitorNotifyMode.CriticalOnly), ("Off", MonitorNotifyMode.Off) })
        {
            var t = new ToggleMenuFlyoutItem { Text = label, IsChecked = item.Definition.Notify == mode };
            t.Click += (_, _) => Service.SetNotify(item, mode);
            notify.Items.Add(t);
        }
        menu.Items.Add(notify);
        Add("Export history (CSV)…", "", () => UiSafe.Fire(ExportAsync(item), "MonitorExport"));
        menu.Items.Add(new MenuFlyoutSeparator());
        Add("Delete…", "", () => UiSafe.Fire(ConfirmDeleteAsync(item), "MonitorDelete"));
        menu.ShowAt(anchor);
    }

    private async Task ConfirmDeleteAsync(MonitorItem item)
    {
        var dialog = new ContentDialog
        {
            XamlRoot = XamlRoot,
            Title = $"Delete monitor \"{item.Definition.Name}\"?",
            Content = "Its check history and incidents are deleted too. This cannot be undone.",
            PrimaryButtonText = "Delete monitor",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Close
        };
        if (await DialogGate.ShowAsync(dialog) != ContentDialogResult.Primary) return;
        if (ReferenceEquals(_expanded, item)) _expanded = null;
        Service.Remove(item);
    }

    private async Task ExportAsync(MonitorItem item)
    {
        var picker = new Windows.Storage.Pickers.FileSavePicker { SuggestedFileName = $"{item.Definition.Name}-history" };
        picker.FileTypeChoices.Add("CSV", [".csv"]);
        WinRT.Interop.InitializeWithWindow.Initialize(picker, WinRT.Interop.WindowNative.GetWindowHandle(App.MainWindowInstance!));
        Windows.Storage.StorageFile? file = await picker.PickSaveFileAsync();
        if (file is null) return;
        await Windows.Storage.FileIO.WriteTextAsync(file, MonitorService.ExportCsv(item));
    }

    private async Task AddMaintenanceAsync(MonitorItem item)
    {
        var scope = new ComboBox { Header = "Applies to", HorizontalAlignment = HorizontalAlignment.Stretch, ItemsSource = item.Definition.HostId is null ? new[] { "This monitor" } : new[] { "This monitor", "Every monitor on this host" }, SelectedIndex = 0 };
        var start = new ComboBox { Header = "Starts", HorizontalAlignment = HorizontalAlignment.Stretch, ItemsSource = new[] { "Now", "In 1 hour", "Tonight 02:00" }, SelectedIndex = 0 };
        var length = new ComboBox { Header = "Duration", HorizontalAlignment = HorizontalAlignment.Stretch, ItemsSource = new[] { "30 minutes", "1 hour", "2 hours", "4 hours" }, SelectedIndex = 1 };
        var repeat = new ComboBox { Header = "Repeats", HorizontalAlignment = HorizontalAlignment.Stretch, ItemsSource = new[] { "Once", "Daily", "Weekly" }, SelectedIndex = 0 };
        var note = new TextBox { Header = "Note (optional)", PlaceholderText = "Kernel update" };
        var panel = new StackPanel { Spacing = 10, MinWidth = 340 };
        panel.Children.Add(PageKit.Text("Checks keep running, but results are tagged and left out of uptime, SLA, attention and notifications.", 12, fg: PageKit.Muted));
        foreach (UIElement e in new UIElement[] { scope, start, length, repeat, note }) panel.Children.Add(e);
        var dialog = new ContentDialog { XamlRoot = XamlRoot, Title = $"Maintenance for {item.Definition.Name}", Content = panel, PrimaryButtonText = "Add window", CloseButtonText = "Cancel", DefaultButton = ContentDialogButton.Primary };
        if (await DialogGate.ShowAsync(dialog) != ContentDialogResult.Primary) return;
        DateTimeOffset now = DateTimeOffset.Now;
        DateTimeOffset begin = start.SelectedIndex switch
        {
            1 => now.AddHours(1),
            2 => new DateTimeOffset(now.Date.AddDays(now.Hour >= 2 ? 1 : 0).AddHours(2), now.Offset),
            _ => now
        };
        Service.AddMaintenance(new MaintenanceWindow
        {
            MonitorId = scope.SelectedIndex == 0 ? item.Definition.Id : null,
            HostId = scope.SelectedIndex == 1 ? item.Definition.HostId : null,
            StartUtc = begin.ToUniversalTime(),
            DurationMinutes = length.SelectedIndex switch { 0 => 30, 2 => 120, 3 => 240, _ => 60 },
            Recurrence = (MaintenanceRecurrence)repeat.SelectedIndex,
            Note = note.Text.Trim()
        });
    }

    // ---------------- Keyboard ----------------

    private void OnPageKeyDown(object sender, KeyRoutedEventArgs e)
    {
        bool ctrl = Microsoft.UI.Input.InputKeyboardSource.GetKeyStateForCurrentThread(VirtualKey.Control).HasFlag(Windows.UI.Core.CoreVirtualKeyStates.Down);
        bool inText = FocusManager.GetFocusedElement(XamlRoot) is TextBox;
        if (ctrl && e.Key == VirtualKey.N) { OpenEditor(null); e.Handled = true; }
        else if (ctrl && e.Key == VirtualKey.R && Selected is { } r) { Service.CheckNow(r); e.Handled = true; }
        else if (!inText && e.Key == (VirtualKey)191) { _searchBox.Focus(FocusState.Keyboard); e.Handled = true; } // "/"
        else if (!inText && e.Key == VirtualKey.Enter && Selected is { } m) { ToggleExpanded(m); e.Handled = true; }
        else if (!inText && e.Key == VirtualKey.Delete && Selected is { } d) { UiSafe.Fire(ConfirmDeleteAsync(d), "MonitorDelete"); e.Handled = true; }
        else if (e.Key == VirtualKey.Escape && EditorPanel.Visibility == Visibility.Visible) { CloseEditor(); e.Handled = true; }
    }
}
