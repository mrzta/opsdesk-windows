using Microsoft.UI.Text;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using OpsDesk.App.ViewModels;
using OpsDesk.Core.Abstractions;
using OpsDesk.Core.Backups;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.Databases;
using OpsDesk.Core.Models;
using Windows.System;

namespace OpsDesk.App.Views;

/// <summary>Data &amp; Backups: overview, backup sets, snapshots, restore, repositories and databases.</summary>
public sealed partial class BackupsPage : Page
{
    private enum SummaryFilter { None, NotBackedUp, Failed, OffsiteMissing, RestoreUnverified }

    private static Guid? _lastScopeHost;
    private static BackupDebugState _debug = BackupDebug.FromEnvironment();
    private static readonly Dictionary<Guid, RepositoryCredentials> Secrets = [];

    private readonly Dictionary<Guid, BackupInventory> _inventory = [];
    private readonly Dictionary<Guid, List<DatabaseTarget>> _databases = [];
    private readonly List<ProtectedItem> _items = [];
    private readonly List<BackupSnapshot> _snapshots = [];
    private readonly List<string> _compare = [];
    private readonly List<Border> _overviewRows = [];
    private readonly Dictionary<Guid, string> _setNames = [];

    private BackupDebugData? _demo;
    private Guid? _navHostId;
    private SummaryFilter _filter;
    private string _search = "";
    private int _selectedRow = -1;
    private int _gen;
    private bool _filling;
    private BackupSet? _restoreSet;
    private BackupSource? _restoreSource;
    private RestorePlan? _plan;

    public BackupsPage()
    {
        InitializeComponent();
        KeyDown += OnPageKeyDown;
        Loaded += (_, _) =>
        {
            _filling = true;
            FillScope();
            _filling = false;
            if (_navHostId is { } nav && App.ViewModel.AllHosts.FirstOrDefault(h => h.Id == nav) is { } host)
                SelectScope(host.Id);
            else SelectScope(_lastScopeHost);
            FillDebug();
            if (PageKit.BuildPrerequisiteBanner("backups", XamlRoot, ScopeHost()?.Id) is { } banner) AddToContextNav(banner);
            UiSafe.Fire(RefreshAsync(), "BackupsLoaded");
        };
    }

    private HostCardViewModel? ScopeHost() => PageKit.SelectedHost(ScopeCombo);

    private HostCardViewModel? HostFor(string hostId) =>
        _demo is not null && hostId == BackupDebug.DemoHostId
            ? new HostCardViewModel(new HostConfig { Id = Guid.Parse(BackupDebug.DemoHostId), Name = BackupDebug.DemoHostName, Hostname = "192.0.2.10" })
            : App.ViewModel.AllHosts.FirstOrDefault(h => h.Id.ToString() == hostId);

    private BackupSet? FindSet(string? setId) =>
        setId is not null && Guid.TryParse(setId, out Guid id)
            ? _demo?.Sets.FirstOrDefault(s => s.Id == id) ?? App.BackupSets.Get(id)
            : null;

    protected override void OnNavigatedTo(Microsoft.UI.Xaml.Navigation.NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        _navHostId = HostNav.Parse(e.Parameter);
    }

    private void AddToContextNav(UIElement element)
    {
        ContextNavHost.Children.Clear();
        ContextNavHost.Children.Add(element);
        ContextNavHost.Visibility = Visibility.Visible;
    }

    private void FillScope()
    {
        ScopeCombo.Items.Clear();
        ScopeCombo.Items.Add(new ComboBoxItem { Content = "All hosts", Tag = null });
        foreach (HostCardViewModel host in App.ViewModel.AllHosts)
            ScopeCombo.Items.Add(new ComboBoxItem { Content = host.Name, Tag = host });
        ScopeCombo.SelectedIndex = 0;
        ScopeCombo.IsEnabled = true;
    }

    private void SelectScope(Guid? id)
    {
        for (int i = 0; i < ScopeCombo.Items.Count; i++)
        {
            if (ScopeCombo.Items[i] is ComboBoxItem { Tag: HostCardViewModel h } && h.Id == id)
            {
                ScopeCombo.SelectedIndex = i;
                return;
            }
        }
        ScopeCombo.SelectedIndex = 0;
    }

    private IReadOnlyList<HostCardViewModel> ScopeHosts()
    {
        if (ScopeHost() is { } host) return new List<HostCardViewModel> { host };
        return App.ViewModel.AllHosts.ToList();
    }

    private void FillDebug()
    {
        if (!BackupDebug.Enabled) return;
        DebugCombo.Visibility = Visibility.Visible;
        foreach (BackupDebugState state in BackupDebug.States)
            DebugCombo.Items.Add(new ComboBoxItem { Content = state.ToString(), Tag = state });
        DebugCombo.SelectedIndex = Math.Max(0, BackupDebug.States.ToList().IndexOf(_debug));
    }

    private void OnDebugChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_filling || DebugCombo.SelectedItem is not ComboBoxItem { Tag: BackupDebugState state }) return;
        _debug = state;
        UiSafe.Fire(RefreshAsync(), nameof(OnDebugChanged));
    }

    private void OnScopeChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_filling) return;
        _lastScopeHost = ScopeHost()?.Id;
        if (PageKit.BuildPrerequisiteBanner("backups", XamlRoot, ScopeHost()?.Id) is { } banner) AddToContextNav(banner);
        else ContextNavHost.Visibility = Visibility.Collapsed;
        UiSafe.Fire(RefreshAsync(), nameof(OnScopeChanged));
    }

    private void OnRefreshClick(object sender, RoutedEventArgs e) => UiSafe.Fire(RefreshAsync(), nameof(OnRefreshClick));

    private void OnSearchChanged(object sender, TextChangedEventArgs e)
    {
        _search = SearchBox.Text.Trim();
        RenderOverview();
    }

    private void OnTabChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_filling || !IsLoaded) return;
        if (PageTabs.SelectedIndex == 3) RenderRestore();
    }

    private void OnSnapshotSetChanged(object sender, SelectionChangedEventArgs e) => UiSafe.Fire(LoadSnapshotsAsync(), "SnapshotSetChanged");
    private void OnLoadSnapshotsClick(object sender, RoutedEventArgs e) => UiSafe.Fire(LoadSnapshotsAsync(), nameof(OnLoadSnapshotsClick));

    private async Task RefreshAsync()
    {
        int gen = ++_gen;
        _items.Clear();
        _snapshots.Clear();
        _inventory.Clear();
        _databases.Clear();
        Busy.Visibility = Visibility.Visible;
        try
        {
            if (BackupDebug.Enabled && _debug != BackupDebugState.None)
            {
                _demo = BackupDebug.Create(_debug, DateTimeOffset.UtcNow);
                _items.AddRange(_demo.Items);
                _inventory[Guid.Parse(BackupDebug.DemoHostId)] = _demo.Inventory;
                foreach (BackupSet set in _demo.Sets) _setNames[set.Id] = set.Name;
                MakeDemoSnapshots();
                RenderAll();
                SubText.Text = $"{_demo.Title} · {_demo.Summary.Headline} · DEBUG, no host contact";
                if (_demo.Notices.Count > 0)
                {
                    StateBar.Title = _demo.Title;
                    StateBar.Message = string.Join(" ", _demo.Notices);
                    StateBar.Severity = _debug is BackupDebugState.LastRunFailed or BackupDebugState.PartialOffsiteFailed or BackupDebugState.RepoCheckFailed
                        or BackupDebugState.TestRestoreFailed or BackupDebugState.RepoUnreachable or BackupDebugState.DatabaseDown
                        or BackupDebugState.RedisPersistenceFailing or BackupDebugState.StaleLock ? InfoBarSeverity.Error : InfoBarSeverity.Warning;
                    StateBar.IsOpen = true;
                }
                else StateBar.IsOpen = false;
                return;
            }

            _demo = null;
            StateBar.IsOpen = false;
            IReadOnlyList<HostCardViewModel> hosts = ScopeHosts();
            if (hosts.Count == 0)
            {
                SubText.Text = "No hosts yet. Add a host first, or use the DEBUG states to preview the page.";
                RenderAll();
                return;
            }

            List<BackupSet> sets = App.BackupSets.List().Where(s => hosts.Any(h => h.Id == s.HostId)).ToList();
            using SemaphoreSlim gate = new(3);
            var discoveries = hosts.Select(async host =>
            {
                await gate.WaitAsync();
                try
                {
                    CommandExecutionResult inv = await PageKit.Quiet(host, BackupInventory.Command(host.Config.ElevationMode), 90);
                    BackupInventory inventory = BackupInventory.Parse(inv.StdOut);
                    lock (_inventory) _inventory[host.Id] = inventory;

                    CommandExecutionResult dbs = await PageKit.Quiet(host, DatabaseDiscovery.Command(host.Config.ElevationMode), 60);
                    IReadOnlyList<DatabaseTarget> targets = DatabaseDiscovery.Parse(dbs.StdOut);
                    lock (_databases) _databases[host.Id] = targets.ToList();

                    await IngestStatusAsync(host, sets);
                    return (host, error: inv.Success ? "" : inv.CombinedOutput);
                }
                catch (Exception ex)
                {
                    lock (_inventory) _inventory[host.Id] = new();
                    return (host, error: ex.Message);
                }
                finally
                {
                    gate.Release();
                }
            }).ToList();

            (HostCardViewModel Host, string Error)[] results = await Task.WhenAll(discoveries);
            if (gen != _gen) return;
            foreach (BackupSet set in sets) _setNames[set.Id] = set.Name;

            List<DetectedBackupItem> detected = [];
            foreach (HostCardViewModel host in hosts)
            {
                if (_inventory.TryGetValue(host.Id, out BackupInventory? inventory))
                {
                    foreach (DetectedVolumeInfo v in inventory.Volumes)
                        detected.Add(new(host.Id.ToString(), host.Name, v.Name, BackupSourceKind.Volume, v.Bytes, Volume: v.Name));
                    foreach (DetectedPathInfo p in inventory.Paths)
                        detected.Add(new(host.Id.ToString(), host.Name, p.Path, BackupSourceKind.Path, null, Path: p.Path));
                }

                if (_databases.TryGetValue(host.Id, out List<DatabaseTarget>? dbs))
                {
                    foreach (DatabaseTarget db in dbs)
                    {
                        BackupSourceKind kind = db.Kind switch
                        {
                            DbKind.Postgres => BackupSourceKind.Postgres,
                            DbKind.MariaDb => BackupSourceKind.MariaDb,
                            DbKind.Redis => BackupSourceKind.Redis,
                            DbKind.Mongo => BackupSourceKind.Mongo,
                            _ => BackupSourceKind.Sqlite
                        };
                        detected.Add(new(host.Id.ToString(), host.Name, db.Name, kind, null, db.ContainerId ?? "", db.Database ?? "", db.FilePath ?? "", Cache: db.Kind == DbKind.Redis));
                    }
                }

                detected.Add(new(host.Id.ToString(), host.Name, "host-config", BackupSourceKind.HostConfig, null));
            }

            _items.AddRange(BackupCoverage.Build(sets, detected,
                setId => App.BackupSets.LatestRun(setId)?.StartedUtc ?? App.BackupSets.Get(setId)?.LastRunUtc,
                DateTimeOffset.UtcNow));
            string errors = string.Join("; ", results.Where(r => r.Error.Length > 0).Select(r => $"{r.Host.Name}: {r.Error.Split('\n')[0]}"));
            if (errors.Length > 0) ShowStatus("Some hosts could not be read", errors, InfoBarSeverity.Warning);

            SafetySummary summary = DataSafety.Summarize(_items, DateTimeOffset.UtcNow);
            string inventoryText = string.Join(" · ", hosts.Select(h => _inventory.TryGetValue(h.Id, out BackupInventory? i) ? $"{h.Name}: {i.Summary()}" : $"{h.Name}: no inventory").Take(3));
            SubText.Text = $"{summary.Headline} · {(summary.LastSnapshotUtc is { } last ? "last snapshot " + PageKit.Duration((long)(DateTimeOffset.UtcNow - last).TotalSeconds) + " ago" : "no snapshot yet")}";
            if (inventoryText.Length > 0) SubText.Text += " · " + inventoryText;
            RenderAll();
        }
        catch (Exception ex)
        {
            SubText.Text = "Could not read backup state: " + ex.Message;
            ShowStatus("Backup state unavailable", ex.Message, InfoBarSeverity.Error);
        }
        finally
        {
            if (gen == _gen) Busy.Visibility = Visibility.Collapsed;
        }
    }

    private async Task IngestStatusAsync(HostCardViewModel host, IReadOnlyList<BackupSet> sets)
    {
        List<BackupSet> hostSets = sets.Where(s => s.HostId == host.Id && s.RunLocation == BackupRunLocation.Host).ToList();
        if (hostSets.Count == 0) return;
        string files = string.Join(' ', hostSets.Select(s => RemoteActionCommands.ShellQuote($"/var/lib/opsdesk/backup/{s.Name}.json")));
        CommandExecutionResult result = await PageKit.Quiet(host, $"for f in {files}; do [ -f \"$f\" ] || continue; echo \"@@STATUS\"; cat \"$f\"; echo; done", 30);
        foreach (string block in result.StdOut.Split("@@STATUS", StringSplitOptions.RemoveEmptyEntries))
        {
            BackupRunStatus? status = BackupStatusParser.Parse(block);
            if (status is null) continue;
            BackupSet? set = hostSets.FirstOrDefault(s => s.Name == status.Set);
            if (set is null) continue;
            set.LastRunUtc = status.FinishedUtc ?? status.StartedUtc;
            set.LastRunOk = status.Success;
            set.LastRunSummary = status.Partial ? "One repository failed" : status.Success ? "Success" : "Failed";
        }
    }

    private void MakeDemoSnapshots()
    {
        if (_demo is null) return;
        DateTimeOffset now = DateTimeOffset.UtcNow;
        BackupSet set = _demo.Sets[0];
        for (int i = 0; i < 8; i++)
            _snapshots.Add(new BackupSnapshot((i + 1).ToString("x8") + "a1b2c3d4", now - TimeSpan.FromHours(7 + i * 24), set.HostName,
                new[] { "opsdesk-" + set.Name, i % 2 == 0 ? "src-postgres" : "src-volume" }, 1_200_000_000 + i * 50_000_000, 12, 3, 1_200_000_000));
    }

    private void RenderAll()
    {
        RenderSummary();
        RenderOverview();
        RenderSets();
        RenderSnapshots();
        RenderRestore();
        RenderRepositories();
        RenderDatabases();
        RenderLegacy();
        RenderSnapshotSetPicker();
    }

    private IReadOnlyList<ProtectedItem> FilteredItems()
    {
        IEnumerable<ProtectedItem> items = _items;
        items = _filter switch
        {
            SummaryFilter.NotBackedUp => items.Where(i => i.SetId is null),
            SummaryFilter.Failed => items.Where(i => FindSet(i.SetId) is { LastRunOk: false }),
            SummaryFilter.OffsiteMissing => items.Where(i => i.SetId is not null && !i.HasOffsite),
            SummaryFilter.RestoreUnverified => items.Where(i => i.SetId is not null && (i.LastRestoreVerifiedUtc is null || DateTimeOffset.UtcNow - i.LastRestoreVerifiedUtc > TimeSpan.FromDays(30))),
            _ => items
        };

        if (_search.Length > 0)
            items = items.Where(i => i.Name.Contains(_search, StringComparison.OrdinalIgnoreCase)
                || i.HostName.Contains(_search, StringComparison.OrdinalIgnoreCase)
                || i.Kind.ToString().Contains(_search, StringComparison.OrdinalIgnoreCase));
        return items.ToList();
    }

    private void RenderSummary()
    {
        SummaryPanel.Children.Clear();
        int notBackedUp = _items.Count(i => i.SetId is null && i.Kind != BackupSourceKind.Redis);
        int failed = _items.Select(i => FindSet(i.SetId)).Where(s => s is { LastRunOk: false }).DistinctBy(s => s!.Id).Count();
        int offsiteMissing = _items.Count(i => i.SetId is not null && i.Kind != BackupSourceKind.Redis && !i.HasOffsite);
        int restoreUnverified = _items.Count(i => i.SetId is not null && i.Kind != BackupSourceKind.Redis && (i.LastRestoreVerifiedUtc is null || DateTimeOffset.UtcNow - i.LastRestoreVerifiedUtc > TimeSpan.FromDays(30)));

        AddFilter("Not backed up", notBackedUp, SummaryFilter.NotBackedUp, notBackedUp > 0 ? PageKit.Bad : PageKit.Good);
        AddFilter("Last run failed", failed, SummaryFilter.Failed, failed > 0 ? PageKit.Bad : PageKit.Good);
        AddFilter("Off-site missing", offsiteMissing, SummaryFilter.OffsiteMissing, offsiteMissing > 0 ? PageKit.Warn : PageKit.Good);
        AddFilter("Restore not verified", restoreUnverified, SummaryFilter.RestoreUnverified, restoreUnverified > 0 ? PageKit.Warn : PageKit.Good);
    }

    private void AddFilter(string label, int count, SummaryFilter filter, Brush color)
    {
        var content = new StackPanel { Spacing = 1, MinWidth = 130 };
        content.Children.Add(PageKit.Text(count.ToString(), 22, true, color, wrap: false));
        content.Children.Add(PageKit.Text(label, 11, fg: PageKit.Muted, wrap: false));
        var button = new Button
        {
            Content = content,
            Padding = new Thickness(12, 8, 12, 8),
            Tag = filter,
            BorderThickness = new Thickness(_filter == filter ? 2 : 1),
            BorderBrush = _filter == filter ? color : (Brush)Application.Current.Resources["ControlStrokeColorDefaultBrush"],
            HorizontalContentAlignment = HorizontalAlignment.Left
        };
        AutomationProperties.SetName(button, $"{label}: {count}");
        button.Click += (_, _) =>
        {
            _filter = _filter == filter ? SummaryFilter.None : filter;
            RenderSummary();
            RenderOverview();
        };
        SummaryPanel.Children.Add(button);
    }

    private void RenderOverview()
    {
        OverviewPanel.Children.Clear();
        _overviewRows.Clear();
        _selectedRow = -1;
        IReadOnlyList<ProtectedItem> items = FilteredItems();
        if (items.Count == 0)
        {
            OverviewPanel.Children.Add(PageKit.Card(PageKit.Text(_items.Count == 0
                ? "Nothing is protected yet. Create your first backup set from the databases, volumes and paths detected on your hosts."
                : "No items match this filter.", 13, fg: PageKit.Muted)));
            return;
        }

        foreach (IGrouping<string, ProtectedItem> hostGroup in items.GroupBy(i => i.HostName).OrderBy(g => g.Key, StringComparer.OrdinalIgnoreCase))
        {
            var hostHead = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, Margin = new Thickness(0, 6, 0, 0) };
            hostHead.Children.Add(PageKit.Text(hostGroup.Key, 14, true, wrap: false));
            hostHead.Children.Add(PageKit.Text(hostGroup.Count() + " item(s)", 11, fg: PageKit.Muted, wrap: false));
            OverviewPanel.Children.Add(hostHead);

            foreach (IGrouping<string, ProtectedItem> kindGroup in hostGroup.GroupBy(i => Category(i.Kind)))
            {
                var card = new StackPanel { Spacing = 0 };
                card.Children.Add(PageKit.Text(kindGroup.Key.ToUpperInvariant(), 10, true, PageKit.Muted, wrap: false));
                bool first = true;
                foreach (ProtectedItem item in kindGroup.OrderByDescending(i => Grade(i)).ThenBy(i => i.Name, StringComparer.OrdinalIgnoreCase))
                {
                    if (!first) card.Children.Add(new Border { Height = 1, Background = (Brush)Application.Current.Resources["DividerStrokeColorDefaultBrush"], Margin = new Thickness(0, 4, 0, 4) });
                    first = false;
                    card.Children.Add(BuildOverviewRow(item));
                }
                OverviewPanel.Children.Add(PageKit.Card(card));
            }
        }
    }

    private static SafetyGrade Grade(ProtectedItem item) => DataSafety.Assess(item, DateTimeOffset.UtcNow).Grade;

    private static string Category(BackupSourceKind kind) => kind switch
    {
        BackupSourceKind.Postgres or BackupSourceKind.MariaDb or BackupSourceKind.MySql or BackupSourceKind.Mongo or BackupSourceKind.Sqlite => "Databases",
        BackupSourceKind.Redis => "Caches",
        BackupSourceKind.Volume => "Volumes",
        BackupSourceKind.Path => "Paths",
        _ => "Host configuration"
    };

    private Border BuildOverviewRow(ProtectedItem item)
    {
        SafetyAssessment assessment = DataSafety.Assess(item, DateTimeOffset.UtcNow);
        bool optionalCache = item.Kind == BackupSourceKind.Redis && item.SetId is null;
        Brush color = optionalCache ? PageKit.Muted : assessment.Grade switch { SafetyGrade.A or SafetyGrade.B => PageKit.Good, SafetyGrade.C => PageKit.Warn, _ => PageKit.Bad };
        string glyph = optionalCache ? "○" : assessment.Grade is SafetyGrade.A or SafetyGrade.B ? "✔" : assessment.Grade == SafetyGrade.C ? "▲" : "✕";

        var row = new StackPanel { Spacing = 3 };
        var head = new Grid { ColumnSpacing = 10 };
        head.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star), MinWidth = 120 });
        head.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        head.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        var left = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
        left.Children.Add(PageKit.Text(glyph, 12, true, color, wrap: false));
        left.Children.Add(PageKit.Text(item.Name, 13, true, wrap: false));
        left.Children.Add(PageKit.Text(Category(item.Kind), 10, true, PageKit.Muted, wrap: false));
        head.Children.Add(left);
        TextBlock grade = PageKit.Text(optionalCache ? "Optional · cache not backed up" : $"{assessment.Grade} · {assessment.Reason}", 11, true, color, wrap: false);
        Grid.SetColumn(grade, 1);
        head.Children.Add(grade);
        TextBlock size = PageKit.Text(item.SizeBytes is { } bytes ? PageKit.Bytes(bytes) : "size unknown", 11, fg: PageKit.Muted, wrap: false);
        Grid.SetColumn(size, 2);
        head.Children.Add(size);
        row.Children.Add(head);

        string coverage = item.SetId is null ? "Not covered by any set" : $"Covered by {item.SetName} · {item.RepositoryCount} repo(s){(item.HasOffsite ? " incl. off-site" : " · no off-site")}";
        string last = item.LastSnapshotUtc is { } snapped ? $"last snapshot {PageKit.Duration((long)(DateTimeOffset.UtcNow - snapped).TotalSeconds)} ago" : "no snapshot";
        if (FindSet(item.SetId) is { LastRunOk: false } failedSet) last += $" · last run failed{(failedSet.LastRunSummary.Length > 0 ? ": " + failedSet.LastRunSummary : "")}";
        row.Children.Add(PageKit.Text($"{coverage} · {last}", 11, fg: FindSet(item.SetId) is { LastRunOk: false } ? PageKit.Bad : PageKit.Muted));

        var actions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
        if (FindSet(item.SetId) is { } set)
        {
            actions.Children.Add(SmallButton("Back up now", () => RunSetAsync(set)));
            actions.Children.Add(SmallButton("Test restore", () => PlanRestoreAsync(set, item, RestoreMode.Test)));
            actions.Children.Add(SmallButton("Restore…", () => PlanRestoreAsync(set, item, RestoreMode.NewTarget)));
            actions.Children.Add(ActionButton("Snapshots", () => ShowSnapshotsFor(set)));
        }
        else
        {
            actions.Children.Add(SmallButton("Add to set…", () => NewSetAsync(item)));
        }

        actions.Children.Add(ActionButton("Details", () => ShowItemDetails(item, assessment)));
        row.Children.Add(new ScrollViewer
        {
            Content = actions,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Auto,
            HorizontalScrollMode = ScrollMode.Auto,
            VerticalScrollMode = ScrollMode.Disabled,
            VerticalScrollBarVisibility = ScrollBarVisibility.Disabled
        });

        var border = new Border
        {
            Child = row,
            Padding = new Thickness(8, 5, 8, 5),
            CornerRadius = new CornerRadius(4),
            Tag = item
        };
        border.Tapped += (_, _) => SelectRow(border);
        _overviewRows.Add(border);
        return border;
    }

    private void SelectRow(Border border)
    {
        _selectedRow = _overviewRows.IndexOf(border);
        for (int i = 0; i < _overviewRows.Count; i++)
            _overviewRows[i].Background = i == _selectedRow ? (Brush)Application.Current.Resources["SubtleFillColorSecondaryBrush"] : null;
    }

    private static Button SmallButton(string text, Func<Task> action)
    {
        var b = new Button { Content = text, Padding = new Thickness(7, 2, 7, 2), FontSize = 11 };
        b.Click += (_, _) => UiSafe.Fire(action(), "BackupAction");
        return b;
    }

    private static Button ActionButton(string text, Action action)
    {
        var b = new Button { Content = text, Padding = new Thickness(7, 2, 7, 2), FontSize = 11 };
        b.Click += (_, _) => action();
        return b;
    }

    private void ShowItemDetails(ProtectedItem item, SafetyAssessment assessment)
    {
        var panel = new StackPanel { Spacing = 8, MinWidth = 460 };
        panel.Children.Add(PageKit.Text($"{assessment.Grade} · {assessment.Reason}", 16, true,
            assessment.Grade is SafetyGrade.A or SafetyGrade.B ? PageKit.Good : assessment.Grade == SafetyGrade.C ? PageKit.Warn : PageKit.Bad));
        panel.Children.Add(PageKit.Text($"{item.HostName} · {Category(item.Kind)} · {item.Name}", 12, fg: PageKit.Muted));
        foreach (string issue in assessment.Issues) panel.Children.Add(PageKit.Text("• " + issue, 12));
        panel.Children.Add(PageKit.Text($"Set: {item.SetName ?? "none"}\nRepositories: {item.RepositoryCount} ({(item.HasOffsite ? "off-site present" : "no off-site")})\nLast snapshot: {(item.LastSnapshotUtc is { } t ? t.ToLocalTime().ToString("dd MMM yyyy HH:mm") : "never")}\nLast check: {(item.LastCheckUtc is { } c ? c.ToLocalTime().ToString("dd MMM yyyy HH:mm") : "never")}\nRestore verified: {(item.LastRestoreVerifiedUtc is { } r ? r.ToLocalTime().ToString("dd MMM yyyy HH:mm") : "never")}", 12));
        if (FindSet(item.SetId) is { } set)
        {
            BackupSource? source = set.Sources.FirstOrDefault(s => s.DisplayName == item.Name);
            if (source is not null && BackupSetCommands.IsStreamed(source))
            {
                panel.Children.Add(PageKit.Text("EXACT DUMP COMMAND", 10, true, PageKit.Muted));
                panel.Children.Add(ScriptBox(string.Join("\n", BackupSetCommands.DumpPipelines(source, set).Select(p => p.Command))));
            }
        }

        var dlg = new ContentDialog { XamlRoot = XamlRoot, Title = item.Name, Content = new ScrollViewer { Content = panel, MaxHeight = 540 }, CloseButtonText = "Close" };
        UiSafe.Fire(DialogGate.ShowAsync(dlg), "BackupItemDetails");
    }

    private static TextBox ScriptBox(string text)
    {
        var box = new TextBox
        {
            IsReadOnly = true,
            AcceptsReturn = true,
            TextWrapping = TextWrapping.NoWrap,
            FontFamily = new FontFamily("Cascadia Mono, Consolas"),
            FontSize = 11,
            MaxHeight = 180
        };
        box.Text = text;
        ScrollViewer.SetHorizontalScrollBarVisibility(box, ScrollBarVisibility.Auto);
        ScrollViewer.SetVerticalScrollBarVisibility(box, ScrollBarVisibility.Auto);
        return box;
    }

    private void RenderSets()
    {
        SetsPanel.Children.Clear();
        IReadOnlyList<BackupSet> sets = App.BackupSets.List().Where(s => _demo is null ? ScopeHosts().Any(h => h.Id == s.HostId) : _demo.Sets.Contains(s)).ToList();
        if (_demo is not null) sets = _demo.Sets;
        if (sets.Count == 0)
        {
            SetsPanel.Children.Add(PageKit.Card(PageKit.Text("No backup sets yet. Create one from the detected databases, volumes and paths.", 13, fg: PageKit.Muted)));
            return;
        }

        foreach (BackupSet set in sets)
        {
            var body = new StackPanel { Spacing = 5 };
            var head = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
            head.Children.Add(PageKit.Text(set.Name, 14, true, wrap: false));
            head.Children.Add(PageKit.Text(set.Engine.ToString(), 10, true, PageKit.Muted, wrap: false));
            head.Children.Add(PageKit.Text(set.RunLocation == BackupRunLocation.Host ? "scheduled on host" : "runs from OpsDesk", 10, true, PageKit.Muted, wrap: false));
            BackupRunRecord? run = App.BackupSets.LatestRun(set.Id);
            bool? ok = run?.Success ?? set.LastRunOk;
            head.Children.Add(PageKit.Text(ok is null ? "never run" : ok == true ? "✔ last run ok" : "✕ last run failed", 11, true, ok == true ? PageKit.Good : ok == false ? PageKit.Bad : PageKit.Muted, wrap: false));
            body.Children.Add(head);
            body.Children.Add(PageKit.Text($"{set.Sources.Count(s => s.Enabled)} source(s) · {set.Repositories.Count} repositor{(set.Repositories.Count == 1 ? "y" : "ies")} · {BackupSets.FormatRetention(set)}", 11, fg: PageKit.Muted));
            body.Children.Add(PageKit.Text($"Schedule {set.Schedule} · checks {(set.CheckWeekly ? "weekly" : "off")} · test restore {(set.TestRestoreWeekly ? "weekly" : "off")}", 11, fg: PageKit.Muted));
            foreach (BackupRepository repo in set.Repositories)
            {
                string state = repo.Reachable == false ? "unreachable" : repo.LastCheckOk == false ? "check failed" : repo.StaleLock ? "stale lock" : repo.Adopted ? "adopted (read-only)" : "ok";
                Brush color = repo.Reachable == false || repo.LastCheckOk == false || repo.StaleLock ? PageKit.Bad : repo.Adopted ? PageKit.Muted : PageKit.Good;
                body.Children.Add(PageKit.Text($"• {repo.DisplayName}: {state} · {PageKit.Bytes(repo.SizeBytes ?? 0)} · {repo.SnapshotCount ?? 0} snapshot(s)", 11, fg: color));
            }

            var actions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
            actions.Children.Add(SmallButton("Back up now", () => RunSetAsync(set)));
            actions.Children.Add(SmallButton("Edit", () => EditSetAsync(set)));
            actions.Children.Add(SmallButton("Dry run", () => DryRunAsync(set)));
            actions.Children.Add(ActionButton("Snapshots", () => ShowSnapshotsFor(set)));
            actions.Children.Add(SmallButton("Uninstall", () => UninstallAsync(set)));
            body.Children.Add(new ScrollViewer { Content = actions, HorizontalScrollBarVisibility = ScrollBarVisibility.Auto, HorizontalScrollMode = ScrollMode.Auto, VerticalScrollMode = ScrollMode.Disabled });
            SetsPanel.Children.Add(PageKit.Card(body));
        }
    }

    private void RenderSnapshotSetPicker()
    {
        Guid? previous = (SnapshotSetCombo.SelectedItem as ComboBoxItem)?.Tag as Guid?;
        SnapshotSetCombo.Items.Clear();
        IReadOnlyList<BackupSet> sets = _demo?.Sets ?? App.BackupSets.List().Where(s => ScopeHosts().Any(h => h.Id == s.HostId)).ToList();
        foreach (BackupSet set in sets)
            SnapshotSetCombo.Items.Add(new ComboBoxItem { Content = $"{set.Name} · {set.HostName}", Tag = set.Id });
        if (SnapshotSetCombo.Items.Count == 0)
        {
            SnapshotSetCombo.PlaceholderText = "No backup sets";
            return;
        }
        int index = previous is { } id ? sets.ToList().FindIndex(s => s.Id == id) : 0;
        SnapshotSetCombo.SelectedIndex = index >= 0 ? index : 0;
    }

    private BackupSet? SelectedSnapshotSet()
    {
        if (SnapshotSetCombo.SelectedItem is ComboBoxItem { Tag: Guid id }) return _demo?.Sets.FirstOrDefault(s => s.Id == id) ?? App.BackupSets.Get(id);
        return null;
    }

    private void RenderSnapshots()
    {
        SnapshotsPanel.Children.Clear();
        if (_snapshots.Count == 0)
        {
            SnapshotsPanel.Children.Add(PageKit.Card(PageKit.Text("Load snapshots for a backup set. Repositories are read over SSH; nothing is written.", 12, fg: PageKit.Muted)));
            return;
        }

        var compareBar = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        var compare = SmallButton("Compare selected", CompareSnapshotsAsync);
        compare.IsEnabled = _compare.Count == 2;
        compareBar.Children.Add(compare);
        compareBar.Children.Add(PageKit.Text("Tick two snapshots to diff them.", 11, fg: PageKit.Muted, wrap: false));
        SnapshotsPanel.Children.Add(compareBar);

        foreach (BackupSnapshot snap in _snapshots)
        {
            var row = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 12 };
            var tick = new CheckBox { IsChecked = _compare.Contains(snap.Id), MinWidth = 0, Padding = new Thickness(0) };
            AutomationProperties.SetName(tick, "Compare snapshot " + snap.ShortId);
            tick.Checked += (_, _) =>
            {
                if (!_compare.Contains(snap.Id)) _compare.Add(snap.Id);
                if (_compare.Count > 2) _compare.RemoveAt(0);
                RenderSnapshots();
            };
            tick.Unchecked += (_, _) =>
            {
                _compare.Remove(snap.Id);
                RenderSnapshots();
            };
            row.Children.Add(tick);
            row.Children.Add(PageKit.Text(snap.ShortId, 12, true, PageKit.Muted, wrap: false));
            row.Children.Add(PageKit.Text(snap.Time.ToLocalTime().ToString("dd MMM HH:mm"), 12, wrap: false));
            row.Children.Add(PageKit.Text(snap.Host, 12, fg: PageKit.Muted, wrap: false));
            row.Children.Add(PageKit.Text(string.Join(", ", snap.Tags), 11, fg: PageKit.Muted, wrap: false));
            if (snap.SizeBytes is { } size) row.Children.Add(PageKit.Text(PageKit.Bytes(size), 11, fg: PageKit.Muted, wrap: false));
            var browse = SmallButton("Browse", () => BrowseSnapshotAsync(snap));
            row.Children.Add(browse);
            var restore = ActionButton("Restore…", () => ShowSnapshotsForRestore(snap));
            row.Children.Add(restore);
            row.Children.Add(SmallButton("Forget…", () => ForgetSnapshotAsync(snap)));
            SnapshotsPanel.Children.Add(new Border { Child = new ScrollViewer { Content = row, HorizontalScrollBarVisibility = ScrollBarVisibility.Auto, HorizontalScrollMode = ScrollMode.Auto, VerticalScrollMode = ScrollMode.Disabled }, Style = (Style)Application.Current.Resources["RowBorderStyle"] });
        }
    }

    private async Task LoadSnapshotsAsync()
    {
        BackupSet? set = SelectedSnapshotSet();
        if (set is null) return;
        SnapshotStatus.Text = "Reading snapshots…";
        _snapshots.Clear();
        try
        {
            if (_demo is not null) MakeDemoSnapshots();
            else
            {
                foreach (BackupRepository repo in set.Repositories.Take(2))
                {
                    if (repo.Adopted && !repo.ManageWithOpsDesk)
                    {
                        SnapshotStatus.Text = $"{repo.DisplayName} is adopted read-only; snapshots are not listed for an unmanaged repository.";
                        continue;
                    }
                    if (!_inventory.TryGetValue(set.HostId, out _))
                    {
                        SnapshotStatus.Text = "The host is not reachable; snapshots cannot be read right now.";
                        continue;
                    }
                    HostCardViewModel? host = App.ViewModel.AllHosts.FirstOrDefault(h => h.Id == set.HostId);
                    if (host is null) continue;
                    CommandExecutionResult result = await PageKit.Quiet(host, BackupSetCommands.BuildSnapshotsScript(set, repo), 120);
                    try
                    {
                        _snapshots.AddRange(BackupSnapshotParser.Parse(set.Engine, result.CombinedOutput));
                    }
                    catch (FormatException ex)
                    {
                        SnapshotStatus.Text = $"{repo.DisplayName}: {ex.Message}";
                    }
                }
            }
            _snapshots.Sort((a, b) => b.Time.CompareTo(a.Time));
            SnapshotStatus.Text = _snapshots.Count == 0 ? "No snapshots found." : $"{_snapshots.Count} snapshot(s) · newest {PageKit.Duration((long)(DateTimeOffset.UtcNow - _snapshots[0].Time).TotalSeconds)} ago";
            if (_snapshots.Count > 200) _snapshots.RemoveRange(200, _snapshots.Count - 200);
            RenderSnapshots();
        }
        catch (Exception ex)
        {
            SnapshotStatus.Text = "Could not read snapshots: " + ex.Message;
        }
    }

    private void ShowSnapshotsFor(BackupSet set)
    {
        PageTabs.SelectedIndex = 2;
        int index = SnapshotSetCombo.Items.ToList().FindIndex(i => (i as ComboBoxItem)?.Tag is Guid id && id == set.Id);
        if (index >= 0) SnapshotSetCombo.SelectedIndex = index;
        UiSafe.Fire(LoadSnapshotsAsync(), "ShowSnapshots");
    }

    private async Task BrowseSnapshotAsync(BackupSnapshot snap)
    {
        if (SelectedSnapshotSet() is not { } set) return;
        BackupRepository? repo = set.Repositories.FirstOrDefault();
        if (repo is null) return;
        string text;
        if (_demo is not null)
        {
            text = string.Join('\n', new[]
            {
                "db/", "  umami/", "    postgres-umami_db.dump  (2.0 GB)", "    postgres-globals.sql  (12.4 KB)",
                "volumes/", "  nextcloud_data/", "    config/", "    data/", "paths/", "  srv-app/", "    compose.yaml  (4.1 KB)"
            });
        }
        else
        {
            HostCardViewModel? host = HostFor(set.HostId.ToString());
            if (host is null) return;
            CommandExecutionResult result = await PageKit.Quiet(host, BackupSetCommands.BuildListScript(set, repo, snap.Id), 120);
            text = string.Join('\n', BackupTreeFormatter.Format(set.Engine, result.CombinedOutput));
            if (text.Length == 0) text = Trim(result.CombinedOutput, 20_000);
        }
        ShowTextDialog("Snapshot " + snap.ShortId + " — " + set.Name, text);
    }

    private async Task CompareSnapshotsAsync()
    {
        if (_compare.Count != 2 || SelectedSnapshotSet() is not { } set || set.Repositories.FirstOrDefault() is not { } repo) return;
        if (_demo is not null)
        {
            ShowTextDialog("Snapshot diff", "M  db/umami/postgres-umami_db.dump\n+  paths/srv-app/compose.yaml\n-  paths/srv-app/old.yaml\nFiles: 1 new, 1 changed, 1 removed");
            return;
        }
        HostCardViewModel? host = HostFor(set.HostId.ToString());
        if (host is null) return;
        CommandExecutionResult result = await PageKit.Quiet(host, BackupSetCommands.BuildDiffScript(set, repo, _compare[0], _compare[1]), 120);
        ShowTextDialog("Snapshot diff", Trim(result.CombinedOutput, 30_000));
    }

    private async Task ForgetSnapshotAsync(BackupSnapshot snap)
    {
        if (SelectedSnapshotSet() is not { } set || set.Repositories.FirstOrDefault() is not { } repo) return;
        string command = BackupSetCommands.BuildForgetScript(set, repo, snap.Id);
        if (!await ConfirmTypedAsync($"Forget snapshot {snap.ShortId}?", $"Deletes this snapshot from {repo.DisplayName} and prunes unreferenced data. This is Tier 3 and cannot be undone. Type the snapshot id to confirm.", snap.Id, command, "Forget snapshot")) return;
        if (_demo is not null) { ShowTextDialog("Forget snapshot", "Demo state: the command was not run."); return; }
        HostCardViewModel? host = HostFor(set.HostId.ToString());
        if (host is null) return;
        await new OutputViewerDialog("Forget — " + snap.ShortId, ct => PageKit.Quiet(host, command, 900, ct)).ShowAsync();
        _snapshots.Remove(snap);
        RenderSnapshots();
    }

    private async Task<bool> ConfirmTypedAsync(string title, string description, string token, string command, string primary)
    {
        var panel = new StackPanel { Spacing = 10, MaxWidth = 640 };
        panel.Children.Add(PageKit.Text(description, 12));
        panel.Children.Add(ScriptBox(command));
        var confirm = new TextBox { Header = $"Type {token} to confirm", PlaceholderText = token, MaxWidth = 320, HorizontalAlignment = HorizontalAlignment.Left };
        panel.Children.Add(confirm);
        var dlg = new ContentDialog
        {
            XamlRoot = XamlRoot,
            Title = title,
            Content = new ScrollViewer { Content = panel, MaxHeight = 520 },
            PrimaryButtonText = primary,
            SecondaryButtonText = "Copy commands",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Close,
            IsPrimaryButtonEnabled = false
        };
        confirm.TextChanged += (_, _) => dlg.IsPrimaryButtonEnabled = string.Equals(confirm.Text.Trim(), token, StringComparison.Ordinal);
        dlg.SecondaryButtonClick += (_, a) => { a.Cancel = true; ClipboardHelper.Copy(command); };
        return await DialogGate.ShowAsync(dlg) == ContentDialogResult.Primary;
    }

    private void ShowSnapshotsForRestore(BackupSnapshot snap)
    {
        _restoreSet = SelectedSnapshotSet();
        PageTabs.SelectedIndex = 3;
        _snapshots.Clear();
        _snapshots.Add(snap);
        RenderRestore();
    }

    private void RenderRestore()
    {
        RestorePanel.Children.Clear();
        IReadOnlyList<BackupSet> sets = _demo?.Sets ?? App.BackupSets.List().Where(s => ScopeHosts().Any(h => h.Id == s.HostId)).ToList();
        if (sets.Count == 0)
        {
            RestorePanel.Children.Add(PageKit.Card(PageKit.Text("Create a backup set first. Restore needs a snapshot and a repository.", 12, fg: PageKit.Muted)));
            return;
        }

        var form = new StackPanel { Spacing = 8 };
        var setCombo = new ComboBox { Header = "Backup set", HorizontalAlignment = HorizontalAlignment.Stretch };
        foreach (BackupSet set in sets) setCombo.Items.Add(new ComboBoxItem { Content = $"{set.Name} · {set.HostName}", Tag = set });
        setCombo.SelectedIndex = _restoreSet is { } rs ? Math.Max(0, sets.ToList().FindIndex(s => s.Id == rs.Id)) : 0;
        form.Children.Add(setCombo);

        var sourceCombo = new ComboBox { Header = "What to restore", HorizontalAlignment = HorizontalAlignment.Stretch };
        var snapshotBox = new TextBox { Header = "Snapshot id", PlaceholderText = "newest, or an id shown on the Snapshots tab" };
        var modeCombo = new ComboBox { Header = "Where", HorizontalAlignment = HorizontalAlignment.Stretch };
        modeCombo.Items.Add(new ComboBoxItem { Content = "Test restore (temporary, verified, removed)", Tag = RestoreMode.Test });
        modeCombo.Items.Add(new ComboBoxItem { Content = "Restore to a new target (safe default)", Tag = RestoreMode.NewTarget });
        modeCombo.Items.Add(new ComboBoxItem { Content = "Restore in place (Tier 3, overwrites)", Tag = RestoreMode.InPlace });
        modeCombo.SelectedIndex = 0;
        var targetBox = new TextBox { Header = "New target name or directory", PlaceholderText = "e.g. nextcloud_restore_20261201 or /var/restore/nextcloud" };
        var planButton = new Button { Content = "Build plan", HorizontalAlignment = HorizontalAlignment.Left };
        form.Children.Add(sourceCombo);
        form.Children.Add(snapshotBox);
        form.Children.Add(modeCombo);
        form.Children.Add(targetBox);
        form.Children.Add(planButton);

        void FillSources()
        {
            sourceCombo.Items.Clear();
            if (setCombo.SelectedItem is not ComboBoxItem { Tag: BackupSet selected }) return;
            foreach (BackupSource source in selected.Sources.Where(s => s.Enabled))
                sourceCombo.Items.Add(new ComboBoxItem { Content = source.DisplayName, Tag = source });
            sourceCombo.SelectedIndex = sourceCombo.Items.Count > 0 ? 0 : -1;
        }

        setCombo.SelectionChanged += (_, _) => FillSources();
        FillSources();
        planButton.Click += (_, _) =>
        {
            if (setCombo.SelectedItem is not ComboBoxItem { Tag: BackupSet set }
                || sourceCombo.SelectedItem is not ComboBoxItem { Tag: BackupSource source }
                || modeCombo.SelectedItem is not ComboBoxItem { Tag: RestoreMode mode }) return;
            _restoreSet = set;
            _restoreSource = source;
            string target = targetBox.Text.Trim();
            string snapshot = snapshotBox.Text.Trim();
            string chosen = snapshot.Length > 0 ? snapshot : _snapshots.FirstOrDefault()?.Id ?? "";
            if (chosen.Length == 0) chosen = "latest";
            _plan = RestorePlanner.Build(set, set.Repositories.First(), source, chosen, mode, target, null, DateTimeOffset.UtcNow);
            RenderPlan();
        };

        RestorePanel.Children.Add(PageKit.Card(form));
        BackupSet display = _restoreSet ?? sets[0];
        BackupRunRecord? lastRestore = App.BackupSets.Runs(display.Id).FirstOrDefault(r => r.Kind == "test-restore");
        if (display.LastRestoreVerifiedUtc is { } verified)
        {
            var result = new StackPanel { Spacing = 3 };
            result.Children.Add(PageKit.Text("✔ LAST TEST RESTORE PASSED", 10, true, PageKit.Good));
            result.Children.Add(PageKit.Text($"{display.Name} · {PageKit.Duration((long)(DateTimeOffset.UtcNow - verified).TotalSeconds)} ago · temporary target removed", 12));
            if (lastRestore is { Success: false }) result.Children.Add(PageKit.Text("A newer test restore failed: " + lastRestore.Summary, 11, fg: PageKit.Bad));
            RestorePanel.Children.Add(PageKit.Card(result));
        }
        else if (lastRestore is { Success: false })
        {
            var result = new StackPanel { Spacing = 3 };
            result.Children.Add(PageKit.Text("✕ LAST TEST RESTORE FAILED", 10, true, PageKit.Bad));
            result.Children.Add(PageKit.Text(lastRestore.Summary, 12));
            RestorePanel.Children.Add(PageKit.Card(result));
        }
        if (_plan is not null) RestorePanel.Children.Add(BuildPlanCard(_plan));
    }

    private Border BuildPlanCard(RestorePlan plan)
    {
        var body = new StackPanel { Spacing = 6 };
        Brush color = plan.IsDestructive ? PageKit.Bad : plan.Mode == RestoreMode.Test ? PageKit.Good : PageKit.Warn;
        body.Children.Add(PageKit.Text(plan.Mode switch
        {
            RestoreMode.Test => "TEST RESTORE · non-destructive",
            RestoreMode.NewTarget => "RESTORE TO A NEW TARGET",
            _ => "IN-PLACE RESTORE · Tier 3"
        }, 11, true, color));
        body.Children.Add(PageKit.Text($"Snapshot {plan.SnapshotId} → {plan.Target}", 13, true));
        foreach (string warning in plan.Warnings) body.Children.Add(PageKit.Text("• " + warning, 11, fg: plan.CanRun ? PageKit.Warn : PageKit.Bad));
        body.Children.Add(PageKit.Text("PLAN", 10, true, PageKit.Muted));
        foreach (RestoreStep step in plan.Steps)
        {
            body.Children.Add(PageKit.Text($"{step.Title}{(step.Destructive ? " (overwrites)" : "")}", 12, true, step.Destructive ? PageKit.Bad : PageKit.Muted));
            body.Children.Add(ScriptBox(step.Command));
        }

        var actions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        string label = plan.Mode switch { RestoreMode.Test => "Run test restore", RestoreMode.NewTarget => "Restore to new target", _ => "Restore in place" };
        var run = new Button { Content = label, IsEnabled = plan.CanRun, Style = (Style)Application.Current.Resources["AccentButtonStyle"] };
        run.Click += (_, _) => UiSafe.Fire(RunPlanAsync(plan), "RunRestorePlan");
        actions.Children.Add(run);
        if (plan.RequiresSafetySnapshot)
        {
            var safety = new Button { Content = "Create safety snapshot" };
            safety.Click += (_, _) => UiSafe.Fire(RunSafetySnapshotAsync(plan), "RunSafetySnapshot");
            actions.Children.Add(safety);
        }
        body.Children.Add(actions);
        return PageKit.Card(body);
    }

    private void RenderPlan() => RenderRestore();

    private async Task PlanRestoreAsync(BackupSet set, ProtectedItem item, RestoreMode mode)
    {
        BackupSource? source = set.Sources.FirstOrDefault(s => s.DisplayName == item.Name) ?? set.Sources.FirstOrDefault();
        if (source is null) return;
        _restoreSet = set;
        _restoreSource = source;
        PageTabs.SelectedIndex = 3;
        _plan = RestorePlanner.Build(set, set.Repositories.First(), source, _snapshots.FirstOrDefault()?.Id ?? "latest", mode, "", null, DateTimeOffset.UtcNow);
        RenderRestore();
        await Task.CompletedTask;
    }

    private async Task RunPlanAsync(RestorePlan plan)
    {
        BackupSet set = _restoreSet!;
        HostCardViewModel? host = App.ViewModel.AllHosts.FirstOrDefault(h => h.Id == set.HostId);
        if (host is null)
        {
            ShowStatus("Host unavailable", "Select the host that owns this backup set.", InfoBarSeverity.Warning);
            return;
        }
        if (plan.Mode == RestoreMode.InPlace && (!plan.CanRun || plan.Target.Length == 0))
        {
            ShowStatus("In-place restore is not ready", "Choose the set, source and target name, then build the plan again. The target must be typed exactly before the Tier 3 dialog can run.", InfoBarSeverity.Warning);
            return;
        }
        string script = string.Join("\n", plan.Steps.Select(s => s.Command));
        bool risky = plan.Mode == RestoreMode.InPlace;
        bool confirmed = risky
            ? await ConfirmTier3Async(plan, host)
            : await PageKit.ConfirmScriptAsync(XamlRoot, plan.Mode == RestoreMode.Test ? "Run test restore" : "Run restore",
                $"Target: {plan.Target} on {host.Name}. The plan shows every command. Nothing is overwritten by this plan.",
                script, "Run", false);
        if (!confirmed) return;

        CommandExecutionResult? last = null;
        var viewer = new OutputViewerDialog("Restore — " + plan.Target, async ct => last = await PageKit.Quiet(host, script, 3600, ct));
        await viewer.ShowAsync();
        bool ok = last?.Success == true;
        if (plan.Mode == RestoreMode.Test)
        {
            if (ok) set.LastRestoreVerifiedUtc = DateTimeOffset.UtcNow;
            App.BackupSets.Upsert(set);
            App.BackupSets.RecordRun(new BackupRunRecord
            {
                SetId = set.Id,
                SetName = set.Name,
                HostId = set.HostId.ToString(),
                HostName = set.HostName,
                Kind = "test-restore",
                Success = ok,
                FinishedUtc = DateTimeOffset.UtcNow,
                Summary = ok ? "Test restore completed" : "Test restore failed"
            });
            App.Activity.Append(new OpsDesk.Core.Activity.ActivityEntry(DateTimeOffset.UtcNow, host.Name, $"Test restore {set.Name}", ok, last?.ExitCode, 0, plan.Target));
        }
        await RefreshAsync();
    }

    private async Task<bool> ConfirmTier3Async(RestorePlan plan, HostCardViewModel host)
    {
        var panel = new StackPanel { Spacing = 10, MaxWidth = 640 };
        panel.Children.Add(PageKit.Text($"Target: {plan.Target} on {host.Name}. This overwrites live data after a fresh safety snapshot; if the snapshot fails, the restore aborts.", 12));
        panel.Children.Add(PageKit.Text("This change can affect remote access or running services. Make sure you have another way in (console or VPN) before applying.", 12, true, PageKit.Warn));
        foreach (string warning in plan.Warnings) panel.Children.Add(PageKit.Text("• " + warning, 11, fg: PageKit.Warn));
        panel.Children.Add(ScriptBox(string.Join("\n", plan.Steps.Select(s => s.Command))));
        var confirm = new TextBox { Header = $"Type {plan.Target} to confirm", PlaceholderText = plan.Target, MaxWidth = 280, HorizontalAlignment = HorizontalAlignment.Left };
        panel.Children.Add(confirm);
        var dlg = new ContentDialog
        {
            XamlRoot = XamlRoot,
            Title = "Restore in place — Tier 3",
            Content = new ScrollViewer { Content = panel, MaxHeight = 560 },
            PrimaryButtonText = "Restore in place",
            SecondaryButtonText = "Copy commands",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Close,
            IsPrimaryButtonEnabled = false
        };
        confirm.TextChanged += (_, _) => dlg.IsPrimaryButtonEnabled = string.Equals(confirm.Text.Trim(), plan.Target, StringComparison.Ordinal);
        dlg.SecondaryButtonClick += (_, a) =>
        {
            a.Cancel = true;
            ClipboardHelper.Copy(string.Join("\n", plan.Steps.Select(s => s.Command)));
        };
        return await DialogGate.ShowAsync(dlg) == ContentDialogResult.Primary;
    }

    private async Task RunSafetySnapshotAsync(RestorePlan plan)
    {
        if (_restoreSet is not { } set || _restoreSource is not { } source || App.ViewModel.AllHosts.FirstOrDefault(h => h.Id == set.HostId) is not { } host) return;
        string command = RestorePlanner.SafetySnapshotCommand(set, set.Repositories.First(), source, DateTimeOffset.UtcNow);
        if (!await PageKit.ConfirmScriptAsync(XamlRoot, "Create safety snapshot", $"Writes a fresh snapshot of {source.DisplayName} into the primary repository before the in-place restore.", command, "Create snapshot", false)) return;
        var viewer = new OutputViewerDialog("Safety snapshot — " + set.Name, ct => PageKit.Quiet(host, command, 1800, ct));
        await viewer.ShowAsync();
    }

    private void RenderRepositories()
    {
        ReposPanel.Children.Clear();
        AdoptPanel.Children.Clear();
        List<(BackupSet Set, BackupRepository Repo)> repos = [];
        IEnumerable<BackupSet> sets = _demo?.Sets ?? App.BackupSets.List().Where(s => ScopeHosts().Any(h => h.Id == s.HostId));
        foreach (BackupSet set in sets)
            foreach (BackupRepository repo in set.Repositories) repos.Add((set, repo));

        if (repos.Count == 0)
            ReposPanel.Children.Add(PageKit.Card(PageKit.Text("No repositories yet. A backup set can have one repository, but 3-2-1 recommends two with one off-site.", 12, fg: PageKit.Muted)));

        foreach ((BackupSet set, BackupRepository repo) in repos)
        {
            var body = new StackPanel { Spacing = 4 };
            var head = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
            head.Children.Add(PageKit.Text(repo.DisplayName, 14, true, wrap: false));
            head.Children.Add(PageKit.Text(repo.Engine.ToString(), 10, true, PageKit.Muted, wrap: false));
            head.Children.Add(PageKit.Text(repo.Offsite ? "OFF-SITE" : "LOCAL", 10, true, repo.Offsite ? PageKit.Good : PageKit.Warn, wrap: false));
            if (repo.Adopted) head.Children.Add(PageKit.Text("ADOPTED", 10, true, PageKit.Muted, wrap: false));
            body.Children.Add(head);
            body.Children.Add(PageKit.Text($"{BackupSetCommands.RepositoryUrl(repo)} · {set.Name}", 11, fg: PageKit.Muted));
            body.Children.Add(PageKit.Text($"{PageKit.Bytes(repo.SizeBytes ?? 0)} · dedup {repo.DedupRatio ?? 0:0.0}x · {repo.SnapshotCount ?? 0} snapshot(s) · {(repo.LastCheckUtc is { } c ? "checked " + PageKit.Duration((long)(DateTimeOffset.UtcNow - c).TotalSeconds) + " ago" : "never checked")}", 11, fg: PageKit.Muted));
            string state = repo.StaleLock ? "STALE LOCK" : repo.Reachable == false ? "UNREACHABLE" : repo.LastCheckOk == false ? "CHECK FAILED" : "OK";
            body.Children.Add(PageKit.Text(state, 10, true, state == "OK" ? PageKit.Good : PageKit.Bad, wrap: false));

            var actions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
            actions.Children.Add(SmallButton("Check now", () => CheckRepoAsync(set, repo)));
            actions.Children.Add(SmallButton("Unlock", () => UnlockRepoAsync(set, repo)));
            actions.Children.Add(SmallButton("Show/export key", () => ExportKeyAsync(set, repo)));
            actions.Children.Add(SmallButton("Remove from OpsDesk", () => RemoveRepoAsync(set, repo)));
            body.Children.Add(new ScrollViewer { Content = actions, HorizontalScrollBarVisibility = ScrollBarVisibility.Auto, HorizontalScrollMode = ScrollMode.Auto, VerticalScrollMode = ScrollMode.Disabled });
            ReposPanel.Children.Add(PageKit.Card(body));
        }

        foreach (KeyValuePair<Guid, BackupInventory> entry in _inventory)
        {
            HostCardViewModel? host = HostFor(entry.Key.ToString());
            if (host is null) continue;
            foreach (BackupConfigInfo config in entry.Value.Configs.Where(c => c.Repository.Length > 0))
            {
                var body = new StackPanel { Spacing = 4 };
                body.Children.Add(PageKit.Text("Existing backup configuration found", 13, true, PageKit.Warn));
                body.Children.Add(PageKit.Text($"{config.Kind} · {config.Path} → {config.Repository}. OpsDesk will not write to it unless you choose to manage it.", 11, fg: PageKit.Muted));
                var adopt = new Button { Content = "Adopt (read-only monitoring)", FontSize = 11, Padding = new Thickness(8, 2, 8, 2) };
                adopt.Click += (_, _) => UiSafe.Fire(AdoptAsync(host, config), "AdoptBackupRepo");
                body.Children.Add(adopt);
                AdoptPanel.Children.Add(PageKit.Card(body));
            }
        }
    }

    private async Task CheckRepoAsync(BackupSet set, BackupRepository repo)
    {
        HostCardViewModel? host = App.ViewModel.AllHosts.FirstOrDefault(h => h.Id == set.HostId);
        if (host is null) return;
        string command = BackupSetCommands.BuildCheckScript(set, repo);
        if (!await PageKit.ConfirmScriptAsync(XamlRoot, $"Check {repo.DisplayName}?", $"Reads the repository on {host.Name} with a 5% data subset. It does not repair or delete anything.", command, "Check now", false)) return;
        CommandExecutionResult? last = null;
        var viewer = new OutputViewerDialog("Repository check — " + repo.DisplayName, async ct => last = await PageKit.Quiet(host, command, 1800, ct));
        await viewer.ShowAsync();
        repo.LastCheckUtc = DateTimeOffset.UtcNow;
        repo.LastCheckOk = last?.Success == true;
        App.BackupSets.Upsert(set);
        RenderRepositories();
    }

    private async Task UnlockRepoAsync(BackupSet set, BackupRepository repo)
    {
        HostCardViewModel? host = App.ViewModel.AllHosts.FirstOrDefault(h => h.Id == set.HostId);
        if (host is null) return;
        string command = BackupSetCommands.BuildUnlockScript(set, repo, host.Config.ElevationMode);
        if (!await PageKit.ConfirmScriptAsync(XamlRoot, $"Unlock {repo.DisplayName}?", "Only unlock a stale lock when no backup, check or prune is running. Unlocking during a job can corrupt the repository.", command, "Unlock", true)) return;
        await new OutputViewerDialog("Unlock — " + repo.DisplayName, ct => PageKit.Quiet(host, command, 60, ct)).ShowAsync();
        repo.StaleLock = false;
        App.BackupSets.Upsert(set);
        RenderRepositories();
    }

    private async Task ExportKeyAsync(BackupSet set, BackupRepository repo)
    {
        string? password = Secrets.TryGetValue(repo.Id, out RepositoryCredentials? creds) ? creds.Password : null;
        var panel = new StackPanel { Spacing = 10, MinWidth = 460 };
        panel.Children.Add(PageKit.Text("Lose this key and your backups are unrecoverable.", 14, true, PageKit.Bad));
        panel.Children.Add(PageKit.Text($"Repository: {repo.DisplayName} · {set.Name}. Store the password/key in your password manager, not in a chat or ticket.", 12));
        if (password is null)
            panel.Children.Add(PageKit.Text("The password is not in this session. Read it from the root-only file on the host (shown in the command) or enter it in the backup set editor before exporting.", 11, fg: PageKit.Muted));
        else
            panel.Children.Add(new TextBox { Text = password, IsReadOnly = true, FontFamily = new FontFamily("Cascadia Mono, Consolas"), FontSize = 12 });
        if (repo.Engine == BackupEngine.Borg)
            panel.Children.Add(ScriptBox($"borg key export {repo.Location} /root/{set.Name}-borg-key.txt"));
        panel.Children.Add(PageKit.Text("This export is a secret. OpsDesk records that you acknowledged it; it never writes the key to Activity or the log.", 11, fg: PageKit.Muted));
        var dlg = new ContentDialog { XamlRoot = XamlRoot, Title = "Repository key export", Content = new ScrollViewer { Content = panel, MaxHeight = 480 }, PrimaryButtonText = "I saved it", CloseButtonText = "Close", DefaultButton = ContentDialogButton.Close };
        if (await DialogGate.ShowAsync(dlg) == ContentDialogResult.Primary)
        {
            set.KeyAcknowledged = true;
            App.BackupSets.Upsert(set);
            App.Activity.Append(new OpsDesk.Core.Activity.ActivityEntry(DateTimeOffset.UtcNow, set.HostName, $"Key export acknowledged {set.Name}", true, 0, 0, repo.DisplayName));
        }
    }

    private async Task RemoveRepoAsync(BackupSet set, BackupRepository repo)
    {
        var dlg = new ContentDialog
        {
            XamlRoot = XamlRoot,
            Title = $"Remove {repo.DisplayName} from OpsDesk?",
            Content = PageKit.Text("Only the OpsDesk configuration is removed. The repository and its data are not deleted. Host-scheduled jobs that still use it keep running until you edit the set.", 12),
            PrimaryButtonText = "Remove from OpsDesk",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Close
        };
        if (await DialogGate.ShowAsync(dlg) != ContentDialogResult.Primary) return;
        set.Repositories.Remove(repo);
        App.BackupSets.Upsert(set);
        RenderRepositories();
    }

    private async Task AdoptAsync(HostCardViewModel host, BackupConfigInfo config)
    {
        var dlg = new ContentDialog
        {
            XamlRoot = XamlRoot,
            Title = "Adopt existing repository",
            Content = PageKit.Text($"Adds {config.Repository} as read-only monitoring. No job, unit or repository is changed. Manage with OpsDesk is a separate step.", 12),
            PrimaryButtonText = "Adopt read-only",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Primary
        };
        if (await DialogGate.ShowAsync(dlg) != ContentDialogResult.Primary) return;
        string suffix = Math.Abs(config.Repository.GetHashCode()).ToString("x");
        var set = new BackupSet
        {
            Name = "adopted-" + (suffix.Length > 6 ? suffix[..6] : suffix),
            HostId = host.Id,
            HostName = host.Name,
            Engine = config.Kind == "borgmatic" ? BackupEngine.Borg : BackupEngine.Restic,
            RunLocation = BackupRunLocation.OpsDesk,
            Repositories =
            [
                new BackupRepository
                {
                    Name = config.Kind + "-existing",
                    Engine = config.Kind == "borgmatic" ? BackupEngine.Borg : BackupEngine.Restic,
                    Kind = config.Kind == "borgmatic" ? BackupRepositoryKind.BorgSsh : BackupRepositoryKind.Local,
                    Location = config.Repository,
                    Adopted = true
                }
            ],
            Sources = new List<BackupSource>()
        };
        App.BackupSets.Upsert(set);
        App.Activity.Append(new OpsDesk.Core.Activity.ActivityEntry(DateTimeOffset.UtcNow, host.Name, "Adopted backup repository", true, 0, 0, set.Name));
        RenderRepositories();
    }

    private void RenderDatabases()
    {
        DatabasesPanel.Children.Clear();
        IEnumerable<ProtectedItem> dbs = _items.Where(i => i.Kind is BackupSourceKind.Postgres or BackupSourceKind.MariaDb or BackupSourceKind.MySql
            or BackupSourceKind.Mongo or BackupSourceKind.Sqlite or BackupSourceKind.Redis);
        if (!dbs.Any())
        {
            DatabaseStatus.Text = "No databases detected. Open Databases and refresh the host, or add one to a backup set.";
            DatabasesPanel.Children.Add(PageKit.Card(PageKit.Text("Databases are detected read-only. Redis and MongoDB containers are included; SQLite files are added explicitly.", 12, fg: PageKit.Muted)));
            return;
        }

        DatabaseStatus.Text = $"{dbs.Count(i => i.Kind != BackupSourceKind.Redis)} database(s) · {dbs.Count(i => i.Kind == BackupSourceKind.Redis)} cache(s) · probes are read-only";
        foreach (IGrouping<bool, ProtectedItem> group in dbs.GroupBy(i => i.Kind == BackupSourceKind.Redis))
        {
            var card = new StackPanel { Spacing = 0 };
            card.Children.Add(PageKit.Text(group.Key ? "CACHES" : "DATABASES", 10, true, PageKit.Muted, wrap: false));
            foreach (ProtectedItem item in group.OrderBy(i => i.Name, StringComparer.OrdinalIgnoreCase))
            {
                SafetyAssessment assessment = DataSafety.Assess(item, DateTimeOffset.UtcNow);
                var row = new StackPanel { Spacing = 2 };
                var head = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
                head.Children.Add(PageKit.Text(item.Name, 13, true, wrap: false));
                head.Children.Add(PageKit.Text(item.Kind.ToString(), 10, true, PageKit.Muted, wrap: false));
                bool optionalCache = item.Kind == BackupSourceKind.Redis && item.SetId is null;
                head.Children.Add(PageKit.Text(optionalCache ? "Optional · cache" : $"{assessment.Grade} · {assessment.Reason}", 10, true,
                    optionalCache ? PageKit.Muted : assessment.Grade is SafetyGrade.A or SafetyGrade.B ? PageKit.Good : assessment.Grade == SafetyGrade.C ? PageKit.Warn : PageKit.Bad, wrap: false));
                head.Children.Add(PageKit.Text(item.SizeBytes is { } size ? PageKit.Bytes(size) : "size unknown", 10, fg: PageKit.Muted, wrap: false));
                row.Children.Add(head);
                var actions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
                if (item.SetId is null) actions.Children.Add(SmallButton("Add to set…", () => NewSetAsync(item)));
                actions.Children.Add(SmallButton("Probe now", () => ProbeDatabaseAsync(item)));
                actions.Children.Add(SmallButton("Open Databases page", () =>
                {
                    App.MainWindowInstance?.NavigateTo("databases", item.HostId);
                    return Task.CompletedTask;
                }));
                row.Children.Add(actions);
                card.Children.Add(row);
            }
            DatabasesPanel.Children.Add(PageKit.Card(card));
        }
    }

    private async Task ProbeDatabaseAsync(ProtectedItem item)
    {
        if (_demo is not null)
        {
            ShowTextDialog("Probe — " + item.Name, item.Kind == BackupSourceKind.Redis
                ? "Status: healthy (read-only demo)\nVersion: 7.4.1\nUsed memory: 48.2 MB / no maxmemory\nEviction policy: noeviction · evicted 0\nPersistence: RDB enabled · last save ok\nClients: 12"
                : "Status: healthy (read-only demo)\nVersion: 16.4\nUptime: 12d 4h\nConnections: 18 / 100\nCache hit ratio: 99.2%\nSize: 2.0 GB");
            return;
        }

        HostCardViewModel? host = HostFor(item.HostId);
        if (host is null || !_databases.TryGetValue(host.Id, out List<DatabaseTarget>? targets)) return;
        DatabaseTarget? target = targets.FirstOrDefault(t => string.Equals(t.Name, item.Name, StringComparison.OrdinalIgnoreCase)
            || string.Equals(t.ContainerId, item.Name, StringComparison.OrdinalIgnoreCase));
        if (target is null)
        {
            ShowStatus("Database not found", "Refresh the host; the target may have been removed.", InfoBarSeverity.Warning);
            return;
        }

        string command = target.Kind switch
        {
            DbKind.Postgres => PostgresProbe.Command(target, host.Config.ElevationMode),
            DbKind.MariaDb => MariaDbProbe.Command(target, host.Config.ElevationMode),
            DbKind.Redis => RedisProbe.Command(target, host.Config.ElevationMode),
            DbKind.Mongo => MongoProbe.Command(target, host.Config.ElevationMode),
            _ => SqliteProbe.Command(target, host.Config.ElevationMode)
        };
        CommandExecutionResult result = await PageKit.Quiet(host, command, 60);
        DatabaseProbeResult probe = target.Kind switch
        {
            DbKind.Postgres => PostgresProbe.Parse(result.CombinedOutput, target),
            DbKind.MariaDb => MariaDbProbe.Parse(result.CombinedOutput, target),
            DbKind.Redis => RedisProbe.Parse(result.CombinedOutput, target),
            DbKind.Mongo => MongoProbe.Parse(result.CombinedOutput, target),
            _ => SqliteProbe.Parse(result.CombinedOutput, target)
        };
        var lines = new List<string>
        {
            $"Status: {probe.Status}",
            probe.Version.Length > 0 ? "Version: " + probe.Version : "",
            probe.Uptime is { } up ? $"Uptime: {PageKit.Duration((long)up.TotalSeconds)}" : "",
            probe.Connections.Maximum is > 0 ? $"Connections: {probe.Connections.Active} / {probe.Connections.Maximum}" : "",
            probe.Cache.Ratio is { } hit ? $"Cache hit ratio: {hit:0.0}%" : "",
            probe.Storage.DatabaseBytes is long bytes && bytes > 0 ? $"Size: {PageKit.Bytes(bytes)}" : "",
            probe.Redis is { } redis ? $"Memory: {(redis.UsedBytes is { } used ? PageKit.Bytes(used) : "unknown")} · eviction {redis.Policy} · persistence {(redis.PersistenceEnabled ? "on" : "off")}" : "",
            probe.Error is { Length: > 0 } ? "Error: " + probe.Error : ""
        };
        ShowTextDialog("Probe — " + item.Name, string.Join('\n', lines.Where(l => l.Length > 0)));
    }

    private void RenderLegacy()
    {
        List<(HostCardViewModel Host, LegacyDumpInfo Dump)> dumps = [];
        foreach (KeyValuePair<Guid, BackupInventory> entry in _inventory)
        {
            HostCardViewModel? host = HostFor(entry.Key.ToString());
            if (host is null) continue;
            foreach (LegacyDumpInfo dump in entry.Value.LegacyDumps) dumps.Add((host, dump));
        }

        if (dumps.Count == 0)
        {
            LegacyBanner.Visibility = Visibility.Collapsed;
            return;
        }

        LegacyBanner.Visibility = Visibility.Visible;
        LegacyTitle.Text = $"{dumps.Count} legacy dump(s) found";
        LegacyText.Text = "These dumps aren't encrypted or off-site. Create a backup set to replace them. OpsDesk never deletes them automatically.";
        LegacyPanel.Children.Clear();
        foreach ((HostCardViewModel host, LegacyDumpInfo dump) in dumps.Take(8))
            LegacyPanel.Children.Add(PageKit.Text($"{host.Name} · {dump.Path} · {PageKit.Bytes(dump.Bytes)} · {dump.ModifiedUtc.ToLocalTime():dd MMM HH:mm}", 11, fg: PageKit.Muted));
    }

    private async Task NewSetAsync(ProtectedItem? prefill = null)
    {
        HostCardViewModel? host = prefill is not null ? App.ViewModel.AllHosts.FirstOrDefault(h => h.Id.ToString() == prefill.HostId) : ScopeHost() ?? App.ViewModel.AllHosts.FirstOrDefault();
        if (host is null)
        {
            ShowStatus("Add a host first", "A backup set is installed on a Linux host. Add one from the dashboard.", InfoBarSeverity.Warning);
            return;
        }

        List<DetectedBackupItem> detected = DetectedFor(host);
        BackupSetEditorResult? result = await BackupSetEditorDialog.ShowAsync(XamlRoot, host, detected, null, prefill);
        if (result is null) return;
        foreach ((Guid id, RepositoryCredentials credential) in result.Credentials) Secrets[id] = credential;
        App.BackupSets.Upsert(result.Set);
        await InstallSetAsync(host, result.Set, result.Credentials);
    }

    private async Task EditSetAsync(BackupSet set)
    {
        HostCardViewModel? host = App.ViewModel.AllHosts.FirstOrDefault(h => h.Id == set.HostId);
        if (host is null) return;
        BackupSetEditorResult? result = await BackupSetEditorDialog.ShowAsync(XamlRoot, host, DetectedFor(host), set, null);
        if (result is null) return;
        foreach ((Guid id, RepositoryCredentials credential) in result.Credentials) Secrets[id] = credential;
        bool update = App.BackupSets.Get(result.Set.Id) is not null;
        App.BackupSets.Upsert(result.Set);
        await InstallSetAsync(host, result.Set, result.Credentials, update);
    }

    private List<DetectedBackupItem> DetectedFor(HostCardViewModel host)
    {
        List<DetectedBackupItem> detected = [];
        if (_demo is not null)
        {
            foreach (ProtectedItem item in _demo.Items)
                detected.Add(new(item.HostId, item.HostName, item.Name, item.Kind, item.SizeBytes, Volume: item.Kind == BackupSourceKind.Volume ? item.Name : ""));
            return detected;
        }

        if (_inventory.TryGetValue(host.Id, out BackupInventory? inventory))
        {
            foreach (DetectedVolumeInfo v in inventory.Volumes) detected.Add(new(host.Id.ToString(), host.Name, v.Name, BackupSourceKind.Volume, v.Bytes, Volume: v.Name));
            foreach (DetectedPathInfo p in inventory.Paths) detected.Add(new(host.Id.ToString(), host.Name, p.Path, BackupSourceKind.Path, null, Path: p.Path));
        }

        if (_databases.TryGetValue(host.Id, out List<DatabaseTarget>? dbs))
        {
            foreach (DatabaseTarget db in dbs)
            {
                BackupSourceKind kind = db.Kind switch
                {
                    DbKind.Postgres => BackupSourceKind.Postgres,
                    DbKind.MariaDb => BackupSourceKind.MariaDb,
                    DbKind.Redis => BackupSourceKind.Redis,
                    DbKind.Mongo => BackupSourceKind.Mongo,
                    _ => BackupSourceKind.Sqlite
                };
                detected.Add(new(host.Id.ToString(), host.Name, db.Name, kind, null, db.ContainerId ?? "", db.Database ?? "", db.FilePath ?? "", Cache: db.Kind == DbKind.Redis));
            }
        }

        detected.Add(new(host.Id.ToString(), host.Name, "host-config", BackupSourceKind.HostConfig, null));
        return detected;
    }

    private async Task InstallSetAsync(HostCardViewModel host, BackupSet set, IReadOnlyDictionary<Guid, RepositoryCredentials> credentials, bool update = false)
    {
        string preview = BackupSetCommands.BuildPreview(set);
        if (!await PageKit.ConfirmScriptAsync(XamlRoot, $"Install “{set.Name}” on {host.Name}", "Creates the files below. Repository passwords and cloud credentials are written only to root-only files on the host; they are never shown in Activity or the log.", preview, "Install backup set", false)) return;

        string script = BackupSetCommands.BuildInstallScript(set, credentials, host.Config.ElevationMode, installTool: true, preserveExistingCredentials: update);
        // The install script embeds secrets, so it is executed quietly and never written to Activity.
        var viewer = new OutputViewerDialog($"Install backup set — {set.Name}", ct => PageKit.Quiet(host, script, 600, ct));
        await viewer.ShowAsync();
        App.Activity.Append(new OpsDesk.Core.Activity.ActivityEntry(DateTimeOffset.UtcNow, host.Name, $"Installed backup set {set.Name}", true, 0, 0, $"{set.Sources.Count} source(s), {set.Repositories.Count} repository(ies)"));
        await RefreshAsync();
    }

    private async Task RunSetAsync(BackupSet set)
    {
        HostCardViewModel? host = App.ViewModel.AllHosts.FirstOrDefault(h => h.Id == set.HostId);
        if (host is null)
        {
            ShowStatus("Host unavailable", "The set's host is not configured in OpsDesk.", InfoBarSeverity.Warning);
            return;
        }

        string command = set.RunLocation == BackupRunLocation.Host
            ? BackupSetCommands.RunNowScript(set, host.Config.ElevationMode)
            : $"set -a; . {RemoteActionCommands.ShellQuote(BackupSetCommands.EnvPath(set, set.Repositories.First()))}; set +a; export HOME=/root; {BackupSetCommands.BuildBackupScript(set)}";
        if (!await PageKit.ConfirmScriptAsync(XamlRoot, $"Back up now — {set.Name}", $"Runs the set on {host.Name}. It may take a long time and load the disk and network. Every repository, source and retention command is in the script.", command, "Back up now", false)) return;
        CommandExecutionResult? last = null;
        var viewer = new OutputViewerDialog("Backup — " + set.Name, async ct => last = await PageKit.Quiet(host, command, 3600, ct));
        await viewer.ShowAsync();
        bool ok = last?.Success == true;
        set.LastRunUtc = DateTimeOffset.UtcNow;
        set.LastRunOk = ok;
        set.LastRunSummary = ok ? "Started from OpsDesk" : "Failed";
        App.BackupSets.Upsert(set);
        App.BackupSets.RecordRun(new BackupRunRecord
        {
            SetId = set.Id,
            SetName = set.Name,
            HostId = set.HostId.ToString(),
            HostName = set.HostName,
            Kind = "backup",
            Success = ok,
            FinishedUtc = DateTimeOffset.UtcNow,
            Summary = ok ? "Run completed" : "Run failed"
        });
        App.Activity.Append(new OpsDesk.Core.Activity.ActivityEntry(DateTimeOffset.UtcNow, host.Name, $"Backup run {set.Name}", ok, last?.ExitCode, 0, ok ? "completed" : "failed"));
        await RefreshAsync();
    }

    private async Task DryRunAsync(BackupSet set)
    {
        HostCardViewModel? host = App.ViewModel.AllHosts.FirstOrDefault(h => h.Id == set.HostId);
        if (host is null) return;
        string preview = BackupSetCommands.BuildPreview(set);
        string script = BackupSetCommands.BuildDryRunScript(set, host.Config.ElevationMode);
        if (!await PageKit.ConfirmScriptAsync(XamlRoot, $"Dry run — {set.Name}", "Reads the sources and prints what would be included. No snapshot is written.", preview + "\n--- dry run ---\n" + script, "Dry run", false)) return;
        await new OutputViewerDialog("Dry run — " + set.Name, ct => PageKit.Quiet(host, script, 900, ct)).ShowAsync();
    }

    private async Task UninstallAsync(BackupSet set)
    {
        HostCardViewModel? host = App.ViewModel.AllHosts.FirstOrDefault(h => h.Id == set.HostId);
        if (host is null) return;
        string command = BackupSetCommands.BuildRemoveScript(set, host.Config.ElevationMode);
        if (!await PageKit.ConfirmScriptAsync(XamlRoot, $"Uninstall {set.Name}?", "Disables and removes the systemd units. Repository data, passwords and configuration are kept so nothing becomes unrecoverable. The set is removed from OpsDesk.", command, "Uninstall", true)) return;
        await new OutputViewerDialog("Uninstall — " + set.Name, ct => PageKit.Quiet(host, command, 120, ct)).ShowAsync();
        App.BackupSets.Remove(set.Id);
        App.Activity.Append(new OpsDesk.Core.Activity.ActivityEntry(DateTimeOffset.UtcNow, host.Name, $"Uninstalled backup set {set.Name}", true, 0, 0, "repository and data kept"));
        await RefreshAsync();
    }

    private void OnNewSetClick(object sender, RoutedEventArgs e) => UiSafe.Fire(NewSetAsync(), nameof(OnNewSetClick));

    private void OnBackupNowClick(object sender, RoutedEventArgs e) => UiSafe.Fire(BackupNowPickAsync(), nameof(OnBackupNowClick));

    private async Task BackupNowPickAsync()
    {
        IReadOnlyList<BackupSet> sets = _demo?.Sets ?? App.BackupSets.List().Where(s => ScopeHosts().Any(h => h.Id == s.HostId)).ToList();
        if (sets.Count == 0) { await NewSetAsync(); return; }
        if (sets.Count == 1) { await RunSetAsync(sets[0]); return; }
        var combo = new ComboBox { Header = "Backup set", HorizontalAlignment = HorizontalAlignment.Stretch };
        foreach (BackupSet candidate in sets) combo.Items.Add(new ComboBoxItem { Content = $"{candidate.Name} · {candidate.HostName}", Tag = candidate });
        combo.SelectedIndex = 0;
        var dlg = new ContentDialog { XamlRoot = XamlRoot, Title = "Back up now", Content = combo, PrimaryButtonText = "Continue", CloseButtonText = "Cancel", DefaultButton = ContentDialogButton.Primary };
        if (await DialogGate.ShowAsync(dlg) == ContentDialogResult.Primary && combo.SelectedItem is ComboBoxItem { Tag: BackupSet set })
            await RunSetAsync(set);
    }

    private void OnPageKeyDown(object sender, KeyRoutedEventArgs e)
    {
        bool textFocus = FocusManager.GetFocusedElement(XamlRoot) is TextBox;
        if (e.Key == VirtualKey.R && (Microsoft.UI.Input.InputKeyboardSource.GetKeyStateForCurrentThread(VirtualKey.Control) & Windows.UI.Core.CoreVirtualKeyStates.Down) != 0)
        {
            e.Handled = true;
            UiSafe.Fire(RefreshAsync(), "BackupCtrlR");
            return;
        }
        if (e.Key == VirtualKey.N && (Microsoft.UI.Input.InputKeyboardSource.GetKeyStateForCurrentThread(VirtualKey.Control) & Windows.UI.Core.CoreVirtualKeyStates.Down) != 0)
        {
            e.Handled = true;
            UiSafe.Fire(NewSetAsync(), "BackupCtrlN");
            return;
        }
        if (textFocus) return;
        switch (e.Key)
        {
            case VirtualKey.Down:
                MoveSelection(1);
                e.Handled = true;
                break;
            case VirtualKey.Up:
                MoveSelection(-1);
                e.Handled = true;
                break;
            case VirtualKey.Enter:
                if (_selectedRow >= 0 && _selectedRow < _overviewRows.Count && _overviewRows[_selectedRow].Tag is ProtectedItem item)
                    ShowItemDetails(item, DataSafety.Assess(item, DateTimeOffset.UtcNow));
                e.Handled = true;
                break;
            case VirtualKey.B:
                if (SelectedItem() is { } b && Guid.TryParse(b.SetId, out Guid bId) && App.BackupSets.Get(bId) is { } bSet) UiSafe.Fire(RunSetAsync(bSet), "BackupKeyB");
                break;
            case VirtualKey.T:
                if (SelectedItem() is { } t && Guid.TryParse(t.SetId, out Guid tId) && App.BackupSets.Get(tId) is { } tSet) UiSafe.Fire(PlanRestoreAsync(tSet, t, RestoreMode.Test), "BackupKeyT");
                break;
            case VirtualKey.R:
                if (SelectedItem() is { } r && Guid.TryParse(r.SetId, out Guid rId) && App.BackupSets.Get(rId) is { } rSet) UiSafe.Fire(PlanRestoreAsync(rSet, r, RestoreMode.NewTarget), "BackupKeyR");
                break;
            case (VirtualKey)191:
                SearchBox.Focus(FocusState.Programmatic);
                e.Handled = true;
                break;
        }
    }

    private void MoveSelection(int delta)
    {
        if (_overviewRows.Count == 0) return;
        _selectedRow = Math.Clamp(_selectedRow + delta, 0, _overviewRows.Count - 1);
        SelectRow(_overviewRows[_selectedRow]);
        _overviewRows[_selectedRow].StartBringIntoView();
    }

    private ProtectedItem? SelectedItem() =>
        _selectedRow >= 0 && _selectedRow < _overviewRows.Count && _overviewRows[_selectedRow].Tag is ProtectedItem item ? item : _items.FirstOrDefault();

    private void ShowTextDialog(string title, string text)
    {
        var box = ScriptBox(text);
        box.MaxHeight = 460;
        var dlg = new ContentDialog { XamlRoot = XamlRoot, Title = title, Content = box, CloseButtonText = "Close" };
        UiSafe.Fire(DialogGate.ShowAsync(dlg), "BackupTextDialog");
    }

    private static string Trim(string text, int max) => text.Length <= max ? text : text[..max] + "\n… truncated";

    private void ShowStatus(string title, string message, InfoBarSeverity severity)
    {
        StatusBar.Title = title;
        StatusBar.Message = message;
        StatusBar.Severity = severity;
        StatusBar.IsOpen = true;
    }
}
