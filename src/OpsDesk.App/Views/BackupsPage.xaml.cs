using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using OpsDesk.App.ViewModels;
using OpsDesk.Core.Abstractions;
using OpsDesk.Core.Activity;
using OpsDesk.Core.Backups;
using OpsDesk.Core.Databases;
using OpsDesk.Core.Models;
using static OpsDesk.App.Views.RowKit;

namespace OpsDesk.App.Views;

/// <summary>
/// Data &amp; Backups. This page reads the hosts, draws what the Rust core says about the result and runs what the user confirms.
/// Grades, counts, wording, commands and restore plans all come from the core.
/// </summary>
public sealed partial class BackupsPage : Page
{
    private static Guid? _lastScopeHost;
    private static BackupDebugState _debug = BackupDebug.FromEnvironment();
    private static readonly Dictionary<Guid, RepositoryCredentials> Secrets = [];

    private Dictionary<Guid, HostData> _hosts = [];
    private List<ProtectedItem> _items = [];
    private BackupOverview? _overview;
    private BackupDebugData? _demo;
    private BackupFilter? _filter;
    private Guid? _navHostId;
    private int _generation;
    private bool _filling;
    private bool _reading;

    /// <summary>What one read of a host found.</summary>
    private sealed record HostData(HostCardViewModel Host, BackupInventory Inventory, IReadOnlyList<DatabaseTarget> Databases, string Error = "");

    public BackupsPage()
    {
        InitializeComponent();
        Loaded += (_, _) =>
        {
            _filling = true;
            FillScope();
            FillDebug();
            RestoreModes.SelectedIndex = Math.Max(0, RestoreModes.SelectedIndex);
            _filling = false;
            ShowPrerequisites();
            UiSafe.Fire(RefreshAsync(), "BackupsLoaded");
        };
        // A read that is still running must not draw on a page that is gone.
        Unloaded += (_, _) => _generation++;
    }

    protected override void OnNavigatedTo(Microsoft.UI.Xaml.Navigation.NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        _navHostId = HostNav.Parse(e.Parameter);
    }

    // ---- Hosts and sets ----

    private HostCardViewModel? ScopeHost() => PageKit.SelectedHost(ScopeCombo);

    private IReadOnlyList<HostCardViewModel> ScopeHosts() => ScopeHost() is { } host ? [host] : App.ViewModel.AllHosts.ToList();

    private static HostCardViewModel? HostOf(BackupSet set) => App.ViewModel.AllHosts.FirstOrDefault(h => h.Id == set.HostId);

    private IReadOnlyList<BackupSet> Sets()
    {
        if (_demo is not null) return _demo.Sets;
        HashSet<Guid> scope = ScopeHosts().Select(h => h.Id).ToHashSet();
        return App.BackupSets.List().Where(s => scope.Contains(s.HostId)).ToList();
    }

    private BackupSet? SetOf(ProtectedItem item) =>
        Guid.TryParse(item.SetId, out Guid id) ? Sets().FirstOrDefault(s => s.Id == id) : null;

    private void FillScope()
    {
        Guid? wanted = _navHostId ?? _lastScopeHost;
        ScopeCombo.Items.Clear();
        ScopeCombo.Items.Add(new ComboBoxItem { Content = "All hosts" });
        ScopeCombo.SelectedIndex = 0;
        foreach (HostCardViewModel host in App.ViewModel.AllHosts)
        {
            ScopeCombo.Items.Add(new ComboBoxItem { Content = host.Name, Tag = host });
            if (host.Id == wanted) ScopeCombo.SelectedIndex = ScopeCombo.Items.Count - 1;
        }
    }

    private void FillDebug()
    {
        if (!BackupDebug.Enabled || DebugCombo.Items.Count > 0) return;
        DebugCombo.Visibility = Visibility.Visible;
        foreach (BackupDebugState state in BackupDebug.States) DebugCombo.Items.Add(state.ToString());
        DebugCombo.SelectedItem = _debug.ToString();
    }

    private void ShowPrerequisites()
    {
        ContextNavHost.Children.Clear();
        if (_debug == BackupDebugState.None && PageKit.BuildPrerequisiteBanner("backups", XamlRoot, ScopeHost()?.Id) is { } banner) ContextNavHost.Children.Add(banner);
        ContextNavHost.Visibility = ContextNavHost.Children.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    private void OnDebugChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_filling || DebugCombo.SelectedItem is not string state) return;
        _debug = Enum.Parse<BackupDebugState>(state);
        ShowPrerequisites();
        UiSafe.Fire(RefreshAsync(), nameof(OnDebugChanged));
    }

    private void OnScopeChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_filling) return;
        _lastScopeHost = ScopeHost()?.Id;
        _navHostId = null;
        ShowPrerequisites();
        UiSafe.Fire(RefreshAsync(), nameof(OnScopeChanged));
    }

    private void OnRefreshClick(object sender, RoutedEventArgs e) => UiSafe.Fire(RefreshAsync(force: true), nameof(OnRefreshClick));
    private void OnNewSetClick(object sender, RoutedEventArgs e) => UiSafe.Fire(NewSetAsync(), nameof(OnNewSetClick));

    private void OnFindInvoked(KeyboardAccelerator sender, KeyboardAcceleratorInvokedEventArgs e)
    {
        Tabs.SelectedItem = OverviewTab;
        SearchBox.Focus(FocusState.Keyboard);
        e.Handled = true;
    }

    private void OnTabChanged(SelectorBar sender, SelectorBarSelectionChangedEventArgs e)
    {
        if (OverviewView is null || RestoreView is null) return;
        foreach ((SelectorBarItem tab, UIElement view) in new (SelectorBarItem, UIElement)[]
            { (OverviewTab, OverviewView), (SetsTab, SetsView), (SnapshotsTab, SnapshotsView), (RestoreTab, RestoreView) })
            view.Visibility = sender.SelectedItem == tab ? Visibility.Visible : Visibility.Collapsed;
        // Snapshots are read over SSH, so only when someone looks at them.
        if (sender.SelectedItem == SnapshotsTab && !_snapshotsLoaded) UiSafe.Fire(LoadSnapshotsAsync(), "SnapshotsTab");
    }

    // ---- Reading ----

    /// <param name="force">Also ask servers that are known to be offline.</param>
    private async Task RefreshAsync(bool force = false)
    {
        int generation = ++_generation;
        Busy.Visibility = Visibility.Visible;
        StatusBar.IsOpen = false;
        try
        {
            _demo = BackupDebug.Enabled && _debug != BackupDebugState.None ? BackupDebug.Create(_debug, DateTimeOffset.UtcNow) : null;
            if (_demo is not null)
            {
                HostCardViewModel host = new(new HostConfig { Id = Guid.Parse(BackupDebug.DemoHostId), Name = BackupDebug.DemoHostName, Hostname = "192.0.2.10" });
                _hosts = new() { [host.Id] = new(host, _demo.Inventory, []) };
                _items = [.. _demo.Items];
                Render();
                if (_demo.Notices.Count > 0) ShowStatus(_demo.Title, string.Join(" ", _demo.Notices), InfoBarSeverity.Warning);
                return;
            }

            // Show the saved sets and the previous findings at once; an offline host takes a while to give up.
            IReadOnlyList<HostCardViewModel> hosts = ScopeHosts();
            _hosts = _hosts.Values.Where(data => hosts.Any(h => h.Id == data.Host.Id)).ToDictionary(data => data.Host.Id);
            _reading = hosts.Count > 0;
            BuildItems();

            using SemaphoreSlim gate = new(3);
            HostData[] found = await Task.WhenAll(hosts.Select(async host =>
            {
                await gate.WaitAsync();
                try
                {
                    if (force) return await ReadHostAsync(host);
                    return (host.OfflineReason is null ? await host.ReadOrOfflineAsync(ReadHostAsync(host)) : null) ?? new(host, new(), [], host.OfflineReason ?? "");
                }
                finally { gate.Release(); }
            }));
            if (generation != _generation) return;

            _hosts = found.ToDictionary(data => data.Host.Id);
            _reading = false;
            BuildItems();
        }
        catch (Exception ex) when (generation == _generation)
        {
            ShowStatus("Could not read the backup state", PageKit.Why(ex), InfoBarSeverity.Error);
        }
        finally
        {
            if (generation == _generation) Busy.Visibility = Visibility.Collapsed;
        }
    }

    private void BuildItems()
    {
        _items = [.. BackupCoverage.Build(Sets(), _hosts.Values.SelectMany(Detected), App.BackupSets.LastBackupUtc)];
        Render();
    }

    private static async Task<HostData> ReadHostAsync(HostCardViewModel host)
    {
        try
        {
            CommandExecutionResult inventory = await PageKit.Quiet(host, BackupInventory.Command(host.Config.ElevationMode), 90);
            if (!inventory.Success && inventory.StdOut.Length == 0)
                return new(host, new(), [], inventory.CombinedOutput.Trim().Split('\n')[0] is { Length: > 0 } reason ? reason : "no answer");
            CommandExecutionResult databases = await PageKit.Quiet(host, DatabaseDiscovery.Command(host.Config.ElevationMode), 60);
            await BackupStatusReader.UpdateAsync(host);
            string error = inventory.Success ? "" : OpsDesk.Core.Fleet.Reachability.Explain(inventory.CombinedOutput.Trim().Split('\n')[0]);
            return new(host, BackupInventory.Parse(inventory.StdOut), DatabaseDiscovery.Parse(databases.StdOut), error);
        }
        catch (Exception ex)
        {
            return new(host, new(), [], PageKit.Why(ex));
        }
    }

    /// <summary>Everything on a host that can be backed up.</summary>
    private static IEnumerable<DetectedBackupItem> Detected(HostData data)
    {
        string id = data.Host.Id.ToString(), name = data.Host.Name;
        foreach (DetectedVolumeInfo v in data.Inventory.Volumes) yield return new(id, name, v.Name, BackupSourceKind.Volume, v.Bytes, Volume: v.Name);
        foreach (DetectedPathInfo p in data.Inventory.Paths) yield return new(id, name, p.Path, BackupSourceKind.Path, null, Path: p.Path);
        foreach (DatabaseTarget db in data.Databases)
        {
            BackupSourceKind kind = db.Kind switch
            {
                DbKind.Postgres => BackupSourceKind.Postgres,
                DbKind.MariaDb => BackupSourceKind.MariaDb,
                DbKind.Redis => BackupSourceKind.Redis,
                DbKind.Mongo => BackupSourceKind.Mongo,
                _ => BackupSourceKind.Sqlite
            };
            // By name: an update of the stack makes a new container with a new id.
            string container = db.Source == DatabaseSourceKind.Container ? db.Name : "";
            yield return new(id, name, db.Name, kind, null, container, db.Database ?? "", db.FilePath ?? "", Cache: db.Kind == DbKind.Redis);
        }

        if (data.Error.Length == 0) yield return new(id, name, "host-config", BackupSourceKind.HostConfig, null);
    }

    // ---- Overview ----

    private void Render()
    {
        IReadOnlyList<BackupSet> sets = Sets();
        _overview = BackupOverview.Create(_items, sets, DateTimeOffset.UtcNow);
        SubText.Text = App.ViewModel.AllHosts.Count == 0 && _demo is null ? "Add a host to see what is and is not backed up." : _reading ? $"{_overview.Headline} · reading hosts…" : _hosts.Count > 0 && _hosts.Values.All(data => data.Error.Length > 0) ? (_hosts.Count == 1 ? "The server could not be read." : "None of the servers could be read.") : _overview.Headline;
        bool anyHost = App.ViewModel.AllHosts.Count > 0 || _demo is not null;
        Body.Visibility = anyHost ? Visibility.Visible : Visibility.Collapsed;
        NewSetButton.IsEnabled = RefreshButton.IsEnabled = anyHost;
        RenderRunMenu(sets);
        RenderFilters();
        RenderRows();
        RenderSets(sets);
        RenderScriptBar(sets);
        RenderAdoptions();
        RenderLegacy();
        FillSnapshotPicker(sets);
        FillRestoreForm(sets);
    }

    private void RenderFilters()
    {
        FilterPanel.Children.Clear();
        foreach (BackupFilterCount filter in _overview!.Filters)
        {
            var content = new StackPanel();
            content.Children.Add(PageKit.Text(_items.Count == 0 ? "–" : filter.Count.ToString(), 22, true, Brush(filter.Tone), wrap: false));
            content.Children.Add(PageKit.Text(filter.Label, 12, wrap: false));
            var button = new Microsoft.UI.Xaml.Controls.Primitives.ToggleButton
            {
                Content = content,
                IsChecked = _filter == filter.Id,
                Margin = new Thickness(0, 0, 8, 8),
                HorizontalAlignment = HorizontalAlignment.Stretch,
                VerticalAlignment = VerticalAlignment.Stretch,
                HorizontalContentAlignment = HorizontalAlignment.Left
            };
            // The number keeps its status colour; the frame shows which filter is on.
            button.Resources["ToggleButtonBackgroundChecked"] = button.Resources["ToggleButtonBackgroundCheckedPointerOver"] = Resource("SubtleFillColorSecondaryBrush");
            button.Resources["ToggleButtonForegroundChecked"] = button.Resources["ToggleButtonForegroundCheckedPointerOver"] = Resource("TextFillColorPrimaryBrush");
            button.Resources["ToggleButtonBorderBrushChecked"] = button.Resources["ToggleButtonBorderBrushCheckedPointerOver"] = Resource("AccentFillColorDefaultBrush");
            AutomationProperties.SetName(button, $"{filter.Label}: {filter.Count}");
            button.Click += (_, _) =>
            {
                _filter = _filter == filter.Id ? null : filter.Id;
                foreach (Microsoft.UI.Xaml.Controls.Primitives.ToggleButton other in FilterPanel.Children.OfType<Microsoft.UI.Xaml.Controls.Primitives.ToggleButton>())
                    other.IsChecked = other == button && _filter is not null;
                RenderRows();
            };
            FilterPanel.Children.Add(button);
        }
    }

    private void OnSearchChanged(AutoSuggestBox sender, AutoSuggestBoxTextChangedEventArgs e) => RenderRows();

    private void RenderRows()
    {
        if (_overview is null) return;
        OverviewPanel.Children.Clear();
        string search = SearchBox.Text.Trim();
        List<BackupRow> rows = _overview.Rows.Where(row => (_filter is not { } filter || row.Filters.Contains(filter))
            && (search.Length == 0 || new[] { _items[row.Index].Name, row.HostName, row.Category, row.Details }.Any(text => text.Contains(search, StringComparison.OrdinalIgnoreCase)))).ToList();
        foreach (HostData failed in _hosts.Values.Where(data => data.Error.Length > 0))
            OverviewPanel.Children.Add(PageKit.Card(Line(Tone.Bad, Lines($"{failed.Host.Name} could not be read", "", Tone.Bad, failed.Error + " What you see about this host is what OpsDesk knew before."),
                Action("Try again", () => RefreshAsync(force: true), $"Read {failed.Host.Name} again"), new MenuFlyout(), failed.Host.Name)));
        if (rows.Count == 0 && _items.Count == 0 && _hosts.Count > 0 && _hosts.Values.All(data => data.Error.Length > 0)) return;
        if (rows.Count == 0)
        {
            OverviewPanel.Children.Add(_items.Count == 0 && _reading ? Empty("Reading your hosts…", "Looking for databases, Docker volumes and app folders.")
                : _items.Count == 0
                ? Empty("Nothing found to back up yet", "OpsDesk looks for databases, Docker volumes and app folders on your hosts.")
                : Empty("Nothing matches", "Clear the search or the filter to see everything."));
            return;
        }

        foreach (IGrouping<(string HostName, string Category), BackupRow> group in rows.GroupBy(row => (row.HostName, row.Category)))
        {
            var card = new StackPanel { Spacing = 12 };
            card.Children.Add(PageKit.Text($"{group.Key.Category} on {group.Key.HostName}", 13, true, wrap: false));
            foreach (BackupRow row in group) card.Children.Add(BuildRow(row));
            OverviewPanel.Children.Add(PageKit.Card(card));
        }
    }

    private Grid BuildRow(BackupRow row)
    {
        ProtectedItem item = _items[row.Index];
        BackupSet? set = SetOf(item);
        var menu = new MenuFlyout();
        Button action;
        if (set is null)
        {
            action = Action("Back up…", () => NewSetAsync(item), $"Create a backup set for {item.Name}");
        }
        else
        {
            // After a failed or missing backup a new one comes first; there may be nothing good to restore.
            bool again = row.Filters.Contains(BackupFilter.Failed) || item.LastSnapshotUtc is null;
            Func<Task> backUp = () => RunSetAsync(set), test = () => OpenRestoreAsync(set, item, RestoreMode.Test);
            action = again ? Action("Back up now", backUp, $"Back up {item.Name} now") : Action("Test restore", test, $"Test a restore of {item.Name}");
            Add(menu, again ? "Test restore" : "Back up now", again ? test : backUp);
            Add(menu, "Restore…", () => OpenRestoreAsync(set, item, RestoreMode.NewTarget));
            Add(menu, "Show snapshots", () => ShowSnapshotsAsync(set));
        }

        if (row.Category is "Databases" or "Caches") Add(menu, "Open in Databases", () => App.MainWindowInstance?.NavigateTo("databases", item.HostId));
        Add(menu, "Details", () => ShowDetailsAsync(item, row));

        var text = new StackPanel { Spacing = 1 };
        text.Children.Add(Trimmed(item.Name, 14, true));
        text.Children.Add(PageKit.Text(row.Status, 12, fg: Brush(row.Tone)));
        text.Children.Add(PageKit.Text(row.Details, 12, fg: PageKit.Muted));
        return Line(row.Tone, text, action, menu, item.Name);
    }

    private async Task ShowDetailsAsync(ProtectedItem item, BackupRow row)
    {
        var panel = new StackPanel { Spacing = 8, MinWidth = 460 };
        panel.Children.Add(PageKit.Text(row.Grade.Length > 0 ? $"Grade {row.Grade}: {row.Status}" : row.Status, 15, true, Brush(row.Tone)));
        panel.Children.Add(PageKit.Text($"{item.HostName} · {row.Details}", 12, fg: PageKit.Muted));
        foreach (string issue in row.Issues) panel.Children.Add(PageKit.Text("• " + issue));
        static string When(DateTimeOffset? time) => time is { } t ? t.ToLocalTime().ToString("d MMM yyyy HH:mm") : "never";
        panel.Children.Add(PageKit.Text($"Last snapshot: {When(item.LastSnapshotUtc)}\nLast repository check: {When(item.LastCheckUtc)}\nLast tested restore: {When(item.LastRestoreVerifiedUtc)}"));
        if (SetOf(item) is { } set && set.Sources.FirstOrDefault(s => s.DisplayName == item.Name) is { } source && BackupSetCommands.IsStreamed(source))
        {
            panel.Children.Add(PageKit.Text("How it is dumped", 13, true));
            panel.Children.Add(Code(string.Join("\n", BackupSetCommands.DumpPipelines(source, set).Select(p => p.Command))));
        }

        await ShowAsync(item.Name, panel);
    }

    private void RenderLegacy()
    {
        var dumps = _hosts.Values.SelectMany(data => data.Inventory.LegacyDumps.Select(dump => (data.Host, Dump: dump))).ToList();
        LegacyBar.IsOpen = dumps.Count > 0;
        LegacyBar.Title = dumps.Count == 1 ? "1 unencrypted dump found" : $"{dumps.Count} unencrypted dumps found";
        LegacyBar.Message = "A backup set can replace these. OpsDesk never deletes them.\n"
            + string.Join("\n", dumps.Take(5).Select(d => $"{d.Host.Name}: {d.Dump.Path} ({PageKit.Bytes(d.Dump.Bytes)}, {d.Dump.ModifiedUtc.ToLocalTime():d MMM yyyy})"))
            + (dumps.Count > 5 ? $"\nand {dumps.Count - 5} more" : "");
    }

    // ---- Running commands ----

    /// <summary>Runs a command on the set's host in the output window, as root. Null when it could not start.</summary>
    private async Task<CommandExecutionResult?> RunAsync(BackupSet set, string title, string command, int seconds, bool elevate = true)
    {
        if (_demo is not null)
        {
            ShowStatus("Demo", "This is demo data, so nothing was run.", InfoBarSeverity.Informational);
            return null;
        }

        if (HostOf(set) is not { } host)
        {
            ShowStatus("Host not found", $"{set.HostName} is no longer in OpsDesk.", InfoBarSeverity.Warning);
            return null;
        }

        CommandExecutionResult? result = null;
        await new OutputViewerDialog(title, async ct => result = await PageKit.Quiet(host, command, seconds, ct, elevate)) { XamlRoot = XamlRoot }.ShowAsync();
        return result;
    }

    /// <summary>Reads from a repository without a window. Its password file is readable by root only.</summary>
    private static async Task<CommandExecutionResult> ReadAsync(BackupSet set, string command) =>
        await PageKit.Quiet(HostOf(set) ?? throw new InvalidOperationException($"{set.HostName} is no longer in OpsDesk."), command, 120, elevate: true);

    private Task<bool> ConfirmAsync(string title, string text, string script, string button, bool risky = false, string? type = null) =>
        PageKit.ConfirmScriptAsync(XamlRoot, title, text, script, button, risky, type);

    private static void Log(BackupSet set, string action, bool ok, int? exitCode = 0, string detail = "") =>
        App.Activity.Append(new ActivityEntry(DateTimeOffset.UtcNow, set.HostName, action, ok, exitCode, 0, detail));

    private static void Record(BackupSet set, string kind, DateTimeOffset started, bool ok, string summary) =>
        App.BackupSets.RecordRun(new()
        {
            SetId = set.Id,
            SetName = set.Name,
            HostId = set.HostId.ToString(),
            HostName = set.HostName,
            Kind = kind,
            Trigger = "manual",
            StartedUtc = started,
            FinishedUtc = DateTimeOffset.UtcNow,
            Success = ok,
            Summary = summary
        });

    private void ShowStatus(string title, string message, InfoBarSeverity severity)
    {
        StatusBar.Title = title;
        StatusBar.Message = message;
        StatusBar.Severity = severity;
        StatusBar.IsOpen = true;
    }

    private Task ShowAsync(string title, UIElement content) => ShowTextAsync(XamlRoot, title, content);
}
