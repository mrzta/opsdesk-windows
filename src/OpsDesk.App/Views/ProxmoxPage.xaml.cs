using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using OpsDesk.App.ViewModels;
using OpsDesk.Core.Abstractions;
using OpsDesk.Core.Proxmox;

namespace OpsDesk.App.Views;

public sealed partial class ProxmoxPage : Page
{
    private static Guid? _lastHost;
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromSeconds(15) };
    private bool _filling;
    private bool _refreshing;
    private int _gen;
    private Guid? _shownHost;

    // Actions only run against the host whose inventory is actually on screen (a host switch mid-refresh leaves the old host's rows briefly).
    private HostCardViewModel? ShownHost => Host is { } h && h.Id == _shownHost ? h : null;
    public ProxmoxPage()
    {
        InitializeComponent();
        Results.Progress = Busy;
        _timer.Tick += (_, _) => UiSafe.Fire(RefreshAsync(silent: true), "ProxmoxTimer");
        Loaded += (_, _) =>
        {
            _filling = true;
            PageKit.FillHostPicker(HostCombo);
            if (!HostNav.Select(HostCombo, _navHostId)) PreferProxmoxHost();
            _filling = false;
            PageKit.PopulateContextNav(ContextNavHost, "proxmox", XamlRoot, Host?.Id);
            _timer.Start();
            UiSafe.Fire(RefreshAsync(), "ProxmoxLoaded");
        };
        Unloaded += (_, _) => _timer.Stop();
    }

    private Guid? _navHostId;

    protected override void OnNavigatedTo(Microsoft.UI.Xaml.Navigation.NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        _navHostId = HostNav.Parse(e.Parameter);
        if (_navHostId is { } id) _lastHost = id;
    }

    private HostCardViewModel? Host => PageKit.SelectedHost(HostCombo);

    private void PreferProxmoxHost()
    {
        for (int i = 0; i < HostCombo.Items.Count; i++)
        {
            if (HostCombo.Items[i] is ComboBoxItem { Tag: HostCardViewModel h } &&
                (h.Id == _lastHost || (_lastHost is null && (h.Name.Contains("pve", StringComparison.OrdinalIgnoreCase) || h.Name.Contains("proxmox", StringComparison.OrdinalIgnoreCase)))))
            {
                HostCombo.SelectedIndex = i;
                return;
            }
        }
    }

    private void OnHostChanged(object sender, SelectionChangedEventArgs e) => UiSafe.Fire(OnHostChangedCore(sender, e), nameof(OnHostChanged));

    private async Task OnHostChangedCore(object sender, SelectionChangedEventArgs e)
    {
        if (_filling) return;
        _lastHost = Host?.Id;
        PageKit.PopulateContextNav(ContextNavHost, "proxmox", XamlRoot, Host?.Id);
        await RefreshAsync();
    }

    private void OnRefreshClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnRefreshClickCore(sender, e), nameof(OnRefreshClick));

    private async Task OnRefreshClickCore(object sender, RoutedEventArgs e) => await RefreshAsync(force: true);

    private Task<CommandExecutionResult> Quiet(HostCardViewModel host, string command, CancellationToken ct = default) =>
        PageKit.Quiet(host, command, 25, ct);

    private async Task RefreshAsync(bool silent = false, bool force = false)
    {
        if (Host is not { } host || (_refreshing && silent)) return;
        if (_shownHost != host.Id) SubText.Text = "";
        if (!force && host.OfflineReason is { } offline)
        {
            Results.ShowProblem(host.Name, offline, () => RefreshAsync(force: true));
            return;
        }
        Results.ShowReading(host, () => RefreshAsync(force: true));
        _refreshing = true;
        int gen = ++_gen;
        if (!silent) Busy.Visibility = Visibility.Visible;
        try
        {
            CommandExecutionResult inv = await Quiet(host, ProxmoxCommands.InventoryCommand(host.Config.ElevationMode));
            if (gen != _gen) return;
            PveInventory? inventory = null;
            try { inventory = ProxmoxParser.ParseInventory(inv.StdOut); }
            catch (Exception) { }
            // A Proxmox server always lists at least itself.
            if (inv.NotReached || inventory is null || inventory.Nodes.Count == 0)
            {
                string why = inv.CombinedOutput.Trim();
                Results.ShowProblem(host.Name, inv.NotReached ? inv.StdErr
                    : why.Contains("not found", StringComparison.Ordinal) && !why.Contains("/cluster", StringComparison.Ordinal) ? "This is not a Proxmox server."
                        : "This does not look like a Proxmox server, or OpsDesk may not read it." + (why.Length > 0 ? " It answered: " + why[..Math.Min(160, why.Length)] : ""), () => RefreshAsync(force: true));
                SubText.Text = "";
                return;
            }

            IReadOnlyList<PveTask> tasks = [];
            try { tasks = ProxmoxParser.ParseTasks((await Quiet(host, ProxmoxCommands.TasksCommand(host.Config.ElevationMode))).StdOut); } catch { }
            if (gen != _gen) return;
            _shownHost = host.Id;
            Render(inventory, tasks);
            Results.ShowResults();
        }
        catch (Exception ex)
        {
            OpsDesk.Core.Logging.AppLog.Warn("Proxmox", OpsDesk.Core.Logging.LogEvents.ActionFailed, $"Refresh failed: {ex.Message}");
            if (!silent && gen == _gen) Results.ShowProblem(host.Name, PageKit.Why(ex), () => RefreshAsync(force: true));
        }
        finally
        {
            if (gen == _gen)
            {
                Busy.Visibility = Visibility.Collapsed;
                _refreshing = false;
            }
        }
    }

    private void Render(PveInventory inv, IReadOnlyList<PveTask> tasks)
    {
        int running = inv.Guests.Count(g => g.IsRunning);
        SubText.Text = $"{inv.Nodes.Count} node{(inv.Nodes.Count == 1 ? "" : "s")} · {running} of {inv.Guests.Count} guests running · updated {DateTime.Now:HH:mm:ss}";

        NodesPanel.Children.Clear();
        foreach (PveNode n in inv.Nodes)
        {
            var row = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 24 };
            row.Children.Add(PageKit.Text(n.Name, 15, true, wrap: false));
            if (n.Status is not ("online" or ""))
            {
                row.Children.Add(PageKit.Text("Offline", 12, true, PageKit.Bad, wrap: false));
                NodesPanel.Children.Add(PageKit.Card(row));
                continue;
            }
            row.Children.Add(PageKit.Text($"CPU {n.CpuPercent:F0}% of {n.MaxCpu}", 12, fg: PageKit.Muted, wrap: false));
            row.Children.Add(PageKit.Text($"RAM {PageKit.Bytes(n.Mem)} / {PageKit.Bytes(n.MaxMem)}", 12, fg: PageKit.Muted, wrap: false));
            row.Children.Add(PageKit.Text($"up {PageKit.Duration(n.Uptime)}", 12, fg: PageKit.Muted, wrap: false));
            NodesPanel.Children.Add(PageKit.Card(new ScrollViewer { Content = row, HorizontalScrollBarVisibility = ScrollBarVisibility.Auto, HorizontalScrollMode = ScrollMode.Auto, VerticalScrollMode = ScrollMode.Disabled }));
        }

        GuestsLabel.Visibility = inv.Guests.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        GuestsPanel.Children.Clear();
        foreach (PveGuest g in inv.Guests) GuestsPanel.Children.Add(BuildGuest(g));

        StorageLabel.Visibility = inv.Storage.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        StoragePanel.Children.Clear();
        foreach (PveStorage s in inv.Storage.Where(s => s.Total > 0))
        {
            var g = new Grid { ColumnSpacing = 12 };
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            var left = new StackPanel { Spacing = 4 };
            left.Children.Add(PageKit.Text($"{s.Name}  ·  {s.PluginType}  ·  {s.Content}", 12, true, wrap: false));
            left.Children.Add(new ProgressBar { Value = s.UsedPercent, Maximum = 100, Foreground = s.UsedPercent > 90 ? PageKit.Bad : s.UsedPercent > 75 ? PageKit.Warn : PageKit.Good });
            g.Children.Add(left);
            var right = PageKit.Text($"{PageKit.Bytes(s.Used)} / {PageKit.Bytes(s.Total)} ({s.UsedPercent:F0}%)", 12, fg: PageKit.Muted, wrap: false);
            Grid.SetColumn(right, 1);
            g.Children.Add(right);
            StoragePanel.Children.Add(PageKit.Card(g));
        }

        TasksLabel.Visibility = tasks.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        TasksPanel.Children.Clear();
        foreach (PveTask t in tasks.Take(15))
        {
            var b = new Button { HorizontalAlignment = HorizontalAlignment.Stretch, HorizontalContentAlignment = HorizontalAlignment.Left, Padding = new Thickness(12, 6, 12, 6) };
            var row = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 12 };
            row.Children.Add(PageKit.Text(t.Running ? "Running" : t.Failed ? "Failed" : "OK", 10, true, t.Running ? PageKit.Warn : t.Failed ? PageKit.Bad : PageKit.Good, wrap: false));
            row.Children.Add(PageKit.Text($"{t.Type} {t.Id}".Trim(), 12, true, wrap: false));
            row.Children.Add(PageKit.Text($"{t.Start.ToLocalTime():dd MMM HH:mm}  ·  {t.User}", 12, fg: PageKit.Muted, wrap: false));
            if (t.Failed) row.Children.Add(PageKit.Text(t.Status, 12, fg: PageKit.Bad, wrap: false));
            b.Content = row;
            b.Click += (_, _) => UiSafe.Fire(ShowTaskLogAsync(t), "ProxmoxTaskLog");
            TasksPanel.Children.Add(b);
        }
    }

    private Border BuildGuest(PveGuest g)
    {
        var grid = new Grid { ColumnSpacing = 12 };
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        var dot = new Microsoft.UI.Xaml.Shapes.Ellipse { Width = 12, Height = 12, Fill = g.IsRunning ? PageKit.Good : PageKit.Muted, VerticalAlignment = VerticalAlignment.Center };
        grid.Children.Add(dot);

        var info = new StackPanel { Spacing = 2 };
        var title = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        title.Children.Add(PageKit.Text(g.Name, 14, true, wrap: false));
        title.Children.Add(PageKit.Text($"{g.Kind} {g.Vmid}{(g.IsTemplate ? " · template" : "")}", 11, fg: PageKit.Muted, wrap: false));
        info.Children.Add(title);
        info.Children.Add(PageKit.Text(g.IsRunning
            ? $"CPU {g.CpuPercent:F0}% of {g.MaxCpu}  ·  RAM {PageKit.Bytes(g.Mem)} / {PageKit.Bytes(g.MaxMem)} ({g.MemPercent:F0}%)  ·  up {PageKit.Duration(g.Uptime)}"
            : $"{g.Status}  ·  {g.MaxCpu} vCPU  ·  {PageKit.Bytes(g.MaxMem)} RAM  ·  {PageKit.Bytes(g.MaxDisk)} disk", 12, fg: PageKit.Muted));
        Grid.SetColumn(info, 1);
        grid.Children.Add(info);

        var actions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6, VerticalAlignment = VerticalAlignment.Center };
        if (!g.IsTemplate)
        {
            var primary = new Button { Content = g.IsRunning ? "Shutdown" : "Start", Padding = new Thickness(10, 4, 10, 4), FontSize = 12 };
            primary.Click += (_, _) => UiSafe.Fire(PowerAsync(g, g.IsRunning ? "shutdown" : "start", confirm: g.IsRunning), "ProxmoxPower");
            actions.Children.Add(primary);
        }
        var more = new Button { Content = "⋯", Padding = new Thickness(10, 4, 10, 4), FontSize = 12 };
        var menu = new MenuFlyout();
        void Item(string text, Func<Task> a) { var m = new MenuFlyoutItem { Text = text }; m.Click += (_, _) => UiSafe.Fire(a(), "ProxmoxMenu"); menu.Items.Add(m); }
        Item("Snapshots…", () => ShowSnapshotsAsync(g));
        if (g.IsRunning && !g.IsTemplate)
        {
            Item("Reboot", () => PowerAsync(g, "reboot", true));
            Item("Force stop", () => PowerAsync(g, "stop", true));
        }
        more.Flyout = menu;
        actions.Children.Add(more);
        Grid.SetColumn(actions, 2);
        grid.Children.Add(actions);

        return PageKit.Card(grid);
    }

    private async Task PowerAsync(PveGuest g, string verb, bool confirm)
    {
        if (ShownHost is not { } host) return;
        string cmd = ProxmoxCommands.Power(g, verb, host.Config.ElevationMode);
        if (confirm)
        {
            string msg = verb switch
            {
                "stop" => $"Force stop {g.Name} ({g.Vmid})? This is like pulling the power cable; unsaved data in the guest is lost.",
                "reboot" => $"Reboot {g.Name} ({g.Vmid})?",
                _ => $"Shut down {g.Name} ({g.Vmid})? The guest is asked to power off cleanly."
            };
            if (!await PageKit.ConfirmScriptAsync(XamlRoot, $"{char.ToUpper(verb[0])}{verb[1..]} {g.Name}", msg, cmd, char.ToUpper(verb[0]) + verb[1..], verb is "stop" or "reboot")) return;
        }

        if (XamlRoot is null) return;
        var dlg = new OutputViewerDialog($"{verb} — {g.Name}", ct => App.ViewModel.ExecuteHostCommandAsync(host, $"Proxmox {verb} {g.Vmid}", cmd, false, TimeSpan.FromMinutes(3), ct))
        { XamlRoot = XamlRoot };
        await DialogGate.ShowAsync(dlg);
        await RefreshAsync(silent: true);
    }

    private async Task ShowTaskLogAsync(PveTask t)
    {
        if (ShownHost is not { } host) return;
        var dlg = new OutputViewerDialog($"Task {t.Type} {t.Id}", ct => App.ViewModel.ExecuteHostCommandAsync(host, "Proxmox task log", ProxmoxCommands.TaskLog(t, host.Config.ElevationMode), false, TimeSpan.FromSeconds(30), ct))
                { XamlRoot = XamlRoot, AllowRerun = true };
        await DialogGate.ShowAsync(dlg);
    }

    private sealed record SnapshotAction(string Label, string Command, string Message, string Title, bool Risky);

    private bool _snapshotBusy;

    // DialogGate is non-reentrant: the snapshot dialog closes first, the action is confirmed and run, then the dialog reopens.
    private async Task ShowSnapshotsAsync(PveGuest g)
    {
        if (_snapshotBusy) return;
        _snapshotBusy = true;
        try
        {
            string initialStatus = "";
            while (ShownHost is { } host && XamlRoot is not null)
            {
                SnapshotAction? action = await ShowSnapshotsOnceAsync(g, host, initialStatus);
                if (action is null || XamlRoot is null) return;

                if (!await PageKit.ConfirmScriptAsync(XamlRoot, action.Title, action.Message, action.Command, action.Title, action.Risky))
                {
                    initialStatus = "Cancelled.";
                    continue;
                }

                var r = await App.ViewModel.ExecuteHostCommandAsync(host, $"Proxmox {action.Label} {g.Vmid}", action.Command, false, TimeSpan.FromMinutes(10));
                initialStatus = r.Success ? $"{action.Label}: done" : $"{action.Label} failed: {r.CombinedOutput.Trim()}";
            }
        }
        finally { _snapshotBusy = false; }
    }

    private async Task<SnapshotAction?> ShowSnapshotsOnceAsync(PveGuest g, HostCardViewModel host, string initialStatus)
    {
        SnapshotAction? pending = null;
        var list = new StackPanel { Spacing = 6 };
        var name = new TextBox { PlaceholderText = "Snapshot name (letters, digits, - _)", Text = $"opsdesk-{DateTime.Now:yyyyMMdd-HHmm}" };
        var desc = new TextBox { PlaceholderText = "Description (optional)" };
        var status = PageKit.Text(initialStatus, 12, fg: PageKit.Muted);
        var panel = new StackPanel { Spacing = 10, MinWidth = 520 };
        panel.Children.Add(new ScrollViewer { Content = list, MaxHeight = 260 });
        panel.Children.Add(name);
        panel.Children.Add(desc);
        panel.Children.Add(status);

        var dlg = new ContentDialog
        {
            XamlRoot = XamlRoot, Title = $"Snapshots — {g.Name} ({g.Vmid})", Content = panel,
            PrimaryButtonText = "Create snapshot", CloseButtonText = "Close"
        };

        async Task ReloadAsync()
        {
            list.Children.Clear();
            IReadOnlyList<PveSnapshot> snaps = [];
            try { snaps = ProxmoxParser.ParseSnapshots((await Quiet(host, ProxmoxCommands.Snapshots(g, host.Config.ElevationMode))).StdOut); }
            catch { status.Text = "Could not read snapshots."; }
            if (snaps.Count == 0) list.Children.Add(PageKit.Text("No snapshots yet.", 12, fg: PageKit.Muted));
            foreach (PveSnapshot s in snaps)
            {
                var row = new Grid { ColumnSpacing = 8 };
                row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                var text = new StackPanel();
                text.Children.Add(PageKit.Text(s.Name, 13, true, wrap: false));
                text.Children.Add(PageKit.Text($"{s.Time?.ToLocalTime():dd MMM yyyy HH:mm}  {s.Description}", 11, fg: PageKit.Muted, wrap: false));
                row.Children.Add(text);
                var rb = new Button { Content = "Rollback", FontSize = 11, Padding = new Thickness(8, 3, 8, 3) };
                rb.Click += (_, _) => Rollback(s);
                Grid.SetColumn(rb, 1);
                row.Children.Add(rb);
                var del = new Button { Content = "Delete", FontSize = 11, Padding = new Thickness(8, 3, 8, 3) };
                del.Click += (_, _) => DeleteSnap(s);
                Grid.SetColumn(del, 2);
                row.Children.Add(del);
                list.Children.Add(row);
            }
        }

        void Rollback(PveSnapshot s)
        {
            string cmd = ProxmoxCommands.RollbackSnapshot(g, s.Name, host.Config.ElevationMode);
            pending = new SnapshotAction("rollback", cmd, $"Roll {g.Name} back to '{s.Name}'? Everything changed since is lost.", "Rollback", true);
            dlg.Hide();
        }

        void DeleteSnap(PveSnapshot s)
        {
            string cmd = ProxmoxCommands.DeleteSnapshot(g, s.Name, host.Config.ElevationMode);
            pending = new SnapshotAction("delete snapshot", cmd, $"Delete snapshot '{s.Name}'?", "Delete", true);
            dlg.Hide();
        }

        void Create()
        {
            try
            {
                string cmd = ProxmoxCommands.CreateSnapshot(g, name.Text.Trim(), desc.Text, host.Config.ElevationMode);
                pending = new SnapshotAction("snapshot", cmd, $"Create snapshot '{name.Text.Trim()}' of {g.Name}?", "Create", false);
                dlg.Hide();
            }
            catch (ArgumentException ex) { status.Text = PageKit.Why(ex); }
        }

        dlg.PrimaryButtonClick += (_, a) =>
        {
            a.Cancel = true;
            Create();
        };

        dlg.Opened += (_, _) => UiSafe.Fire(ReloadAsync(), "ProxmoxSnapshotsOpened");
        if (dlg.XamlRoot is null) return null;
        await DialogGate.ShowAsync(dlg);
        return pending;
    }
}
