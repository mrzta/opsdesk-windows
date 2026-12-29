using Microsoft.UI;
using Microsoft.UI.Text;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Data;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using OpsDesk.App.Theming;
using OpsDesk.App.ViewModels;
using OpsDesk.Core.Containers;
using Windows.System;
using static OpsDesk.Core.Containers.ContainerMath;
using static OpsDesk.Core.Containers.StackUpdatePlanner;

namespace OpsDesk.App.Views;

public sealed partial class ContainersPage
{
    private enum RowKind { Stack, Container, Note }

    private sealed class RowVm
    {
        public RowKind Kind;
        public HostCardViewModel Host = null!;
        public ContainerInventory Inv = ContainerInventory.Empty;
        public ContainerStack? Stack;
        public ContainerInfo? C;
        public string Key = "";
        public string Text = "";
    }

    /// <summary>One host's rows; the ListView shows it under a sticky host header.</summary>
    private sealed class HostGroup : List<RowVm>
    {
        public HostCardViewModel Host = null!;
    }

    // status, name, image, uptime, cpu, mem, ports, actions. Name and image take the slack.
    private const double Indent = 24, ActionsWidth = 112, StatusWidth = 130, Gap = 8;
    private static readonly (double Width, double Star, double Min)[] Cols =
        [(StatusWidth, 0, 0), (0, 1, 140), (0, 1.2, 130), (100, 0, 0), (125, 0, 0), (140, 0, 0), (130, 0, 0), (ActionsWidth, 0, 0)];
    // Too little room hides these columns, first to last. The side panel of a container still shows them.
    private static readonly int[] Expendable = [2, 6, 3];
    private HashSet<int> _hidden = [];
    private static readonly string[] ColNames = ["Status", "Name", "Image", "Uptime · restarts", "CPU (of host)", "Memory", "Ports", "Actions"];

    private readonly List<RowVm> _rows = [];
    private readonly List<HostGroup> _groups = [];
    private string? _selectedKey;

    private static SolidColorBrush Tone(Level l) => new(l switch { Level.Red => StatusColors.Critical, Level.Amber => StatusColors.Warning, _ => StatusColors.Ok });

    private static SolidColorBrush Status(bool ok, bool warn = false) =>
        new(!ok ? StatusColors.Critical : warn ? StatusColors.Warning : StatusColors.Ok);

    private ColumnDefinition Column(int i) => _hidden.Contains(i) ? new() { Width = new GridLength(0) } : new()
    {
        Width = Cols[i].Star > 0 ? new GridLength(Cols[i].Star, GridUnitType.Star) : new GridLength(Cols[i].Width),
        MinWidth = Cols[i].Min
    };

    private void SetupList()
    {
        BuildColumnHeaders();
        RowsList.ItemContainerStyle = null;
        RowsList.KeyDown += OnRowsKeyDown;
        RowsList.ChoosingGroupHeaderContainer += OnChoosingGroupHeader;
    }

    private void BuildColumnHeaders()
    {
        HeaderGrid.Children.Clear();
        HeaderGrid.ColumnDefinitions.Clear();
        // Same left inset as container rows (item padding 4 + indent) so the header sits over its column.
        HeaderGrid.Padding = new Thickness(4 + Indent, 0, 8, 0);
        for (int i = 0; i < Cols.Length; i++)
        {
            HeaderGrid.ColumnDefinitions.Add(Column(i));
            if (_hidden.Contains(i)) continue;
            TextBlock t = PageKit.Text(ColNames[i], 11, true, PageKit.Muted, false);
            if (i == Cols.Length - 1) t.HorizontalAlignment = HorizontalAlignment.Right;
            Grid.SetColumn(t, i);
            HeaderGrid.Children.Add(t);
        }
    }

    private void OnRowContainerChanging(ListViewBase sender, ContainerContentChangingEventArgs args)
    {
        if (args.ItemContainer.ContentTemplateRoot is not ContentControl host) return;
        if (args.InRecycleQueue)
        {
            host.Content = null;
            return;
        }

        if (args.Item is not RowVm r) return;
        // Content is built per realised container so a long list stays virtualised.
        host.Content = BuildRow(r);
        args.ItemContainer.MinHeight = r.Kind == RowKind.Container ? 40 : 34;
        args.ItemContainer.Padding = new Thickness(4, 0, 4, 0);
        AutomationProperties.SetName(args.ItemContainer, r.Kind switch
        {
            RowKind.Stack => $"Stack {(r.Stack!.IsUngrouped ? "ungrouped" : r.Stack.Name)}, {r.Stack.Aggregate}",
            RowKind.Container => $"{r.C!.Name}, {ContainerDisplay.Status(r.C)}",
            _ => r.Text
        });
    }

    private void OnChoosingGroupHeader(ListViewBase sender, ChoosingGroupHeaderContainerEventArgs args)
    {
        if (args.Group is not HostGroup g) return;
        var header = args.GroupHeaderContainer as ListViewHeaderItem ?? new ListViewHeaderItem();
        header.HorizontalContentAlignment = HorizontalAlignment.Stretch;
        header.Padding = new Thickness(4, 6, 8, 4);
        header.MinHeight = 0;
        // Sticky headers sit over scrolling rows, so they need an opaque background.
        header.Background = Res("SolidBackgroundFillColorBaseBrush");
        args.GroupHeaderContainer = header;
    }

    // The ListView sets the header's content to the group object, so the template's ContentControl builds the real header.
    private void OnGroupHeaderDataContextChanged(FrameworkElement sender, DataContextChangedEventArgs args)
    {
        if (sender is ContentControl cc && args.NewValue is HostGroup g) cc.Content = BuildHostHeader(g.Host, g.Count);
    }

    // Star columns need a finite width: keep the table exactly as wide as the viewport (never narrower than its minimum).
    private void OnListScrollSizeChanged(object sender, SizeChangedEventArgs e)
    {
        ListGrid.Width = Math.Max(ListGrid.MinWidth, e.NewSize.Width);
        HashSet<int> hidden = HiddenColumns(ListGrid.Width);
        bool sameColumns = hidden.SetEquals(_hidden);
        _hidden = hidden;
        int chars = ImageChars(ListGrid.Width);
        if (chars == _imageChars && sameColumns) return;
        _imageChars = chars;
        if (!sameColumns) BuildColumnHeaders();
        Rebuild();
    }

    /// <summary>The columns that must go so the buttons at the end of a row stay in view.</summary>
    private static HashSet<int> HiddenColumns(double tableWidth)
    {
        double need = Cols.Sum(c => Math.Max(c.Width, c.Min)) + (Cols.Length - 1) * Gap + Indent + 16;
        var hidden = new HashSet<int>();
        foreach (int i in Expendable)
        {
            if (need <= tableWidth) break;
            hidden.Add(i);
            need -= Math.Max(Cols[i].Width, Cols[i].Min);
        }
        return hidden;
    }

    private int _imageChars = 40;

    /// <summary>How many characters fit the image column at this table width (Segoe UI 12 px ≈ 6.6 px per character).</summary>
    private static int ImageChars(double tableWidth)
    {
        double fixedCols = Cols.Where(c => c.Star == 0).Sum(c => c.Width), stars = Cols.Sum(c => c.Star);
        double slack = tableWidth - fixedCols - (Cols.Length - 1) * Gap - Indent - 16;
        double image = Math.Max(Cols[2].Min, slack * Cols[2].Star / stars);
        return Math.Clamp((int)(image / 6.6) - 1, 14, 80);
    }

    private static Brush Res(string key) => OpsDesk.App.Theming.ThemeBrushes.Get(key);

    // Selection only highlights (keyboard focus moves it); a click or Enter acts. Acting on selection collapsed stacks
    // whenever the list took focus.
    private void OnRowSelected(object sender, SelectionChangedEventArgs e)
    {
    }

    private void OnRowClicked(object sender, ItemClickEventArgs e)
    {
        if (e.ClickedItem is not RowVm r) return;
        switch (r.Kind)
        {
            case RowKind.Stack:
                ToggleStack(r.Key);
                break;
            case RowKind.Container:
                RowsList.SelectedItem = r;
                OpenDetail(r);
                break;
        }
    }

    private void ToggleStack(string key)
    {
        if (!_collapsed.Add(key)) _collapsed.Remove(key);
        Rebuild();
    }

    private void OnRowsKeyDown(object sender, KeyRoutedEventArgs e)
    {
        if (RowsList.SelectedItem is not RowVm r) return;
        switch (e.Key)
        {
            case VirtualKey.Left when r.Kind == RowKind.Stack && !_collapsed.Contains(r.Key):
                ToggleStack(r.Key); e.Handled = true; break;
            case VirtualKey.Right when r.Kind == RowKind.Stack && _collapsed.Contains(r.Key):
                ToggleStack(r.Key); e.Handled = true; break;
            case VirtualKey.Enter or VirtualKey.Space when r.Kind == RowKind.Stack:
                ToggleStack(r.Key); e.Handled = true; break;
            case VirtualKey.Enter when r.Kind == RowKind.Container:
                OpenDetail(r); e.Handled = true; break;
            case VirtualKey.L when r.Kind == RowKind.Container:
                OpenDetail(r); SelectDetailTab("logs"); e.Handled = true; break;
            case VirtualKey.S when r.Kind == RowKind.Container:
                UiSafe.Fire(OpenShellAsync(r.Host, r.C!), "ContainersShellKey"); e.Handled = true; break;
            case VirtualKey.Delete when r.Kind == RowKind.Container:
                UiSafe.Fire(RemoveContainerAsync(r.Host, r.C!), "ContainersRemoveKey"); e.Handled = true; break;
        }
    }

    // ---- Model -> rows ----

    private static string StatusWord(ContainerInfo c) => ContainerDisplay.Status(c);

    private static (string Glyph, SolidColorBrush Brush) StatusIcon(HostContainers hc, ContainerInfo c)
    {
        bool loop = hc.Tracker.IsRestartLoop(c, DateTimeOffset.UtcNow);
        if (c.OomKilled || loop || c.Health == ContainerHealth.Unhealthy || (c.State is ContainerRunState.Exited or ContainerRunState.Dead && c.ExitCode != 0 && c.ExpectsToRun))
            return ("", new SolidColorBrush(StatusColors.Critical));
        if (c.State is ContainerRunState.Restarting or ContainerRunState.Paused || c.Health == ContainerHealth.Starting || c.State is ContainerRunState.Exited or ContainerRunState.Dead && c.ExitCode != 0)
            return ("", new SolidColorBrush(StatusColors.Warning));
        if (c.State == ContainerRunState.Running) return ("", new SolidColorBrush(StatusColors.Ok));
        return ("", new SolidColorBrush(StatusColors.Neutral));
    }

    private static bool Matches(HostCardViewModel h, HostContainers hc, ContainerInfo c, string search, string filter)
    {
        if (search.Length > 0 &&
            !(c.Name.Contains(search, StringComparison.OrdinalIgnoreCase) || c.Image.Contains(search, StringComparison.OrdinalIgnoreCase)
              || c.Project.Contains(search, StringComparison.OrdinalIgnoreCase) || c.Service.Contains(search, StringComparison.OrdinalIgnoreCase)
              || h.Name.Contains(search, StringComparison.OrdinalIgnoreCase)))
            return false;
        bool loop = hc.Tracker.IsRestartLoop(c, DateTimeOffset.UtcNow);
        return filter switch
        {
            "running" => c.State == ContainerRunState.Running,
            "stopped" => !c.IsRunning,
            "unhealthy" => c.Health == ContainerHealth.Unhealthy,
            "restarting" => c.State == ContainerRunState.Restarting || loop,
            "updates" => App.Containers.UpdateFor(h.Id, c) == UpdateStatus.Available,
            "problems" => ContainerGrouping.ProblemRank(c, loop) <= 2,
            _ => true
        };
    }

    private string CurrentGroup => (GroupCombo.SelectedItem as ComboBoxItem)?.Tag as string ?? "stack";

    private string CurrentSort => (SortCombo.SelectedItem as ComboBoxItem)?.Tag as string ?? "problems";

    private void Rebuild()
    {
        List<HostCardViewModel> hosts = ScopeHosts();
        string search = SearchBox.Text.Trim();
        string filter = CurrentFilter;
        string group = CurrentGroup;
        string sort = CurrentSort;

        _rows.Clear();
        _groups.Clear();

        IEnumerable<ContainerInfo> Order(HostContainers hc, IEnumerable<ContainerInfo> cs)
        {
            var now = DateTimeOffset.UtcNow;
            return sort switch
            {
                "name" => cs.OrderBy(c => c.Name, StringComparer.OrdinalIgnoreCase),
                "cpu" => cs.OrderByDescending(c => hc.Inventory.StatFor(c)?.CpuPercent ?? 0),
                "memory" => cs.OrderByDescending(c => hc.Inventory.StatFor(c)?.MemBytes ?? 0),
                _ => cs.OrderBy(c => ContainerGrouping.ProblemRank(c, hc.Tracker.IsRestartLoop(c, now))).ThenBy(c => c.Name, StringComparer.OrdinalIgnoreCase)
            };
        }

        foreach (HostCardViewModel h in hosts)
        {
            HostContainers hc = App.Containers.For(h.Id);
            var grp = new HostGroup { Host = h };
            _groups.Add(grp);
            if (!hc.Inventory.Ok)
            {
                // No Docker, elevation and daemon problems are explained in the header; only an unexpected error gets a line.
                if (hc.Loaded && hc.Inventory.Error == InventoryError.Other)
                    grp.Add(new RowVm { Kind = RowKind.Note, Host = h, Text = "Couldn't read containers: " + hc.Inventory.ErrorText });
                continue;
            }

            List<ContainerInfo> mine = hc.Inventory.Containers.Where(c => Matches(h, hc, c, search, filter)).ToList();
            if (group == "stack")
            {
                // A stack with a problem sorts ahead of healthy ones; Ungrouped always last.
                var now = DateTimeOffset.UtcNow;
                IEnumerable<ContainerStack> stacks = ContainerGrouping.Stacks(mine);
                if (sort == "problems")
                    stacks = stacks.OrderBy(s => s.IsUngrouped ? 1 : 0)
                        .ThenBy(s => s.Members.Min(c => ContainerGrouping.ProblemRank(c, hc.Tracker.IsRestartLoop(c, now))))
                        .ThenBy(s => s.Name, StringComparer.OrdinalIgnoreCase);
                foreach (ContainerStack s in stacks)
                {
                    string key = h.Id + "|" + s.Name;
                    grp.Add(new RowVm { Kind = RowKind.Stack, Host = h, Inv = hc.Inventory, Stack = s, Key = key });
                    if (_collapsed.Contains(key)) continue;
                    foreach (ContainerInfo c in Order(hc, s.Members))
                        grp.Add(new RowVm { Kind = RowKind.Container, Host = h, Inv = hc.Inventory, C = c, Key = h.Id + "|" + c.Name });
                }
            }
            else
            {
                foreach (ContainerInfo c in Order(hc, mine))
                    grp.Add(new RowVm { Kind = RowKind.Container, Host = h, Inv = hc.Inventory, C = c, Key = h.Id + "|" + c.Name });
            }

            if (mine.Count == 0)
                grp.Add(new RowVm { Kind = RowKind.Note, Host = h, Text = search.Length > 0 || filter != "all" ? "No containers match the current filter." : "No containers on this host." });
        }

        foreach (HostGroup g in _groups) _rows.AddRange(g);

        RowsList.ItemsSource = null;
        RowsList.ItemsSource = new CollectionViewSource { IsSourceGrouped = true, Source = _groups.ToList() }.View;
        if (_selectedKey is not null)
            RowsList.SelectedItem = _rows.FirstOrDefault(r => r.Kind == RowKind.Container && r.Key == _selectedKey);

        BuildHeaderText(hosts);
        BuildStates(hosts);
        BuildTiles(hosts);
        if (_tab is "stacks" or "images" or "volumes" or "networks") BuildTabBody();
        RefreshDetailIfOpen();
    }

    private void BuildHeaderText(List<HostCardViewModel> hosts)
    {
        int running = 0, stopped = 0, unhealthy = 0, updates = 0, loaded = 0;
        bool updatesKnown = false;
        foreach (HostCardViewModel h in hosts)
        {
            HostContainers hc = App.Containers.For(h.Id);
            if (!hc.Inventory.Ok) continue;
            loaded++;
            running += hc.Inventory.Running;
            stopped += hc.Inventory.Stopped;
            unhealthy += hc.Inventory.Containers.Count(c => c.Health == ContainerHealth.Unhealthy);
            updates += App.Containers.UpdatesAvailable(h.Id);
            updatesKnown |= hc.UpdatesCheckedAt is not null;
        }

        string demo = hosts.Any(h => App.Containers.For(h.Id).DemoLabel is not null) ? " · DEMO DATA" : "";
        SubText.Text = hosts.Count == 0
            ? "Add a server to see its containers."
            : loaded == 0
            ? hosts.Any(StillReading) ? "Reading containers…"
                : hosts.All(HasNoEngine) ? hosts.Count == 1 ? "There is no Docker or Podman on this server." : "There is no Docker or Podman on these servers."
                : hosts.Count == 1 ? "The server could not be read." : "None of the servers could be read."
            : $"{running} running · {stopped} stopped · {unhealthy} unhealthy · {(updatesKnown ? $"{updates} updates available · " : "")}{hosts.Count} host{(hosts.Count == 1 ? "" : "s")} · live every 15 s{demo}";
    }

    /// <summary>The server answered, and it has nothing to show here. That is no problem.</summary>
    private static bool HasNoEngine(HostCardViewModel h) => App.Containers.For(h.Id) is { Loaded: true, Inventory.Error: InventoryError.NotInstalled };

    /// <summary>Nothing has answered yet, but it still can: the first connection is on its way, or the containers of a reachable server are.</summary>
    private static bool StillReading(HostCardViewModel h) => !h.HasMetrics || (h.IsOnline && !App.Containers.For(h.Id).Loaded);

    /// <summary>Without any server the page shows only how to add one. Problems of a server are in its header row.</summary>
    private void BuildStates(List<HostCardViewModel> hosts)
    {
        bool anyHost = App.ViewModel.AllHosts.Count > 0;
        TilesGrid.Visibility = TabsRow.Visibility = Body.Visibility = anyHost ? Visibility.Visible : Visibility.Collapsed;
        UpdatesButton.IsEnabled = CleanupButton.IsEnabled = RefreshButton.IsEnabled = anyHost;
        bool unreachable = hosts.Count > 0 && hosts.All(h => h.HasMetrics && !h.IsOnline && !App.Containers.For(h.Id).Inventory.Ok);
        StatesPanel.Visibility = anyHost && !unreachable ? Visibility.Collapsed : Visibility.Visible;
        if (anyHost) StatesPanel.Children.Clear();
        if (unreachable)
            StatesPanel.Children.Add(RowKit.Empty(hosts.Count == 1 ? "The server could not be read" : "None of the servers could be read",
                string.Join("\n", hosts.Select(h => $"{h.Name}: {OpsDesk.Core.Fleet.Reachability.Explain(h.ErrorMessage)}")) + "\nOpsDesk keeps trying."));
        else if (anyHost) return;
        else if (StatesPanel.Children.Count == 0 && PageKit.BuildPrerequisiteBanner("docker", XamlRoot, null) is { } banner) StatesPanel.Children.Add(banner);
    }

    // ---- Host header ----

    private UIElement BuildHostHeader(HostCardViewModel h, int rowCount)
    {
        HostContainers hc = App.Containers.For(h.Id);
        ContainerInventory inv = hc.Inventory;
        var now = DateTimeOffset.UtcNow;
        var g = new Grid { ColumnSpacing = 10, MinHeight = 30 };
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        var icon = new FontIcon { Glyph = "", FontSize = 14, Foreground = PageKit.Muted, VerticalAlignment = VerticalAlignment.Center };
        g.Children.Add(icon);

        var text = new TextBlock { VerticalAlignment = VerticalAlignment.Center, TextTrimming = TextTrimming.CharacterEllipsis, TextWrapping = TextWrapping.NoWrap };
        text.Inlines.Add(new Microsoft.UI.Xaml.Documents.Run { Text = h.Name, FontSize = 14, FontWeight = FontWeights.SemiBold });
        void Add(string s, Brush? fg = null, bool bold = false)
        {
            var run = new Microsoft.UI.Xaml.Documents.Run { Text = " · " + s, FontSize = 12, Foreground = fg ?? PageKit.Muted };
            if (bold) run.FontWeight = FontWeights.SemiBold;
            text.Inlines.Add(run);
        }

        var buttons = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6, VerticalAlignment = VerticalAlignment.Center };
        string tooltip = h.Name;
        if (inv.Ok)
        {
            Add(inv.Runtime == ContainerRuntime.Podman ? (inv.IsRoot ? "Podman (rootful)" : "Podman (rootless)") : "Docker");
            Add($"{inv.Running} running");
            Add($"{inv.Stopped} stopped");
            Add(inv.ImageCountLabel);
            if (!h.IsOnline && !h.IsUnverified)
                Add($"unreachable, showing data from {ContainerFormat.Ago(inv.CapturedAt, now)}", PageKit.Warn, true);
            else if (now - inv.CapturedAt > TimeSpan.FromMinutes(3) && hc.DemoLabel is null)
                Add($"stale, updated {ContainerFormat.Ago(inv.CapturedAt, now)}", PageKit.Warn, true);
            if (hc.DemoLabel is { } d) Add("DEMO · " + d, PageKit.Warn, true);
        }
        else if (!hc.Loaded)
        {
            Add(h.IsOnline ? "Checking…" : "Host unreachable", h.IsOnline ? null : PageKit.Warn);
        }
        else
        {
            icon.Foreground = inv.Error == InventoryError.NotInstalled ? PageKit.Muted : PageKit.Warn;
            switch (inv.Error)
            {
                case InventoryError.NotInstalled:
                    Add("No Docker/Podman found");
                    break;
                case InventoryError.NeedsElevation:
                    Add("Needs elevation to read containers", PageKit.Warn);
                    break;
                case InventoryError.DaemonDown:
                    Add("Container daemon not running", PageKit.Warn);
                    break;
                default:
                    Add("Couldn't read containers", PageKit.Warn);
                    break;
            }

            tooltip = inv.ErrorText.Length > 0 ? inv.ErrorText : tooltip;
            buttons.Children.Add(ConfigureButton(h, hc));
            if (inv.Error == InventoryError.NotInstalled)
            {
                var hide = new Button { Content = "Not used on this host", Padding = new Thickness(10, 3, 10, 4) };
                ToolTipService.SetToolTip(hide, "Hide this host from the Containers page. Undo it in the host's settings (Show this host on the Containers page).");
                hide.Click += (_, _) => UiSafe.Fire(HideHostAsync(h), "ContainersHideHost");
                buttons.Children.Add(hide);
            }
        }

        ToolTipService.SetToolTip(text, tooltip);
        Grid.SetColumn(text, 1);
        g.Children.Add(text);
        Grid.SetColumn(buttons, 2);
        g.Children.Add(buttons);
        AutomationProperties.SetName(g, string.Concat(text.Inlines.OfType<Microsoft.UI.Xaml.Documents.Run>().Select(r => r.Text)));
        return g;
    }

    private Button ConfigureButton(HostCardViewModel h, HostContainers hc)
    {
        var b = new Button { Content = "Configure", Padding = new Thickness(10, 3, 10, 4) };
        string user = hc.Inventory.User.Length > 0 ? hc.Inventory.User : "<user>";
        (string title, string body) = hc.Inventory.Error switch
        {
            InventoryError.NotInstalled => ("No Docker or Podman found",
                "Neither engine was found on the SSH user's PATH. If it is installed for root only, set the host's elevation mode to sudo/doas, or add its directory (for example /usr/local/bin) to that user's PATH."),
            InventoryError.NeedsElevation => ("Needs elevation",
                $"The SSH user can't talk to the container engine. Add it to the docker group (sudo usermod -aG docker {user}, then reconnect), allow it in sudoers, or set the host's elevation mode to sudo/doas."),
            InventoryError.DaemonDown => ("Container daemon not running",
                "The engine is installed but not responding. On the host check: sudo systemctl status docker (or podman.socket)."),
            _ => ("Couldn't read containers", hc.Inventory.ErrorText)
        };
        var panel = new StackPanel { Spacing = 8, MaxWidth = 380 };
        panel.Children.Add(PageKit.Text(title, 14, true));
        panel.Children.Add(PageKit.Text(body, 12, false, PageKit.Muted));
        var flyout = new Flyout { Content = panel };
        var open = new Button { Content = "Open host settings" };
        if (Application.Current.Resources.TryGetValue("AccentButtonStyle", out object accent) && accent is Style style) open.Style = style;
        open.Click += (_, _) => { flyout.Hide(); OpenHost(h); };
        panel.Children.Add(open);
        b.Flyout = flyout;
        AutomationProperties.SetName(b, $"Configure containers for {h.Name}");
        return b;
    }

    private async Task HideHostAsync(HostCardViewModel h)
    {
        var cfg = h.Config.Clone();
        cfg.HideFromContainers = true;
        await App.ViewModel.AddOrUpdateHostAsync(cfg);
        Rebuild();
    }

    private void OpenHost(HostCardViewModel h)
    {
        App.ViewModel.SelectedHost = h;
        App.MainWindowInstance?.NavigateToHostDetail();
    }

    // ---- Summary tiles ----

    private void BuildTiles(List<HostCardViewModel> hosts)
    {
        TilesGrid.Children.Clear();
        TilesGrid.ColumnDefinitions.Clear();
        var now = DateTimeOffset.UtcNow;
        int problems = 0, updates = 0, unchecked_ = 0, checking = 0;
        long reclaim = 0;
        DateTimeOffset? checkedAt = null;
        bool anyOk = false;
        (HostCardViewModel H, ContainerInfo C, double Cpu, double Docker, int Cores)? top = null;
        foreach (HostCardViewModel h in hosts)
        {
            HostContainers hc = App.Containers.For(h.Id);
            if (!hc.Inventory.Ok)
            {
                if (StillReading(h)) checking++;
                else if (!HasNoEngine(h)) unchecked_++;
                continue;
            }

            anyOk = true;
            problems += hc.Inventory.Containers.Count(c => ContainerGrouping.ProblemRank(c, hc.Tracker.IsRestartLoop(c, now)) <= 2);
            updates += App.Containers.UpdatesAvailable(h.Id);
            reclaim += hc.Disk.ReclaimableBytes;
            if (hc.UpdatesCheckedAt is { } at && (checkedAt is null || at < checkedAt)) checkedAt = at;
            int cores = Math.Max(1, hc.Inventory.Host.Cores);
            foreach (ContainerInfo c in hc.Inventory.Containers)
                if (c.IsRunning && hc.Inventory.StatFor(c) is { } s && (top is null || s.CpuPercent / cores > top.Value.Cpu))
                    top = (h, c, s.CpuPercent / cores, s.CpuPercent, cores);
        }

        string notChecked = unchecked_ == 0 ? "" : $"{unchecked_} host{(unchecked_ == 1 ? "" : "s")} not checked";
        if (problems > 0)
            AddTile(0, "Problems", $"{problems} container{(problems == 1 ? "" : "s")}", notChecked.Length > 0 ? "Unhealthy, exited or restarting · " + notChecked : "Unhealthy, exited or restarting",
                "", StatusColors.Critical, () => SetQuickFilter("problems"), "Show problem containers");
        else if (!anyOk && checking > 0)
            AddTile(0, "Problems", "Checking…", "Reading containers", "", StatusColors.Neutral, () => { }, "Containers are still loading");
        else if (!anyOk && unchecked_ == 0)
            AddTile(0, "Problems", "—", "No Docker or Podman", "\uE738", StatusColors.Neutral, () => { }, "There are no containers to check");
        else if (unchecked_ > 0)
            AddTile(0, "Problems", anyOk ? "None found" : "Not checked", anyOk ? notChecked : "No server could be read", "", StatusColors.Warning, () => SetQuickFilter("problems"), "Some hosts couldn't be checked");
        else
            AddTile(0, "Problems", "None", "Nothing unhealthy, exited or restarting", "", StatusColors.Ok, () => SetQuickFilter("problems"), "Show problem containers");

        if (checkedAt is null)
            AddTile(1, "Updates", "Not checked", "Check now", "", StatusColors.Neutral, () => UiSafe.Fire(CheckUpdatesAsync(), "ContainersTileUpdates"), "Check registries for newer images now");
        else if (updates == 0)
            AddTile(1, "Updates", "None", $"checked {ContainerFormat.Ago(checkedAt, now)}", "", StatusColors.Ok, () => UiSafe.Fire(CheckUpdatesAsync(), "ContainersTileUpdates"), "Check again");
        else
            AddTile(1, "Updates", $"{updates} available", $"checked {ContainerFormat.Ago(checkedAt, now)}", "", StatusColors.Neutral, () => SetQuickFilter("updates"), "Show containers with updates");

        AddTile(2, "Top CPU", top is { } t ? t.C.Name : "—",
            top is { } t2 ? $"{t2.H.Name} · {ContainerFormat.Percent(t2.Cpu)} of host (≈ {Math.Max(0, t2.Docker) / 100:0.0} cores)" : "No stats yet", "",
            top is { } t3 ? CpuColor(t3.Cpu) : StatusColors.Neutral, () =>
            {
                if (top is { } x) SelectContainer(x.H, x.C);
            }, "Open the container using the most CPU");
        long disk = hosts.Sum(h => App.Containers.For(h.Id).Disk.TotalBytes);
        AddTile(3, "Reclaimable disk", reclaim > 0 ? ContainerFormat.Bytes(reclaim) : disk > 0 ? "0 B" : "–",
            disk > 0 ? $"of {ContainerFormat.Bytes(disk)} used by containers" : "Not known yet", "", StatusColors.Neutral, () => UiSafe.Fire(OpenCleanupAsync(), "ContainersTileCleanup"), "Open Clean up");
    }

    private static Windows.UI.Color CpuColor(double hostPct) => CpuLevel(hostPct) switch { ContainerMath.Level.Red => StatusColors.Critical, ContainerMath.Level.Amber => StatusColors.Warning, _ => StatusColors.Ok };

    private void AddTile(int col, string title, string value, string sub, string glyph, Windows.UI.Color color, Action click, string automation)
    {
        TilesGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star), MinWidth = 150 });
        var panel = new StackPanel { Spacing = 2 };
        var head = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
        head.Children.Add(new FontIcon { Glyph = glyph, FontSize = 13, Foreground = new SolidColorBrush(color), VerticalAlignment = VerticalAlignment.Center });
        TextBlock ht = PageKit.Text(title, 11, false, PageKit.Muted, false);
        ht.VerticalAlignment = VerticalAlignment.Center;
        head.Children.Add(ht);
        panel.Children.Add(head);
        panel.Children.Add(PageKit.Text(value, 15, true, null, false));
        ((TextBlock)panel.Children[^1]).TextTrimming = TextTrimming.CharacterEllipsis;
        TextBlock st = PageKit.Text(sub, 11, false, PageKit.Muted, false);
        st.TextTrimming = TextTrimming.CharacterEllipsis;
        panel.Children.Add(st);
        var b = new Button
        {
            Content = panel,
            HorizontalAlignment = HorizontalAlignment.Stretch,
            HorizontalContentAlignment = HorizontalAlignment.Left,
            Padding = new Thickness(12, 8, 12, 8)
        };
        AutomationProperties.SetName(b, $"{title}: {value}, {sub}. {automation}");
        ToolTipService.SetToolTip(b, $"{value} · {sub}");
        b.Click += (_, _) => click();
        Grid.SetColumn(b, col);
        TilesGrid.Children.Add(b);
    }

    private void SelectContainer(HostCardViewModel h, ContainerInfo c)
    {
        SelectTab("containers", false);
        _selectedKey = h.Id + "|" + c.Name;
        RowVm? r = _rows.FirstOrDefault(x => x.Kind == RowKind.Container && x.Key == _selectedKey);
        if (r is null) return;
        RowsList.SelectedItem = r;
        RowsList.ScrollIntoView(r);
    }

    // ---- Row visuals ----

    private UIElement BuildRow(RowVm r)
    {
        switch (r.Kind)
        {
            case RowKind.Stack: return BuildStackRow(r);
            case RowKind.Note:
                var n = PageKit.Text(r.Text, 12, false, PageKit.Muted);
                n.Margin = new Thickness(Indent, 6, 0, 6);
                return n;
            default: return BuildContainerRow(r);
        }
    }

    private static TextBlock Line(string s, double size = 12, bool bold = false, Brush? fg = null)
    {
        TextBlock t = PageKit.Text(s, size, bold, fg, false);
        t.VerticalAlignment = VerticalAlignment.Center;
        return t;
    }

    private UIElement BuildStackRow(RowVm r)
    {
        ContainerStack s = r.Stack!;
        HostContainers hc = App.Containers.For(r.Host.Id);
        bool collapsed = _collapsed.Contains(r.Key);
        var g = new Grid
        {
            ColumnSpacing = 8,
            Padding = new Thickness(4, 3, 4, 3),
            MinHeight = 34,
            Background = Res("CardBackgroundFillColorSecondaryBrush"),
            BorderBrush = Res("CardStrokeColorDefaultBrush"),
            BorderThickness = new Thickness(0, 0, 0, 1),
            CornerRadius = new CornerRadius(4)
        };
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(ActionsWidth) });

        double cpu = 0;
        long mem = 0;
        foreach (ContainerInfo c in s.Members)
            if (c.IsRunning && hc.Inventory.StatFor(c) is { } st) { cpu += ContainerMath.CpuOfHost(st.CpuPercent, hc.Inventory.Host.Cores); mem += st.MemBytes; }
        int upd = s.Members.Count(c => App.Containers.UpdateFor(r.Host.Id, c) == UpdateStatus.Available);
        bool allUp = s.Running == s.Members.Count;
        SolidColorBrush tone = new(allUp ? StatusColors.Ok : StatusColors.Warning);

        // "▾ immich · 4 services · ✓ 4/4 running · CPU 3.1% · 2.4 GB": one baseline, the tick is the same icon as the Status column.
        var info = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6, VerticalAlignment = VerticalAlignment.Center };
        info.Children.Add(new FontIcon { Glyph = collapsed ? "" : "", FontSize = 10, VerticalAlignment = VerticalAlignment.Center, Width = 14 });
        TextBlock name = Line(s.IsUngrouped ? "Ungrouped" : s.Name, 13);
        name.FontWeight = FontWeights.SemiBold;
        info.Children.Add(name);
        string unit = s.IsUngrouped ? "container" : "service";
        info.Children.Add(Line($"· {s.Members.Count} {unit}{(s.Members.Count == 1 ? "" : "s")} ·", 12, false, PageKit.Muted));
        info.Children.Add(new FontIcon { Glyph = allUp ? "" : "", FontSize = 13, Foreground = tone, VerticalAlignment = VerticalAlignment.Center });
        info.Children.Add(Line($"{s.Running}/{s.Members.Count} running", 12, true, tone));
        info.Children.Add(Line($"· CPU {ContainerFormat.Percent(cpu)} · {ContainerFormat.Bytes(mem)}", 12, false, PageKit.Muted));
        if (upd > 0) info.Children.Add(Line($"· ▲ {upd} update{(upd == 1 ? "" : "s")}", 12, true, new SolidColorBrush(StatusColors.Neutral)));
        ToolTipService.SetToolTip(info, ContainerDisplay.StackLine(s, cpu, mem) + (s.WorkingDir.Length > 0 ? "\n" + s.WorkingDir : ""));
        g.Children.Add(info);

        if (!s.IsUngrouped && s.WorkingDir.Length > 0)
        {
            var acts = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 2, HorizontalAlignment = HorizontalAlignment.Right, VerticalAlignment = VerticalAlignment.Center };
            acts.Children.Add(IconButton("", $"Update stack {s.Name}", () => UiSafe.Fire(UpdateStacksAsync(new[] { (r.Host, s) }), "ContainersStackUpdate")));
            acts.Children.Add(IconButton("", $"Restart stack {s.Name}", () => UiSafe.Fire(StackActionAsync(r.Host, StackTargetOf(s), "Restart", "restart", false), "ContainersStackRestart")));
            acts.Children.Add(StackMenuButton(r.Host, s));
            Grid.SetColumn(acts, 1);
            g.Children.Add(acts);
        }

        return g;
    }

    private static StackTarget StackTargetOf(ContainerStack s) =>
        new(s.Name, s.WorkingDir, s.Members.Select(m => m.ConfigFiles).FirstOrDefault(f => f.Length > 0) ?? "");

    private UIElement BuildContainerRow(RowVm r)
    {
        ContainerInfo c = r.C!;
        HostContainers hc = App.Containers.For(r.Host.Id);
        ContainerInventory inv = r.Inv;
        ContainerStat? st = inv.StatFor(c);
        var g = new Grid { ColumnSpacing = 8, Padding = new Thickness(Indent, 0, 4, 0), MinHeight = 40 };
        for (int i = 0; i < Cols.Length; i++) g.ColumnDefinitions.Add(Column(i));

        void Put(UIElement e, int col)
        {
            if (_hidden.Contains(col)) return;
            if (e is FrameworkElement fe) fe.VerticalAlignment = VerticalAlignment.Center;
            Grid.SetColumn((FrameworkElement)e, col);
            g.Children.Add(e);
        }

        // Status: icon + word (+ health only when there is a healthcheck), never colour alone.
        (string glyph, SolidColorBrush brush) = StatusIcon(hc, c);
        var status = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
        status.Children.Add(new FontIcon { Glyph = glyph, FontSize = 13, Foreground = brush, VerticalAlignment = VerticalAlignment.Center });
        TextBlock sw = Line(StatusWord(c));
        sw.TextTrimming = TextTrimming.CharacterEllipsis;
        status.Children.Add(sw);
        ToolTipService.SetToolTip(status, StatusWord(c));
        Put(status, 0);

        // Name first; "service: redis · stack: immich" only when known.
        var name = new StackPanel();
        TextBlock primary = PageKit.Text(ContainerDisplay.Primary(c), 13, true, null, false);
        primary.TextTrimming = TextTrimming.CharacterEllipsis;
        name.Children.Add(primary);
        string secondary = ContainerDisplay.Secondary(c);
        if (secondary.Length > 0)
        {
            TextBlock sub = PageKit.Text(secondary, 10, false, PageKit.Muted, false);
            sub.TextTrimming = TextTrimming.CharacterEllipsis;
            name.Children.Add(sub);
        }

        ToolTipService.SetToolTip(name, secondary.Length > 0 ? $"{c.Name}\n{secondary}\n{ContainerFormat.ShortId(c.Id)}" : $"{c.Name}\n{ContainerFormat.ShortId(c.Id)}");
        Put(name, 1);

        var img = new Grid { ColumnSpacing = 6 };
        img.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        img.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        TextBlock it = Line(ContainerDisplay.Image(c, _imageChars));
        it.TextTrimming = TextTrimming.CharacterEllipsis;
        ToolTipService.SetToolTip(it, c.Image);
        img.Children.Add(it);
        if (App.Containers.UpdateFor(r.Host.Id, c) == UpdateStatus.Available)
        {
            var badge = new Border
            {
                Background = new SolidColorBrush(Windows.UI.Color.FromArgb(50, StatusColors.Neutral.R, StatusColors.Neutral.G, StatusColors.Neutral.B)),
                CornerRadius = new CornerRadius(3),
                Padding = new Thickness(4, 0, 4, 0),
                VerticalAlignment = VerticalAlignment.Center,
                Child = PageKit.Text("▲ update", 10, true, null, false)
            };
            ToolTipService.SetToolTip(badge, "A newer image is available in the registry");
            Grid.SetColumn(badge, 1);
            img.Children.Add(badge);
        }

        Put(img, 2);

        var up = new StackPanel();
        string upText = c.State == ContainerRunState.Running && c.StartedAt is { } sa ? "up " + ContainerFormat.Span(DateTimeOffset.UtcNow - sa)
            : c.FinishedAt is { } fa && !c.IsRunning ? "stopped " + ContainerFormat.Ago(fa, DateTimeOffset.UtcNow) : "—";
        TextBlock ut = PageKit.Text(upText, 12, false, null, false);
        if (c.StartedAt is { } sat) ToolTipService.SetToolTip(ut, sat.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss"));
        up.Children.Add(ut);
        bool loop = hc.Tracker.IsRestartLoop(c, DateTimeOffset.UtcNow);
        up.Children.Add(PageKit.Text(c.RestartCount > 0 ? $"{c.RestartCount} restart{(c.RestartCount == 1 ? "" : "s")}" : "no restarts", 10, loop, loop ? new SolidColorBrush(StatusColors.Critical) : PageKit.Muted, false));
        Put(up, 3);

        Put(CpuCell(hc, inv, c, st), 4);
        Put(MemCell(c, st), 5);
        Put(PortsCell(r.Host, c), 6);

        var acts = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 2, HorizontalAlignment = HorizontalAlignment.Right };
        acts.Children.Add(IconButton("", $"Logs for {c.Name}", () => { OpenDetail(r); SelectDetailTab("logs"); }));
        acts.Children.Add(IconButton("", $"Shell in {c.Name}", () => UiSafe.Fire(OpenShellAsync(r.Host, c), "ContainersShell"), c.State != ContainerRunState.Running));
        acts.Children.Add(ContainerMenuButton(r.Host, c));
        Put(acts, 7);
        return g;
    }

    /// <summary>A bar with a visible track: subtle full-width background plus the coloured fill.</summary>
    private static Grid MiniBar(double percent, Brush fill, double width)
    {
        var track = new Grid
        {
            Width = width,
            Height = 4,
            HorizontalAlignment = HorizontalAlignment.Left,
            CornerRadius = new CornerRadius(2),
            Background = Res("ControlStrongFillColorDisabledBrush")
        };
        double p = Math.Clamp(percent, 0, 100);
        track.Children.Add(new Border
        {
            Width = p <= 0 ? 0 : Math.Max(2, width * p / 100),
            HorizontalAlignment = HorizontalAlignment.Left,
            Background = fill,
            CornerRadius = new CornerRadius(2)
        });
        return track;
    }

    private static UIElement CpuCell(HostContainers hc, ContainerInventory inv, ContainerInfo c, ContainerStat? st)
    {
        if (st is null || !c.IsRunning) return PageKit.Text("—", 12, false, PageKit.Muted, false);
        double pct = ContainerMath.CpuOfHost(st.CpuPercent, inv.Host.Cores);
        Level lv = CpuLevel(pct);
        var p = new StackPanel { Spacing = 3 };
        var line = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
        line.Children.Add(PageKit.Text(ContainerFormat.Percent(pct), 12, lv != Level.Normal, lv == Level.Normal ? null : Tone(lv), false));
        if (lv != Level.Normal) line.Children.Add(PageKit.Text(lv == Level.Red ? "high" : "elevated", 10, true, Tone(lv), false));
        IReadOnlyList<double> history = hc.Tracker.CpuHistory(c.Name);
        // A flat line of ▁ at idle reads as an underline; only draw the trend when it has some height.
        if (history.Count >= 2 && history.Max() >= 1) line.Children.Add(PageKit.Text(Spark(history), 11, false, PageKit.Muted, false));
        p.Children.Add(line);
        p.Children.Add(MiniBar(pct, Tone(lv), 110));
        ToolTipService.SetToolTip(p, ContainerMath.CpuTooltip(st.CpuPercent, inv.Host.Cores));
        AutomationProperties.SetName(p, $"CPU {ContainerFormat.Percent(pct)}, {ContainerMath.CpuTooltip(st.CpuPercent, inv.Host.Cores)}");
        return p;
    }

    private static UIElement MemCell(ContainerInfo c, ContainerStat? st)
    {
        if (st is null || !c.IsRunning) return PageKit.Text("—", 12, false, PageKit.Muted, false);
        Level lv = MemLevel(st.MemBytes, c.MemLimitBytes);
        var p = new StackPanel { Spacing = 3 };
        TextBlock t = PageKit.Text(ContainerMath.MemText(st.MemBytes, c.MemLimitBytes), 12, lv != Level.Normal, lv == Level.Normal ? null : Tone(lv), false);
        t.TextTrimming = TextTrimming.CharacterEllipsis;
        p.Children.Add(t);
        if (c.MemLimitBytes > 0) p.Children.Add(MiniBar(st.MemBytes * 100d / c.MemLimitBytes, Tone(lv), 120));
        ToolTipService.SetToolTip(p, c.MemLimitBytes > 0 ? "Memory against this container's limit" : "No memory limit set");
        return p;
    }

    private static UIElement PortsCell(HostCardViewModel host, ContainerInfo c)
    {
        var p = new StackPanel { Spacing = 0 };
        if (c.Ports.Count == 0)
        {
            p.Children.Add(PageKit.Text("—", 12, false, PageKit.Muted, false));
            return p;
        }

        string hostName = host.Config.Hostname;
        foreach (PortMapping m in c.Ports.Take(2))
        {
            string text = ContainerDisplay.PortText(m, hostName);
            string tip = ContainerDisplay.PortTooltip(m);
            if (m.IsLoopbackOnly || m.Proto != "tcp")
            {
                TextBlock t = PageKit.Text(text, 11, false, PageKit.Muted, false);
                t.TextTrimming = TextTrimming.CharacterEllipsis;
                ToolTipService.SetToolTip(t, tip);
                p.Children.Add(t);
                continue;
            }

            string scheme = m.ContainerPort is 443 or 8443 || m.HostPort is 443 or 8443 ? "https" : "http";
            string url = $"{scheme}://{ContainerDisplay.PortHost(m, hostName)}:{m.HostPort}";
            var label = new TextBlock { Text = text, FontSize = 11, TextTrimming = TextTrimming.CharacterEllipsis };
            var link = new HyperlinkButton { Content = label, Padding = new Thickness(0), MinHeight = 0, HorizontalAlignment = HorizontalAlignment.Left };
            ToolTipService.SetToolTip(link, $"{tip}\nOpen {url}");
            AutomationProperties.SetName(link, $"Open {text} for {c.Name}, container port {m.ContainerPort}");
            link.Click += (_, _) => OpsDesk.Core.Security.SafeLauncher.TryOpenBrowser(url, out _);
            p.Children.Add(link);
        }

        if (c.Ports.Count > 2)
        {
            TextBlock more = PageKit.Text($"+{c.Ports.Count - 2} more", 10, false, PageKit.Muted, false);
            ToolTipService.SetToolTip(more, string.Join("\n", c.Ports.Skip(2).Select(x => $"{ContainerDisplay.PortText(x, hostName)}  ({ContainerDisplay.PortTooltip(x)})")));
            p.Children.Add(more);
        }

        return p;
    }

    private static string Spark(IReadOnlyList<double> values)
    {
        if (values.Count < 2) return "";
        const string blocks = "▁▂▃▄▅▆▇█";
        double max = Math.Max(values.Max(), 1);
        return string.Concat(values.TakeLast(10).Select(v => blocks[Math.Clamp((int)(v / max * 7), 0, 7)]));
    }

    private static Button IconButton(string glyph, string name, Action click, bool disabled = false)
    {
        var b = new Button
        {
            Content = new FontIcon { Glyph = glyph, FontSize = 13 },
            Padding = new Thickness(6, 4, 6, 4),
            MinHeight = 28,
            MinWidth = 32,
            IsEnabled = !disabled,
            Background = new SolidColorBrush(Colors.Transparent),
            BorderThickness = new Thickness(0)
        };
        AutomationProperties.SetName(b, name);
        ToolTipService.SetToolTip(b, name);
        b.Click += (_, _) => click();
        return b;
    }
}
