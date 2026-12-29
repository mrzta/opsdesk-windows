using System.Diagnostics;
using System.Globalization;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Navigation;
using OpsDesk.App.ViewModels;
using OpsDesk.Core.Models;
using OpsDesk.Core.Tunnels;
using Windows.ApplicationModel.DataTransfer;

namespace OpsDesk.App.Views;

public sealed partial class TunnelsPage : Page
{
    private Guid? _initialHostFilter;
    private bool _suppressFilterChange;
    private DispatcherTimer? _uptimeTimer;
    private readonly Dictionary<Guid, Action> _live = new();

    public TunnelsPage()
    {
        InitializeComponent();
        Loaded += OnLoaded;
        Unloaded += OnUnloaded;
    }

    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        if (e.Parameter is Guid hostId && hostId != Guid.Empty)
            _initialHostFilter = hostId;
    }

    private void OnLoaded(object sender, RoutedEventArgs e)
    {
        PopulateHostFilter();
        App.Tunnels.StateChanged += OnTunnelStateChanged;
        _uptimeTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        _uptimeTimer.Tick += (_, _) =>
        {
            foreach (TunnelRuntimeState s in App.Tunnels.GetAllStates())
            {
                if (s.Status is TunnelStatus.Active or TunnelStatus.Reconnecting && _live.TryGetValue(s.TunnelId, out Action? update))
                    update();
            }
        };
        _uptimeTimer.Start();
        PageKit.PopulateContextNav(ContextNavHost, "tunnels", XamlRoot, SelectedFilterHostId() ?? App.ViewModel.SelectedHost?.Id);
        RefreshCards();
    }

    private void OnUnloaded(object sender, RoutedEventArgs e)
    {
        App.Tunnels.StateChanged -= OnTunnelStateChanged;
        _uptimeTimer?.Stop();
        _uptimeTimer = null;
    }

    private void OnTunnelStateChanged(TunnelRuntimeState _) =>
        DispatcherQueue.TryEnqueue(RefreshCards);

    private void PopulateHostFilter()
    {
        _suppressFilterChange = true;
        HostFilterCombo.Items.Clear();
        HostFilterCombo.Items.Add(new ComboBoxItem { Content = "All hosts", Tag = Guid.Empty });
        int selectIdx = 0;
        for (int i = 0; i < App.ViewModel.AllHosts.Count; i++)
        {
            HostCardViewModel h = App.ViewModel.AllHosts[i];
            HostFilterCombo.Items.Add(new ComboBoxItem { Content = h.Name, Tag = h.Id });
            if (_initialHostFilter == h.Id) selectIdx = i + 1;
        }
        HostFilterCombo.SelectedIndex = selectIdx;
        _suppressFilterChange = false;
    }

    private Guid? SelectedFilterHostId() =>
        HostFilterCombo.SelectedItem is ComboBoxItem { Tag: Guid id } && id != Guid.Empty ? id : null;

    private void OnHostFilterChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!_suppressFilterChange)
        {
            PageKit.PopulateContextNav(ContextNavHost, "tunnels", XamlRoot, SelectedFilterHostId() ?? App.ViewModel.SelectedHost?.Id);
            RefreshCards();
        }
    }

    private static (string Text, Brush Brush) StatusFor(TunnelRuntimeState state)
    {
        string retryNote = state.Status == TunnelStatus.Reconnecting && state.NextRetryAt is { } retryAt
            ? $" · retry in {Math.Max(0, (int)Math.Ceiling((retryAt - DateTimeOffset.UtcNow).TotalSeconds))}s"
            : string.Empty;
        return state.Status switch
        {
            TunnelStatus.Active => ("● CONNECTED", PageKit.Good),
            TunnelStatus.Starting => ("● CONNECTING…", PageKit.Warn),
            TunnelStatus.Reconnecting => ($"● RECONNECTING (attempt {Math.Max(1, state.FailedAttempts)}{retryNote})", PageKit.Warn),
            TunnelStatus.Error => ("● FAILED", PageKit.Bad),
            _ => ("○ STOPPED", PageKit.Muted)
        };
    }

    private static string StatsFor(TunnelConfig tunnel, TunnelRuntimeState state)
    {
        string spec = tunnel.DisplaySpec(state.BoundPort > 0 ? state.BoundPort : null);
        string autoLabel = tunnel.AutoReconnect ? "Auto-reconnect ON" : "Auto-reconnect OFF";
        string stats = state.Status == TunnelStatus.Active && state.ConnectedSince is { } since
            ? $"{spec}   |   Up {PageKit.Duration((long)(DateTimeOffset.UtcNow - since).TotalSeconds)}   |   Connections: {state.RequestCount}   |   Reconnects: {state.ReconnectCount}   |   {autoLabel}"
            : $"{spec}   |   {autoLabel}";
        if (TunnelRules.BindWarning(tunnel) is not null)
            stats += "   |   ⚠ not loopback-only";
        return stats;
    }

    private async Task DeleteTunnelConfirmedAsync(TunnelConfig tunnel)
    {
        if (XamlRoot is null) return;
        var dlg = new ContentDialog
        {
            XamlRoot = XamlRoot,
            Title = "Delete tunnel?",
            Content = new TextBlock { Text = $"Delete the saved tunnel '{tunnel.Name}'? It is stopped first if running.", TextWrapping = TextWrapping.Wrap },
            PrimaryButtonText = "Delete",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Close
        };
        if (await DialogGate.ShowAsync(dlg) != ContentDialogResult.Primary) return;
        await App.Tunnels.DeleteTunnelAsync(tunnel.Id);
    }

    private void RefreshCards()
    {
        _live.Clear();
        List<TunnelConfig> allSaved = App.Tunnels.Saved.ToList();
        Guid? filterHost = SelectedFilterHostId();
        List<TunnelConfig> visible = filterHost is { } hid
            ? allSaved.Where(t => t.HostId == hid).ToList()
            : allSaved;

        IReadOnlyList<TunnelRuntimeState> allStates = App.Tunnels.GetAllStates();
        ActiveCountText.Text = allStates.Count(s => s.Status == TunnelStatus.Active).ToString(CultureInfo.InvariantCulture);
        SavedCountText.Text = allSaved.Count.ToString(CultureInfo.InvariantCulture);
        RequestCountText.Text = allStates.Sum(s => s.RequestCount).ToString(CultureInfo.InvariantCulture);
        CountsGrid.Visibility = allSaved.Count > 0 || allStates.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        ToolTipService.SetToolTip(RequestCountText, "Connections accepted by the forwards (byte counters are not available from the SSH library).");

        TunnelsPanel.Children.Clear();

        if (visible.Count == 0)
        {
            var empty = new StackPanel { Spacing = 8 };
            empty.Children.Add(PageKit.Text("No tunnels yet", 14, true));
            empty.Children.Add(PageKit.Text("Choose Open in browser for a web page such as Grafana, Portainer or Proxmox, or New tunnel for anything else, such as a database.", 12, false, PageKit.Muted));
            TunnelsPanel.Children.Add(PageKit.Card(empty));
            return;
        }

        foreach (TunnelConfig cfg in visible)
        {
            TunnelConfig tunnel = cfg;
            TunnelRuntimeState state = App.Tunnels.GetState(tunnel.Id);
            HostCardViewModel? host = App.ViewModel.AllHosts.FirstOrDefault(h => h.Id == tunnel.HostId);

            (string statusText, Brush statusBrush) = StatusFor(state);

            var topRow = new Grid { ColumnSpacing = 12 };
            topRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            topRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            var left = new StackPanel { Spacing = 4 };
            var titleRow = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
            titleRow.Children.Add(PageKit.Text(tunnel.Name, 15, true));
            TextBlock statusBlock = PageKit.Text(statusText, 12, true, statusBrush);
            titleRow.Children.Add(statusBlock);
            if (host is not null)
                titleRow.Children.Add(PageKit.Text($"· {host.Name}", 12, false, PageKit.Muted));
            left.Children.Add(titleRow);

            var statsBlock = new TextBlock
            {
                Text = StatsFor(tunnel, state),
                FontFamily = new FontFamily("Cascadia Mono, Consolas"),
                FontSize = 12,
                Foreground = PageKit.Muted,
                TextWrapping = TextWrapping.Wrap
            };
            left.Children.Add(statsBlock);
            _live[tunnel.Id] = () =>
            {
                TunnelRuntimeState s = App.Tunnels.GetState(tunnel.Id);
                (string t, Brush b) = StatusFor(s);
                statusBlock.Text = t;
                statusBlock.Foreground = b;
                statsBlock.Text = StatsFor(tunnel, s);
            };

            if (!string.IsNullOrWhiteSpace(state.LastError))
                left.Children.Add(PageKit.Text(state.LastError, 12, false, PageKit.Bad));

            topRow.Children.Add(left);

            var actionsScroll = new ScrollViewer
            {
                HorizontalScrollBarVisibility = ScrollBarVisibility.Auto,
                HorizontalScrollMode = ScrollMode.Auto,
                VerticalScrollMode = ScrollMode.Disabled,
                VerticalScrollBarVisibility = ScrollBarVisibility.Disabled,
                VerticalAlignment = VerticalAlignment.Center
            };
            var btns = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };

            bool isRunning = state.Status is TunnelStatus.Active or TunnelStatus.Starting or TunnelStatus.Reconnecting;
            var toggleBtn = new Button
            {
                Content = isRunning ? "Stop" : "Start",
                Style = isRunning ? null : (Style)Application.Current.Resources["AccentButtonStyle"],
                IsEnabled = host is not null
            };
            toggleBtn.Click += (_, _) => UiSafe.Fire(ToggleTunnelAsync(tunnel, host?.Config, isRunning), "TunnelToggle");
            btns.Children.Add(toggleBtn);

            if (tunnel.Direction == TunnelDirection.Local && !string.IsNullOrWhiteSpace(tunnel.LaunchUrlScheme))
            {
                var openBtn = new Button { Content = "Open in Browser", IsEnabled = host is not null };
                openBtn.Click += (_, _) => UiSafe.Fire(StartAndOpenBrowserAsync(tunnel, host?.Config), "TunnelOpenBrowser");
                btns.Children.Add(openBtn);

                var copyBtn = new Button { Content = "Copy URL" };
                copyBtn.Click += (_, _) =>
                {
                    int port = state.BoundPort > 0 ? state.BoundPort : tunnel.LocalPort;
                    string? url = SshTunnelManager.BuildBrowserUrl(tunnel, port);
                    if (string.IsNullOrEmpty(url))
                    {
                        ShowBanner("Local port is auto-assigned — start the tunnel first to copy its URL.", InfoBarSeverity.Informational);
                        return;
                    }
                    ClipboardHelper.Copy(url, isSecret: false);
                    ShowBanner($"Copied {url}", InfoBarSeverity.Success);
                };
                btns.Children.Add(copyBtn);
            }
            else if (tunnel.Direction == TunnelDirection.Dynamic)
            {
                var proxyBtn = new Button { Content = "Copy proxy URL" };
                proxyBtn.Click += (_, _) =>
                {
                    int port = state.BoundPort > 0 ? state.BoundPort : tunnel.LocalPort;
                    string? url = TunnelRules.BuildSocksProxyUrl(tunnel, port);
                    if (string.IsNullOrEmpty(url))
                    {
                        ShowBanner("SOCKS5 port is auto-assigned — start the tunnel first to copy its proxy URL.", InfoBarSeverity.Informational);
                        return;
                    }
                    ClipboardHelper.Copy(url, isSecret: false);
                    ShowBanner($"Copied {url}", InfoBarSeverity.Success);
                };
                btns.Children.Add(proxyBtn);
            }

            var editBtn = new Button { Content = "Edit" };
            editBtn.Click += (_, _) => UiSafe.Fire(ShowEditorDialogAsync(tunnel), "TunnelEdit");
            btns.Children.Add(editBtn);

            var delBtn = new Button { Content = "Delete" };
            delBtn.Click += (_, _) => UiSafe.Fire(DeleteTunnelConfirmedAsync(tunnel), "TunnelDelete");
            btns.Children.Add(delBtn);

            actionsScroll.Content = btns;
            Grid.SetColumn(actionsScroll, 1);
            topRow.Children.Add(actionsScroll);

            TunnelsPanel.Children.Add(PageKit.Card(topRow));
        }
    }

    private async Task ToggleTunnelAsync(TunnelConfig tunnel, HostConfig? host, bool isRunning)
    {
        if (isRunning)
        {
            await App.Tunnels.StopAsync(tunnel.Id);
            return;
        }
        if (host is null) return;
        await StartTunnelWithBannerAsync(tunnel, host);
    }

    private async Task<TunnelRuntimeState?> StartTunnelWithBannerAsync(TunnelConfig tunnel, HostConfig host)
    {
        try
        {
            TunnelRuntimeState result = await App.Tunnels.StartAsync(tunnel, host);
            if (result.Status == TunnelStatus.Active)
                ShowBanner($"Tunnel '{tunnel.Name}' active ({tunnel.DisplaySpec(result.BoundPort)}).", InfoBarSeverity.Success);
            else if (!string.IsNullOrWhiteSpace(result.LastError))
                ShowBanner($"Tunnel '{tunnel.Name}': {result.LastError}", InfoBarSeverity.Warning);
            return result;
        }
        catch (Exception ex)
        {
            ShowBanner($"Could not start '{tunnel.Name}': {PageKit.Why(ex)}", InfoBarSeverity.Error);
            return null;
        }
    }

    private async Task StartAndOpenBrowserAsync(TunnelConfig tunnel, HostConfig? host)
    {
        if (host is null) return;
        TunnelRuntimeState state = App.Tunnels.GetState(tunnel.Id);
        if (state.Status != TunnelStatus.Active || state.BoundPort <= 0)
        {
            TunnelRuntimeState? started = await StartTunnelWithBannerAsync(tunnel, host);
            if (started is null || started.Status != TunnelStatus.Active) return;
            state = started;
        }

        string? url = SshTunnelManager.BuildBrowserUrl(tunnel, state.BoundPort);
        if (string.IsNullOrEmpty(url)) return;
        if (OpsDesk.Core.Security.SafeLauncher.TryOpenBrowser(url, out string? error))
            ShowBanner($"Opened {url}", InfoBarSeverity.Success);
        else
            ShowBanner($"Tunnel is running at {url}, but browser launch failed: {error}", InfoBarSeverity.Warning);
    }

    private void ShowBanner(string message, InfoBarSeverity severity)
    {
        StatusBanner.Title = severity == InfoBarSeverity.Error ? "Tunnel error" : "SSH Tunnels";
        StatusBanner.Message = message;
        StatusBanner.Severity = severity;
        StatusBanner.IsOpen = true;
    }

    private void OnNewTunnelClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnNewTunnelClickCore(sender, e), nameof(OnNewTunnelClick));

    private async Task OnNewTunnelClickCore(object sender, RoutedEventArgs e) => await ShowEditorDialogAsync(null);

    private void OnQuickTunnelClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnQuickTunnelClickCore(sender, e), nameof(OnQuickTunnelClick));

    private async Task OnQuickTunnelClickCore(object sender, RoutedEventArgs e) =>
        await ShowQuickTunnelDialogAsync(SelectedFilterHostId() ?? App.ViewModel.SelectedHost?.Id);

    private async Task ShowEditorDialogAsync(TunnelConfig? existing)
    {
        if (App.ViewModel.AllHosts.Count == 0)
        {
            ShowBanner("Add at least one SSH host before creating a tunnel.", InfoBarSeverity.Warning);
            return;
        }

        var nameBox = new TextBox { PlaceholderText = "Name (e.g. Grafana Dashboard)", Text = existing?.Name ?? string.Empty };
        var hostCombo = new ComboBox { HorizontalAlignment = HorizontalAlignment.Stretch };
        PageKit.FillHostPicker(hostCombo);
        Guid targetHostId = existing?.HostId ?? SelectedFilterHostId() ?? App.ViewModel.SelectedHost?.Id ?? Guid.Empty;
        for (int i = 0; i < hostCombo.Items.Count; i++)
        {
            if (hostCombo.Items[i] is ComboBoxItem { Tag: HostCardViewModel h } && h.Id == targetHostId)
            {
                hostCombo.SelectedIndex = i;
                break;
            }
        }

        var dirCombo = new ComboBox { HorizontalAlignment = HorizontalAlignment.Stretch };
        dirCombo.Items.Add(new ComboBoxItem { Content = "Local forward (-L): Access remote service locally", Tag = TunnelDirection.Local });
        dirCombo.Items.Add(new ComboBoxItem { Content = "Remote forward (-R): Expose local port on remote server", Tag = TunnelDirection.Remote });
        dirCombo.Items.Add(new ComboBoxItem { Content = "Dynamic SOCKS5 proxy (-D): Route apps through this host", Tag = TunnelDirection.Dynamic });
        dirCombo.SelectedIndex = existing?.Direction switch
        {
            TunnelDirection.Remote => 1,
            TunnelDirection.Dynamic => 2,
            _ => 0
        };

        var bindBox = new TextBox { Text = existing?.BindAddress ?? "127.0.0.1", PlaceholderText = "127.0.0.1" };
        var localPortBox = new TextBox { Text = (existing?.LocalPort ?? 0).ToString(CultureInfo.InvariantCulture), PlaceholderText = "0 (auto) or port e.g. 8080" };
        var remoteHostBox = new TextBox { Text = existing?.RemoteHost ?? "127.0.0.1", PlaceholderText = "127.0.0.1" };
        var remotePortBox = new TextBox { Text = (existing?.RemotePort > 0 ? existing.RemotePort : 8080).ToString(CultureInfo.InvariantCulture), PlaceholderText = "e.g. 3000" };

        var schemeCombo = new ComboBox { HorizontalAlignment = HorizontalAlignment.Stretch };
        schemeCombo.Items.Add(new ComboBoxItem { Content = "http://", Tag = "http" });
        schemeCombo.Items.Add(new ComboBoxItem { Content = "https://", Tag = "https" });
        schemeCombo.Items.Add(new ComboBoxItem { Content = "None (TCP / database / custom)", Tag = "" });
        schemeCombo.SelectedIndex = existing?.LaunchUrlScheme?.ToLowerInvariant() switch
        {
            "https" => 1,
            "" => 2,
            _ => 0
        };

        var pathBox = new TextBox { Text = existing?.LaunchPath ?? "/", PlaceholderText = "/" };
        var autoCheck = new CheckBox { Content = "Automatically reconnect when SSH drops", IsChecked = existing?.AutoReconnect ?? true };
        var startNowCheck = new CheckBox { Content = "Start tunnel immediately after saving", IsChecked = existing is null };
        var exposeCheck = new CheckBox { Content = "I understand this exposes the forward beyond loopback", IsChecked = existing?.NonLoopbackAcknowledged == true, Visibility = Visibility.Collapsed };
        var exposeText = PageKit.Text(string.Empty, 12, false, PageKit.Warn);
        exposeText.Visibility = Visibility.Collapsed;
        var errText = PageKit.Text(string.Empty, 12, false, PageKit.Bad);
        errText.Visibility = Visibility.Collapsed;

        void UpdateEditorState()
        {
            var d = (dirCombo.SelectedItem as ComboBoxItem)?.Tag as TunnelDirection? ?? TunnelDirection.Local;
            bool dynamic = d == TunnelDirection.Dynamic;
            remoteHostBox.IsEnabled = !dynamic;
            remotePortBox.IsEnabled = !dynamic;
            schemeCombo.IsEnabled = d == TunnelDirection.Local;
            pathBox.IsEnabled = d == TunnelDirection.Local;

            var probe = new TunnelConfig { Direction = d, BindAddress = bindBox.Text };
            string? warn = TunnelRules.IsValidHostToken(string.IsNullOrWhiteSpace(bindBox.Text) ? "127.0.0.1" : bindBox.Text, allowWildcard: true)
                ? TunnelRules.BindWarning(probe)
                : null;
            exposeText.Text = warn is null ? string.Empty : "⚠ " + warn;
            exposeText.Visibility = warn is null ? Visibility.Collapsed : Visibility.Visible;
            exposeCheck.Visibility = warn is null ? Visibility.Collapsed : Visibility.Visible;
        }
        dirCombo.SelectionChanged += (_, _) => UpdateEditorState();
        bindBox.TextChanged += (_, _) => UpdateEditorState();
        UpdateEditorState();

        var form = new StackPanel { Spacing = 8, MinWidth = 460 };
        form.Children.Add(PageKit.Text("Name", 12, true));
        form.Children.Add(nameBox);
        form.Children.Add(PageKit.Text("Server", 12, true));
        form.Children.Add(hostCombo);
        form.Children.Add(PageKit.Text("Direction", 12, true));
        form.Children.Add(dirCombo);

        var row1 = new Grid { ColumnSpacing = 8 };
        row1.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        row1.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        var bPanel = new StackPanel { Spacing = 4, Children = { PageKit.Text("Bind address", 12, true), bindBox } };
        var lPanel = new StackPanel { Spacing = 4, Children = { PageKit.Text("Local port (0 = auto)", 12, true), localPortBox } };
        Grid.SetColumn(lPanel, 1);
        row1.Children.Add(bPanel);
        row1.Children.Add(lPanel);
        form.Children.Add(row1);

        var row2 = new Grid { ColumnSpacing = 8 };
        row2.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        row2.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        var rhPanel = new StackPanel { Spacing = 4, Children = { PageKit.Text("Remote target host", 12, true), remoteHostBox } };
        var rpPanel = new StackPanel { Spacing = 4, Children = { PageKit.Text("Remote target port", 12, true), remotePortBox } };
        Grid.SetColumn(rpPanel, 1);
        row2.Children.Add(rhPanel);
        row2.Children.Add(rpPanel);
        form.Children.Add(row2);

        var row3 = new Grid { ColumnSpacing = 8 };
        row3.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        row3.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        var sPanel = new StackPanel { Spacing = 4, Children = { PageKit.Text("Browser launch scheme", 12, true), schemeCombo } };
        var pPanel = new StackPanel { Spacing = 4, Children = { PageKit.Text("Browser URL path", 12, true), pathBox } };
        Grid.SetColumn(pPanel, 1);
        row3.Children.Add(sPanel);
        row3.Children.Add(pPanel);
        form.Children.Add(row3);

        form.Children.Add(exposeText);
        form.Children.Add(exposeCheck);
        form.Children.Add(autoCheck);
        form.Children.Add(startNowCheck);
        form.Children.Add(errText);

        var scroll = new ScrollViewer { MaxHeight = 520, Content = form };
        TunnelConfig? savedResult = null;
        HostCardViewModel? chosenHost = null;

        var dlg = new ContentDialog
        {
            XamlRoot = XamlRoot,
            Title = existing is null ? "New SSH Tunnel" : $"Edit Tunnel — {existing.Name}",
            Content = scroll,
            PrimaryButtonText = "Save",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Primary
        };

        dlg.PrimaryButtonClick += (_, args) =>
        {
            chosenHost = PageKit.SelectedHost(hostCombo);
            if (!int.TryParse(localPortBox.Text.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int lPort))
            {
                errText.Text = "Local port must be a valid integer.";
                errText.Visibility = Visibility.Visible;
                args.Cancel = true;
                return;
            }
            bool isDynamic = (dirCombo.SelectedItem as ComboBoxItem)?.Tag as TunnelDirection? == TunnelDirection.Dynamic;
            int rPort = 0;
            if (!isDynamic && !int.TryParse(remotePortBox.Text.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out rPort))
            {
                errText.Text = "Remote port must be a valid integer.";
                errText.Visibility = Visibility.Visible;
                args.Cancel = true;
                return;
            }

            var dir = (dirCombo.SelectedItem as ComboBoxItem)?.Tag as TunnelDirection? ?? TunnelDirection.Local;
            string scheme = (schemeCombo.SelectedItem as ComboBoxItem)?.Tag as string ?? string.Empty;

            var candidate = new TunnelConfig
            {
                Id = existing?.Id ?? Guid.NewGuid(),
                Name = nameBox.Text.Trim(),
                HostId = chosenHost?.Id ?? Guid.Empty,
                Direction = dir,
                BindAddress = string.IsNullOrWhiteSpace(bindBox.Text) ? "127.0.0.1" : bindBox.Text.Trim(),
                LocalPort = lPort,
                RemoteHost = string.IsNullOrWhiteSpace(remoteHostBox.Text) ? "127.0.0.1" : remoteHostBox.Text.Trim(),
                RemotePort = rPort,
                AutoReconnect = autoCheck.IsChecked == true,
                LaunchUrlScheme = scheme,
                LaunchPath = string.IsNullOrWhiteSpace(pathBox.Text) ? "/" : pathBox.Text.Trim()
            };
            candidate.NonLoopbackAcknowledged = TunnelRules.BindWarning(candidate) is not null && exposeCheck.IsChecked == true;

            if (SshTunnelManager.Validate(candidate) is { } validationError)
            {
                errText.Text = validationError;
                errText.Visibility = Visibility.Visible;
                args.Cancel = true;
                return;
            }

            if (TunnelRules.BindWarning(candidate) is not null && !candidate.NonLoopbackAcknowledged)
            {
                errText.Text = "Tick the confirmation above to bind beyond 127.0.0.1, or use 127.0.0.1.";
                errText.Visibility = Visibility.Visible;
                args.Cancel = true;
                return;
            }

            if (TunnelRules.FindConflict(candidate, App.Tunnels.Saved) is { } clash)
            {
                errText.Text = TunnelRules.ConflictMessage(candidate, clash);
                errText.Visibility = Visibility.Visible;
                args.Cancel = true;
                return;
            }

            App.Tunnels.SaveTunnel(candidate);
            savedResult = candidate;
        };

        if (await DialogGate.ShowAsync(dlg) == ContentDialogResult.Primary && savedResult is not null)
        {
            RefreshCards();
            if (startNowCheck.IsChecked == true && chosenHost is not null)
                await StartTunnelWithBannerAsync(savedResult, chosenHost.Config);
        }
    }

    public async Task ShowQuickTunnelDialogAsync(Guid? preselectedHostId = null)
    {
        if (App.ViewModel.AllHosts.Count == 0)
        {
            ShowBanner("Add at least one SSH host before opening a tunnel.", InfoBarSeverity.Warning);
            return;
        }

        var hostCombo = new ComboBox { HorizontalAlignment = HorizontalAlignment.Stretch };
        PageKit.FillHostPicker(hostCombo);
        if (preselectedHostId is { } pid)
        {
            for (int i = 0; i < hostCombo.Items.Count; i++)
            {
                if (hostCombo.Items[i] is ComboBoxItem { Tag: HostCardViewModel hm } && hm.Id == pid)
                {
                    hostCombo.SelectedIndex = i;
                    break;
                }
            }
        }

        var remotePortBox = new TextBox { Text = "3000", PlaceholderText = "Remote 127.0.0.1 port (e.g. 3000, 8080, 9000)" };
        var schemeCombo = new ComboBox { HorizontalAlignment = HorizontalAlignment.Stretch };
        schemeCombo.Items.Add(new ComboBoxItem { Content = "http://", Tag = "http" });
        schemeCombo.Items.Add(new ComboBoxItem { Content = "https://", Tag = "https" });
        schemeCombo.SelectedIndex = 0;

        var presets = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
        foreach ((string label, string port, string scheme) in new (string, string, string)[]
        {
            ("Grafana 3000", "3000", "http"),
            ("Traefik 8080", "8080", "http"),
            ("Proxmox 8006", "8006", "https"),
            ("Portainer 9443", "9443", "https"),
            ("Web 9000", "9000", "http")
        })
        {
            var chip = new Button { Content = label, FontSize = 11, Padding = new Thickness(8, 3, 8, 3) };
            string p = port;
            string s = scheme;
            chip.Click += (_, _) =>
            {
                remotePortBox.Text = p;
                schemeCombo.SelectedIndex = s == "https" ? 1 : 0;
            };
            presets.Children.Add(chip);
        }

        var saveCheck = new CheckBox { Content = "Keep this tunnel in the list", IsChecked = true };
        var errText = PageKit.Text(string.Empty, 12, false, PageKit.Bad);
        errText.Visibility = Visibility.Collapsed;

        var stack = new StackPanel { Spacing = 10, MinWidth = 440 };
        stack.Children.Add(PageKit.Text("Opens a web page in your browser that only the server itself can reach.", 12, false, PageKit.Muted));
        stack.Children.Add(PageKit.Text("Server", 12, true));
        stack.Children.Add(hostCombo);
        stack.Children.Add(PageKit.Text("Common ones", 12, true));
        stack.Children.Add(presets);
        stack.Children.Add(PageKit.Text("Port on the server", 12, true));
        stack.Children.Add(remotePortBox);
        stack.Children.Add(PageKit.Text("Address starts with", 12, true));
        stack.Children.Add(schemeCombo);
        stack.Children.Add(saveCheck);
        stack.Children.Add(errText);

        TunnelConfig? config = null;
        HostCardViewModel? chosenHost = null;

        var dlg = new ContentDialog
        {
            XamlRoot = XamlRoot,
            Title = "Open a page from a server",
            Content = stack,
            PrimaryButtonText = "Open",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Primary
        };

        dlg.PrimaryButtonClick += (_, args) =>
        {
            chosenHost = PageKit.SelectedHost(hostCombo);
            if (chosenHost is null || !int.TryParse(remotePortBox.Text.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int rPort) || rPort is < 1 or > 65535)
            {
                errText.Text = "Select a host and enter a valid remote port (1-65535).";
                errText.Visibility = Visibility.Visible;
                args.Cancel = true;
                return;
            }

            string scheme = (schemeCombo.SelectedItem as ComboBoxItem)?.Tag as string ?? "http";
            config = new TunnelConfig
            {
                Name = $"{chosenHost.Name} :{rPort}",
                HostId = chosenHost.Id,
                Direction = TunnelDirection.Local,
                BindAddress = "127.0.0.1",
                LocalPort = 0,
                RemoteHost = "127.0.0.1",
                RemotePort = rPort,
                AutoReconnect = true,
                LaunchUrlScheme = scheme,
                LaunchPath = "/"
            };

            if (saveCheck.IsChecked == true)
                App.Tunnels.SaveTunnel(config);
        };

        if (await DialogGate.ShowAsync(dlg) == ContentDialogResult.Primary && config is not null && chosenHost is not null)
        {
            RefreshCards();
            await StartAndOpenBrowserAsync(config, chosenHost.Config);
        }
    }
}
