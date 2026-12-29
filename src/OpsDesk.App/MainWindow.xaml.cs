using Microsoft.UI.Composition.SystemBackdrops;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using OpsDesk.App.ViewModels;
using OpsDesk.Core.Navigation;
using OpsDesk.Core.Updates;
using OpsDesk.App.Views;
using Windows.Graphics;

namespace OpsDesk.App;

public sealed partial class MainWindow : Window
{
    public MainViewModel ViewModel { get; }
    private bool _quitting;
    private bool _closed;
    private WindowMinSize? _minSize;
    private readonly Stack<(string Tag, object? Parameter)> _navHistory = new();
    private string _currentTag = "dashboard";
    private object? _currentParam;
    private bool _suppressNavSelection;

    public bool CanGoBack => _navHistory.Count > 0;

    private void ShowFromTray()
    {
        AppWindow.Show();
        if (AppWindow.Presenter is Microsoft.UI.Windowing.OverlappedPresenter { State: Microsoft.UI.Windowing.OverlappedPresenterState.Minimized } presenter)
            presenter.Restore();
        Activate();
    }

    /// <summary>Brings the window forward (even from the tray or minimised) and opens a page, e.g. from a notification click.</summary>
    public void ShowAndNavigate(string tag, object? parameter = null)
    {
        ShowFromTray();
        NavigateTo(tag, parameter);
    }
    public AiSessionViewModel AiSession => App.AiSession;

    public MainWindow(MainViewModel viewModel)
    {
        ViewModel = viewModel;
        InitializeComponent();
        UiSafe.Fire(Views.SetupState.ScanKeysAsync(), "ScanKeys");
        PerfMonitor.CurrentPage = () => _currentTag;
        PerfMonitor.Start(DispatcherQueue);
        if (Environment.GetEnvironmentVariable("OPSDESK_PERF") == "tour") StartPerfTour();
        AppWindow.Title = "OpsDesk";
        RestoreWindowGeometry();
        ApplySavedTheme();
        ExtendsContentIntoTitleBar = true;

        Closed += (_, _) =>
        {
            _closed = true;
            SaveWindowGeometry();
            DisposeSidebar();
            DisposeShell();
            DisposeAttention();
            App.BackupMonitor.Stop();
            App.DnsHealthMonitor.Stop();
            App.ContainerCounts.Stop();
            App.Containers.Stop();
            App.DomainExpiry.Stop();
            App.DdnsMonitor.Stop();
            App.AcmeMonitor.Stop();
            App.CertWatch.Stop();
            App.Updates.Stop();
            App.Notifications.Stop();
            App.Tray?.Dispose();
            _minSize?.Dispose();
            ViewModel.StopBackgroundPolling();
            App.AiSession.CancelActiveRequest();
            App.Tunnels.Dispose();
            TerminalPage.DisposeAllSessions();
            App.FileTransferService.Dispose();
            App.Ssh.Sessions.Dispose();
            try { App.Ssh.Dispose(); }
            catch (Exception ex) { OpsDesk.Core.Logging.AppLog.Warn("Lifecycle", OpsDesk.Core.Logging.LogEvents.AppStopped, "SSH connector dispose failed: " + ex.Message); }
            try { App.S3ClientService.Dispose(); }
            catch (Exception ex) { OpsDesk.Core.Logging.AppLog.Warn("Lifecycle", OpsDesk.Core.Logging.LogEvents.AppStopped, "S3 service dispose failed: " + ex.Message); }
        };
        AppWindow.Closing += (_, args) =>
        {
            if (_quitting || !App.Alerts.Settings.RunInBackground) return;
            args.Cancel = true;
            if (App.UiSettings.Settings.CloseExplained) AppWindow.Hide();
            else UiSafe.Fire(AskAboutClosingAsync(), nameof(AskAboutClosingAsync));
        };
        _minSize = new WindowMinSize(WinRT.Interop.WindowNative.GetWindowHandle(this), 900, 600);
        App.Tray = new TrayService(WinRT.Interop.WindowNative.GetWindowHandle(this), ShowFromTray, () => DispatcherQueue.TryEnqueue(Quit));
        SingleInstance.StartListening(
            () => DispatcherQueue.TryEnqueue(ShowFromTray),
            () => DispatcherQueue.TryEnqueue(Quit));
        RootGrid.Loaded += OnRootGridLoaded;
        // A KeyDown handler instead of KeyboardAccelerators: accelerators on the root show a "Ctrl+K" tooltip wherever the mouse rests.
        RootGrid.AddHandler(UIElement.KeyDownEvent, new KeyEventHandler((s, a) =>
        {
            bool ctrl = Microsoft.UI.Input.InputKeyboardSource.GetKeyStateForCurrentThread(Windows.System.VirtualKey.Control).HasFlag(Windows.UI.Core.CoreVirtualKeyStates.Down);
            bool alt = Microsoft.UI.Input.InputKeyboardSource.GetKeyStateForCurrentThread(Windows.System.VirtualKey.Menu).HasFlag(Windows.UI.Core.CoreVirtualKeyStates.Down);
            if (a.Key == Windows.System.VirtualKey.K && ctrl && !alt)
            {
                a.Handled = true;
                UiSafe.Fire(CommandPalette.ShowAsync(this), nameof(CommandPalette.ShowAsync));
            }
            else if (a.Key == Windows.System.VirtualKey.Left && alt && !ctrl && CanGoBack && !TerminalPage.IsTerminalFocused(RootGrid.XamlRoot))
            {
                a.Handled = true;
                GoBack();
            }
        }), true);

        _suppressNavSelection = true;
        NavView.SelectedItem = null;
        _suppressNavSelection = false;
        InitShell();
        InitAppearance();
        InitSidebar();
        InitAttention();
        SyncNavSelection("dashboard");
        ContentFrame.Navigate(typeof(DashboardPage));
    }

    /// <summary>Asks once whether closing the window should also stop OpsDesk. The answer can be changed in Settings.</summary>
    private async Task AskAboutClosingAsync()
    {
        var dialog = new ContentDialog
        {
            XamlRoot = RootGrid.XamlRoot,
            Title = "Keep OpsDesk running?",
            Content = new TextBlock
            {
                Text = "OpsDesk can keep watching your servers and warn you about problems when its window is closed. You find it next to the clock. You can change this in Settings.",
                TextWrapping = TextWrapping.Wrap,
                MaxWidth = 420
            },
            PrimaryButtonText = "Keep running",
            SecondaryButtonText = "Quit",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Primary
        };
        ContentDialogResult answer = await DialogGate.ShowAsync(dialog, default, TimeSpan.FromSeconds(1));
        if (answer == ContentDialogResult.None) return;
        App.UiSettings.Settings.CloseExplained = true;
        App.UiSettings.Save();
        if (answer == ContentDialogResult.Primary)
        {
            AppWindow.Hide();
            return;
        }
        App.Alerts.Settings.RunInBackground = false;
        App.Alerts.Save();
        Quit();
    }

    private void OnRootGridLoaded(object sender, RoutedEventArgs e) => UiSafe.Fire(OnRootGridLoadedCore(sender, e), nameof(OnRootGridLoaded));

    private async Task OnRootGridLoadedCore(object sender, RoutedEventArgs e)
    {
        RootGrid.Loaded -= OnRootGridLoaded;
        App.AiSession.AttachDispatcher(DispatcherQueue);
        App.Alerts.Attach(DispatcherQueue);
        App.Fleet.Start();
        App.Monitors.Start();
        if (StartupRegistration.StartedHidden) AppWindow.Hide();
        await ViewModel.InitializeAsync(DispatcherQueue);
        if (_closed) return;
        App.Monitors.RunMigrationIfNeeded();
        MigrateLegacySidebar();
        App.BackupMonitor.Start();
        App.DnsHealthMonitor.Start();
        App.ContainerCounts.Start();
        App.Containers.Start();
        App.DomainExpiry.Start();
        App.DdnsMonitor.Start();
        App.AcmeMonitor.Start();
        App.CertWatch.Start();
        App.Updates.Changed += ShowUpdate;
        App.Updates.Start();
        App.Notifications.Start(DispatcherQueue);
        string? notifyDemo = Environment.GetEnvironmentVariable("OPSDESK_NOTIFY_DEMO");
        if (notifyDemo == "1") UiSafe.Fire(App.Notifications.FireDemoAsync(), "NotificationDemo");
        else if (string.Equals(notifyDemo, "backup", StringComparison.OrdinalIgnoreCase)) App.Notifications.FireBackupDemo();

        // The first screen is Fleet: its welcome card offers the one thing that is useful now, adding a server.
        if (!App.Onboarding.Progress.WelcomeShown)
        {
            App.Onboarding.MarkWelcomeShown();
        }

        // Screenshot and UI-test hook: open one page after startup without changing user state.
        string? startPage = Environment.GetEnvironmentVariable("OPSDESK_START_PAGE");
        if (!string.IsNullOrWhiteSpace(startPage)) NavigateTo(startPage.Trim());
    }

    /// <summary>One line above the page while a newer version is out and its message was not closed.</summary>
    private void ShowUpdate()
    {
        ReleaseInfo? news = App.Updates.News;
        if (news is not null)
        {
            UpdateBar.Title = $"OpsDesk {news.Version} is available";
            UpdateBar.Message = App.Updates.OutsideCommand is { } command ? $"To update, run: {command}" : "";
            UpdateBarButton.Content = App.Updates.FileFor(news) is null ? "What's new" : "Install and restart";
        }
        UpdateBar.IsOpen = news is not null;
    }

    private void OnUpdateBarClosed(InfoBar sender, object args) => App.Updates.Dismiss();

    /// <summary>Says above the page that something the user pressed failed; gone with the next page.</summary>
    public void ShowProblem(string why) => DispatcherQueue.TryEnqueue(() =>
    {
        // The first line is for people; what .NET adds below it is for programmers.
        ProblemBar.Message = why.Split('\n')[0].Trim();
        ProblemBar.IsOpen = true;
    });

    private void OnUpdateBarClick(object sender, RoutedEventArgs e)
    {
        if (App.Updates.News is not { } news) return;
        if (App.Updates.FileFor(news) is not null) NavigateTo("settings", SettingsPage.InstallUpdate);
        else if (OpsDesk.Core.Security.SafeLauncher.TryValidateBrowserUri(news.Url, out Uri? page) && page is not null)
            UiSafe.Fire(Windows.System.Launcher.LaunchUriAsync(page).AsTask(), "UpdateNotes");
    }

    public void SetTheme(ElementTheme theme) => RootGrid.RequestedTheme = theme;

    public static ElementTheme ThemeFromName(string? name) => name switch
    {
        "Dark" => ElementTheme.Dark,
        "Light" => ElementTheme.Light,
        _ => ElementTheme.Default
    };

    public static string ThemeToName(ElementTheme theme) => theme switch
    {
        ElementTheme.Dark => "Dark",
        ElementTheme.Light => "Light",
        _ => "System"
    };

    private void ApplySavedTheme()
    {
        try { RootGrid.RequestedTheme = ThemeFromName(App.UiSettings.Settings.Theme); }
        catch { }
    }

    private void RestoreWindowGeometry()
    {
        var s = App.UiSettings.Settings;
        double scale = WindowMinSize.ScaleOf(WinRT.Interop.WindowNative.GetWindowHandle(this));
        SizeInt32 size = new((int)(1420 * scale), (int)(900 * scale));
        if (s.WindowWidth is > 0 && s.WindowHeight is > 0)
            size = new SizeInt32((int)s.WindowWidth.Value, (int)s.WindowHeight.Value);
        try
        {
            // Never restore larger than the visible work area of the display the window opens on.
            RectInt32 work = Microsoft.UI.Windowing.DisplayArea.GetFromWindowId(AppWindow.Id, Microsoft.UI.Windowing.DisplayAreaFallback.Primary).WorkArea;
            if (work.Width > 0 && work.Height > 0)
                size = new SizeInt32(Math.Min(size.Width, work.Width), Math.Min(size.Height, work.Height));
            AppWindow.Resize(size);
            PointInt32 p = AppWindow.Position;
            RectInt32 pos = new(p.X, p.Y, size.Width, size.Height);
            bool visible = work.Width > 0 && pos.X < work.X + work.Width - 80 && pos.X + pos.Width > work.X + 80
                && pos.Y >= work.Y - 10 && pos.Y < work.Y + work.Height - 80;
            if (!visible && work.Width > 0)
                AppWindow.Move(new PointInt32(work.X + Math.Max(0, (work.Width - size.Width) / 2), work.Y + Math.Max(0, (work.Height - size.Height) / 2)));
        }
        catch { AppWindow.Resize(new SizeInt32(1420, 900)); }
        // Maximized state is applied after present to avoid a restore flicker; failures stay windowed.
        if (s.WindowMaximized)
            DispatcherQueue.TryEnqueue(() => { try { (AppWindow.Presenter as Microsoft.UI.Windowing.OverlappedPresenter)?.Maximize(); } catch { } });
    }

    private void SaveWindowGeometry()
    {
        try
        {
            var s = App.UiSettings.Settings;
            var presenter = AppWindow.Presenter as Microsoft.UI.Windowing.OverlappedPresenter;
            // A minimized window reports a tiny/off-screen frame; keep the previously saved geometry.
            if (presenter?.State == Microsoft.UI.Windowing.OverlappedPresenterState.Minimized) return;
            bool max = presenter?.State == Microsoft.UI.Windowing.OverlappedPresenterState.Maximized;
            s.WindowMaximized = max;
            if (!max && AppWindow.Size.Width >= 900 && AppWindow.Size.Height >= 600)
            {
                s.WindowWidth = AppWindow.Size.Width;
                s.WindowHeight = AppWindow.Size.Height;
            }
            App.UiSettings.Save();
        }
        catch { }
    }

    public void Quit()
    {
        _quitting = true;
        Close();
    }

    public void NavigateToDashboard() => NavigateTo("dashboard");

    public void NavigateToHostDetail() =>
        NavigateTo("hostdetail", $"overview:{ViewModel.SelectedHost?.Id}");

    public void NavigateToAi(Guid? focusHostId = null) => NavigateTo("ai", focusHostId);

    public void NavigateToFiles(Guid? focusHostId = null) => NavigateTo("files", focusHostId);

    public void NavigateToTerminal(Guid? focusHostId = null) => NavigateTo("terminal", focusHostId);

    public void NavigateToTunnels(Guid? focusHostId = null) => NavigateTo("tunnels", focusHostId);

    // Diagnostic only (OPSDESK_PERF=tour): visits every page three times so leaks/slow pages show in the log.
    private void StartPerfTour()
    {
        int step = 0;
        var timer = DispatcherQueue.CreateTimer();
        timer.Interval = TimeSpan.FromSeconds(2);
        timer.Tick += (_, _) =>
        {
            if (step >= Pages.Length * 3) { timer.Stop(); OpsDesk.Core.Logging.AppLog.Info("Perf", OpsDesk.Core.Logging.LogEvents.ActionFailed, "Tour finished"); return; }
            NavigateTo(Pages[step % Pages.Length].Tag);
            step++;
        };
        timer.Start();
    }

    public void NavigateToTag(string tag) => NavigateTo(tag);

    public void NavigateTo(string tag, object? parameter = null) =>
        NavigateCore(tag, parameter, recordHistory: true);

    public void GoBack()
    {
        if (_navHistory.Count == 0) return;
        (string prevTag, object? prevParam) = _navHistory.Pop();
        NavigateCore(prevTag, prevParam, recordHistory: false);
    }

    private void NavigateCore(string tag, object? parameter, bool recordHistory)
    {
        Type? target = ResolvePageType(tag);
        if (target is null) return;

        // Group tags open the hub on the matching tab; history keeps the original tag and parameter.
        object? pageParameter = parameter;
        if (target == typeof(GroupPage) && parameter is not GroupArgs && NavModuleCatalog.GroupFor(tag) is { } group)
            pageParameter = new GroupArgs(group, NavModuleCatalog.TabFor(tag), parameter);

        bool sameLocation = string.Equals(_currentTag, tag, StringComparison.OrdinalIgnoreCase) && Equals(_currentParam, parameter);
        if (recordHistory && !sameLocation && !string.IsNullOrEmpty(_currentTag))
        {
            _navHistory.Push((_currentTag, _currentParam));
            if (_navHistory.Count > 50)
            {
                // Stack enumerates newest-first; keep the newest 50.
                var keep = _navHistory.Take(50).Reverse().ToList();
                _navHistory.Clear();
                foreach (var item in keep) _navHistory.Push(item);
            }
        }

        _currentTag = tag;
        _currentParam = parameter;
        ProblemBar.IsOpen = false;
        SyncNavSelection(tag);

        if (ContentFrame.CurrentSourcePageType != target || pageParameter is not null)
        {
            var sw = System.Diagnostics.Stopwatch.StartNew();
            ContentFrame.Navigate(target, pageParameter);
            ContentFrame.BackStack.Clear();
            PerfMonitor.Track(ContentFrame.Content);
            if (sw.ElapsedMilliseconds > 100)
                OpsDesk.Core.Logging.AppLog.Info("Perf", OpsDesk.Core.Logging.LogEvents.ActionFailed, $"Navigate to {tag} ({target.Name}) took {sw.ElapsedMilliseconds} ms on the UI thread");
        }
    }

    private void SyncNavSelection(string tag)
    {
        _suppressNavSelection = true;
        try
        {
            if (string.Equals(tag, "settings", StringComparison.OrdinalIgnoreCase))
            {
                NavView.SelectedItem = NavView.SettingsItem;
                return;
            }

            string effective = SidebarTagFor(tag);
            NavigationViewItem? match = FindNavItem(effective);
            if (match is not null) NavView.SelectedItem = match;
            else NavView.SelectedItem = null;
            if (match is null || _guest is not null) QueueSidebarRebuild();
        }
        finally
        {
            _suppressNavSelection = false;
        }
    }

    private static Type? ResolvePageType(string? tag) => NavModuleCatalog.GroupFor(tag) is not null ? typeof(GroupPage) : tag switch
    {
        "dashboard" => typeof(DashboardPage),
        "hostdetail" => typeof(HostDetailPage),
        "ai" => typeof(AiOpsPage),
        "files" => typeof(FileTransferPage),
        "terminal" => typeof(TerminalPage),
        "tunnels" => typeof(TunnelsPage),
        "alerts" => typeof(AlertsPage),
        "fleet" => typeof(FleetPage),
        "monitors" => typeof(MonitorsPage),
        "proxmox" => typeof(ProxmoxPage),
        "discover" => typeof(DiscoveryPage),
        "setup" => typeof(SetupPage),
        "activity" => typeof(ActivityPage),
        "settings" => typeof(SettingsPage),
        _ => null
    };

    public static readonly (string Tag, string Title, string Glyph)[] Pages =
    [
        ("dashboard", "Fleet", "\uE9D9"), ("ai", "AI Ops", "\uE99A"), ("files", "Files", "\uE8B7"),
        ("terminal", "Terminal", "\uE756"), ("tunnels", "Tunnels", "\uE8CE"),
        ("s3", "S3 Storage", "\uE753"), ("monitors", "Monitors", "\uE7B3"), ("fleet", "Run on hosts", "\uE950"),
        ("security", "Security", "\uEA18"), ("proxmox", "Proxmox", "\uE7F4"), ("backups", "Backups", "\uE8F1"), ("databases", "Databases", "\uEE94"), ("containers", "Containers", "\uF158"), ("k8s", "Kubernetes", "\uE9D2"),
        ("certs", "Certificates & DNS", "\uE774"), ("alerts", "Alerts", "\uEA8F"), ("activity", "Activity", "\uE81C"), ("discover", "Find servers", "\uE721"), ("keepass", "KeePass", "\uE192"), ("setup", "Setup guide", "\uEB44")
    ];

            public async Task ShowOnboardingAsync(string topicId)
            {
                if (Content?.XamlRoot is { } root) await Views.OnboardingWizard.ShowAsync(root, topicId);
            }

    private void OnAiStatusPillClick(object sender, RoutedEventArgs e) => NavigateToAi();

    private void OnNavSelectionChanged(NavigationView sender, NavigationViewSelectionChangedEventArgs args)
    {
        if (_suppressNavSelection) return;

        if (args.IsSettingsSelected)
        {
            NavigateCore("settings", null, recordHistory: true);
            return;
        }

        if (args.SelectedItem is NavigationViewItem item && item.Tag?.ToString() is { } tag)
        {
            NavigateCore(tag, null, recordHistory: true);
        }
    }
}
