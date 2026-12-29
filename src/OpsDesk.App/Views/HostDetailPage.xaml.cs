using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Text;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Navigation;
using OpsDesk.App.ViewModels;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.Models;
using Windows.ApplicationModel.DataTransfer;
using Windows.System;

namespace OpsDesk.App.Views;

public sealed partial class HostDetailPage : Page
{
    public HostCardViewModel Host { get; private set; }

    private readonly ObservableCollection<DockerContainerInfo> _filteredContainers = [];
    private readonly ObservableCollection<SystemdTimerInfo> _filteredTimers = [];
    private readonly ObservableCollection<SystemdServiceInfo> _filteredServices = [];
    private bool _suppressHostSwitch;
    private bool _attached;

    public HostDetailPage()
    {
        Host = App.ViewModel.SelectedHost ?? new HostCardViewModel(new HostConfig { Name = "No Host Selected" });
        InitializeComponent();
        ContainersRepeater.ItemsSource = _filteredContainers;
        TimersRepeater.ItemsSource = _filteredTimers;
        ServicesRepeater.ItemsSource = _filteredServices;
        Loaded += OnPageLoaded;
        Unloaded += OnPageUnloaded;
    }

    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        if (HostNav.Parse(e.Parameter) is { } id && id != Host.Id
            && App.ViewModel.AllHosts.FirstOrDefault(h => h.Id == id) is { } target)
        {
            App.ViewModel.SelectedHost = target;
            Host = target;
            Bindings?.Update();
        }
    }

    private void OnPageLoaded(object sender, RoutedEventArgs e) => UiSafe.Fire(OnPageLoadedCore(sender, e), nameof(OnPageLoaded));

    private async Task OnPageLoadedCore(object sender, RoutedEventArgs e)
    {
        if (_attached) return;
        _attached = true;
        PopulateHostSwitcher();
        Host.PropertyChanged += OnHostPropertyChanged;
        Host.RaidArrays.CollectionChanged += OnHardwareCollectionChanged;
        Host.SmartDisks.CollectionChanged += OnHardwareCollectionChanged;
        Host.BlockDevices.CollectionChanged += OnHardwareCollectionChanged;
        UpdateHardwareCards();
        App.Ssh.Sessions.Changed += OnSessionChanged;
        UpdateSessionBadge(App.Ssh.Sessions.Get(Host.Id));
        RefreshMaintenanceButton();
        ApplyDockerFilter();
        ApplyServiceFilter();
        StartHistory();

        if (Host.Audit is null && Host.OfflineReason is null && !string.IsNullOrWhiteSpace(Host.Config.Hostname))
        {
            await App.ViewModel.RunAuditAsync(Host);
        }
    }

    private void OnPageUnloaded(object sender, RoutedEventArgs e)
    {
        if (!_attached) return;
        _attached = false;
        Host.PropertyChanged -= OnHostPropertyChanged;
        Host.RaidArrays.CollectionChanged -= OnHardwareCollectionChanged;
        Host.SmartDisks.CollectionChanged -= OnHardwareCollectionChanged;
        Host.BlockDevices.CollectionChanged -= OnHardwareCollectionChanged;
        App.Ssh.Sessions.Changed -= OnSessionChanged;
        StopHistory();
        Bindings?.StopTracking();
        DetachRepeaters(this);
    }

    private void OnHardwareCollectionChanged(object? sender, System.Collections.Specialized.NotifyCollectionChangedEventArgs e) => UpdateHardwareCards();

    // Cards with nothing to show (no mdraid, no SMART-capable disk) are hidden; a lone card takes the full width.
    private void UpdateHardwareCards()
    {
        bool raid = Host.RaidArrays.Count > 0, smart = Host.SmartDisks.Count > 0;
        RaidCard.Visibility = raid ? Visibility.Visible : Visibility.Collapsed;
        SmartCard.Visibility = smart ? Visibility.Visible : Visibility.Collapsed;
        RaidSmartGrid.Visibility = raid || smart ? Visibility.Visible : Visibility.Collapsed;
        Grid.SetColumnSpan(RaidCard, smart ? 1 : 2);
        Grid.SetColumn(SmartCard, raid ? 1 : 0);
        Grid.SetColumnSpan(SmartCard, raid ? 1 : 2);
        BlockCard.Visibility = Host.BlockDevices.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    // Repeaters bound to long-lived host collections would otherwise keep this page alive.
    private static void DetachRepeaters(DependencyObject root)
    {
        if (root is ItemsRepeater r) r.ItemsSource = null;
        int n = Microsoft.UI.Xaml.Media.VisualTreeHelper.GetChildrenCount(root);
        for (int i = 0; i < n; i++) DetachRepeaters(Microsoft.UI.Xaml.Media.VisualTreeHelper.GetChild(root, i));
    }

    private void OnSessionChanged(SshSessionInfo info)
    {
        if (info.HostId == Host.Id) DispatcherQueue.TryEnqueue(() => UpdateSessionBadge(info));
    }

    private void UpdateSessionBadge(SshSessionInfo? info)
    {
        if (info is null || info.State == SshSessionState.Idle)
        {
            SessionBadge.Visibility = Visibility.Collapsed;
            return;
        }

        (string text, Windows.UI.Color color) = info.State switch
        {
            SshSessionState.Connected => (info.Reconnects > 0 ? $"● SESSION · reconnected ×{info.Reconnects}" : "● SESSION", Windows.UI.Color.FromArgb(255, 74, 222, 128)),
            SshSessionState.Connecting => ("● CONNECTING…", Windows.UI.Color.FromArgb(255, 251, 191, 36)),
            SshSessionState.Reconnecting => ("● RECONNECTING…", Windows.UI.Color.FromArgb(255, 251, 191, 36)),
            _ => (info.Reconnects > 0 ? "● SESSION LOST" : "● NOT CONNECTED", Windows.UI.Color.FromArgb(255, 248, 113, 113))
        };
        SessionBadgeText.Text = text;
        SessionBadgeText.Foreground = new Microsoft.UI.Xaml.Media.SolidColorBrush(color);
        ToolTipService.SetToolTip(SessionBadge, info.LastError ?? (info.ConnectedSince is { } t ? $"Connected since {t.ToLocalTime():HH:mm:ss}" : "Shared SSH session"));
        SessionBadge.Visibility = Visibility.Visible;
    }

    private void OnHostPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(HostCardViewModel.Audit) && Host.Audit is not null)
        {
            ApplyDockerFilter();
            ApplyServiceFilter();
        }
    }

    // Keeps the repeater untouched (no blank flash) when a refresh produced the same items.
    private static void ReplaceIfChanged<T>(ObservableCollection<T> target, List<T> next)
    {
        if (target.Count == next.Count && target.SequenceEqual(next)) return;
        target.Clear();
        foreach (T item in next) target.Add(item);
    }

    private void PopulateHostSwitcher()
    {
        _suppressHostSwitch = true;
        HostSwitcherCombo.Items.Clear();
        int idx = 0;
        for (int i = 0; i < App.ViewModel.AllHosts.Count; i++)
        {
            HostCardViewModel h = App.ViewModel.AllHosts[i];
            HostSwitcherCombo.Items.Add(new ComboBoxItem { Content = $"{h.Name} ({h.Config.Hostname})", Tag = h });
            if (h.Id == Host.Id) idx = i;
        }
        if (HostSwitcherCombo.Items.Count > 0)
            HostSwitcherCombo.SelectedIndex = idx;
        _suppressHostSwitch = false;
    }

    private void OnHostSwitcherChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_suppressHostSwitch) return;
        if (HostSwitcherCombo.SelectedItem is ComboBoxItem { Tag: HostCardViewModel chosen } && chosen.Id != Host.Id)
        {
            App.ViewModel.SelectedHost = chosen;
            App.MainWindowInstance?.NavigateToHostDetail();
        }
    }

    private void OnContainerFilterChanged(object sender, TextChangedEventArgs e) => ApplyDockerFilter();
    private void OnServiceFilterChanged(object sender, TextChangedEventArgs e) => ApplyServiceFilter();

    private void ApplyDockerFilter()
    {
        string q = ContainerFilterBox?.Text.Trim() ?? string.Empty;
        List<DockerContainerInfo> next = [];
        foreach (DockerContainerInfo c in Host.Containers)
        {
            if (string.IsNullOrEmpty(q)
                || c.Name.Contains(q, StringComparison.OrdinalIgnoreCase)
                || c.Image.Contains(q, StringComparison.OrdinalIgnoreCase)
                || c.Status.Contains(q, StringComparison.OrdinalIgnoreCase)
                || c.PortsDisplay.Contains(q, StringComparison.OrdinalIgnoreCase))
            {
                next.Add(c);
            }
        }

        ReplaceIfChanged(_filteredContainers, next);
    }

    private void ApplyServiceFilter()
    {
        string q = ServiceFilterBox?.Text.Trim() ?? string.Empty;
        List<SystemdTimerInfo> timers = [];
        foreach (SystemdTimerInfo t in Host.Timers)
        {
            if (string.IsNullOrEmpty(q)
                || t.TimerUnit.Contains(q, StringComparison.OrdinalIgnoreCase)
                || t.ActivatesUnit.Contains(q, StringComparison.OrdinalIgnoreCase))
            {
                timers.Add(t);
            }
        }

        ReplaceIfChanged(_filteredTimers, timers);

        List<SystemdServiceInfo> services = [];
        foreach (SystemdServiceInfo s in Host.RunningServices)
        {
            if (string.IsNullOrEmpty(q)
                || s.Unit.Contains(q, StringComparison.OrdinalIgnoreCase)
                || s.Description.Contains(q, StringComparison.OrdinalIgnoreCase))
            {
                services.Add(s);
            }
        }

        ReplaceIfChanged(_filteredServices, services);
    }

    private void OnBackClick(object sender, RoutedEventArgs e) => App.MainWindowInstance?.NavigateToDashboard();

    private void OnRunAuditClick(object sender, RoutedEventArgs e) => UiSafe.Fire(App.ViewModel.RunAuditAsync(Host), nameof(OnRunAuditClick));

    private void OnOpenFilesClick(object sender, RoutedEventArgs e) => App.MainWindowInstance?.NavigateToFiles(Host.Id);

    private void OnOpenPtyTerminalClick(object sender, RoutedEventArgs e) => App.MainWindowInstance?.NavigateToTerminal(Host.Id);

    private void OnOpenTunnelsClick(object sender, RoutedEventArgs e) => App.MainWindowInstance?.NavigateToTunnels(Host.Id);

    private void OnOpenWindowsTerminalClick(object sender, RoutedEventArgs e)
    {
        (bool ok, string cmd, string? err) = OpsDesk.Core.Terminal.ExternalTerminalLauncher.Launch(Host.Config);
        App.ViewModel.SetActivity(ok
            ? $"Launched Windows Terminal for {Host.Name} ({cmd})"
            : $"Windows Terminal launch failed: {err}");
    }

    private void OnAskAiClick(object sender, RoutedEventArgs e) => App.MainWindowInstance?.NavigateToAi(Host.Id);

    private void OnCopyReportClick(object sender, RoutedEventArgs e)
    {
        ClipboardHelper.Copy(Host.BuildMarkdownReport(), isSecret: false);
        App.ViewModel.SetActivity($"Copied Markdown audit report for {Host.Name} to clipboard");
    }

    private void OnEditClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnEditClickCore(sender, e), nameof(OnEditClick));

    private async Task OnEditClickCore(object sender, RoutedEventArgs e)
    {
        HostEditorDialog dialog = new(Host.Config) { XamlRoot = XamlRoot };
        if (await dialog.ShowAsync() == ContentDialogResult.Primary)
        {
            await App.ViewModel.AddOrUpdateHostAsync(dialog.ResultHost, dialog.VerifiedByTest);
        }
    }

    private void OnDeleteClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnDeleteClickCore(sender, e), nameof(OnDeleteClick));

    private async Task OnDeleteClickCore(object sender, RoutedEventArgs e)
    {
        if (await ConfirmAsync($"Remove {Host.Name}?", "This removes the host configuration and saved credentials from OpsDesk. Your Linux server itself is untouched.", "Remove"))
        {
            await App.ViewModel.DeleteHostAsync(Host);
            App.MainWindowInstance?.NavigateToDashboard();
        }
    }

    // --- One-shot diagnostics (the interactive terminal lives in its own Terminal section) ---
    private void OnCrossLinkClick(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement { Tag: string tag })
            App.MainWindowInstance?.NavigateTo(tag, Host.Id);
    }

    private void OnQuickCmdClick(object sender, RoutedEventArgs e)
    {
        if (sender is not FrameworkElement { Tag: string cmd }) return;
        UiSafe.Fire(ShowCommandOutputAsync(cmd, cmd, false, TimeSpan.FromSeconds(30)), nameof(OnQuickCmdClick));
    }

    // --- Docker Interactive Actions ---
    private void OnDockerLogsClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnDockerLogsClickCore(sender, e), nameof(OnDockerLogsClick));

    private async Task OnDockerLogsClickCore(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement { Tag: DockerContainerInfo c })
            await ShowStreamAsync($"Logs — {c.Name}", RemoteActionCommands.DockerLogsFollow(c.Name, elevation: Host.Config.ElevationMode), isJob: false);
    }

    private void OnDockerInspectClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnDockerInspectClickCore(sender, e), nameof(OnDockerInspectClick));

    private async Task OnDockerInspectClickCore(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement { Tag: DockerContainerInfo c })
            await ShowCommandOutputAsync($"Details — {c.Name}", RemoteActionCommands.DockerInspectSafe(c.Name, Host.Config.ElevationMode), refreshAuditAfter: false);
    }

    private void OnDockerRestartClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnDockerRestartClickCore(sender, e), nameof(OnDockerRestartClick));

    private async Task OnDockerRestartClickCore(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement { Tag: DockerContainerInfo c })
        {
            string restartCmd = RemoteActionCommands.DockerRestart(c.Name, Host.Config.ElevationMode);
            if (!await ConfirmAsync($"Restart container '{c.Name}'?", $"The container is unavailable for a moment on {Host.Name}.", "Restart", restartCmd))
                return;
            await ShowCommandOutputAsync($"Restart — {c.Name}", restartCmd, refreshAuditAfter: true);
        }
    }

    private void OnDockerStopClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnDockerStopClickCore(sender, e), nameof(OnDockerStopClick));

    private async Task OnDockerStopClickCore(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement { Tag: DockerContainerInfo c })
        {
            string verb = c.IsRunning ? "Stop" : "Start";
            string cmd = c.IsRunning
                ? RemoteActionCommands.DockerStop(c.Name, Host.Config.ElevationMode)
                : RemoteActionCommands.DockerStart(c.Name, Host.Config.ElevationMode);
            if (!await ConfirmAsync($"{verb} container '{c.Name}'?", c.IsRunning ? $"Stops the container on {Host.Name}." : $"Starts the container on {Host.Name}.", verb, cmd))
                return;
            await ShowCommandOutputAsync($"{verb} — {c.Name}", cmd, refreshAuditAfter: true);
        }
    }

    // --- Backups Interactive Actions ---
    private void OnBackupDetailsClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnBackupDetailsClickCore(sender, e), nameof(OnBackupDetailsClick));

    private async Task OnBackupDetailsClickCore(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement { Tag: BackupJobInfo b })
            await ShowCommandOutputAsync($"Backup Details — {b.Name}", RemoteActionCommands.SystemdDetails(b.Name, elevation: Host.Config.ElevationMode), refreshAuditAfter: false);
    }

    private void OnBackupRunNowClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnBackupRunNowClickCore(sender, e), nameof(OnBackupRunNowClick));

    private async Task OnBackupRunNowClickCore(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement { Tag: BackupJobInfo b })
        {
            string cmd = RemoteActionCommands.SystemdTriggerServiceAsync(b.Name, Host.Config.ElevationMode);
            if (!await ConfirmAsync($"Run backup '{b.Name}' now?", $"The backup runs in the background on {Host.Name}.", "Run now", cmd))
                return;
            await ShowCommandOutputAsync($"Trigger Backup — {b.Name}", cmd, refreshAuditAfter: true);
        }
    }

    // --- Systemd Services & Timers Interactive Actions ---
    private void OnServiceDetailsClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnServiceDetailsClickCore(sender, e), nameof(OnServiceDetailsClick));

    private async Task OnServiceDetailsClickCore(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement { Tag: SystemdServiceInfo s })
            await ShowCommandOutputAsync($"Service Details — {s.Unit}", RemoteActionCommands.SystemdDetails(s.Unit, elevation: Host.Config.ElevationMode), refreshAuditAfter: false);
    }

    private void OnServiceRestartClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnServiceRestartClickCore(sender, e), nameof(OnServiceRestartClick));

    private async Task OnServiceRestartClickCore(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement { Tag: SystemdServiceInfo s })
        {
            string cmd = RemoteActionCommands.SystemdRestart(s.Unit, Host.Config.ElevationMode);
            if (!await ConfirmAsync($"Restart '{s.Unit}'?", $"The service is unavailable for a moment on {Host.Name}.", "Restart", cmd))
                return;
            await ShowCommandOutputAsync($"Restart — {s.Unit}", cmd, refreshAuditAfter: true);
        }
    }

    private void OnServiceResetFailedClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnServiceResetFailedClickCore(sender, e), nameof(OnServiceResetFailedClick));

    private async Task OnServiceResetFailedClickCore(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement { Tag: SystemdServiceInfo s })
        {
            string cmd = RemoteActionCommands.SystemdResetFailed(s.Unit, Host.Config.ElevationMode);
            if (!await ConfirmAsync($"Reset failed state for '{s.Unit}'?", $"Clears the failed mark on {Host.Name}. The service is not started or stopped.", "Reset", cmd))
                return;
            await ShowCommandOutputAsync($"Reset Failed — {s.Unit}", cmd, refreshAuditAfter: true);
        }
    }

    private void OnResetAllFailedClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnResetAllFailedClickCore(sender, e), nameof(OnResetAllFailedClick));

    private async Task OnResetAllFailedClickCore(object sender, RoutedEventArgs e)
    {
        string cmd = RemoteActionCommands.SystemdResetFailed(elevation: Host.Config.ElevationMode);
        if (!await ConfirmAsync("Reset all failed systemd units?", $"Clears the failed marks on {Host.Name}. No service is started or stopped.", "Reset all", cmd))
            return;
        await ShowCommandOutputAsync("Reset All Failed Units", cmd, refreshAuditAfter: true);
    }

    private void OnTimerDetailsClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnTimerDetailsClickCore(sender, e), nameof(OnTimerDetailsClick));

    private async Task OnTimerDetailsClickCore(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement { Tag: SystemdTimerInfo t })
            await ShowCommandOutputAsync($"Timer Details — {t.TimerUnit}", RemoteActionCommands.SystemdDetails(t.TimerUnit, elevation: Host.Config.ElevationMode), refreshAuditAfter: false);
    }

    private void OnTimerRunNowClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnTimerRunNowClickCore(sender, e), nameof(OnTimerRunNowClick));

    private async Task OnTimerRunNowClickCore(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement { Tag: SystemdTimerInfo t })
        {
            string cmd = RemoteActionCommands.SystemdTriggerServiceAsync(t.ActivatesUnit, Host.Config.ElevationMode);
            if (!await ConfirmAsync($"Trigger '{t.ActivatesUnit}' now?", $"It runs in the background on {Host.Name}. The schedule stays as it is.", "Run now", cmd))
                return;
            await ShowCommandOutputAsync($"Run Timer Target — {t.ActivatesUnit}", cmd, refreshAuditAfter: true);
        }
    }

    // --- Cron Interactive Actions ---
    private void OnCronDetailsClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnCronDetailsClickCore(sender, e), nameof(OnCronDetailsClick));

    private async Task OnCronDetailsClickCore(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement { Tag: CronJobInfo job })
            await ShowCommandOutputAsync($"Cron Details — {job.Source}", RemoteActionCommands.CronJobDetails(job, Host.Config.ElevationMode), refreshAuditAfter: false);
    }

    private void OnCronRunNowClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnCronRunNowClickCore(sender, e), nameof(OnCronRunNowClick));

    private async Task OnCronRunNowClickCore(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement { Tag: CronJobInfo job })
        {
            string cmd = RemoteActionCommands.CronJobRunNow(job, Host.Config.ElevationMode);
            if (!await ConfirmAsync("Run cron job now?", $"Runs as {job.User} on {Host.Name} (from {job.Source}):\n{job.Command}", "Run now", cmd))
                return;
            await ShowCommandOutputAsync($"Run Cron — {job.Command}", cmd, refreshAuditAfter: false, timeout: TimeSpan.FromSeconds(60));
        }
    }

    private void OnCronDaemonLogsClick(object sender, RoutedEventArgs e) =>
        UiSafe.Fire(ShowCommandOutputAsync("Cron Daemon Logs", RemoteActionCommands.CronDaemonLogs(elevation: Host.Config.ElevationMode), refreshAuditAfter: false), nameof(OnCronDaemonLogsClick));

    private void OnCronDaemonRestartClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnCronDaemonRestartClickCore(sender, e), nameof(OnCronDaemonRestartClick));

    private async Task OnCronDaemonRestartClickCore(object sender, RoutedEventArgs e)
    {
        string cmd = RemoteActionCommands.CronDaemonRestart(Host.Config.ElevationMode);
        if (!await ConfirmAsync("Restart cron service?", $"Scheduled jobs pause for a moment on {Host.Name}.", "Restart", cmd))
            return;
        await ShowCommandOutputAsync("Restart Cron Service", cmd, refreshAuditAfter: true);
    }

    // --- Stack & server updates ---

    private void OnStackUpdateClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnStackUpdateClickCore(sender, e), nameof(OnStackUpdateClick));

    private async Task OnStackUpdateClickCore(object sender, RoutedEventArgs e)
    {
        if (sender is not FrameworkElement { Tag: DockerComposeProjectInfo s }) return;
        string cmd = RemoteActionCommands.ComposeStackUpdate(s, recreate: true, Host.Config.ElevationMode);
        if (!await ConfirmAsync($"Update stack '{s.Name}'?", $"Pulls the latest images, then recreates the containers on {Host.Name}. Containers whose image changed restart briefly.", "Update", cmd))
            return;
        await ShowStreamAsync($"Update — {s.Name}", cmd, isJob: true);
    }

    private void OnUpdateAllStacksClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnUpdateAllStacksClickCore(sender, e), nameof(OnUpdateAllStacksClick));

    private async Task OnUpdateAllStacksClickCore(object sender, RoutedEventArgs e)
    {
        List<DockerComposeProjectInfo> stacks = Host.ComposeProjects.Where(p => !string.IsNullOrWhiteSpace(p.ConfigFile)).ToList();
        if (stacks.Count == 0)
        {
            await ConfirmAsync("No stacks", "Run a Deep Audit first so the compose stacks are known.", "OK");
            return;
        }

        string cmd = RemoteActionCommands.ComposeUpdateAll(stacks, Host.Config.ElevationMode);
        if (!await ConfirmAsync($"Update all {stacks.Count} stacks?", $"Pulls and recreates every stack on {Host.Name} one after another. Failures are reported at the end and do not stop the rest.", "Update all", cmd))
            return;
        await ShowStreamAsync("Update all stacks", cmd, isJob: true);
    }

    private void OnServerCheckUpdatesClick(object sender, RoutedEventArgs e) =>
        UiSafe.Fire(ShowStreamAsync("Check for updates", RemoteActionCommands.ServerCheckUpdates(Host.Config.ElevationMode), isJob: true), nameof(OnServerCheckUpdatesClick));

    private void OnServerUpgradeClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnServerUpgradeClickCore(sender, e), nameof(OnServerUpgradeClick));

    private async Task OnServerUpgradeClickCore(object sender, RoutedEventArgs e)
    {
        string cmd = RemoteActionCommands.ServerUpgrade(Host.Config.ElevationMode);
        if (!await ConfirmAsync($"Update {Host.Name}?", "Installs all available OS package updates and removes unused packages. Services may restart. The server is not rebooted automatically.", "Update server", cmd))
            return;
        await ShowStreamAsync("Update server", cmd, isJob: true);
    }

    private async Task ShowStreamAsync(string title, string command, bool isJob)
    {
        StreamViewerDialog dialog = new(title, Host, command, isJob) { XamlRoot = XamlRoot };
        await dialog.ShowAsync();
    }

    private void OnFirewallClick(object sender, RoutedEventArgs e) =>
        UiSafe.Fire(ShowCommandOutputAsync("Firewall & listening ports", RemoteActionCommands.FirewallStatus(Host.Config.ElevationMode), refreshAuditAfter: false, timeout: TimeSpan.FromSeconds(30)), nameof(OnFirewallClick));

    private void OnMaintenanceButtonClick(SplitButton sender, SplitButtonClickEventArgs args) =>
        StartMaintenance(TimeSpan.FromMinutes(30), "Maintenance (30m)");

    private void OnMaintenance30mClick(object sender, RoutedEventArgs e) =>
        StartMaintenance(TimeSpan.FromMinutes(30), "Maintenance (30m)");

    private void OnMaintenance2hClick(object sender, RoutedEventArgs e) =>
        StartMaintenance(TimeSpan.FromHours(2), "Maintenance (2h)");

    // Monitor alerts are keyed by the monitor id, so every monitor targeting this host gets its own window.
    private List<Guid> HostMonitorIds()
    {
        string name = Host.Config.Hostname.Trim();
        List<Guid> ids = [];
        if (name.Length == 0) return ids;
        foreach (MonitorItem m in App.Monitors.Items.ToList())
        {
            string target = m.Definition.Target.Trim();
            if (Uri.TryCreate(target, UriKind.Absolute, out Uri? uri) && uri.Host.Length > 0) target = uri.Host;
            if (string.Equals(target, name, StringComparison.OrdinalIgnoreCase)) ids.Add(m.Definition.Id);
        }

        return ids;
    }

    private void StartMaintenance(TimeSpan duration, string label)
    {
        if (Host is null) return;
        App.Alerts.StartMaintenance(Host.Id, duration);
        foreach (Guid id in HostMonitorIds()) App.Alerts.StartMaintenance(id, duration);
        MaintenanceButton.Content = label;
    }

    private void RefreshMaintenanceButton()
    {
        if (MaintenanceButton is null || Host is null) return;
        MaintenanceButton.Content = App.Alerts.IsUnderMaintenance(Host.Id) ? "Maintenance (on)" : "Maintenance";
    }

    private void OnMaintenanceEndClick(object sender, RoutedEventArgs e)
    {
        if (Host is null) return;
        App.Alerts.EndMaintenance(Host.Id);
        foreach (Guid id in HostMonitorIds()) App.Alerts.EndMaintenance(id);
        App.Alerts.Snooze(Host.Id, null);
        MaintenanceButton.Content = "Maintenance";
    }

    private void OnServiceMoreClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnServiceMoreClickCore(sender, e), nameof(OnServiceMoreClick));

    private async Task OnServiceMoreClickCore(object sender, RoutedEventArgs e)
    {
        if (sender is not FrameworkElement { Tag: SystemdServiceInfo s } anchor) return;

        MenuFlyout menu = new();
        void Add(string text, Func<Task> action)
        {
            MenuFlyoutItem item = new() { Text = text };
            item.Click += (_, _) => UiSafe.Fire(action(), "ServiceMenuAction");
            menu.Items.Add(item);
        }

        Add("Live logs", () => ShowStreamAsync($"Logs — {s.Unit}", RemoteActionCommands.JournalFollow(s.Unit, elevation: Host.Config.ElevationMode), isJob: false));
        foreach ((string label, string verb) in new[] { ("Start", "start"), ("Stop", "stop"), ("Enable at boot", "enable"), ("Disable at boot", "disable") })
        {
            Add(label, async () =>
            {
                string svcCmd = RemoteActionCommands.SystemdControl(s.Unit, verb, Host.Config.ElevationMode);
                bool disruptive = verb is "stop" or "disable";
                string effect = verb switch
                {
                    "start" => $"Starts the service on {Host.Name}.",
                    "stop" => $"Stops the service on {Host.Name}.",
                    "enable" => $"The service starts by itself when {Host.Name} boots.",
                    _ => $"The service no longer starts by itself when {Host.Name} boots."
                };
                if (!await PageKit.ConfirmScriptAsync(XamlRoot, $"{label}: {s.Unit}?", effect, svcCmd, label, disruptive))
                    return;
                await ShowCommandOutputAsync($"{label} — {s.Unit}", svcCmd, refreshAuditAfter: true);
            });
        }

        menu.ShowAt(anchor);
        await Task.CompletedTask;
    }

    private void OnLiveLogsClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnLiveLogsClickCore(sender, e), nameof(OnLiveLogsClick));

    private async Task OnLiveLogsClickCore(object sender, RoutedEventArgs e)
    {
        ComboBox kind = new() { Header = "Source", ItemsSource = new[] { "System journal", "Systemd unit", "Docker container", "Log file" }, SelectedIndex = 0, HorizontalAlignment = HorizontalAlignment.Stretch };
        ComboBox containers = new() { Header = "Container", ItemsSource = Host.Containers.Select(c => c.Name).ToList(), Visibility = Visibility.Collapsed, HorizontalAlignment = HorizontalAlignment.Stretch };
        TextBox value = new() { Header = "Unit name", PlaceholderText = "e.g. ssh.service", Visibility = Visibility.Collapsed };

        kind.SelectionChanged += (_, _) =>
        {
            containers.Visibility = kind.SelectedIndex == 2 ? Visibility.Visible : Visibility.Collapsed;
            value.Visibility = kind.SelectedIndex is 1 or 3 ? Visibility.Visible : Visibility.Collapsed;
            value.Header = kind.SelectedIndex == 3 ? "File path" : "Unit name";
            value.PlaceholderText = kind.SelectedIndex == 3 ? "/var/log/syslog" : "e.g. ssh.service";
        };

        ContentDialog picker = new()
        {
            Title = $"Live logs — {Host.Name}",
            Content = new StackPanel { Spacing = 12, MinWidth = 380, Children = { kind, containers, value } },
            PrimaryButtonText = "Start",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Primary,
            XamlRoot = XamlRoot
        };

        if (await DialogGate.ShowAsync(picker) != ContentDialogResult.Primary) return;

        try
        {
            switch (kind.SelectedIndex)
            {
                case 0:
                    await ShowStreamAsync("Journal", RemoteActionCommands.JournalFollow(elevation: Host.Config.ElevationMode), isJob: false);
                    break;
                case 1:
                    await ShowStreamAsync($"Logs — {value.Text.Trim()}", RemoteActionCommands.JournalFollow(value.Text, elevation: Host.Config.ElevationMode), isJob: false);
                    break;
                case 2 when containers.SelectedItem is string name:
                    await ShowStreamAsync($"Logs — {name}", RemoteActionCommands.DockerLogsFollow(name, elevation: Host.Config.ElevationMode), isJob: false);
                    break;
                case 3:
                    await ShowStreamAsync($"Tail — {value.Text.Trim()}", RemoteActionCommands.FileTailFollow(value.Text, elevation: Host.Config.ElevationMode), isJob: false);
                    break;
            }
        }
        catch (ArgumentException ex)
        {
            await ConfirmAsync("Invalid input", PageKit.Why(ex), "OK");
        }
    }

    private async Task ShowCommandOutputAsync(string title, string command, bool refreshAuditAfter, TimeSpan? timeout = null)
    {
        OutputViewerDialog dialog = new(
            title,
            ct => App.ViewModel.ExecuteHostCommandAsync(Host, title, command, refreshAuditAfter, timeout, ct))
        {
            XamlRoot = XamlRoot
        };

        await dialog.ShowAsync();
    }

    private async Task<bool> ConfirmAsync(string title, string message, string confirmButtonText, string? script = null)
    {
        if (script is not null)
            return await PageKit.ConfirmScriptAsync(XamlRoot, title, message, script, confirmButtonText, false);

        ContentDialog confirm = new()
        {
            Title = title,
            Content = message,
            PrimaryButtonText = confirmButtonText,
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Close,
            XamlRoot = XamlRoot
        };

        return await DialogGate.ShowAsync(confirm) == ContentDialogResult.Primary;
    }
}
