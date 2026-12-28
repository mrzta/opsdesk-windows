using Microsoft.UI.Xaml;
using OpsDesk.App.ViewModels;
using OpsDesk.Core.Abstractions;
using OpsDesk.Core.Activity;
using OpsDesk.Core.Ai;
using OpsDesk.Core.Alerts;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.Fleet;
using OpsDesk.Core.History;
using OpsDesk.Core.Logging;
using OpsDesk.Core.Monitoring;
using OpsDesk.Core.Security;
using OpsDesk.Core.Secrets;
using OpsDesk.Core.Snippets;
using OpsDesk.Core.Storage;
using OpsDesk.Core.Transfers;
using OpsDesk.Core.Tunnels;

namespace OpsDesk.App;

public partial class App : Application
{
    public static MainWindow? MainWindowInstance { get; private set; }
    public static MainViewModel ViewModel { get; private set; } = null!;
    public static AiSessionViewModel AiSession { get; private set; } = null!;
    public static ISecretProtector SecretProtector { get; private set; } = null!;
    public static ISecretProtector AiProtector { get; private set; } = null!;
    public static ISecretProtector CertsProtector { get; private set; } = null!;
    public static ISecretProtector AlertsProtector { get; private set; } = null!;
    public static ISecretProtector S3Protector { get; private set; } = null!;
    public static IHostStore HostStore { get; private set; } = null!;
    public static IAiClient AiClient { get; private set; } = null!;
    public static JsonAiConfigStore AiConfigStore { get; private set; } = null!;
    public static UnifiedFileTransferService FileTransferService { get; private set; } = null!;
    public static AwsS3ClientService S3ClientService { get; private set; } = null!;
    public static JsonStorageProfileStore StorageProfileStore { get; private set; } = null!;
    public static SqliteMetricStore History { get; private set; } = null!;
    public static RetentionStore Retention { get; private set; } = null!;
    public static OpsDesk.Core.Sync.OneDriveClient OneDrive { get; private set; } = null!;
    public static OpsDesk.Core.Sync.GoogleDriveClient GoogleDrive { get; private set; } = null!;
    public static UiSettingsStore UiSettings { get; private set; } = null!;
    public static OpsDesk.Core.Onboarding.OnboardingStore Onboarding { get; private set; } = null!;
    public static OpsDesk.Core.Navigation.SidebarStore Sidebar { get; private set; } = null!;
    public static OpsDesk.Core.Navigation.DetectionStore Detection { get; private set; } = null!;

    public static OpsDesk.Core.Navigation.NavVisibility EvaluateNav() =>
        OpsDesk.Core.Navigation.NavVisibilityEvaluator.Evaluate(
            OpsDesk.Core.Navigation.NavModuleCatalog.All,
            Detection.FactsFor(ViewModel.AllHosts.Select(h => h.Id).ToList()),
            Sidebar.Settings);
    public static ActivityLog Activity { get; private set; } = null!;
    public static UpdateService Updates { get; private set; } = null!;
    public static AlertCenter Alerts { get; private set; } = null!;

    public static OpsDesk.Core.Backups.BackupSetStore BackupSets { get; private set; } = null!;
    public static OpsDesk.Core.Dns.DnsZoneHealthStore DnsHealth { get; } = new();
    public static OpsDesk.Core.Dns.DnsZoneSettingsStore DnsZoneSettings { get; } = new();
    public static DnsHealthMonitorService DnsHealthMonitor { get; private set; } = null!;
    public static OpsDesk.Core.Security.SecurityPostureStore SecurityPosture { get; } = new();
    public static OpsDesk.Core.Fleet.AttentionStore Attention { get; } = new();
    public static FleetService Fleet { get; private set; } = null!;
    public static MonitorService Monitors { get; private set; } = null!;
    public static BackupMonitorService BackupMonitor { get; private set; } = null!;
    public static ContainerCountService ContainerCounts { get; private set; } = null!;
    public static ContainerService Containers { get; } = new();
    public static SecurityService Security { get; } = new();
    public static DomainExpiryService DomainExpiry { get; private set; } = null!;
    public static DdnsMonitorService DdnsMonitor { get; private set; } = null!;
    public static AcmeMonitorService AcmeMonitor { get; private set; } = null!;
    public static CertWatchService CertWatch { get; } = new();
    public static WindowsNotificationService Toasts { get; } = new();
    public static NotificationHub Notifications { get; private set; } = null!;
    public static SshHostConnector Ssh { get; private set; } = null!;
    public static KeePassService KeePass { get; private set; } = null!;
    public static SshTunnelManager Tunnels { get; private set; } = null!;
    public static SnippetStore Snippets { get; private set; } = null!;
    public static TrayService? Tray { get; set; }

    public static Version CurrentVersion => SingleInstance.OwnVersion;

    // Prompts queued behind another open dialog give up after this long instead of stalling the SSH caller.
    private static readonly TimeSpan PromptWaitCap = TimeSpan.FromSeconds(60);

    private static Task<(string Master, bool Remember)?> PromptForKeePassMasterAsync(CancellationToken ct) =>
        PromptWindow.ShowAsync<(string Master, bool Remember)?>(
            "Unlock KeePass",
            () =>
            {
                var box = new Microsoft.UI.Xaml.Controls.PasswordBox { PlaceholderText = "Master password" };
                var remember = new Microsoft.UI.Xaml.Controls.CheckBox { Content = "Remember securely (Windows DPAPI)" };
                return new PromptParts<(string Master, bool Remember)?>
                {
                    Body = new Microsoft.UI.Xaml.Controls.StackPanel { Spacing = 10, Children = { box, remember } },
                    Focus = box,
                    Read = () => box.Password.Length > 0 ? (box.Password, remember.IsChecked == true) : null
                };
            },
            "Unlock", "Cancel", primaryIsDefault: true, fallback: null, ct, heightDip: 240, maxWait: PromptWaitCap);

    private static OpsDesk.Core.Models.HostConfig? ResolveJumpHostSnapshot(string token)
    {
        // Called from background threads: copy the collection (retrying if the UI mutates it) and clone the match.
        OpsDesk.Core.Models.HostConfig[] snapshot = [];
        for (int attempt = 0; attempt < 3; attempt++)
        {
            try { snapshot = ViewModel?.AllHosts.Select(h => h.Config).ToArray() ?? []; break; }
            catch (InvalidOperationException) { }
        }

        OpsDesk.Core.Models.HostConfig[] byName = snapshot.Where(c => string.Equals(c.Name, token, StringComparison.OrdinalIgnoreCase)).ToArray();
        if (byName.Length == 1) return byName[0].Clone();
        if (byName.Length > 1) return null;
        OpsDesk.Core.Models.HostConfig[] byHost = snapshot.Where(c => string.Equals(c.Hostname, token, StringComparison.OrdinalIgnoreCase)).ToArray();
        return byHost.Length == 1 ? byHost[0].Clone() : null;
    }

    private static Task<string?> PromptForSudoPasswordAsync(OpsDesk.Core.Models.HostConfig host, CancellationToken ct) =>
        PromptWindow.ShowAsync<string?>(
            $"Sudo password — {host.Name}",
            () =>
            {
                var box = new Microsoft.UI.Xaml.Controls.PasswordBox { PlaceholderText = $"sudo password for {host.Username}@{host.Hostname}" };
                var note = new Microsoft.UI.Xaml.Controls.TextBlock
                {
                    Text = $"Enter sudo password for {host.Name} ({host.Username}@{host.Hostname}). Cached in memory for 15 minutes; never written to disk or logs.",
                    TextWrapping = Microsoft.UI.Xaml.TextWrapping.Wrap
                };
                return new PromptParts<string?>
                {
                    Body = new Microsoft.UI.Xaml.Controls.StackPanel { Spacing = 10, Children = { note, box } },
                    Focus = box,
                    Read = () => box.Password.Length > 0 ? box.Password : null
                };
            },
            "Authenticate", "Cancel", primaryIsDefault: true, fallback: null, ct, heightDip: 260, maxWait: PromptWaitCap);

    // While the trust prompt is open, a "Host key changed" notification brings the user to it if OpsDesk is not in front.
    private static async Task<HostKeyPrompt> PromptForHostKeyChangeAsync(HostKeyChange change, CancellationToken ct)
    {
        Notifications?.HostKeyChangePending(change.Host, change.Port, pending: true);
        try { return await ShowHostKeyPromptAsync(change, ct); }
        finally { Notifications?.HostKeyChangePending(change.Host, change.Port, pending: false); }
    }

    private static Task<HostKeyPrompt> ShowHostKeyPromptAsync(HostKeyChange change, CancellationToken ct) =>
        PromptWindow.ShowAsync(
            "Server identity changed",
            () => new PromptParts<HostKeyPrompt>
            {
                Body = new Microsoft.UI.Xaml.Controls.TextBlock
                {
                    TextWrapping = Microsoft.UI.Xaml.TextWrapping.Wrap,
                    IsTextSelectionEnabled = true,
                    Text = $"The SSH host key for {change.Host}:{change.Port} is different from the one OpsDesk remembered.\n\n" +
                           "Expected: SHA256:" + change.OldFingerprint + "\nReceived: SHA256:" + change.NewFingerprint + "\n\n" +
                           "This is normal if the server was reinstalled or its SSH keys were regenerated. If you did not expect a change, " +
                           "someone may be intercepting the connection: choose Don't connect."
                },
                Read = () => HostKeyPrompt.Trusted
            },
            "Trust new key", "Don't connect", primaryIsDefault: false, HostKeyPrompt.Unavailable, ct, widthDip: 560, heightDip: 420, onDecline: () => HostKeyPrompt.Declined);
    // Closing the window without choosing (X / Esc / cancellation) yields Unavailable, so the guard treats it as no answer and caches the decline.

    // WinUI 3 has no Application.OnExited override, so this runs from the process-exit hook.
    private static void OnExited() => Toasts.Unregister();

    /// <summary>Must run before any window exists. It makes everything that follows the application theme, not only the page, use the chosen one.</summary>
    private void UseSavedTheme()
    {
        try
        {
            string theme = new UiSettingsStore().Settings.Theme;
            if (theme is "Light" or "Dark") RequestedTheme = theme == "Light" ? ApplicationTheme.Light : ApplicationTheme.Dark;
        }
        catch (Exception ex)
        {
            AppLog.Warn("Appearance", LogEvents.ActionFailed, "The saved theme could not be used: " + ex.Message);
        }
    }

    public App()
    {
        UseSavedTheme();
        InitializeComponent();
        AppLog.Info("Lifecycle", LogEvents.AppStarted, $"OpsDesk started (v{CurrentVersion}, {Environment.OSVersion.VersionString}).");
        AppDomain.CurrentDomain.ProcessExit += (_, _) => AppLog.Info("Lifecycle", LogEvents.AppStopped, "OpsDesk stopped.");
        AppDomain.CurrentDomain.ProcessExit += (_, _) => OnExited();
        AppDomain.CurrentDomain.UnhandledException += (_, e) =>
            AppLog.Error("Crash", LogEvents.Unhandled, "Unhandled exception (process terminating).", e.ExceptionObject as Exception);
        TaskScheduler.UnobservedTaskException += (_, e) =>
        {
            AppLog.Error("Crash", LogEvents.UnobservedTask, "Unobserved task exception.", e.Exception);
            e.SetObserved();
        };

        UnhandledException += (_, e) =>
        {
            AppLog.Error("Crash", LogEvents.Unhandled, e.Message, e.Exception);
            // async void UI handlers that throw are logged and survived rather than tearing the window down.
            e.Handled = true;
        };

        // Legacy (purpose-less) protector stays for UI code that writes secrets; each store gets its own purpose and still reads legacy blobs.
        SecretProtector = new DpapiSecretProtector();
        HostKeyGuard.ConfirmChange = PromptForHostKeyChangeAsync;
        HostStore = new JsonHostStore();
        Ssh = new SshHostConnector(new DpapiSecretProtector("hosts"));
        KeePass = new KeePassService(new DpapiSecretProtector("keepass")) { PromptForMaster = PromptForKeePassMasterAsync };
        Ssh.KeePass = KeePass;
        Ssh.PromptForSudoPassword = PromptForSudoPasswordAsync;
        Ssh.ResolveJumpHost = ResolveJumpHostSnapshot;
        var aiProtector = new DpapiSecretProtector("ai");
        AiProtector = aiProtector;
        CertsProtector = new DpapiSecretProtector("certs");
        AlertsProtector = new DpapiSecretProtector("alerts");
        S3Protector = new DpapiSecretProtector("s3");
        AiClient = new HybridAiClient(HostStore, Ssh, new OpenAiCompatibleAiClient(aiProtector));
        AiConfigStore = new JsonAiConfigStore(protector: aiProtector);
        FileTransferService = new UnifiedFileTransferService(new DpapiSecretProtector("transfers"))
        {
            KeePass = KeePass,
            BuildJumpConnectionInfo = Ssh.BuildConnectionInfoAsync,
            ResolveJumpHost = ResolveJumpHostSnapshot
        };
        S3ClientService = new AwsS3ClientService(S3Protector);
        StorageProfileStore = new JsonStorageProfileStore();
        Retention = new RetentionStore();
        OneDrive = new OpsDesk.Core.Sync.OneDriveClient(new OpsDesk.Core.Sync.OneDriveSettingsStore());
        GoogleDrive = new OpsDesk.Core.Sync.GoogleDriveClient(new OpsDesk.Core.Sync.GoogleDriveSettingsStore());
        UiSettings = new UiSettingsStore();
        Onboarding = new OpsDesk.Core.Onboarding.OnboardingStore();
        Sidebar = new OpsDesk.Core.Navigation.SidebarStore();
        Detection = new OpsDesk.Core.Navigation.DetectionStore();
        History = new SqliteMetricStore(retention: () => Retention.Settings.Metrics);
        BackupSets = new OpsDesk.Core.Backups.BackupSetStore(retention: () => Retention.Settings.Activity);
        Activity = new ActivityLog(retention: () => Retention.Settings.Activity);
        Activity.Added += e =>
        {
            string line = $"{e.Host}: {e.Action} — {(e.Success ? "ok" : $"FAILED (exit {e.ExitCode?.ToString() ?? "n/a"})")} in {e.DurationMs} ms";
            if (e.Success) AppLog.Info("Activity", LogEvents.ActionOk, line);
            else AppLog.Warn("Activity", LogEvents.ActionFailed, line);
        };
        Alerts = new AlertCenter(new AlertSettingsStore(null, AlertsProtector), Activity);
        Fleet = new FleetService(new ScheduleStore());
        Monitors = new MonitorService(new MonitorStore());
        // Monitor health feeds host triage (linked services) and the host cards' monitor line.
        Monitors.Changed += () => { foreach (var h in ViewModel.AllHosts.ToList()) h.RefreshAttention(); };
        BackupMonitor = new BackupMonitorService();
        DnsHealthMonitor = new DnsHealthMonitorService();
        ContainerCounts = new ContainerCountService();
        DomainExpiry = new DomainExpiryService();
        DdnsMonitor = new DdnsMonitorService();
        AcmeMonitor = new AcmeMonitorService();
        Tunnels = new SshTunnelManager(new TunnelStore(), Ssh.OpenSessionAsync);
        Snippets = new SnippetStore();
        ViewModel = new MainViewModel(HostStore, Ssh);
        AiSession = new AiSessionViewModel();
        Updates = new UpdateService();
    }

    protected override void OnLaunched(LaunchActivatedEventArgs args)
    {
        // Register before reading the activation arguments (Windows App SDK order), so a cold start from a toast lands on its page.
        Toasts.Register();
        Notifications = new NotificationHub(Toasts);
        Notifications.QueueLaunchCommand(Toasts.ReadLaunchActivation());
        MainWindowInstance = new MainWindow(ViewModel);
        MainWindowInstance.Activate();
    }
}
