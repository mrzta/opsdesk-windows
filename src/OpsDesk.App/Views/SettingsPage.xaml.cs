using System.Diagnostics;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;
using OpsDesk.App.ViewModels;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.Logging;
using OpsDesk.Core.Updates;

namespace OpsDesk.App.Views;

public sealed partial class SettingsPage : Page
{
    public MainViewModel ViewModel => App.ViewModel;

    public SettingsPage()
    {
        InitializeComponent();
        NavigationCacheMode = NavigationCacheMode.Required;
        Loaded += (_, _) => { LoadLogSettings(); LoadAbout(); RetentionHost.Content = RetentionPanel.Build(); NotificationsHost.Content = NotificationsPanel.Build(); UpdateEncryptionLine(); UiSafe.Fire(LoadCloudSyncAsync(), "SettingsCloudSync"); };
            }

            // Drive/folder probing can block on slow or offline drives, so it runs off the UI thread.
            // The cards hold in-flight sign-in/backup state, so they are built once; a Loaded that arrives while the first build is pending is ignored.
            private bool _cloudBuilt, _cloudBuilding;

            private async Task LoadCloudSyncAsync()
            {
                if (_cloudBuilt || _cloudBuilding) return;
                _cloudBuilding = true;
                (string? oneDrive, string? google) found;
                try { found = await Task.Run(() => (OpsDesk.Core.Sync.OneDriveFolder.Locate(), OpsDesk.Core.Sync.GoogleDriveFolder.Locate())); }
                catch { _cloudBuilding = false; throw; }
                var (oneDrive, google) = found;
                _cloudBuilt = true;
                _cloudBuilding = false;
                OneDriveHost.Content = CloudSyncPanel.Build(XamlRoot, "OneDrive", oneDrive, OpsDesk.Core.Sync.OneDriveFolder.BackupPath, OpsDesk.Core.Sync.OneDriveClient.SignInAvailable ? App.OneDrive : null);
                GoogleDriveHost.Content = CloudSyncPanel.Build(XamlRoot, "Google Drive", google, OpsDesk.Core.Sync.GoogleDriveFolder.BackupPath, OpsDesk.Core.Sync.GoogleDriveClient.SignInAvailable ? App.GoogleDrive : null);
    }

    // True until the saved settings are loaded, so XAML SelectedIndex defaults don't fire OnThemeChanged and overwrite the saved theme.
    private bool _loadingLog = true;
    private ReleaseInfo? _release;
    private InstallKind _installKind;
    private CancellationTokenSource? _updateCts;

    private void LoadAbout()
    {
        Version v = App.CurrentVersion;
        _installKind = UpdateChecker.DetectInstallKind(Environment.ProcessPath, PackagedPaths.IsPackaged);
        string channel = _installKind switch
        {
            InstallKind.Store => "Microsoft Store",
            InstallKind.Scoop => "Scoop",
            InstallKind.WinGetPortable => "WinGet",
            InstallKind.Chocolatey => "Chocolatey",
            InstallKind.Installer => "Installer / WinGet / Chocolatey",
            _ => "Standalone EXE"
        };
        VersionText.Text = $"Version {(v.Build > 0 ? $"{v.Major}.{v.Minor}.{v.Build}" : $"{v.Major}.{v.Minor}")} · {channel}";

        if (_installKind == InstallKind.Store)
        {
            UpdateButton.Visibility = Visibility.Collapsed;
            InstallUpdateButton.Visibility = Visibility.Collapsed;
            UpdateStatus.Text = "Updates are delivered automatically by the Microsoft Store.";
        }
    }

    private void OnCheckUpdateClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnCheckUpdateClickCore(sender, e), nameof(OnCheckUpdateClick));

    private async Task OnCheckUpdateClickCore(object sender, RoutedEventArgs e)
    {
        UpdateButton.IsEnabled = false;
        InstallUpdateButton.Visibility = Visibility.Collapsed;
        UpdateStatus.Foreground = PageKit.Muted;
        UpdateStatus.Text = "Checking…";
        try
        {
            using HttpClient http = OpsDesk.Core.Security.OpsDeskHttp.CreateClient(TimeSpan.FromSeconds(15));
            _release = await UpdateChecker.FetchLatestAsync(http, ProjectInfo.LatestReleaseApi);
            Version current = App.CurrentVersion;
            if (_release is not null && UpdateChecker.IsNewer(current, _release.Version))
            {
                ReleaseButton.Visibility = Visibility.Visible;
                if (_installKind == InstallKind.Scoop)
                {
                    UpdateStatus.Text = $"Version {_release.Version} is available. Run `scoop update {ProjectInfo.ScoopPackageName}` to update.";
                }
                else if (_installKind == InstallKind.WinGetPortable)
                {
                    UpdateStatus.Text = $"Version {_release.Version} is available. Run `winget upgrade {ProjectInfo.WinGetPackageId}` to update.";
                }
                else if (_installKind == InstallKind.Chocolatey)
                {
                    UpdateStatus.Text = $"Version {_release.Version} is available. Run `choco upgrade {ProjectInfo.ChocolateyPackageId}` to update.";
                }
                else
                {
                    (string? url, _) = SelectTargetAsset(_release, _installKind);
                    bool canVerifyInstall = !string.IsNullOrWhiteSpace(url) && !string.IsNullOrWhiteSpace(_release.ChecksumsUrl);
                    InstallUpdateButton.Visibility = canVerifyInstall ? Visibility.Visible : Visibility.Collapsed;
                    UpdateStatus.Text = canVerifyInstall
                        ? $"Version {_release.Version} is available (SHA-256 verified in-app update, `winget upgrade {ProjectInfo.WinGetPackageId}`, or `choco upgrade {ProjectInfo.ChocolateyPackageId}`)."
                        : $"Version {_release.Version} is available.";
                }
            }
            else
            {
                UpdateStatus.Text = "You are on the latest version.";
                ReleaseButton.Visibility = Visibility.Collapsed;
            }
        }
        catch (Exception ex)
        {
            UpdateStatus.Foreground = PageKit.Warn;
            UpdateStatus.Text = "Could not check for updates: " + ex.Message;
        }
        finally { UpdateButton.IsEnabled = true; }
    }

    private void OnInstallUpdateClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnInstallUpdateClickCore(sender, e), nameof(OnInstallUpdateClick));

    private async Task OnInstallUpdateClickCore(object sender, RoutedEventArgs e)
    {
        if (_release is null || string.IsNullOrWhiteSpace(_release.ChecksumsUrl)) return;
        (string? assetUrl, string? assetName) = SelectTargetAsset(_release, _installKind);
        if (string.IsNullOrWhiteSpace(assetUrl) || string.IsNullOrWhiteSpace(assetName)) return;

        string notesPreview = string.IsNullOrWhiteSpace(_release.Notes)
            ? "No release notes provided."
            : (_release.Notes.Length > 600 ? _release.Notes[..600] + "…" : _release.Notes);

        var confirm = new ContentDialog
        {
            Title = $"Install OpsDesk {_release.Tag}?",
            Content = $"OpsDesk will download {assetName}, verify its SHA-256 digest against SHA256SUMS.txt over HTTPS, and restart into the new build.\n\n{notesPreview}",
            PrimaryButtonText = "Verify & install",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Primary,
            XamlRoot = XamlRoot
        };
        if (await DialogGate.ShowAsync(confirm) != ContentDialogResult.Primary) return;

        _updateCts?.Cancel();
        _updateCts?.Dispose();
        _updateCts = new CancellationTokenSource();
        CancellationToken ct = _updateCts.Token;

        UpdateButton.IsEnabled = false;
        InstallUpdateButton.IsEnabled = false;
        CancelUpdateButton.Visibility = Visibility.Visible;
        UpdateProgressBar.Value = 0;
        UpdateProgressBar.IsIndeterminate = true;
        UpdateProgressBar.Visibility = Visibility.Visible;
        UpdateStatus.Foreground = PageKit.Muted;
        UpdateStatus.Text = "Fetching SHA256SUMS.txt…";

        try
        {
            using HttpClient http = OpsDesk.Core.Security.OpsDeskHttp.CreateClient(TimeSpan.FromMinutes(10));
            IReadOnlyDictionary<string, string> checksums = await UpdateChecker.FetchChecksumsAsync(http, _release.ChecksumsUrl, ct);
            if (!checksums.TryGetValue(assetName, out string? expectedSha256))
                throw new InvalidDataException($"Release SHA256SUMS.txt does not list {assetName}.");

            string updatesDir = OpsDesk.Core.AppDataPaths.Combine("updates");
            string destination = Path.Combine(updatesDir, assetName);

            UpdateProgressBar.IsIndeterminate = false;
            UpdateStatus.Text = $"Downloading {assetName}…";

            var progress = new Progress<double>(p =>
            {
                double pct = Math.Round(p * 100.0, 0);
                UpdateProgressBar.Value = pct;
                UpdateStatus.Text = $"Downloading & verifying {assetName} ({pct:0}%)…";
            });

            VerifiedAsset verified = await UpdateChecker.DownloadVerifiedAsync(http, assetUrl, expectedSha256, destination, progress, ct);
            AppLog.Info("Lifecycle", LogEvents.AppStarted, $"Verified update {_release.Tag} ({assetName}, sha256={verified.Sha256}).");

            UpdateStatus.Foreground = PageKit.Good;
            UpdateStatus.Text = $"SHA-256 verified ({verified.Sha256[..12]}…). Launching {_release.Tag}…";

            if (_installKind == InstallKind.Installer)
            {
                Process.Start(new ProcessStartInfo(verified.FilePath) { UseShellExecute = true });
                App.MainWindowInstance?.Quit();
            }
            else
            {
                string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                string launchTarget = UpdateChecker.StageStandaloneSwap(verified.FilePath, Environment.ProcessPath, localAppData);
                Process.Start(new ProcessStartInfo(launchTarget)
                {
                    UseShellExecute = false,
                    WorkingDirectory = Path.GetDirectoryName(launchTarget) ?? updatesDir
                });
            }
        }
        catch (OperationCanceledException)
        {
            UpdateStatus.Foreground = PageKit.Muted;
            UpdateStatus.Text = "Update download cancelled.";
        }
        catch (Exception ex)
        {
            AppLog.Warn("Lifecycle", LogEvents.ActionFailed, "Self-update failed: " + ex.Message);
            UpdateStatus.Foreground = PageKit.Bad;
            UpdateStatus.Text = "Update failed: " + ex.Message;
        }
        finally
        {
            CancelUpdateButton.Visibility = Visibility.Collapsed;
            UpdateProgressBar.Visibility = Visibility.Collapsed;
            UpdateButton.IsEnabled = true;
            InstallUpdateButton.IsEnabled = true;
        }
    }

    private void OnCancelUpdateClick(object sender, RoutedEventArgs e) => _updateCts?.Cancel();

    private static (string? Url, string? Name) SelectTargetAsset(ReleaseInfo release, InstallKind kind)
    {
        if (kind == InstallKind.Installer && !string.IsNullOrWhiteSpace(release.InstallerUrl))
        {
            string name = release.InstallerName ?? Path.GetFileName(new Uri(release.InstallerUrl).LocalPath);
            return (release.InstallerUrl, name);
        }

        string? url = release.ExeUrl ?? release.InstallerUrl;
        if (string.IsNullOrWhiteSpace(url)) return (null, null);
        string assetName = (url == release.ExeUrl ? release.ExeName : release.InstallerName)
            ?? Path.GetFileName(new Uri(url).LocalPath);
        return (url, assetName);
    }

    private void OnOpenReleaseClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnOpenReleaseClickCore(sender, e), nameof(OnOpenReleaseClick));

    private async Task OnOpenReleaseClickCore(object sender, RoutedEventArgs e)
    {
        if (OpsDesk.Core.Security.SafeLauncher.TryValidateBrowserUri(_release?.Url ?? ProjectInfo.RepositoryUrl, out Uri? uri) && uri is not null)
            await Windows.System.Launcher.LaunchUriAsync(uri);
    }

    private void OnOpenProjectClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnOpenProjectClickCore(sender, e), nameof(OnOpenProjectClick));

    private async Task OnOpenProjectClickCore(object sender, RoutedEventArgs e)
    {
        if (OpsDesk.Core.Security.SafeLauncher.TryValidateBrowserUri(ProjectInfo.RepositoryUrl, out Uri? uri) && uri is not null)
            await Windows.System.Launcher.LaunchUriAsync(uri);
    }

    private void LoadLogSettings()
    {
        _loadingLog = true;
        HostKeyCheck.IsChecked = HostKeyGuard.Enabled;
        foreach (object o in EventLogCombo.Items)
            if (o is ComboBoxItem { Tag: string tag } item && tag == AppLog.Settings.EventLog.ToString()) EventLogCombo.SelectedItem = item;
        foreach (object o in ThemeCombo.Items)
        {
            if (o is ComboBoxItem { Tag: string t2 } && string.Equals(t2, App.UiSettings.Settings.Theme switch { "Dark" => "Dark", "Light" => "Light", _ => "Default" }, StringComparison.OrdinalIgnoreCase))
            { ThemeCombo.SelectedItem = o; break; }
        }
        FileLogCheck.IsChecked = AppLog.Settings.FileLogging;
        ReduceEffectsToggle.IsOn = App.UiSettings.Settings.ReduceEffects;
        FileLogCheck.Content = $"Write daily log files (kept {AppLog.Settings.RetentionDays} days)";
        _loadingLog = false;
        UpdateLogStatus();
    }

    private void UpdateLogStatus()
    {
        bool registered = WindowsEventLogSink.IsRegistered();
        RegisterButton.Visibility = registered ? Visibility.Collapsed : Visibility.Visible;
        bool wants = AppLog.Settings.EventLog != EventLogMode.Off;
        LogStatus.Text = registered ? "Event Log source “OpsDesk” is registered." : wants
            ? "Event Log source “OpsDesk” is not registered yet, so nothing reaches Event Viewer. Register it once (needs admin / UAC), then restart is not required."
            : "Event Log is off.";
        LogStatus.Foreground = registered || !wants ? PageKit.Good : PageKit.Warn;
    }

    private void OnHostKeyCheckClick(object sender, RoutedEventArgs e)
    {
        if (_loadingLog) return;
        HostKeyGuard.Enabled = HostKeyCheck.IsChecked == true;
    }

    private void OnForgetHostKeysClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnForgetHostKeysClickCore(sender, e), nameof(OnForgetHostKeysClick));

    private async Task OnForgetHostKeysClickCore(object sender, RoutedEventArgs e)
    {
        var dialog = new ContentDialog
        {
            Title = "Forget pinned host keys?",
            Content = "Every server will be pinned again the next time you connect. Do this only if you reinstalled a server or expect a new key.",
            PrimaryButtonText = "Forget all",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Close,
            XamlRoot = XamlRoot
        };
        if (await DialogGate.ShowAsync(dialog) != ContentDialogResult.Primary) return;
        try
        {
            string path = HostKeyGuard.Store.StoragePath;
            if (File.Exists(path)) File.Delete(path);
            HostKeyGuard.Store = new OpsDesk.Core.Storage.JsonKnownHostsStore();
            HostKeyGuard.ResetDeclined();
            HostKeyStatus.Text = "Pinned host keys cleared.";
        }
        catch (Exception ex)
        {
            HostKeyStatus.Text = "Could not clear pinned keys: " + ex.Message;
        }
    }

    private void OnLogSettingChanged(object sender, RoutedEventArgs e)
    {
        if (_loadingLog) return;
        if (EventLogCombo.SelectedItem is ComboBoxItem { Tag: string tag } && Enum.TryParse(tag, out EventLogMode mode)) AppLog.Settings.EventLog = mode;
        AppLog.Settings.FileLogging = FileLogCheck.IsChecked == true;
        AppLog.SaveSettings();
        UpdateLogStatus();
    }

    private void OnRegisterSourceClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnRegisterSourceClickCore(sender, e), nameof(OnRegisterSourceClick));

    private async Task OnRegisterSourceClickCore(object sender, RoutedEventArgs e)
    {
        try
        {
            var psi = new ProcessStartInfo("powershell.exe", $"-NoProfile -WindowStyle Hidden -Command \"{WindowsEventLogSink.RegisterCommand}\"")
            {
                UseShellExecute = true,
                Verb = "runas",
                WindowStyle = ProcessWindowStyle.Hidden
            };
            using Process? p = Process.Start(psi);
            if (p is not null) await p.WaitForExitAsync();
        }
        catch (System.ComponentModel.Win32Exception)
        {
            LogStatus.Text = "Registration was cancelled (UAC).";
            LogStatus.Foreground = PageKit.Warn;
            return;
        }

        UpdateLogStatus();
        if (WindowsEventLogSink.IsRegistered()) AppLog.Info("Lifecycle", LogEvents.AppStarted, "Event Log source registered.");
    }

    private void OnOpenEventViewerClick(object sender, RoutedEventArgs e)
    {
        try { Process.Start(new ProcessStartInfo("eventvwr.msc") { UseShellExecute = true })?.Dispose(); }
        catch (Exception ex) { LogStatus.Text = "Could not open Event Viewer: " + ex.Message; }
    }

    private void OnOpenLogFolderClick(object sender, RoutedEventArgs e)
    {
        if (!OpsDesk.Core.Security.SafeLauncher.TryOpenDirectory(PackagedPaths.ForExplorer(AppLog.DefaultDirectory), out string? error) && error is not null)
            LogStatus.Text = error;
    }

    private void OnTestEventClick(object sender, RoutedEventArgs e)
    {
        AppLog.Warn("Test", LogEvents.ActionFailed, "Test event from OpsDesk Settings.");
        LogStatus.Text = AppLog.Settings.EventLog == EventLogMode.Off || !WindowsEventLogSink.IsRegistered()
            ? "Test written to the log file only (Event Log is off or the source is not registered)."
            : "Test warning sent; look for source “OpsDesk” in Event Viewer › Windows Logs › Application.";
        LogStatus.Foreground = PageKit.Muted;
    }

    private void OnReduceEffectsToggled(object sender, RoutedEventArgs e)
    {
        if (_loadingLog || App.MainWindowInstance is null) return;
        App.UiSettings.Settings.ReduceEffects = ReduceEffectsToggle.IsOn;
        App.UiSettings.Save();
        App.MainWindowInstance.ApplyAppearance();
    }

    private void OnThemeChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_loadingLog || App.MainWindowInstance is null || ThemeCombo.SelectedItem is not ComboBoxItem item)
            return;

        ElementTheme theme = item.Tag?.ToString() switch
        {
            "Dark" => ElementTheme.Dark,
            "Light" => ElementTheme.Light,
            _ => ElementTheme.Default
        };

        App.MainWindowInstance.SetTheme(theme);
        App.UiSettings.Settings.Theme = MainWindow.ThemeToName(theme);
        App.UiSettings.Save();
    }

    private void OnOpenFolderClick(object sender, RoutedEventArgs e)
    {
        string? dir = Path.GetDirectoryName(ViewModel.StoragePath);
        if (string.IsNullOrWhiteSpace(dir)) return;

        OpsDesk.Core.Security.SafeLauncher.TryOpenDirectory(PackagedPaths.ForExplorer(dir), out _);
    }

    private void UpdateEncryptionLine()
    {
        EncryptionStatus.Text = OpsDesk.Core.Storage.DataVault.EncryptionAvailable
            ? "Settings & credentials: encrypted for this Windows account (AES-256-GCM). Metric history: OS-level EFS encryption, best effort."
            : "Local encryption unavailable on this platform — files are stored plaintext.";
        EncryptionStatus.Foreground = PageKit.Muted;
    }

    private void OnExportBackupClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnExportBackupClickCore(), nameof(OnExportBackupClick));

    private async Task OnExportBackupClickCore()
    {
        if (App.MainWindowInstance is null) return;
        var pw = new PasswordBox { Header = "Backup passphrase (at least 8 characters)", PlaceholderText = "Needed to restore on another PC" };
        var pw2 = new PasswordBox { Header = "Confirm passphrase" };
        var secrets = new CheckBox { Content = "Include secrets (passwords, tokens)", IsChecked = false };
        var warn = PageKit.Text("Without secrets, passwords and API tokens must be re-entered after import.", 11, fg: PageKit.Muted, wrap: true);
        var panel = new StackPanel { Spacing = 8, MinWidth = 400 };
        panel.Children.Add(pw);
        panel.Children.Add(pw2);
        panel.Children.Add(secrets);
        panel.Children.Add(warn);
        var dlg = new ContentDialog { Title = "Export encrypted backup", Content = panel, PrimaryButtonText = "Export", CloseButtonText = "Cancel", XamlRoot = XamlRoot };
        if (await DialogGate.ShowAsync(dlg) != ContentDialogResult.Primary) return;
        if (pw.Password != pw2.Password) { BackupStatus.Text = "Passphrases do not match."; BackupStatus.Foreground = PageKit.Bad; return; }
        if (pw.Password.Length < 8) { BackupStatus.Text = "Passphrase must be at least 8 characters."; BackupStatus.Foreground = PageKit.Bad; return; }

        var picker = new Windows.Storage.Pickers.FileSavePicker { SuggestedFileName = "opsdesk-profile" };
        picker.FileTypeChoices.Add("OpsDesk backup", [".opsdesk-backup"]);
        WinRT.Interop.InitializeWithWindow.Initialize(picker, WinRT.Interop.WindowNative.GetWindowHandle(App.MainWindowInstance));
        Windows.Storage.StorageFile? file = await picker.PickSaveFileAsync();
        string pass = pw.Password;
        pw.Password = pw2.Password = string.Empty;
        if (file is null) return;
        if (!await CloudSyncPanel.ProfileGate.WaitAsync(0)) { BackupStatus.Text = "Another backup or restore is already running."; BackupStatus.Foreground = PageKit.Warn; return; }
        string tmp = file.Path + "." + Guid.NewGuid().ToString("N")[..8] + ".tmp";
        try
        {
            var res = await Task.Run(() => OpsDesk.Core.Storage.ProfileBackup.Export(
                OpsDesk.Core.AppDataPaths.Root, tmp, pass, secrets.IsChecked == true));
            File.Move(tmp, file.Path, overwrite: true);
            pass = string.Empty;
            BackupStatus.Text = $"Exported {res.Files} file(s) ({res.EncryptedBytes / 1024} KB){(res.SecretsIncluded ? " with secrets." : " without secrets.")} Store it somewhere safe.";
            BackupStatus.Foreground = PageKit.Good;
        }
        catch (Exception ex)
        {
            pass = string.Empty;
            BackupStatus.Text = "Export failed: " + ex.Message;
            BackupStatus.Foreground = PageKit.Bad;
        }
        finally
        {
            try { if (File.Exists(tmp)) File.Delete(tmp); } catch (IOException) { } catch (UnauthorizedAccessException) { }
            CloudSyncPanel.ProfileGate.Release();
        }
    }

    private void OnImportBackupClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnImportBackupClickCore(), nameof(OnImportBackupClick));

    private async Task OnImportBackupClickCore()
    {
        if (App.MainWindowInstance is null) return;
        var picker = new Windows.Storage.Pickers.FileOpenPicker();
        picker.FileTypeFilter.Add(".opsdesk-backup");
        WinRT.Interop.InitializeWithWindow.Initialize(picker, WinRT.Interop.WindowNative.GetWindowHandle(App.MainWindowInstance));
        Windows.Storage.StorageFile? file = await picker.PickSingleFileAsync();
        if (file is null) return;
        var pw = new PasswordBox { Header = "Backup passphrase" };
        var panel = new StackPanel { Spacing = 8, MinWidth = 400 };
        panel.Children.Add(pw);
        panel.Children.Add(PageKit.Text("Importing overwrites local hosts, monitors, alerts, tunnels, snippets and UI settings. Restart OpsDesk afterwards.", 11, fg: PageKit.Warn, wrap: true));
        var dlg = new ContentDialog { Title = "Import backup", Content = panel, PrimaryButtonText = "Import", CloseButtonText = "Cancel", XamlRoot = XamlRoot };
        if (await DialogGate.ShowAsync(dlg) != ContentDialogResult.Primary) return;
        string pass = pw.Password;
        pw.Password = string.Empty;
        if (!await CloudSyncPanel.ProfileGate.WaitAsync(0)) { BackupStatus.Text = "Another backup or restore is already running."; BackupStatus.Foreground = PageKit.Warn; return; }
        try
        {
            IReadOnlyList<string> restored = await Task.Run(() => OpsDesk.Core.Storage.ProfileBackup.Import(
                file.Path, OpsDesk.Core.AppDataPaths.Root, pass));
            pass = string.Empty;
            BackupStatus.Text = $"Imported {restored.Count} file(s). Restart OpsDesk now: until then, changes made in the running app are not saved over the restored files.";
            BackupStatus.Foreground = PageKit.Good;
            AppLog.Info("Lifecycle", LogEvents.ActionOk, $"Imported encrypted profile backup ({restored.Count} files).");
        }
        catch (Exception ex)
        {
            pass = string.Empty;
            BackupStatus.Text = CloudSyncPanel.DescribeRestoreError(ex);
            BackupStatus.Foreground = PageKit.Bad;
        }
        finally { CloudSyncPanel.ProfileGate.Release(); }
    }
}
