using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using OpsDesk.App.ViewModels;
using OpsDesk.Core.Abstractions;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.Discovery;
using OpsDesk.Core.Logging;
using OpsDesk.Core.Models;
using Windows.Storage.Pickers;

namespace OpsDesk.App.Views;

public sealed partial class DiscoveryPage : Page
{
    private readonly List<(CheckBox Box, ComboBox KeyCombo, DiscoveredHost Host)> _rows = [];
    private List<LocalSshKey> _localKeys = [];
    private bool _suppressKeyBrowse;
    private CancellationTokenSource? _scanCts;

    public DiscoveryPage()
    {
        InitializeComponent();
        foreach (TextBlock status in new[] { ScanStatus, TransferStatus, DetectStatus, KeysSummaryText }) PageKit.HideWhenEmpty(status);
        Loaded += (_, _) =>
        {
            RefreshLocalKeys();
            PageKit.FillHostPicker(HostCombo);
            DetectServicesButton.IsEnabled = App.ViewModel.AllHosts.Count > 0;
            PageKit.PopulateContextNav(ContextNavHost, "discover", XamlRoot);
        };
        Unloaded += (_, _) => _scanCts?.Cancel();
    }

    private void RefreshLocalKeys() => ApplyLocalKeys(SetupState.CachedKeys());

    private async Task RefreshLocalKeysAsync()
    {
        SetupState.InvalidateProbe();
        ApplyLocalKeys(await SetupState.ScanKeysAsync());
    }

    private void ApplyLocalKeys(IReadOnlyList<LocalSshKey> keys)
    {
        _localKeys = [.. keys];
        _suppressKeyBrowse = true;
        string? previousTag = SshKeyPicker.SelectedTag(DefaultKeyCombo);
        SshKeyPicker.PopulateCombo(DefaultKeyCombo, _localKeys, includeInheritDefault: false, preselectedKeyPath: previousTag);
        _suppressKeyBrowse = false;
        KeysSummaryText.Text = SshKeyPicker.DescribeDetectedKeys(_localKeys);
    }

    private void OnDefaultKeySelectionChanged(object sender, SelectionChangedEventArgs e) => UiSafe.Fire(OnDefaultKeySelectionChangedCore(sender, e), nameof(OnDefaultKeySelectionChanged));

    private async Task OnDefaultKeySelectionChangedCore(object sender, SelectionChangedEventArgs e)
    {
        if (_suppressKeyBrowse) return;
        await HandleBrowseIfChosenAsync(DefaultKeyCombo, fallbackTag: SshKeyPicker.PreferredInitialPath(_localKeys));
    }

    private async Task HandleBrowseIfChosenAsync(ComboBox combo, string fallbackTag)
    {
        if (SshKeyPicker.SelectedTag(combo) != SshKeyPicker.BrowseTag) return;

        string? file = await SshKeyPicker.BrowseForKeyFileAsync();
        _suppressKeyBrowse = true;
        try
        {
            if (!string.IsNullOrWhiteSpace(file))
            {
                if (!SshKeyPicker.HasTag(combo, file))
                {
                    int insertIdx = Math.Max(0, combo.Items.Count - 1);
                    combo.Items.Insert(insertIdx, new ComboBoxItem
                    {
                        Content = Path.GetFileName(file) + $" ({file})",
                        Tag = file
                    });
                }
                SshKeyPicker.SelectByTag(combo, file);
            }
            else
            {
                SshKeyPicker.SelectByTag(combo, fallbackTag);
            }
        }
        finally
        {
            _suppressKeyBrowse = false;
        }
    }

    private void OnScanPcClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnScanPcClickCore(sender, e), nameof(OnScanPcClick));

    private async Task OnScanPcClickCore(object sender, RoutedEventArgs e)
    {
        try
        {
            await RefreshLocalKeysAsync();
            string ssh = SshKeyScanner.DefaultSshDirectory;
            string cfg = Path.Combine(ssh, "config"), known = Path.Combine(ssh, "known_hosts");
            (List<DiscoveredHost> fromConfig, List<DiscoveredHost> fromKnown) = await Task.Run(() =>
            (
                File.Exists(cfg) ? SshConfigImporter.ParseConfig(File.ReadAllText(cfg)) : [],
                File.Exists(known) ? SshConfigImporter.ParseKnownHosts(File.ReadAllText(known)) : []
            ));
            List<DiscoveredHost> all = SshConfigImporter.Merge(fromConfig, fromKnown);
            ShowResults(all);
            ScanStatus.Text = all.Count == 0
                ? "Nothing found. There is no ~/.ssh/config or known_hosts with servers in it on this PC."
                : $"Found {fromConfig.Count} in ssh config and {all.Count - fromConfig.Count} more in known_hosts.";
        }
        catch (Exception ex)
        {
            AppLog.Warn("Discovery", LogEvents.ActionFailed, "SSH config scan failed: " + ex.Message);
            ScanStatus.Text = "Could not read your SSH files: " + PageKit.Why(ex);
        }
    }

    private void OnScanLanClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnScanLanClickCore(sender, e), nameof(OnScanLanClick));

    private async Task OnScanLanClickCore(object sender, RoutedEventArgs e)
    {
        RefreshLocalKeys();
        var subnets = LanScanner.LocalSubnets();
        if (subnets.Count == 0) { ScanStatus.Text = "No active network connection found."; return; }

        _scanCts?.Cancel();
        _scanCts?.Dispose();
        _scanCts = new CancellationTokenSource();
        CancellationToken ct = _scanCts.Token;
        LanButton.IsEnabled = false;
        StopButton.Visibility = Visibility.Visible;
        ScanProgress.Visibility = Visibility.Visible;
        ScanProgress.Value = 0;
        ScanStatus.Text = "Scanning " + string.Join(", ", subnets.Select(s => s.Address)) + "…";

        var progress = new Progress<LanProgress>(p =>
        {
            ScanProgress.Maximum = p.Total;
            ScanProgress.Value = p.Scanned;
            ScanStatus.Text = $"Checked {p.Scanned} of {p.Total} addresses · {p.Found} server(s) found";
        });

        try
        {
            List<DiscoveredHost> found = await Task.Run(() => LanScanner.ScanAsync(subnets, null, progress, ct), ct);
            ShowResults(found);
            ScanStatus.Text = found.Count == 0 ? "No SSH or Proxmox servers answered on this network." : $"Found {found.Count} server(s).";
        }
        catch (OperationCanceledException) { ScanStatus.Text = "Scan stopped."; }
        catch (Exception ex)
        {
            AppLog.Warn("Discovery", LogEvents.ActionFailed, "LAN scan failed: " + ex.Message);
            ScanStatus.Text = "Scan failed: " + PageKit.Why(ex);
        }
        finally
        {
            LanButton.IsEnabled = true;
            StopButton.Visibility = Visibility.Collapsed;
            ScanProgress.Visibility = Visibility.Collapsed;
        }
    }

    private void OnStopClick(object sender, RoutedEventArgs e) => _scanCts?.Cancel();

    private void OnKeyWizardClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnKeyWizardClickCore(sender, e), nameof(OnKeyWizardClick));

    private async Task OnKeyWizardClickCore(object sender, RoutedEventArgs e)
    {
        if (XamlRoot is null) return;
        SshKeyDeployDialog wizard = await SshKeyDeployDialog.ShowAsync(XamlRoot, initialHost: null, applyToHostMode: false);
        RefreshLocalKeys();
        if (!string.IsNullOrWhiteSpace(wizard.DeployedPrivateKeyPath))
        {
            _suppressKeyBrowse = true;
            SshKeyPicker.SelectByTag(DefaultKeyCombo, wizard.DeployedPrivateKeyPath);
            _suppressKeyBrowse = false;
            ScanStatus.Text = wizard.DeployedSucceeded
                ? $"SSH key deployed and verified ({wizard.DeployedPrivateKeyPath})."
                : $"SSH key ready ({wizard.DeployedPrivateKeyPath}).";
        }
    }

    private void ShowResults(List<DiscoveredHost> hosts)
    {
        _rows.Clear();
        ResultsPanel.Children.Clear();
        var existing = App.ViewModel.AllHosts.Select(h => h.Config).ToList();

        foreach (DiscoveredHost h in hosts)
        {
            bool already = existing.Any(x => string.Equals(x.Hostname, h.Hostname, StringComparison.OrdinalIgnoreCase) && x.Port == h.Port);
            var text = new StackPanel { Spacing = 0 };
            text.Children.Add(PageKit.Text(h.Name == h.Hostname ? h.Hostname : $"{h.Name}  ({h.Hostname})", 13, true));
            string detail = $"{h.Hostname}:{h.Port} · {h.Source switch { DiscoverySource.SshConfig => "ssh config", DiscoverySource.KnownHosts => "known_hosts", _ => "network scan" }}";
            if (!string.IsNullOrEmpty(h.KeyPath)) detail += $" · key: {h.KeyPath}";
            if (!string.IsNullOrEmpty(h.Note)) detail += " · " + h.Note;
            if (already) detail += " · already added";
            text.Children.Add(PageKit.Text(detail, 11, false, PageKit.Muted));

            var box = new CheckBox { Content = text, IsChecked = !already, IsEnabled = !already, MinWidth = 0 };

            var keyCombo = new ComboBox
            {
                Width = 250,
                VerticalAlignment = VerticalAlignment.Center,
                IsEnabled = !already
            };
            ToolTipService.SetToolTip(keyCombo, "SSH private key to use for this server");
            SshKeyPicker.PopulateCombo(
                keyCombo,
                _localKeys,
                includeInheritDefault: true,
                preselectedKeyPath: h.KeyPath);

            string fallback = string.IsNullOrWhiteSpace(h.KeyPath) ? SshKeyPicker.InheritDefaultTag : h.KeyPath;
            keyCombo.SelectionChanged += (_, _) => UiSafe.Fire(OnKeyChangedAsync(), "DiscoveryKeyChanged");
            async Task OnKeyChangedAsync()
            {
                if (_suppressKeyBrowse) return;
                await HandleBrowseIfChosenAsync(keyCombo, fallbackTag: fallback);
            }

            var rowGrid = new Grid { ColumnSpacing = 12 };
            rowGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            rowGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            rowGrid.Children.Add(box);
            Grid.SetColumn(keyCombo, 1);
            rowGrid.Children.Add(keyCombo);

            _rows.Add((box, keyCombo, h));
            ResultsPanel.Children.Add(rowGrid);
        }
        ResultsCard.Visibility = hosts.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    private void OnSelectAllClick(object sender, RoutedEventArgs e)
    {
        foreach (var (box, _, _) in _rows) if (box.IsEnabled) box.IsChecked = true;
    }

    private void OnAddSelectedClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnAddSelectedClickCore(sender, e), nameof(OnAddSelectedClick));

    private async Task OnAddSelectedClickCore(object sender, RoutedEventArgs e)
    {
        string user = string.IsNullOrWhiteSpace(UserBox.Text) ? "root" : UserBox.Text.Trim();
        string group = string.IsNullOrWhiteSpace(GroupBox.Text) ? "Discovered" : GroupBox.Text.Trim();
        string defaultKey = SshKeyPicker.SelectedTag(DefaultKeyCombo) ?? SshKeyScanner.AutoTryPath;
        if (defaultKey == SshKeyPicker.BrowseTag) defaultKey = SshKeyScanner.AutoTryPath;

        var chosen = _rows.Where(r => r.Box.IsChecked == true && r.Box.IsEnabled).ToList();
        if (chosen.Count == 0) { ScanStatus.Text = "Tick at least one server first."; return; }

        int encryptedChosenCount = 0;
        var configs = chosen.Select(r =>
        {
            string? rowTag = SshKeyPicker.SelectedTag(r.KeyCombo);
            string resolvedKey = string.IsNullOrWhiteSpace(rowTag) || rowTag is SshKeyPicker.InheritDefaultTag or SshKeyPicker.BrowseTag
                ? defaultKey
                : rowTag;

            if (_localKeys.Any(k => k.IsEncrypted && string.Equals(k.DisplayPath, resolvedKey, StringComparison.OrdinalIgnoreCase)))
                encryptedChosenCount++;

            HostConfig c = r.Host.ToHostConfig(group, fallbackKeyPath: resolvedKey);
            c.PrivateKeyPath = resolvedKey;
            // ssh config carries its own user; the others only guess "root", so use what the person typed.
            if (r.Host.Source != DiscoverySource.SshConfig) c.Username = user;
            return c;
        }).ToList();

        ImportResult res = HostsTransfer.Add(App.ViewModel.AllHosts.Select(h => h.Config), configs);
        foreach (HostConfig c in res.Merged.Skip(App.ViewModel.AllHosts.Count))
            await App.ViewModel.AddOrUpdateHostAsync(c);

        AppLog.Info("Discovery", LogEvents.ActionOk, $"Added {res.Added} discovered host(s).");
        string msg = $"Added {res.Added} host(s)" + (res.Skipped > 0 ? $" ({res.Skipped} already existed)." : ".");
        if (encryptedChosenCount > 0)
            msg += $" {encryptedChosenCount} host(s) use a passphrase-protected key — click Edit on those host cards to save their passphrase or KeePass entry.";
        ScanStatus.Text = msg;

        ShowResults(_rows.Select(r => r.Host).ToList());
        PageKit.FillHostPicker(HostCombo);
        DetectServicesButton.IsEnabled = App.ViewModel.AllHosts.Count > 0;
    }

    private void OnExportClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnExportClickCore(sender, e), nameof(OnExportClick));

    private async Task OnExportClickCore(object sender, RoutedEventArgs e)
    {
        if (App.MainWindowInstance is null) return;
        var picker = new FileSavePicker { SuggestedFileName = "opsdesk-hosts" };
        picker.FileTypeChoices.Add("OpsDesk hosts", [".json"]);
        WinRT.Interop.InitializeWithWindow.Initialize(picker, WinRT.Interop.WindowNative.GetWindowHandle(App.MainWindowInstance));
        Windows.Storage.StorageFile? file = await picker.PickSaveFileAsync();
        if (file is null) return;

        try
        {
            string json = HostsTransfer.Export(App.ViewModel.AllHosts.Select(h => h.Config));
            await File.WriteAllTextAsync(file.Path, json);
            TransferStatus.Text = $"Exported {App.ViewModel.AllHosts.Count} host(s) to {file.Name}. No secrets were included.";
        }
        catch (Exception ex) { TransferStatus.Text = "Export failed: " + PageKit.Why(ex); }
    }

    private void OnImportClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnImportClickCore(sender, e), nameof(OnImportClick));

    private async Task OnImportClickCore(object sender, RoutedEventArgs e)
    {
        if (App.MainWindowInstance is null) return;
        var picker = new FileOpenPicker();
        picker.FileTypeFilter.Add(".json");
        WinRT.Interop.InitializeWithWindow.Initialize(picker, WinRT.Interop.WindowNative.GetWindowHandle(App.MainWindowInstance));
        Windows.Storage.StorageFile? file = await picker.PickSingleFileAsync();
        if (file is null) return;

        try
        {
            ImportResult res = HostsTransfer.Import(await File.ReadAllTextAsync(file.Path), App.ViewModel.AllHosts.Select(h => h.Config));
            foreach (HostConfig c in res.Merged.Skip(App.ViewModel.AllHosts.Count))
                await App.ViewModel.AddOrUpdateHostAsync(c);
            TransferStatus.Text = $"Imported {res.Added} host(s)" + (res.Skipped > 0 ? $", skipped {res.Skipped} duplicate(s)." : ".") + " Set passwords or passphrases with Edit on each host.";
            PageKit.FillHostPicker(HostCombo);
            DetectServicesButton.IsEnabled = App.ViewModel.AllHosts.Count > 0;
        }
        catch (FormatException ex) { TransferStatus.Text = PageKit.Why(ex); }
        catch (Exception ex) { TransferStatus.Text = "Import failed: " + PageKit.Why(ex); }
    }

    private void OnDetectClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnDetectClickCore(sender, e), nameof(OnDetectClick));

    private async Task OnDetectClickCore(object sender, RoutedEventArgs e)
    {
        if (PageKit.SelectedHost(HostCombo) is not { } host) { DetectStatus.Text = "Add a host first."; return; }
        DetectBusy.Visibility = Visibility.Visible;
        DetectPanel.Children.Clear();
        DetectStatus.Text = $"Checking {host.Name}…";
        try
        {
            CommandExecutionResult r = await App.Ssh.ExecuteCommandAsync(host.Config.Clone(), ServiceDetector.Script, TimeSpan.FromSeconds(30));
            ServiceDetection d = ServiceDetector.Parse(r.StdOut);
            if (d.Services.Count == 0 && r.StdErr.Length > 0) { DetectStatus.Text = "Could not check: " + r.StdErr.Trim(); return; }
            if (r.StdOut.Contains("@@")) App.Detection.Set(host.Id, d.Services.Select(s => s.Id));

            DetectStatus.Text = $"{host.Name} runs {d.Os}. Found {d.Services.Count} known service(s).";
            foreach (DetectedService s in d.Services)
            {
                var row = new Grid { ColumnSpacing = 8 };
                row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                var info = new StackPanel();
                info.Children.Add(PageKit.Text(s.Title, 13, true));
                if (s.Detail.Length > 0) info.Children.Add(PageKit.Text(s.Detail, 11, false, PageKit.Muted));
                row.Children.Add(info);
                if (s.Page is not null)
                {
                    var btn = new Button { Content = "Open", Padding = new Thickness(10, 4, 10, 4) };
                    string page = s.Page;
                    btn.Click += (_, _) => App.MainWindowInstance?.NavigateToTag(page);
                    Grid.SetColumn(btn, 1);
                    row.Children.Add(btn);
                }
                DetectPanel.Children.Add(row);
            }
        }
        catch (Exception ex) { DetectStatus.Text = "Check failed: " + PageKit.Why(ex); }
        finally { DetectBusy.Visibility = Visibility.Collapsed; }
    }
}
