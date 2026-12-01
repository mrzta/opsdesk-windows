using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using OpsDesk.App.ViewModels;
using OpsDesk.Core.Abstractions;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.Discovery;
using OpsDesk.Core.Logging;
using OpsDesk.Core.Models;

namespace OpsDesk.App.Views;

/// <summary>
/// 1-click Ed25519 keypair generator and ssh-copy-id deployment wizard that appends a public key
/// to ~/.ssh/authorized_keys and immediately verifies passwordless/passphrase key authentication.
/// </summary>
public sealed class SshKeyDeployDialog
{
    public string? DeployedPrivateKeyPath { get; private set; }
    public string? DeployedPassphrase { get; private set; }
    public bool DeployedSucceeded { get; private set; }

    private readonly HostConfig? _initialHost;
    private readonly bool _applyToHostMode;

    private readonly ComboBox _keyCombo = new() { Header = "SSH Key to Deploy (.pub)", HorizontalAlignment = HorizontalAlignment.Stretch };
    private readonly TextBox _newKeyNameBox = new() { Header = "New Key Filename", Text = "id_ed25519_opsdesk", PlaceholderText = "id_ed25519_opsdesk" };
    private readonly TextBox _newKeyCommentBox = new() { Header = "Comment (optional)", Text = "opsdesk", PlaceholderText = "opsdesk" };
    private readonly PasswordBox _newKeyPassBox = new() { Header = "Passphrase (optional)", PlaceholderText = "Leave blank for unattended logins" };
    private readonly Button _generateBtn = new() { Content = "Generate Ed25519 Key" };

    private readonly ComboBox _savedHostCombo = new() { Header = "Existing Server (optional)", HorizontalAlignment = HorizontalAlignment.Stretch };
    private readonly TextBox _hostnameBox = new() { Header = "Hostname or IP", PlaceholderText = "192.0.2.10 or server.example.com" };
    private readonly NumberBox _portBox = new() { Header = "SSH Port", Value = 22, Minimum = 1, Maximum = 65535, SpinButtonPlacementMode = NumberBoxSpinButtonPlacementMode.Compact };
    private readonly TextBox _usernameBox = new() { Header = "Username", PlaceholderText = "root or your username" };
    private readonly TextBox _proxyJumpBox = new() { Header = "ProxyJump (optional)", PlaceholderText = "bastion.example.com or user@jump:2222" };

    private readonly ComboBox _bootstrapAuthCombo = new() { Header = "Sign in to deploy key using", HorizontalAlignment = HorizontalAlignment.Stretch };
    private readonly PasswordBox _bootstrapPasswordBox = new() { Header = "Current SSH Password", PlaceholderText = "Enter current server password" };
    private readonly TextBox _bootstrapKeyPathBox = new() { Header = "Existing Authorized Private Key", PlaceholderText = "auto or ~/.ssh/id_ed25519" };
    private readonly PasswordBox _bootstrapKeyPassBox = new() { Header = "Existing Key Passphrase (optional)" };

    private readonly Button _deployBtn = new() { Content = "Deploy Key & Verify" };
    private readonly ProgressBar _busyBar = new() { IsIndeterminate = true, Visibility = Visibility.Collapsed };
    private readonly InfoBar _statusBar = new() { IsOpen = false, IsClosable = false };

    private List<LocalSshKey> _keys = [];
    private string? _lastGeneratedPrivatePath;
    private string? _lastGeneratedPassphrase;

    private SshKeyDeployDialog(HostConfig? initialHost, bool applyToHostMode)
    {
        _initialHost = initialHost?.Clone();
        _applyToHostMode = applyToHostMode;
    }

    public static async Task<SshKeyDeployDialog> ShowAsync(XamlRoot xamlRoot, HostConfig? initialHost = null, bool applyToHostMode = false)
    {
        var wizard = new SshKeyDeployDialog(initialHost, applyToHostMode);
        await wizard.RunAsync(xamlRoot);
        return wizard;
    }

    private async Task RunAsync(XamlRoot xamlRoot)
    {
        RefreshKeyList(preferPath: _initialHost?.PrivateKeyPath);

        _generateBtn.Click += (_, _) => UiSafe.Fire(OnGenerateKeyClickAsync(), "SshKeyGenerate");
        _deployBtn.Click += (_, _) => UiSafe.Fire(OnDeployAndVerifyClickAsync(), "SshKeyDeploy");

        var genGrid = new Grid { ColumnSpacing = 8 };
        genGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        genGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(140) });
        genGrid.Children.Add(_newKeyNameBox);
        Grid.SetColumn(_newKeyCommentBox, 1);
        genGrid.Children.Add(_newKeyCommentBox);

        var genRow = new Grid { ColumnSpacing = 8 };
        genRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        genRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        genRow.Children.Add(_newKeyPassBox);
        _generateBtn.VerticalAlignment = VerticalAlignment.Bottom;
        Grid.SetColumn(_generateBtn, 1);
        genRow.Children.Add(_generateBtn);

        var keyCard = PageKit.Card(new StackPanel
        {
            Spacing = 8,
            Children =
            {
                PageKit.Text("1. CHOOSE OR GENERATE KEY", 11, true, PageKit.Muted),
                _keyCombo,
                genGrid,
                genRow
            }
        });

        _bootstrapAuthCombo.Items.Add(new ComboBoxItem { Content = "SSH Password (typical for initial setup)", Tag = "Password" });
        _bootstrapAuthCombo.Items.Add(new ComboBoxItem { Content = "Existing Private Key", Tag = "PrivateKey" });
        _bootstrapAuthCombo.Items.Add(new ComboBoxItem { Content = "Windows OpenSSH Agent", Tag = "SshAgent" });
        _bootstrapAuthCombo.SelectionChanged += (_, _) => UpdateBootstrapVisibility();

        if (_initialHost is not null)
        {
            _hostnameBox.Text = _initialHost.Hostname;
            _portBox.Value = _initialHost.Port > 0 ? _initialHost.Port : 22;
            _usernameBox.Text = _initialHost.Username;
            _proxyJumpBox.Text = _initialHost.ProxyJump ?? string.Empty;
            _bootstrapKeyPathBox.Text = _initialHost.PrivateKeyPath;

            if (_initialHost.AuthMethod == HostAuthMethod.Password)
            {
                _bootstrapAuthCombo.SelectedIndex = 0;
                if (!string.IsNullOrEmpty(_initialHost.ProtectedSecret) || !string.IsNullOrEmpty(_initialHost.KeePassEntry))
                    _bootstrapPasswordBox.PlaceholderText = "Leave blank to reuse saved host password";
            }
            else if (_initialHost.AuthMethod == HostAuthMethod.SshAgent)
            {
                _bootstrapAuthCombo.SelectedIndex = 2;
            }
            else
            {
                _bootstrapAuthCombo.SelectedIndex = 1;
            }
        }
        else
        {
            _usernameBox.Text = "root";
            _bootstrapAuthCombo.SelectedIndex = 0;
            _bootstrapKeyPathBox.Text = SshKeyScanner.AutoTryPath;
        }
        UpdateBootstrapVisibility();

        var hostFields = new StackPanel { Spacing = 8 };
        hostFields.Children.Add(PageKit.Text("2. DEPLOY PUBLIC KEY TO SERVER (ssh-copy-id)", 11, true, PageKit.Muted));

        if (!_applyToHostMode && App.ViewModel.AllHosts.Count > 0)
        {
            _savedHostCombo.Items.Add(new ComboBoxItem { Content = "Custom / enter server below", Tag = null });
            foreach (HostCardViewModel h in App.ViewModel.AllHosts)
                _savedHostCombo.Items.Add(new ComboBoxItem { Content = $"{h.Name} ({h.Config.Username}@{h.Config.Hostname})", Tag = h });
            _savedHostCombo.SelectedIndex = 0;
            _savedHostCombo.SelectionChanged += (_, _) =>
            {
                if (_savedHostCombo.SelectedItem is ComboBoxItem { Tag: HostCardViewModel picked })
                {
                    _hostnameBox.Text = picked.Config.Hostname;
                    _portBox.Value = picked.Config.Port > 0 ? picked.Config.Port : 22;
                    _usernameBox.Text = picked.Config.Username;
                    _proxyJumpBox.Text = picked.Config.ProxyJump ?? string.Empty;
                }
            };
            hostFields.Children.Add(_savedHostCombo);
        }

        var addrGrid = new Grid { ColumnSpacing = 8 };
        addrGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        addrGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(95) });
        addrGrid.Children.Add(_hostnameBox);
        Grid.SetColumn(_portBox, 1);
        addrGrid.Children.Add(_portBox);

        var userGrid = new Grid { ColumnSpacing = 8 };
        userGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        userGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.2, GridUnitType.Star) });
        userGrid.Children.Add(_usernameBox);
        Grid.SetColumn(_proxyJumpBox, 1);
        userGrid.Children.Add(_proxyJumpBox);

        hostFields.Children.Add(addrGrid);
        hostFields.Children.Add(userGrid);
        hostFields.Children.Add(_bootstrapAuthCombo);
        hostFields.Children.Add(_bootstrapPasswordBox);
        hostFields.Children.Add(_bootstrapKeyPathBox);
        hostFields.Children.Add(_bootstrapKeyPassBox);

        var deployActions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        deployActions.Children.Add(_deployBtn);
        hostFields.Children.Add(deployActions);
        hostFields.Children.Add(_busyBar);
        hostFields.Children.Add(_statusBar);

        var body = new ScrollViewer
        {
            MaxHeight = 560,
            Content = new StackPanel
            {
                Spacing = 12,
                MinWidth = 480,
                Padding = new Thickness(0, 4, 12, 0),
                Children = { keyCard, PageKit.Card(hostFields) }
            }
        };

        var dialog = new ContentDialog
        {
            Title = "Ed25519 Key Generator & ssh-copy-id",
            Content = body,
            PrimaryButtonText = _applyToHostMode ? "Use Selected Key" : "Done",
            CloseButtonText = _applyToHostMode ? "Cancel" : string.Empty,
            DefaultButton = ContentDialogButton.Primary,
            XamlRoot = xamlRoot
        };

        ContentDialogResult res = await DialogGate.ShowAsync(dialog);
        if (_applyToHostMode && res == ContentDialogResult.Primary && _keyCombo.SelectedItem is ComboBoxItem { Tag: LocalSshKey chosen })
        {
            DeployedPrivateKeyPath = chosen.DisplayPath;
            if (string.Equals(chosen.FullPath, _lastGeneratedPrivatePath, StringComparison.OrdinalIgnoreCase))
                DeployedPassphrase = _lastGeneratedPassphrase;
        }

        _lastGeneratedPassphrase = null;
        _newKeyPassBox.Password = string.Empty;
        _bootstrapPasswordBox.Password = string.Empty;
        _bootstrapKeyPassBox.Password = string.Empty;
    }

    private void UpdateBootstrapVisibility()
    {
        string mode = (_bootstrapAuthCombo.SelectedItem as ComboBoxItem)?.Tag as string ?? "Password";
        _bootstrapPasswordBox.Visibility = mode == "Password" ? Visibility.Visible : Visibility.Collapsed;
        _bootstrapKeyPathBox.Visibility = mode == "PrivateKey" ? Visibility.Visible : Visibility.Collapsed;
        _bootstrapKeyPassBox.Visibility = mode == "PrivateKey" ? Visibility.Visible : Visibility.Collapsed;
    }

    private void RefreshKeyList(string? preferPath, IEnumerable<LocalSshKey>? scanned = null)
    {
        _keyCombo.Items.Clear();
        _keys = (scanned ?? SetupState.CachedKeys())
            .Where(k => SshKeyManager.TryReadPublicKeyLine(k) is not null)
            .ToList();

        foreach (LocalSshKey k in _keys)
        {
            _keyCombo.Items.Add(new ComboBoxItem
            {
                Content = k.SummaryLabel,
                Tag = k
            });
        }

        if (_keys.Count == 0)
        {
            _keyCombo.Items.Add(new ComboBoxItem { Content = "No keys with a .pub file in ~/.ssh — generate one below", Tag = null });
            _keyCombo.SelectedIndex = 0;
            return;
        }

        int matchIdx = 0;
        if (!string.IsNullOrWhiteSpace(preferPath))
        {
            int found = _keys.FindIndex(k =>
                string.Equals(k.DisplayPath, preferPath, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(k.FullPath, preferPath, StringComparison.OrdinalIgnoreCase));
            if (found >= 0) matchIdx = found;
        }
        _keyCombo.SelectedIndex = matchIdx;
    }

    private async Task OnGenerateKeyClickAsync()
    {
        _generateBtn.IsEnabled = false;
        _busyBar.Visibility = Visibility.Visible;
        try
        {
            string? pass = string.IsNullOrEmpty(_newKeyPassBox.Password) ? null : _newKeyPassBox.Password;
            GeneratedSshKey gen = await SshKeyManager.GenerateEd25519KeyAsync(
                SshKeyScanner.DefaultSshDirectory,
                _newKeyNameBox.Text,
                _newKeyCommentBox.Text,
                pass);

            _lastGeneratedPrivatePath = gen.PrivateKeyPath;
            _lastGeneratedPassphrase = pass;
            SetupState.InvalidateProbe();
            RefreshKeyList(preferPath: gen.PrivateKeyPath, scanned: await SetupState.ScanKeysAsync());
            ShowStatus("Ed25519 Keypair Created", $"Saved {gen.PrivateKeyPath} and companion .pub file.", InfoBarSeverity.Success);
            AppLog.Info("Discovery", LogEvents.ActionOk, $"Generated Ed25519 SSH key '{Path.GetFileName(gen.PrivateKeyPath)}'.");
        }
        catch (Exception ex)
        {
            ShowStatus("Key Generation Failed", ex.Message, InfoBarSeverity.Error);
        }
        finally
        {
            _busyBar.Visibility = Visibility.Collapsed;
            _generateBtn.IsEnabled = true;
        }
    }

    private async Task OnDeployAndVerifyClickAsync()
    {
        if (_keyCombo.SelectedItem is not ComboBoxItem { Tag: LocalSshKey targetKey })
        {
            ShowStatus("No Key Selected", "Generate or select an SSH key with a .pub file first.", InfoBarSeverity.Warning);
            return;
        }

        string? pubLine = SshKeyManager.TryReadPublicKeyLine(targetKey);
        if (string.IsNullOrWhiteSpace(pubLine))
        {
            ShowStatus("Missing Public Key", $"Could not read companion .pub file for {targetKey.DisplayPath}.", InfoBarSeverity.Error);
            return;
        }

        string host = _hostnameBox.Text.Trim();
        string user = _usernameBox.Text.Trim();
        int port = double.IsNaN(_portBox.Value) ? 22 : Math.Clamp((int)_portBox.Value, 1, 65535);
        string? jump = string.IsNullOrWhiteSpace(_proxyJumpBox.Text) ? null : _proxyJumpBox.Text.Trim();

        if (string.IsNullOrWhiteSpace(host) || string.IsNullOrWhiteSpace(user))
        {
            ShowStatus("Missing Server Details", "Hostname and username are required.", InfoBarSeverity.Warning);
            return;
        }

        // Saved secrets are only reused while the endpoint is unchanged, so edited hosts never receive old credentials.
        bool sameEndpoint = _initialHost is not null &&
            string.Equals(_initialHost.Hostname?.Trim(), host, StringComparison.OrdinalIgnoreCase) &&
            (_initialHost.Port > 0 ? _initialHost.Port : 22) == port &&
            string.Equals(_initialHost.Username?.Trim(), user, StringComparison.Ordinal) &&
            string.Equals(_initialHost.ProxyJump?.Trim() ?? string.Empty, jump ?? string.Empty, StringComparison.Ordinal);

        string bootstrapMode = (_bootstrapAuthCombo.SelectedItem as ComboBoxItem)?.Tag as string ?? "Password";
        var bootstrap = new HostConfig
        {
            Id = Guid.NewGuid(),
            Name = host,
            Hostname = host,
            Port = port,
            Username = user,
            ProxyJump = jump,
            ConnectionMode = HostConnectionMode.Ssh
        };

        if (bootstrapMode == "Password")
        {
            bootstrap.AuthMethod = HostAuthMethod.Password;
            if (!string.IsNullOrEmpty(_bootstrapPasswordBox.Password))
            {
                bootstrap.ProtectedSecret = App.SecretProtector.Protect(_bootstrapPasswordBox.Password);
            }
            else if (sameEndpoint && _initialHost is not null)
            {
                bootstrap.ProtectedSecret = _initialHost.ProtectedSecret;
                bootstrap.KeePassEntry = _initialHost.KeePassEntry;
            }
        }
        else if (bootstrapMode == "SshAgent")
        {
            bootstrap.AuthMethod = HostAuthMethod.SshAgent;
        }
        else
        {
            bootstrap.AuthMethod = HostAuthMethod.PrivateKey;
            bootstrap.PrivateKeyPath = string.IsNullOrWhiteSpace(_bootstrapKeyPathBox.Text) ? SshKeyScanner.AutoTryPath : _bootstrapKeyPathBox.Text.Trim();
            if (!string.IsNullOrEmpty(_bootstrapKeyPassBox.Password))
                bootstrap.ProtectedSecret = App.SecretProtector.Protect(_bootstrapKeyPassBox.Password);
            else if (sameEndpoint && _initialHost is { AuthMethod: HostAuthMethod.PrivateKey })
            {
                bootstrap.ProtectedSecret = _initialHost.ProtectedSecret;
                bootstrap.KeePassEntry = _initialHost.KeePassEntry;
            }
        }

        _deployBtn.IsEnabled = false;
        _generateBtn.IsEnabled = false;
        _busyBar.Visibility = Visibility.Visible;
        ShowStatus("Deploying Public Key…", $"Installing public key into ~/.ssh/authorized_keys on {user}@{host}:{port}…", InfoBarSeverity.Informational);

        HostConfig? verifyHost = null;
        try
        {
            string script = SshKeyManager.BuildInstallPublicKeyScript(pubLine);
            CommandExecutionResult installRes = await App.ConnectorRegistry.ExecuteCommandAsync(bootstrap, script, TimeSpan.FromSeconds(25));
            if (!installRes.Success)
            {
                string err = !string.IsNullOrWhiteSpace(installRes.CombinedOutput) ? installRes.CombinedOutput.Trim() : $"Exit {installRes.ExitCode}";
                ShowStatus("Deploy Failed", err, InfoBarSeverity.Error);
                return;
            }

            string? verifyPass = string.Equals(targetKey.FullPath, _lastGeneratedPrivatePath, StringComparison.OrdinalIgnoreCase)
                ? _lastGeneratedPassphrase
                : (_initialHost is not null && string.Equals(_initialHost.PrivateKeyPath, targetKey.DisplayPath, StringComparison.OrdinalIgnoreCase)
                    ? null
                    : null);

            verifyHost = new HostConfig
            {
                Id = Guid.NewGuid(),
                Name = host,
                Hostname = host,
                Port = port,
                Username = user,
                ProxyJump = jump,
                AuthMethod = HostAuthMethod.PrivateKey,
                PrivateKeyPath = targetKey.DisplayPath,
                ProtectedSecret = !string.IsNullOrEmpty(verifyPass) ? App.SecretProtector.Protect(verifyPass) : null,
                KeePassEntry = sameEndpoint && string.IsNullOrEmpty(verifyPass) && _initialHost?.KeePassEntry is { } kp && string.Equals(_initialHost.PrivateKeyPath, targetKey.DisplayPath, StringComparison.OrdinalIgnoreCase) ? kp : null,
                ConnectionMode = HostConnectionMode.Ssh
            };
            if (verifyHost.ProtectedSecret is null && !targetKey.IsEncrypted)
            {
                // Unencrypted new key needs no secret.
            }
            else if (sameEndpoint && verifyHost.ProtectedSecret is null && _initialHost?.ProtectedSecret is { } existingSecret &&
                     string.Equals(_initialHost.PrivateKeyPath, targetKey.DisplayPath, StringComparison.OrdinalIgnoreCase))
            {
                verifyHost.ProtectedSecret = existingSecret;
            }

            ConnectionTestResult test = await App.ConnectorRegistry.TestConnectionAsync(verifyHost);

            if (test.Success)
            {
                DeployedSucceeded = true;
                DeployedPrivateKeyPath = targetKey.DisplayPath;
                DeployedPassphrase = verifyPass;
                ShowStatus("Deployed & Verified", $"{installRes.StdOut.Trim()} Key login verified: {test.Message}", InfoBarSeverity.Success);
                AppLog.Info("Discovery", LogEvents.ActionOk, $"Deployed SSH public key '{targetKey.FileName}' to {host}:{port}.");
            }
            else
            {
                ShowStatus("Key Copied, Verify Failed", $"{installRes.StdOut.Trim()} Test login with '{targetKey.DisplayPath}' failed: {test.Message}", InfoBarSeverity.Warning);
            }
        }
        catch (Exception ex)
        {
            ShowStatus("Deploy Failed", ex.Message, InfoBarSeverity.Error);
        }
        finally
        {
            try { await App.Ssh.Sessions.DisconnectAsync(bootstrap.Id); } catch { }
            if (verifyHost is not null)
                try { await App.Ssh.Sessions.DisconnectAsync(verifyHost.Id); } catch { }
            _busyBar.Visibility = Visibility.Collapsed;
            _deployBtn.IsEnabled = true;
            _generateBtn.IsEnabled = true;
        }
    }

    private void ShowStatus(string title, string message, InfoBarSeverity severity)
    {
        _statusBar.Title = title;
        _statusBar.Message = message;
        _statusBar.Severity = severity;
        _statusBar.IsOpen = true;
    }
}
