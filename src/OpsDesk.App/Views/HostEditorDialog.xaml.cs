using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using OpsDesk.Core.Abstractions;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.Discovery;
using OpsDesk.Core.Logging;
using OpsDesk.Core.Models;

namespace OpsDesk.App.Views;

public sealed partial class HostEditorDialog : ContentDialog
{
    private readonly HostConfig _workingCopy;
    private readonly bool _isEdit;
    private List<LocalSshKey> _localKeys;
    private CancellationTokenSource? _testCts;
    private string? _testedKey;

    public HostConfig ResultHost { get; private set; }

    /// <summary>True when the last successful connection test matches the saved endpoint and credentials.</summary>
    public bool VerifiedByTest { get; private set; }

    public HostEditorDialog(HostConfig? existing = null)
    {
        InitializeComponent();
        // Closing (or hiding for a sub-wizard) abandons an in-flight connection test so no credential prompt appears afterwards.
        Closed += (_, _) => { try { _testCts?.Cancel(); } catch (ObjectDisposedException) { } };

        _isEdit = existing is not null;
        _localKeys = [.. SetupState.CachedKeys()];
        _workingCopy = existing?.Clone() ?? new HostConfig
        {
            PrivateKeyPath = SshKeyPicker.PreferredInitialPath(_localKeys)
        };
        ResultHost = _workingCopy;

        Title = _isEdit ? $"Edit Host — {_workingCopy.Name}" : "Add Linux Host";
        NameBox.Text = _workingCopy.Name;
        GroupBox.Text = _workingCopy.Group;
        TagsBox.Text = string.Join(", ", _workingCopy.Tags);
        HostnameBox.Text = _workingCopy.Hostname;
        PortBox.Value = _workingCopy.Port > 0 ? _workingCopy.Port : 22;
        UsernameBox.Text = _workingCopy.Username;
        ProxyJumpBox.Text = _workingCopy.ProxyJump ?? string.Empty;
        ContainersCheck.IsChecked = !_workingCopy.HideFromContainers;
        PrivateKeyPathBox.Text = _workingCopy.PrivateKeyPath;
        RebuildKeyFlyout();

        KeePassBox.Text = _workingCopy.KeePassEntry ?? string.Empty;
        AgentKeyBox.Text = _workingCopy.AgentKeyFingerprint ?? string.Empty;
        KeePassPickButton.Flyout = KeePassPicker.Build(
            KeePassBox,
            onConfigureKeePass: RequestKeePassSetup,
            onOpenKeePassPage: () => RequestPageNavigation("keepass"));

        ProxyJumpImportLink.Visibility = App.ViewModel.AllHosts.Count == 0 && string.IsNullOrWhiteSpace(ProxyJumpBox.Text)
            ? Visibility.Visible
            : Visibility.Collapsed;

        ConnectionModeCombo.SelectedIndex = _workingCopy.ConnectionMode == HostConnectionMode.Agent ? 1 : 0;
        ElevationCombo.SelectedIndex = _workingCopy.ElevationMode switch
        {
            PrivilegeEscalationMode.SudoNoPass => 1,
            PrivilegeEscalationMode.SudoPrompt => 2,
            PrivilegeEscalationMode.Doas => 3,
            _ => 0
        };
        AuthMethodCombo.SelectedIndex = _workingCopy.AuthMethod switch
        {
            HostAuthMethod.Password => 1,
            HostAuthMethod.SshAgent => 2,
            _ => 0
        };
        UpdateAuthFieldsVisibility();
    }

    private void RebuildKeyFlyout(IReadOnlyList<LocalSshKey>? scanned = null)
    {
        _localKeys = [.. scanned ?? SetupState.CachedKeys()];
        DetectedKeysHint.Text = SshKeyPicker.DescribeDetectedKeys(_localKeys);
        KeyPickButton.Flyout = SshKeyPicker.BuildFlyout(
            _localKeys,
            (selectedPath, keyInfo) =>
            {
                PrivateKeyPathBox.Text = selectedPath;
                if (keyInfo is { IsEncrypted: true })
                {
                    SecretBox.PlaceholderText = $"Passphrase required for {keyInfo.FileName} (or pick KeePass below)";
                    SecretBox.Focus(FocusState.Programmatic);
                }
                else
                {
                    UpdateAuthFieldsVisibility();
                }
            },
            SshKeyPicker.BrowseForKeyFileAsync);
    }

    private void OnAuthMethodChanged(object sender, SelectionChangedEventArgs e) => UpdateAuthFieldsVisibility();

    private void OnPrivateKeyPathChanged(object sender, TextChangedEventArgs e) => UpdateAuthFieldsVisibility();

    private void OnSwitchToKeyAuthClick(object sender, RoutedEventArgs e)
    {
        AuthMethodCombo.SelectedIndex = 0;
        UpdateAuthFieldsVisibility();
    }

    private void UpdateAuthFieldsVisibility()
    {
        if (PrivateKeyPanel is null || SecretBox is null || KeePassPanel is null || AgentStatusHint is null || AgentKeyPanel is null) return;

        int mode = AuthMethodCombo.SelectedIndex;
        bool isPrivateKey = mode == 0;
        bool isPassword = mode == 1;
        bool isAgent = mode == 2;

        PrivateKeyPanel.Visibility = isPrivateKey ? Visibility.Visible : Visibility.Collapsed;
        AgentKeyPanel.Visibility = isAgent ? Visibility.Visible : Visibility.Collapsed;
        SecretBox.Visibility = isAgent ? Visibility.Collapsed : Visibility.Visible;
        KeePassPanel.Visibility = isAgent ? Visibility.Collapsed : Visibility.Visible;
        AgentStatusHint.Visibility = isAgent ? Visibility.Visible : Visibility.Collapsed;

        if (isAgent)
        {
            AgentStatusHint.Text = "Checking Windows OpenSSH Agent…";
            AgentActionsRow.Visibility = Visibility.Collapsed;
            UiSafe.Fire(RefreshAgentStatusAsync(), nameof(RefreshAgentStatusAsync));
        }
        else
        {
            AgentActionsRow.Visibility = Visibility.Collapsed;
        }

        UpdateKeyReferenceHint(isPrivateKey);
        UpdateKeePassStatusRow(isAgent);

        SecretBox.Header = isPassword ? "SSH Password" : "Key Passphrase (optional)";
        SecretBox.PlaceholderText = _isEdit && !string.IsNullOrEmpty(_workingCopy.ProtectedSecret)
            ? "Leave blank to keep saved secret"
            : (isPassword ? "Enter SSH password" : "Optional passphrase");
    }

    private async Task RefreshAgentStatusAsync()
    {
        IReadOnlyList<AgentIdentity> ids = await Task.Run(() => SshAgentClient.TryListIdentitiesAsync());
        if (AuthMethodCombo.SelectedIndex != 2) return;

        AgentStatusHint.Text = ids.Count > 0
            ? $"Windows OpenSSH Agent is running with {ids.Count} loaded key(s): " + string.Join(", ", ids.Take(3).Select(i => string.IsNullOrWhiteSpace(i.Comment) ? i.KeyType : i.Comment))
            : "Windows OpenSSH Agent pipe (\\\\.\\pipe\\openssh-ssh-agent) is not reachable or has 0 loaded keys. Start ssh-agent, 1Password, Bitwarden or KeeAgent.";
        AgentActionsRow.Visibility = ids.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    private void UpdateKeyReferenceHint(bool isPrivateKey)
    {
        if (KeyReferenceRow is null) return;
        if (!isPrivateKey)
        {
            KeyReferenceRow.Visibility = Visibility.Collapsed;
            return;
        }

        string typedPath = PrivateKeyPathBox.Text.Trim();
        bool selectedEncrypted = _localKeys.Any(k =>
            k.IsEncrypted &&
            (string.Equals(k.FullPath, typedPath, StringComparison.OrdinalIgnoreCase)
             || string.Equals(k.DisplayPath, typedPath, StringComparison.OrdinalIgnoreCase)));

        if (_localKeys.Count == 0)
        {
            KeyReferenceLabel.Text = "No keys detected in ~/.ssh";
            KeyReferenceLink.Content = "Generate / Deploy Ed25519 Key →";
            KeyReferenceLink.Tag = "keygen";
            KeyReferenceRow.Visibility = Visibility.Visible;
        }
        else if (selectedEncrypted && !App.KeePass.IsConfigured && string.IsNullOrEmpty(SecretBox.Password))
        {
            KeyReferenceLabel.Text = "Encrypted key selected · store passphrase or";
            KeyReferenceLink.Content = "Set up KeePass →";
            KeyReferenceLink.Tag = "keepass";
            KeyReferenceRow.Visibility = Visibility.Visible;
        }
        else
        {
            KeyReferenceRow.Visibility = Visibility.Collapsed;
        }
    }

    private void UpdateKeePassStatusRow(bool isAgent)
    {
        if (KeePassStatusRow is null || isAgent) return;
        if (!App.KeePass.IsConfigured)
        {
            KeePassStatusText.Text = "KeePass not configured (required to pull key passphrases or passwords from .kdbx).";
            KeePassStatusText.Foreground = PageKit.Warn;
            KeePassSetupLink.Visibility = Visibility.Visible;
        }
        else if (!App.KeePass.IsUnlocked)
        {
            KeePassStatusText.Text = "KeePass configured (locked — unlock in Pick… or on KeePass page).";
            KeePassStatusText.Foreground = PageKit.Muted;
            KeePassSetupLink.Visibility = Visibility.Collapsed;
        }
        else
        {
            KeePassStatusText.Text = "● KeePass unlocked and ready.";
            KeePassStatusText.Foreground = PageKit.Good;
            KeePassSetupLink.Visibility = Visibility.Collapsed;
        }
    }

    private void OnKeyReferenceLinkClick(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement { Tag: "keepass" }) RequestKeePassSetup();
        else OnKeyWizardClick(sender, e);
    }

    private void OnKeePassSetupClick(object sender, RoutedEventArgs e) => RequestKeePassSetup();

    private void OnOpenKeePassPageClick(object sender, RoutedEventArgs e) => RequestPageNavigation("keepass");

    private void OnImportConfigLinkClick(object sender, RoutedEventArgs e) => RequestPageNavigation("discover");

    private void OnBrowseKeyClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnBrowseKeyClickCore(sender, e), nameof(OnBrowseKeyClick));

    private async Task OnBrowseKeyClickCore(object sender, RoutedEventArgs e)
    {
        string? file = await SshKeyPicker.BrowseForKeyFileAsync();
        if (!string.IsNullOrWhiteSpace(file))
            PrivateKeyPathBox.Text = file;
    }

    private enum EditorSubAction { None, KeyWizard, KeePassWizard }
    private EditorSubAction _pendingAction = EditorSubAction.None;
    private string? _pendingNavigateTag;

    /// <summary>
    /// WinUI allows one ContentDialog per XamlRoot, so sub-wizards/wizards cannot open on top of this editor.
    /// Hide the editor, run the wizard or navigation cleanly, then re-show the same instance (field values are kept).
    /// </summary>
    public new async Task<ContentDialogResult> ShowAsync()
    {
        ContentDialogResult result = await DialogGate.ShowAsync(this);
        while (_pendingAction != EditorSubAction.None)
        {
            EditorSubAction action = _pendingAction;
            _pendingAction = EditorSubAction.None;

            if (action == EditorSubAction.KeyWizard)
                await RunKeyWizardAsync();
            else if (action == EditorSubAction.KeePassWizard && XamlRoot is not null)
            {
                await OnboardingWizard.ShowAsync(XamlRoot, "keepass");
                UpdateAuthFieldsVisibility();
            }

            if (_pendingNavigateTag is not null) break;
            result = await DialogGate.ShowAsync(this);
        }

        if (_pendingNavigateTag is { } navTag)
        {
            _pendingNavigateTag = null;
            App.MainWindowInstance?.NavigateTo(navTag);
        }

        return result;
    }

    private void OnKeyWizardClick(object sender, RoutedEventArgs e)
    {
        if (XamlRoot is null) return;
        _pendingAction = EditorSubAction.KeyWizard;
        Hide();
    }

    private void RequestKeePassSetup()
    {
        if (XamlRoot is null) return;
        _pendingAction = EditorSubAction.KeePassWizard;
        Hide();
    }

    private void RequestPageNavigation(string pageTag)
    {
        _pendingAction = EditorSubAction.None;
        _pendingNavigateTag = pageTag;
        Hide();
    }

    private async Task RunKeyWizardAsync()
    {
        try
        {
            HostConfig snapshot = BuildHostFromInputs();
            SshKeyDeployDialog wizard = await SshKeyDeployDialog.ShowAsync(XamlRoot, snapshot, applyToHostMode: true);
            SetupState.InvalidateProbe();
            RebuildKeyFlyout(await SetupState.ScanKeysAsync());
            if (!string.IsNullOrEmpty(wizard.DeployedPrivateKeyPath))
            {
                AuthMethodCombo.SelectedIndex = 0;
                PrivateKeyPathBox.Text = wizard.DeployedPrivateKeyPath;
                if (!string.IsNullOrEmpty(wizard.DeployedPassphrase))
                    SecretBox.Password = wizard.DeployedPassphrase;
                UpdateAuthFieldsVisibility();
                if (wizard.DeployedSucceeded)
                    ShowInfo("SSH Key Applied", $"Switched host authentication to {wizard.DeployedPrivateKeyPath}. Click Save Host to persist.", InfoBarSeverity.Success);
            }
        }
        catch (Exception ex)
        {
            AppLog.Error("Discovery", LogEvents.ActionFailed, $"SSH key wizard failed: {ex.Message}");
            ShowInfo("Key wizard failed", ex.Message, InfoBarSeverity.Error);
        }
    }

    private void OnTestConnectionClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnTestConnectionClickCore(sender, e), nameof(OnTestConnectionClick));

    private async Task OnTestConnectionClickCore(object sender, RoutedEventArgs e)
    {
        HostConfig candidate = BuildHostFromInputs();
        if (string.IsNullOrWhiteSpace(candidate.Hostname))
        {
            ShowInfo("Missing Hostname", "Enter a hostname or IP address first.", InfoBarSeverity.Warning);
            return;
        }

        TestButton.IsEnabled = false;
        TestRing.IsActive = true;
        TestRing.Visibility = Visibility.Visible;
        TestResultBar.IsOpen = false;
        _testedKey = null;
        ShowSteps(candidate, null);

        using CancellationTokenSource cts = new();
        _testCts = cts;
        try
        {
            ConnectionTestResult result = await App.ConnectorRegistry.TestConnectionAsync(candidate, cts.Token);
            if (cts.IsCancellationRequested) return;

            ConnectionStepState[] steps = ConnectionSteps.Resolve(result);
            bool known = steps[0] != ConnectionStepState.Unknown;
            if (known) ShowSteps(candidate, steps); else StepsList.Visibility = Visibility.Collapsed;

            if (result.Success) _testedKey = TestKey(candidate);
            string hint = result.FailedStage == ConnectionStage.Reach
                ? " Check the host and port: SSH may be listening on another port."
                : string.Empty;
            ShowInfo(
                result.Success ? "Connection Succeeded" : "Connection Failed",
                result.Message + hint,
                result.Success ? InfoBarSeverity.Success : InfoBarSeverity.Error);
        }
        catch (OperationCanceledException) when (cts.IsCancellationRequested) { }
        catch (Exception ex)
        {
            StepsList.Visibility = Visibility.Collapsed;
            ShowInfo("Connection Failed", ex.Message, InfoBarSeverity.Error);
        }
        finally
        {
            _testCts = null;
            TestRing.IsActive = false;
            TestRing.Visibility = Visibility.Collapsed;
            TestButton.IsEnabled = true;
        }
    }

    // A test only counts for the exact endpoint and secret it ran against; any later edit needs a new test.
    private string TestKey(HostConfig host) => HostVerification.EndpointKey(host) + "|" + SecretBox.Password;

    private static readonly string[] StepNames = ["Reach", "Host key", "Sign in", "Read-only probe"];

    /// <summary>Renders the four steps in place (glyph + word + colour). A null state array means the test is running.</summary>
    private void ShowSteps(HostConfig host, ConnectionStepState[]? states)
    {
        if (StepsList.Children.Count == 0)
        {
            foreach (string _ in StepNames)
            {
                TextBlock row = new() { FontSize = 12, TextWrapping = TextWrapping.Wrap };
                row.Inlines.Add(new Microsoft.UI.Xaml.Documents.Run { FontWeight = Microsoft.UI.Text.FontWeights.SemiBold });
                row.Inlines.Add(new Microsoft.UI.Xaml.Documents.Run());
                StepsList.Children.Add(row);
            }
        }

        for (int i = 0; i < StepNames.Length; i++)
        {
            TextBlock row = (TextBlock)StepsList.Children[i];
            var glyph = (Microsoft.UI.Xaml.Documents.Run)row.Inlines[0];
            var text = (Microsoft.UI.Xaml.Documents.Run)row.Inlines[1];
            string name = i == 0 ? $"Reach {host.Hostname}:{host.Port}" : StepNames[i];

            (string g, string word, Microsoft.UI.Xaml.Media.Brush brush) = states is null
                ? i == 0 ? ("…", "checking", PageKit.Muted) : ("○", "waiting", PageKit.Muted)
                : states[i] switch
                {
                    ConnectionStepState.Passed => ("✔", "passed", PageKit.Good),
                    ConnectionStepState.Failed => ("✖", "failed", PageKit.Bad),
                    _ => ("○", "not reached", PageKit.Muted)
                };
            glyph.Text = g + "  ";
            glyph.Foreground = brush;
            text.Text = $"{name} — {word}";
        }

        StepsList.Visibility = Visibility.Visible;
    }

    private void OnPrimaryButtonClick(ContentDialog sender, ContentDialogButtonClickEventArgs args)
    {
        HostConfig candidate = BuildHostFromInputs();
        if (string.IsNullOrWhiteSpace(candidate.Hostname))
        {
            args.Cancel = true;
            ShowInfo("Validation Error", "Hostname or IP address is required.", InfoBarSeverity.Warning);
            return;
        }

        if (string.IsNullOrWhiteSpace(candidate.Username))
        {
            args.Cancel = true;
            ShowInfo("Validation Error", "Username is required.", InfoBarSeverity.Warning);
            return;
        }

        if (!string.IsNullOrWhiteSpace(candidate.ProxyJump))
        {
            try { _ = SshJumpChain.ParseHops(candidate.ProxyJump, candidate.Username); }
            catch (FormatException ex)
            {
                args.Cancel = true;
                ShowInfo("Invalid ProxyJump", ex.Message, InfoBarSeverity.Warning);
                return;
            }
        }

        ResultHost = candidate;
        VerifiedByTest = _testedKey is not null && _testedKey == TestKey(candidate);
    }

    private HostConfig BuildHostFromInputs()
    {
        HostConfig host = _workingCopy.Clone();
        host.Name = string.IsNullOrWhiteSpace(NameBox.Text) ? HostnameBox.Text.Trim() : NameBox.Text.Trim();
        host.Group = string.IsNullOrWhiteSpace(GroupBox.Text) ? "Default" : GroupBox.Text.Trim();
        host.Hostname = HostnameBox.Text.Trim();
        host.Port = double.IsNaN(PortBox.Value) ? 22 : Math.Clamp((int)PortBox.Value, 1, 65535);
        host.Username = UsernameBox.Text.Trim();
        host.ConnectionMode = ConnectionModeCombo.SelectedIndex == 1 ? HostConnectionMode.Agent : HostConnectionMode.Ssh;
        host.ElevationMode = ElevationCombo.SelectedIndex switch
        {
            1 => PrivilegeEscalationMode.SudoNoPass,
            2 => PrivilegeEscalationMode.SudoPrompt,
            3 => PrivilegeEscalationMode.Doas,
            _ => PrivilegeEscalationMode.None
        };
        host.ProxyJump = string.IsNullOrWhiteSpace(ProxyJumpBox.Text) ? null : ProxyJumpBox.Text.Trim();
        host.HideFromContainers = ContainersCheck.IsChecked != true;
        host.AuthMethod = AuthMethodCombo.SelectedIndex switch
        {
            1 => HostAuthMethod.Password,
            2 => HostAuthMethod.SshAgent,
            _ => HostAuthMethod.PrivateKey
        };
        string keyInput = PrivateKeyPathBox.Text.Trim();
        host.PrivateKeyPath = string.IsNullOrWhiteSpace(keyInput) ? SshKeyScanner.AutoTryPath : keyInput;
        host.Tags = HostTagging.Normalize(TagsBox.Text.Split(',', StringSplitOptions.RemoveEmptyEntries));
        host.AgentKeyFingerprint = string.IsNullOrWhiteSpace(AgentKeyBox.Text) ? null : AgentKeyBox.Text.Trim();
        host.KeePassEntry = string.IsNullOrWhiteSpace(KeePassBox.Text) ? null : KeePassBox.Text.Trim();

        if (!string.IsNullOrEmpty(SecretBox.Password))
        {
            host.ProtectedSecret = App.SecretProtector.Protect(SecretBox.Password);
        }

        return host;
    }

    private void ShowInfo(string title, string message, InfoBarSeverity severity)
    {
        TestResultBar.Title = title;
        TestResultBar.Message = message;
        TestResultBar.Severity = severity;
        TestResultBar.IsOpen = true;
    }
}
