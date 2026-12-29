using System.Text;
using Microsoft.UI.Input;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Navigation;
using OpsDesk.App.ViewModels;
using OpsDesk.Core.Ai;
using Windows.ApplicationModel.DataTransfer;
using Windows.System;
using Windows.UI.Core;

namespace OpsDesk.App.Views;

public sealed partial class AiOpsPage : Page
{
    public AiSessionViewModel Session => App.AiSession;

    private AiConfig _config = new();
    private Guid? _initialFocusHostId;
    private bool _hasLoadedOnce;
    private bool _loadingConfig;

    public AiOpsPage()
    {
        InitializeComponent();
        NavigationCacheMode = NavigationCacheMode.Required;
        PopulatePresetCombo();
        Loaded += OnPageLoaded;
        Unloaded += OnPageUnloaded;
    }

    private void PopulatePresetCombo()
    {
        PresetCombo.Items.Clear();
        foreach (AiProviderDescriptor desc in AiProviderCatalog.All)
            PresetCombo.Items.Add(new ComboBoxItem { Content = desc.DisplayName, Tag = desc.Preset });
    }

    public bool IsNotBusy(bool busy) => !busy;

    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        if (e.Parameter is Guid hostId)
        {
            _initialFocusHostId = hostId;
            if (_hasLoadedOnce)
                SelectTargetHost(hostId);
        }
    }

    private void OnPageLoaded(object sender, RoutedEventArgs e) => UiSafe.Fire(OnPageLoadedCore(sender, e), nameof(OnPageLoaded));

    private async Task OnPageLoadedCore(object sender, RoutedEventArgs e)
    {
        Session.ScrollRequested -= ScrollChatToBottom;
        Session.ScrollRequested += ScrollChatToBottom;

        if (!_hasLoadedOnce)
        {
            _hasLoadedOnce = true;
            PopulateTargetHosts();

            _loadingConfig = true;
            _config = await App.AiConfigStore.LoadAsync();
            ApplyConfigToControls(_config);
            _loadingConfig = false;
        }
        else
        {
            RefreshHostDropdownsPreservingSelection();
        }

        ScrollChatToBottom();
        PageKit.PopulateContextNav(ContextNavHost, "ai", XamlRoot);
        UpdateAiReadinessUi(_config);
        PromptBox.Focus(FocusState.Programmatic);
        if (SecurityScanner.PendingAiPrompt is { } pending)
        {
            SecurityScanner.PendingAiPrompt = null;
            PromptBox.Text = pending;
            PromptBox.SelectionStart = pending.Length;
        }
    }

    private void UpdateAiReadinessUi(AiConfig cfg)
    {
        bool ready = AiProviderCatalog.IsConfigured(cfg, App.ViewModel.AllHosts.Count);
        if (Session.Messages.Count == 0) Session.MetaText = ready ? AiSessionViewModel.ReadyText : "Set up an assistant first";
        UnconfiguredAiCard.Visibility = ready ? Visibility.Collapsed : Visibility.Visible;
        ConfiguredSetupLink.Visibility = ready ? Visibility.Visible : Visibility.Collapsed;
    }

    private void OnOpenAiSetupClick(object sender, RoutedEventArgs e) =>
        UiSafe.Fire(OpenSetupWizardAsync(null), nameof(OnOpenAiSetupClick));

    private void OnQuickPresetSetupClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnQuickPresetSetupClickCore(sender, e), nameof(OnQuickPresetSetupClick));

    private async Task OnQuickPresetSetupClickCore(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement { Tag: string raw } && Enum.TryParse<AiProviderPreset>(raw, out var preset))
            await OpenSetupWizardAsync(preset);
    }

    private async Task<bool> OpenSetupWizardAsync(AiProviderPreset? preset)
    {
        if (XamlRoot is null) return false;
        AiConfig? updated = await AiSetupWizard.ShowAsync(XamlRoot, ReadConfigFromControls(), preset);
        if (updated is null) return false;

        _loadingConfig = true;
        _config = updated;
        ApplyConfigToControls(_config);
        _loadingConfig = false;
        PageKit.PopulateContextNav(ContextNavHost, "ai", XamlRoot);
        UpdateAiReadinessUi(_config);
        App.ViewModel.SetActivity($"Configured AI Ops backend: {AiProviderCatalog.Get(_config.Preset).DisplayName}");
        return true;
    }

    private void OnPageUnloaded(object sender, RoutedEventArgs e)
    {
        Session.ScrollRequested -= ScrollChatToBottom;
    }

    private void ScrollChatToBottom()
    {
        DispatcherQueue.TryEnqueue(() =>
        {
            ChatScroll.UpdateLayout();
            ChatScroll.ChangeView(null, ChatScroll.ScrollableHeight, null, disableAnimation: true);
        });
    }

    private void OnToggleConfigClick(object sender, RoutedEventArgs e)
    {
        bool open = ConfigToggleBtn.IsChecked == true;
        ConfigDrawer.Visibility = open ? Visibility.Visible : Visibility.Collapsed;
    }

    private void SelectTargetHost(Guid hostId)
    {
        for (int i = 0; i < TargetHostCombo.Items.Count; i++)
        {
            if (TargetHostCombo.Items[i] is ComboBoxItem { Tag: Guid id } && id == hostId)
            {
                TargetHostCombo.SelectedIndex = i;
                return;
            }
        }
    }

    private void PopulateTargetHosts()
    {
        TargetHostCombo.Items.Clear();
        HermesHostCombo.Items.Clear();
        TargetHostCombo.Items.Add(new ComboBoxItem { Content = "All Hosts (Fleet Context)", Tag = "ALL" });

        int selectedIdx = 0;
        int idx = 1;
        foreach (HostCardViewModel host in App.ViewModel.AllHosts)
        {
            TargetHostCombo.Items.Add(new ComboBoxItem { Content = $"{host.Name} ({host.Config.Hostname})", Tag = host.Id });
            HermesHostCombo.Items.Add(new ComboBoxItem { Content = $"{host.Name} ({host.Config.Hostname})", Tag = host.Id });
            if (_initialFocusHostId.HasValue && host.Id == _initialFocusHostId.Value)
                selectedIdx = idx;
            idx++;
        }

        TargetHostCombo.Items.Add(new ComboBoxItem { Content = "No Host Context", Tag = "NONE" });
        TargetHostCombo.SelectedIndex = selectedIdx;
        if (HermesHostCombo.Items.Count > 0)
        {
            HermesHostCombo.IsEnabled = true;
            ToolTipService.SetToolTip(HermesHostCombo, null);
            HermesHostCombo.SelectedIndex = 0;
        }
        else
        {
            PageKit.ShowEmptyCombo(HermesHostCombo, "No SSH hosts yet");
        }
    }

    private void RefreshHostDropdownsPreservingSelection()
    {
        object? prevTarget = (TargetHostCombo.SelectedItem as ComboBoxItem)?.Tag;
        Guid? prevHermes = (HermesHostCombo.SelectedItem as ComboBoxItem)?.Tag as Guid?;

        PopulateTargetHosts();

        if (_initialFocusHostId.HasValue)
        {
            SelectTargetHost(_initialFocusHostId.Value);
            _initialFocusHostId = null;
        }
        else if (prevTarget is Guid gid)
        {
            SelectTargetHost(gid);
        }
        else if (prevTarget is string tag && tag == "NONE")
        {
            TargetHostCombo.SelectedIndex = TargetHostCombo.Items.Count - 1;
        }

        if (prevHermes.HasValue)
        {
            for (int i = 0; i < HermesHostCombo.Items.Count; i++)
            {
                if (HermesHostCombo.Items[i] is ComboBoxItem { Tag: Guid id } && id == prevHermes.Value)
                {
                    HermesHostCombo.SelectedIndex = i;
                    break;
                }
            }
        }
    }

    private void ApplyConfigToControls(AiConfig cfg)
    {
        for (int i = 0; i < PresetCombo.Items.Count; i++)
        {
            if (PresetCombo.Items[i] is ComboBoxItem { Tag: AiProviderPreset p } && p == cfg.Preset)
            {
                PresetCombo.SelectedIndex = i;
                break;
            }
        }
        HermesBinBox.Text = string.IsNullOrWhiteSpace(cfg.HermesBinaryPath) ? "hermes" : cfg.HermesBinaryPath;
        HermesSafeModeCheck.IsChecked = cfg.HermesSafeMode;

        for (int i = 0; i < HermesHostCombo.Items.Count; i++)
        {
            if (HermesHostCombo.Items[i] is ComboBoxItem { Tag: Guid id } && cfg.HermesHostId == id)
            {
                HermesHostCombo.SelectedIndex = i;
                break;
            }
        }

        string[] levels = ["default", "none", "low", "medium", "high"];
        int levelIdx = Array.FindIndex(levels, l => l.Equals(cfg.HermesReasoningLevel, StringComparison.OrdinalIgnoreCase));
        HermesReasoningCombo.SelectedIndex = levelIdx >= 0 ? levelIdx : 3;

        BaseUrlBox.Text = cfg.BaseUrl;
        ModelCombo.Text = cfg.Model;
        TemperatureBox.Value = cfg.Temperature;
        MaxTokensBox.Value = cfg.MaxTokens;
        SystemPromptBox.Text = cfg.SystemPrompt;
        CustomHeadersBox.Text = cfg.CustomHeaders;
        IncludeMetricsCheck.IsChecked = cfg.IncludeLiveMetrics;
        IncludeAuditCheck.IsChecked = cfg.IncludeAuditOverview;
        IncludeDockerCheck.IsChecked = cfg.IncludeDockerDetails;
        IncludeBackupsCheck.IsChecked = cfg.IncludeBackupDetails;
        IncludeServicesCheck.IsChecked = cfg.IncludeServicesAndCron;
        ApiKeyBox.PlaceholderText = !string.IsNullOrEmpty(cfg.ProtectedApiKey)
            ? "Saved (encrypted) — leave blank to keep"
            : "Paste API key (optional for Ollama)";

        UpdateBackendPanels(cfg.Preset);
        UpdateBackendBadge(cfg);
    }

    private void UpdateBackendPanels(AiProviderPreset preset)
    {
        bool isHermes = preset == AiProviderPreset.HermesSsh;
        HermesPanel.Visibility = isHermes ? Visibility.Visible : Visibility.Collapsed;
        HttpApiPanel.Visibility = isHermes ? Visibility.Collapsed : Visibility.Visible;
        ModelCombo.PlaceholderText = isHermes ? "Leave blank for Hermes default" : "e.g. gpt-4.1-mini";
    }

    private void UpdateBackendBadge(AiConfig cfg)
    {
        if (cfg.Preset == AiProviderPreset.HermesSsh)
        {
            HostCardViewModel? h = cfg.HermesHostId.HasValue
                ? App.ViewModel.AllHosts.FirstOrDefault(x => x.Id == cfg.HermesHostId.Value)
                : App.ViewModel.AllHosts.FirstOrDefault();
            BackendBadgeText.Text = h is not null ? $"Hermes SSH · {h.Name}" : "Hermes SSH";
        }
        else
        {
            string model = string.IsNullOrWhiteSpace(cfg.Model) ? "default" : cfg.Model;
            string name = AiProviderCatalog.Get(cfg.Preset).DisplayName;
            BackendBadgeText.Text = AiProviderCatalog.IsConfigured(cfg, App.ViewModel.AllHosts.Count)
                ? $"{name} · {model}"
                : $"{name} · Not configured";
        }
    }

    private AiConfig ReadConfigFromControls()
    {
        AiConfig cfg = _config.Clone();
        cfg.Preset = (PresetCombo.SelectedItem as ComboBoxItem)?.Tag as AiProviderPreset? ?? AiProviderPreset.OpenAI;
        cfg.HermesHostId = HermesHostCombo.SelectedItem is ComboBoxItem { Tag: Guid hid } ? hid : null;
        cfg.HermesBinaryPath = HermesBinBox.Text.Trim();
        cfg.HermesReasoningLevel = (HermesReasoningCombo.SelectedItem as ComboBoxItem)?.Content?.ToString() ?? "medium";
        cfg.HermesSafeMode = HermesSafeModeCheck.IsChecked == true;
        cfg.BaseUrl = BaseUrlBox.Text.Trim();
        cfg.Model = ModelCombo.Text?.Trim() ?? string.Empty;
        cfg.Temperature = double.IsNaN(TemperatureBox.Value) ? 0.2 : Math.Clamp(TemperatureBox.Value, 0.0, 2.0);
        cfg.MaxTokens = double.IsNaN(MaxTokensBox.Value) ? 2048 : Math.Clamp((int)MaxTokensBox.Value, 128, 32768);
        cfg.SystemPrompt = SystemPromptBox.Text;
        cfg.CustomHeaders = CustomHeadersBox.Text;
        cfg.IncludeLiveMetrics = IncludeMetricsCheck.IsChecked == true;
        cfg.IncludeAuditOverview = IncludeAuditCheck.IsChecked == true;
        cfg.IncludeDockerDetails = IncludeDockerCheck.IsChecked == true;
        cfg.IncludeBackupDetails = IncludeBackupsCheck.IsChecked == true;
        cfg.IncludeServicesAndCron = IncludeServicesCheck.IsChecked == true;

        if (!string.IsNullOrWhiteSpace(ApiKeyBox.Password))
            cfg.ProtectedApiKey = App.AiProtector.Protect(ApiKeyBox.Password.Trim());

        return cfg;
    }

    private void OnPresetChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_loadingConfig || BaseUrlBox is null || ModelCombo is null || HermesPanel is null) return;
        AiProviderPreset preset = (PresetCombo.SelectedItem as ComboBoxItem)?.Tag as AiProviderPreset? ?? AiProviderPreset.OpenAI;
        UpdateBackendPanels(preset);
        if (preset is AiProviderPreset.Custom or AiProviderPreset.HermesSsh)
        {
            UpdateBackendBadge(ReadConfigFromControls());
            return;
        }

        (string url, string model) = AiConfig.GetPresetDefaults(preset);
        BaseUrlBox.Text = url;
        ModelCombo.Text = model;
        AiConfig snapshot = ReadConfigFromControls();
        UpdateBackendBadge(snapshot);
        UpdateAiReadinessUi(snapshot);
    }

    private void OnSaveConfigClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnSaveConfigClickCore(sender, e), nameof(OnSaveConfigClick));

    private async Task OnSaveConfigClickCore(object sender, RoutedEventArgs e)
    {
        _config = ReadConfigFromControls();
        await App.AiConfigStore.SaveAsync(_config);
        ApiKeyBox.Password = string.Empty;
        ApplyConfigToControls(_config);
        UpdateAiReadinessUi(_config);
        PageKit.PopulateContextNav(ContextNavHost, "ai", XamlRoot);
        if (AiProviderCatalog.IsConfigured(_config, App.ViewModel.AllHosts.Count))
            App.Onboarding.Set("ai", OpsDesk.Core.Onboarding.OnboardingStatus.Done);
        ShowConfigStatus("Saved", $"AI settings saved to {App.AiConfigStore.StoragePath}", InfoBarSeverity.Success);
        App.ViewModel.SetActivity("Saved AI Ops configuration");
    }

    private void OnFetchModelsClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnFetchModelsClickCore(sender, e), nameof(OnFetchModelsClick));

    private async Task OnFetchModelsClickCore(object sender, RoutedEventArgs e)
    {
        AiConfig candidate = ReadConfigFromControls();
        SetConfigBusy(true);
        try
        {
            IReadOnlyList<string> models = await App.AiClient.ListModelsAsync(candidate);
            string current = ModelCombo.Text;
            ModelCombo.Items.Clear();
            foreach (string m in models) ModelCombo.Items.Add(m);
            ModelCombo.Text = !string.IsNullOrWhiteSpace(current) ? current : (models.FirstOrDefault() ?? string.Empty);
            ShowConfigStatus("Models loaded", $"Discovered {models.Count} model(s) from endpoint.", InfoBarSeverity.Success);
        }
        catch (Exception ex)
        {
            ShowConfigStatus("Fetch failed", PageKit.Why(ex), InfoBarSeverity.Error);
        }
        finally
        {
            SetConfigBusy(false);
        }
    }

    private void OnTestApiClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnTestApiClickCore(sender, e), nameof(OnTestApiClick));

    private async Task OnTestApiClickCore(object sender, RoutedEventArgs e)
    {
        AiConfig candidate = ReadConfigFromControls();
        SetConfigBusy(true);
        try
        {
            (bool ok, string msg) = await App.AiClient.TestConnectionAsync(candidate);
            ShowConfigStatus(ok ? "Backend Ready" : "Connection Failed", msg, ok ? InfoBarSeverity.Success : InfoBarSeverity.Error);
        }
        finally
        {
            SetConfigBusy(false);
        }
    }

    private void SetConfigBusy(bool busy)
    {
        ConfigBusyRing.IsActive = busy;
        ConfigBusyRing.Visibility = busy ? Visibility.Visible : Visibility.Collapsed;
        TestApiButton.IsEnabled = !busy;
    }

    private void OnCancelChatClick(object sender, RoutedEventArgs e) => Session.CancelActiveRequest();

    private void OnClearChatClick(object sender, RoutedEventArgs e) => Session.ClearChat();

    private void OnCopyMessageClick(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement { Tag: AiChatBubbleViewModel msg })
        {
            ClipboardHelper.Copy(msg.Content, isSecret: false);
            App.ViewModel.SetActivity("Copied AI message to clipboard");
        }
    }

    private void OnQuickPromptClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnQuickPromptClickCore(sender, e), nameof(OnQuickPromptClick));

    private async Task OnQuickPromptClickCore(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement { Tag: string prompt } && !Session.IsBusy)
        {
            PromptBox.Text = prompt;
            await SendCurrentPromptAsync();
        }
    }

    private void OnPromptPreviewKeyDown(object sender, KeyRoutedEventArgs e) => UiSafe.Fire(OnPromptPreviewKeyDownCore(sender, e), nameof(OnPromptPreviewKeyDown));

    private async Task OnPromptPreviewKeyDownCore(object sender, KeyRoutedEventArgs e)
    {
        if (e.Key == VirtualKey.Enter)
        {
            CoreVirtualKeyStates shift = InputKeyboardSource.GetKeyStateForCurrentThread(VirtualKey.Shift);
            bool shiftDown = (shift & CoreVirtualKeyStates.Down) == CoreVirtualKeyStates.Down;
            if (!shiftDown)
            {
                e.Handled = true;
                await SendCurrentPromptAsync();
            }
        }
    }

    private void OnSendClick(object sender, RoutedEventArgs e) => UiSafe.Fire(SendCurrentPromptAsync(), nameof(OnSendClick));

    private async Task SendCurrentPromptAsync()
    {
        string text = PromptBox.Text.Trim();
        if (string.IsNullOrWhiteSpace(text) || Session.IsBusy) return;

        _config = ReadConfigFromControls();
        if (!AiProviderCatalog.IsConfigured(_config, App.ViewModel.AllHosts.Count))
        {
            if (!await OpenSetupWizardAsync(null)) return;
        }
        UpdateBackendBadge(_config);
        PromptBox.Text = string.Empty;

        string? context = BuildSelectedHostContext(_config);
        await Session.SendPromptAsync(text, _config, context);
    }

    private string? BuildSelectedHostContext(AiConfig cfg)
    {
        if (TargetHostCombo.SelectedItem is not ComboBoxItem item) return null;
        if (item.Tag is string tag && tag == "NONE") return null;

        List<HostCardViewModel> targets = item.Tag is Guid id
            ? App.ViewModel.AllHosts.Where(h => h.Id == id).ToList()
            : App.ViewModel.AllHosts.ToList();

        if (targets.Count == 0) return null;

        StringBuilder sb = new();
        foreach (HostCardViewModel h in targets)
        {
            sb.AppendLine($"### Host: {h.Name} ({h.EndpointLabel})");
            if (cfg.IncludeLiveMetrics)
            {
                sb.AppendLine($"Status: {h.StatusText} | OS: {h.OsSummary} | Kernel: {h.KernelSummary}");
                sb.AppendLine($"CPU: {h.CpuText} | RAM: {h.MemoryDetail} | Disk: {h.DiskDetail} | Net: {h.NetworkRateText} | Load: {h.LoadText} | Uptime: {h.UptimeText}");
            }

            if (h.Audit is { Success: true } a)
            {
                if (cfg.IncludeAuditOverview)
                {
                    sb.AppendLine($"Hardware: {h.HardwareSummary} | {h.CpuModelSummary} | Updates: {h.UpdatesSummary}");
                    if (a.HealthWarnings.Count > 0)
                        sb.AppendLine("Warnings: " + string.Join("; ", a.HealthWarnings));
                    if (a.RaidArrays.Count > 0)
                        sb.AppendLine("RAID: " + string.Join("; ", a.RaidArrays.Select(r => $"{r.Device}={r.Summary}")));
                }

                if (cfg.IncludeDockerDetails && a.Containers.Count > 0)
                    sb.AppendLine($"Docker ({a.Containers.Count}): " + string.Join(", ", a.Containers.Select(c => $"{c.Name}[{c.Status}]")));

                if (cfg.IncludeBackupDetails && a.BackupJobs.Count > 0)
                    sb.AppendLine("Backups: " + string.Join("; ", a.BackupJobs.Select(b => $"{b.Name}={b.StatusLabel} ({b.TimingSummary})")));

                if (cfg.IncludeServicesAndCron)
                    sb.AppendLine($"Systemd: {a.FailedUnits.Count} failed, {a.RunningServices.Count} running, {a.Timers.Count} timers | Cron: {a.CronJobs.Count} | SSH: {h.SshHardeningSummary} | FW: {h.FirewallSummary}");
            }

            sb.AppendLine();
        }

        return sb.ToString();
    }

    private void OnCopySuggestedCommandClick(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement { Tag: string cmd })
        {
            ClipboardHelper.Copy(cmd, isSecret: false);
            App.ViewModel.SetActivity("Copied AI command to clipboard");
        }
    }

    private void OnRunSuggestedCommandClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnRunSuggestedCommandClickCore(sender, e), nameof(OnRunSuggestedCommandClick));

    private async Task OnRunSuggestedCommandClickCore(object sender, RoutedEventArgs e)
    {
        if (sender is not FrameworkElement { Tag: string cmd }) return;

        HostCardViewModel? target = TargetHostCombo.SelectedItem is ComboBoxItem { Tag: Guid id }
            ? App.ViewModel.AllHosts.FirstOrDefault(h => h.Id == id)
            : App.ViewModel.AllHosts.FirstOrDefault();

        if (target is null) return;

        if (!await PageKit.ConfirmScriptAsync(XamlRoot, $"Run AI command on {target.Name}?",
            $"This command was suggested by an AI model and is not verified. It will run over SSH on {target.Config.Hostname} exactly as shown below. Read all of it before confirming.",
            cmd, "Run", true, showScript: true)) return;

        OutputViewerDialog outputDialog = new(
            $"AI Command — {target.Name}",
            () => App.ViewModel.ExecuteHostCommandAsync(target, "AI Suggested Command", cmd, refreshAuditAfter: false))
        {
            XamlRoot = XamlRoot
        };
        await DialogGate.ShowAsync(outputDialog);
    }

    private void ShowConfigStatus(string title, string message, InfoBarSeverity severity)
    {
        ConfigStatusBar.Title = title;
        ConfigStatusBar.Message = message;
        ConfigStatusBar.Severity = severity;
        ConfigStatusBar.IsOpen = true;
    }
}
