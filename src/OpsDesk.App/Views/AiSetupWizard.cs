using System.Diagnostics;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using OpsDesk.App.ViewModels;
using OpsDesk.Core.Ai;
using OpsDesk.Core.Onboarding;

namespace OpsDesk.App.Views;

/// <summary>
/// Guided OpenCode / Open WebUI / OpenAI-compatible AI provider &amp; API key setup dialog.
/// Supports DPAPI key storage, environment-variable key detection, endpoint URL normalization,
/// SSH-tunnel cross-links for 127.0.0.1 instances, and live model discovery.
/// </summary>
public static class AiSetupWizard
{
    public static async Task<AiConfig?> ShowAsync(
        XamlRoot root,
        AiConfig current,
        AiProviderPreset? preselectPreset = null)
    {
        AiConfig working = current.Clone();
        AiProviderPreset activePreset = preselectPreset ?? working.Preset;

        var providerCombo = new ComboBox
        {
            Header = "AI Provider",
            HorizontalAlignment = HorizontalAlignment.Stretch
        };
        int selectIdx = 0;
        for (int i = 0; i < AiProviderCatalog.All.Count; i++)
        {
            AiProviderDescriptor desc = AiProviderCatalog.All[i];
            providerCombo.Items.Add(new ComboBoxItem { Content = desc.DisplayName, Tag = desc });
            if (desc.Preset == activePreset) selectIdx = i;
        }
        providerCombo.SelectedIndex = selectIdx;

        var taglineText = PageKit.Text(string.Empty, 12, false, PageKit.Muted);

        // HTTP provider controls
        var baseUrlBox = new TextBox
        {
            Header = "API Base URL",
            PlaceholderText = "https://api.openai.com/v1",
            Text = working.BaseUrl
        };

        var apiKeyBox = new PasswordBox
        {
            Header = "API Key (encrypted via Windows DPAPI)",
            PlaceholderText = !string.IsNullOrEmpty(working.ProtectedApiKey)
                ? "Saved — leave blank to keep existing, or paste a new key"
                : "Paste API key here"
        };
        var apiKeyHintText = PageKit.Text(string.Empty, 11, false, PageKit.Muted);

        var envKeyLabel = PageKit.Text(string.Empty, 11, true, PageKit.Good);
        var envImportBtn = new Button
        {
            Content = "Import from environment",
            FontSize = 11,
            Padding = new Thickness(8, 3, 8, 3)
        };
        var envBar = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            Spacing = 10,
            Visibility = Visibility.Collapsed,
            Children = { envKeyLabel, envImportBtn }
        };

        string? currentDocsUrl = null;
        var docsLink = PageKit.LinkButton("Get API key ↗", () =>
        {
            if (!string.IsNullOrEmpty(currentDocsUrl))
            {
                try { Process.Start(new ProcessStartInfo(currentDocsUrl) { UseShellExecute = true }); } catch { }
            }
        });
        docsLink.Visibility = Visibility.Collapsed;

        string? navigateAfterClose = null;
        ContentDialog? dlgRef = null;

        var tunnelLink = PageKit.LinkButton("Self-hosted on 127.0.0.1? Open SSH Tunnels →", () =>
        {
            navigateAfterClose = "tunnels";
            dlgRef?.Hide();
        });
        tunnelLink.Visibility = Visibility.Collapsed;

        var linksRow = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 14 };
        linksRow.Children.Add(docsLink);
        linksRow.Children.Add(tunnelLink);

        var modelCombo = new ComboBox
        {
            Header = "Model",
            IsEditable = true,
            HorizontalAlignment = HorizontalAlignment.Stretch,
            Text = working.Model
        };
        var fetchBtn = new Button { Content = "Test & Fetch Models", VerticalAlignment = VerticalAlignment.Bottom };
        var modelRow = new Grid { ColumnSpacing = 8 };
        modelRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        modelRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        modelRow.Children.Add(modelCombo);
        Grid.SetColumn(fetchBtn, 1);
        modelRow.Children.Add(fetchBtn);

        var httpPanel = new StackPanel { Spacing = 10 };
        httpPanel.Children.Add(baseUrlBox);
        httpPanel.Children.Add(apiKeyBox);
        httpPanel.Children.Add(apiKeyHintText);
        httpPanel.Children.Add(envBar);
        httpPanel.Children.Add(linksRow);
        httpPanel.Children.Add(modelRow);

        // Hermes SSH controls
        var hermesHostCombo = new ComboBox
        {
            Header = "Hermes SSH Host",
            HorizontalAlignment = HorizontalAlignment.Stretch
        };
        PageKit.FillHostPicker(hermesHostCombo);
        if (working.HermesHostId is { } hid)
        {
            for (int i = 0; i < hermesHostCombo.Items.Count; i++)
            {
                if (hermesHostCombo.Items[i] is ComboBoxItem { Tag: HostCardViewModel hm } && hm.Id == hid)
                {
                    hermesHostCombo.SelectedIndex = i;
                    break;
                }
            }
        }
        var hermesNoHostRow = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            Spacing = 8,
            Visibility = App.ViewModel.AllHosts.Count == 0 ? Visibility.Visible : Visibility.Collapsed
        };
        hermesNoHostRow.Children.Add(PageKit.Text("No SSH hosts configured yet.", 11, true, PageKit.Warn));
        hermesNoHostRow.Children.Add(PageKit.LinkButton("Discover & Import →", () =>
        {
            navigateAfterClose = "discover";
            dlgRef?.Hide();
        }));

        var hermesBinBox = new TextBox
        {
            Header = "Hermes Binary Path",
            Text = string.IsNullOrWhiteSpace(working.HermesBinaryPath) ? "hermes" : working.HermesBinaryPath
        };
        var hermesTestBtn = new Button { Content = "Test Hermes on Host" };
        var hermesPanel = new StackPanel { Spacing = 10, Visibility = Visibility.Collapsed };
        hermesPanel.Children.Add(hermesHostCombo);
        hermesPanel.Children.Add(hermesNoHostRow);
        hermesPanel.Children.Add(hermesBinBox);
        hermesPanel.Children.Add(hermesTestBtn);

        var statusBar = new InfoBar { IsOpen = false, IsClosable = false };
        var busyRing = new ProgressRing { Width = 18, Height = 18, IsActive = false, Visibility = Visibility.Collapsed };

        string? detectedEnvValue = null;

        void RefreshPresetUi(bool applyDefaults)
        {
            if ((providerCombo.SelectedItem as ComboBoxItem)?.Tag is not AiProviderDescriptor desc)
                return;

            taglineText.Text = desc.Tagline;
            bool isHermes = desc.Preset == AiProviderPreset.HermesSsh;
            httpPanel.Visibility = isHermes ? Visibility.Collapsed : Visibility.Visible;
            hermesPanel.Visibility = isHermes ? Visibility.Visible : Visibility.Collapsed;

            if (isHermes) return;

            if (applyDefaults || string.IsNullOrWhiteSpace(baseUrlBox.Text) || preselectPreset.HasValue)
            {
                if (desc.Preset != AiProviderPreset.Custom)
                    baseUrlBox.Text = desc.DefaultBaseUrl;
                if (applyDefaults || string.IsNullOrWhiteSpace(modelCombo.Text))
                    modelCombo.Text = desc.DefaultModel;
            }

            apiKeyBox.Header = desc.RequiresApiKey
                ? "API Key (required · encrypted via Windows DPAPI)"
                : "API Key (optional · encrypted via Windows DPAPI)";
            apiKeyHintText.Text = desc.ApiKeyHint;

            currentDocsUrl = desc.DocsUrl;
            docsLink.Visibility = !string.IsNullOrEmpty(desc.DocsUrl) ? Visibility.Visible : Visibility.Collapsed;
            tunnelLink.Visibility = desc.Preset is AiProviderPreset.OpenWebUi or AiProviderPreset.Ollama or AiProviderPreset.LmStudio or AiProviderPreset.Custom
                ? Visibility.Visible
                : Visibility.Collapsed;

            var envMatch = AiProviderCatalog.DetectEnvironmentApiKey(desc.Preset);
            if (envMatch is { } match)
            {
                detectedEnvValue = match.Value;
                envKeyLabel.Text = $"Found ${match.EnvVar}";
                envImportBtn.Content = $"Import ${match.EnvVar}";
                envBar.Visibility = Visibility.Visible;
            }
            else
            {
                detectedEnvValue = null;
                envBar.Visibility = Visibility.Collapsed;
            }
        }

        envImportBtn.Click += (_, _) =>
        {
            if (!string.IsNullOrEmpty(detectedEnvValue))
            {
                apiKeyBox.Password = detectedEnvValue;
                statusBar.Title = "API key staged";
                statusBar.Message = "Imported from environment variable. Click Save & Ready to store encrypted with DPAPI.";
                statusBar.Severity = InfoBarSeverity.Informational;
                statusBar.IsOpen = true;
            }
        };

        AiConfig BuildCandidate()
        {
            var desc = (providerCombo.SelectedItem as ComboBoxItem)?.Tag as AiProviderDescriptor
                ?? AiProviderCatalog.Get(AiProviderPreset.OpenAI);
            AiConfig next = working.Clone();
            next.Preset = desc.Preset;
            if (desc.Preset == AiProviderPreset.HermesSsh)
            {
                next.HermesHostId = PageKit.SelectedHost(hermesHostCombo)?.Id;
                next.HermesBinaryPath = string.IsNullOrWhiteSpace(hermesBinBox.Text) ? "hermes" : hermesBinBox.Text.Trim();
            }
            else
            {
                next.BaseUrl = AiProviderCatalog.NormalizeBaseUrl(baseUrlBox.Text, desc.Preset);
                next.Model = string.IsNullOrWhiteSpace(modelCombo.Text) ? desc.DefaultModel : modelCombo.Text.Trim();
                if (!string.IsNullOrWhiteSpace(apiKeyBox.Password))
                    next.ProtectedApiKey = App.AiProtector.Protect(apiKeyBox.Password.Trim());
            }
            return next;
        }

        fetchBtn.Click += (_, _) => UiSafe.Fire(FetchAsync(), "AiSetupFetchModels");
        async Task FetchAsync()
        {
            AiConfig candidate = BuildCandidate();
            fetchBtn.IsEnabled = false;
            busyRing.IsActive = true;
            busyRing.Visibility = Visibility.Visible;
            statusBar.IsOpen = false;
            try
            {
                IReadOnlyList<string> models = await App.AiClient.ListModelsAsync(candidate);
                string cur = modelCombo.Text;
                modelCombo.Items.Clear();
                foreach (string m in models) modelCombo.Items.Add(m);
                modelCombo.Text = !string.IsNullOrWhiteSpace(cur) ? cur : (models.FirstOrDefault() ?? candidate.Model);
                statusBar.Title = "Connected";
                statusBar.Message = $"Endpoint reachable · {models.Count} model(s) discovered.";
                statusBar.Severity = InfoBarSeverity.Success;
                statusBar.IsOpen = true;
            }
            catch (Exception ex)
            {
                statusBar.Title = "Connection check failed";
                statusBar.Message = PageKit.Why(ex);
                statusBar.Severity = InfoBarSeverity.Error;
                statusBar.IsOpen = true;
            }
            finally
            {
                busyRing.IsActive = false;
                busyRing.Visibility = Visibility.Collapsed;
                fetchBtn.IsEnabled = true;
            }
        }

        hermesTestBtn.Click += (_, _) => UiSafe.Fire(HermesTestAsync(), "AiSetupHermesTest");
        async Task HermesTestAsync()
        {
            AiConfig candidate = BuildCandidate();
            hermesTestBtn.IsEnabled = false;
            busyRing.IsActive = true;
            busyRing.Visibility = Visibility.Visible;
            try
            {
                (bool ok, string msg) = await App.AiClient.TestConnectionAsync(candidate);
                statusBar.Title = ok ? "Hermes Ready" : "Hermes Check Failed";
                statusBar.Message = msg;
                statusBar.Severity = ok ? InfoBarSeverity.Success : InfoBarSeverity.Error;
                statusBar.IsOpen = true;
            }
            catch (Exception ex)
            {
                statusBar.Title = "Hermes Check Failed";
                statusBar.Message = PageKit.Why(ex);
                statusBar.Severity = InfoBarSeverity.Error;
                statusBar.IsOpen = true;
            }
            finally
            {
                busyRing.IsActive = false;
                busyRing.Visibility = Visibility.Collapsed;
                hermesTestBtn.IsEnabled = true;
            }
        }

        providerCombo.SelectionChanged += (_, _) => RefreshPresetUi(applyDefaults: true);
        RefreshPresetUi(applyDefaults: preselectPreset.HasValue);

        var stack = new StackPanel { Spacing = 10, MinWidth = 500 };
        stack.Children.Add(PageKit.Text("Provide your API key (OpenAI, OpenRouter, Gemini, Open WebUI, OpenCode, Groq) or point to a local Ollama / LM Studio server. Keys are encrypted at rest with Windows DPAPI.", 12, false, PageKit.Muted));
        stack.Children.Add(providerCombo);
        stack.Children.Add(taglineText);
        stack.Children.Add(httpPanel);
        stack.Children.Add(hermesPanel);
        stack.Children.Add(busyRing);
        stack.Children.Add(statusBar);

        AiConfig? savedResult = null;
        var dlg = new ContentDialog
        {
            XamlRoot = root,
            Title = "Set Up OpsDesk AI",
            Content = new ScrollViewer { Content = stack, MaxHeight = 540, VerticalScrollBarVisibility = ScrollBarVisibility.Auto },
            PrimaryButtonText = "Save & Ready",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Primary
        };
        dlgRef = dlg;

        dlg.PrimaryButtonClick += (_, args) =>
        {
            AiConfig candidate = BuildCandidate();
            var desc = AiProviderCatalog.Get(candidate.Preset);

            if (candidate.Preset == AiProviderPreset.HermesSsh)
            {
                if (candidate.HermesHostId is null || candidate.HermesHostId == Guid.Empty)
                {
                    statusBar.Title = "Host required";
                    statusBar.Message = "Select an SSH host running Hermes, or choose an HTTP / local provider above.";
                    statusBar.Severity = InfoBarSeverity.Warning;
                    statusBar.IsOpen = true;
                    args.Cancel = true;
                    return;
                }
            }
            else
            {
                if (!Uri.TryCreate(candidate.BaseUrl, UriKind.Absolute, out Uri? u) || u.Scheme is not ("http" or "https"))
                {
                    statusBar.Title = "Invalid URL";
                    statusBar.Message = "Enter a valid http:// or https:// API Base URL.";
                    statusBar.Severity = InfoBarSeverity.Warning;
                    statusBar.IsOpen = true;
                    args.Cancel = true;
                    return;
                }
                if (desc.RequiresApiKey && string.IsNullOrWhiteSpace(candidate.ProtectedApiKey))
                {
                    statusBar.Title = "API key required";
                    statusBar.Message = $"Paste your {desc.DisplayName} API key, or switch to Ollama / LM Studio if running without a key.";
                    statusBar.Severity = InfoBarSeverity.Warning;
                    statusBar.IsOpen = true;
                    args.Cancel = true;
                    return;
                }
            }

            savedResult = candidate;
        };

        ContentDialogResult result = await DialogGate.ShowAsync(dlg);
        if (!string.IsNullOrEmpty(navigateAfterClose))
        {
            App.MainWindowInstance?.NavigateTo(navigateAfterClose);
            return null;
        }

        if (result == ContentDialogResult.Primary && savedResult is not null)
        {
            await App.AiConfigStore.SaveAsync(savedResult);
            App.Onboarding.Set("ai", OnboardingStatus.Done);
            return savedResult;
        }

        return null;
    }
}
