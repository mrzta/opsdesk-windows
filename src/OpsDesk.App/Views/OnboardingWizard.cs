using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using OpsDesk.App.ViewModels;
using OpsDesk.Core.Abstractions;
using OpsDesk.Core.Certificates;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.Discovery;
using OpsDesk.Core.Dns;
using OpsDesk.Core.Monitoring;
using OpsDesk.Core.Onboarding;

namespace OpsDesk.App.Views;

/// <summary>Session-level view of what the setup guide knows: live facts plus per-host service detection.</summary>
public static class SetupState
{
    private static readonly Dictionary<Guid, ServiceDetection> Detected = [];

    private static readonly TimeSpan ProbeTtl = TimeSpan.FromSeconds(30);
    private static readonly object ProbeLock = new();
    private static List<LocalSshKey> _keys = [];
    private static int _agentKeys;
    private static DateTime _probedAt = DateTime.MinValue;
    private static Task? _probeTask;

    /// <summary>Raised on a background thread after the key/agent probe finds different counts.</summary>
    public static event Action? ProbeChanged;

    /// <summary>Last scanned local keys; never blocks. Starts a refresh when stale.</summary>
    public static IReadOnlyList<LocalSshKey> CachedKeys()
    {
        EnsureFresh();
        return _keys;
    }

    /// <summary>Awaitable fresh scan for dialogs; runs off the UI thread and updates the cache.</summary>
    public static async Task<List<LocalSshKey>> ScanKeysAsync()
    {
        await RefreshProbeAsync();
        return [.. _keys];
    }

    public static void InvalidateProbe() => _probedAt = DateTime.MinValue;

    private static void EnsureFresh()
    {
        if (DateTime.UtcNow - _probedAt > ProbeTtl) _ = RefreshProbeAsync();
    }

    private static Task RefreshProbeAsync()
    {
        lock (ProbeLock)
        {
            return _probeTask ??= Task.Run(async () =>
            {
                var sw = System.Diagnostics.Stopwatch.StartNew();
                try
                {
                    List<LocalSshKey> keys = SshKeyScanner.ScanDefaultDirectory();
                    // Connecting to a missing named pipe waits out the full timeout, so check existence first.
                    int agent = File.Exists(@"\\.\pipe\openssh-ssh-agent")
                        ? (await SshAgentClient.TryListIdentitiesAsync()).Count
                        : 0;
                    bool changed = keys.Count != _keys.Count || agent != _agentKeys;
                    _keys = keys;
                    _agentKeys = agent;
                    _probedAt = DateTime.UtcNow;
                    if (changed) ProbeChanged?.Invoke();
                }
                catch (Exception ex)
                {
                    OpsDesk.Core.Logging.AppLog.Warn("Perf", OpsDesk.Core.Logging.LogEvents.ActionFailed, "Key probe failed: " + ex.Message);
                    _probedAt = DateTime.UtcNow;
                }
                finally
                {
                    if (sw.ElapsedMilliseconds > 100)
                        OpsDesk.Core.Logging.AppLog.Info("Perf", OpsDesk.Core.Logging.LogEvents.ActionFailed, $"Key/agent probe took {sw.ElapsedMilliseconds} ms");
                    lock (ProbeLock) _probeTask = null;
                }
            });
        }
    }

    public static OnboardingFacts Facts()
    {
        EnsureFresh();
        CertSettings certs = new CertSettingsStore().Load();
        int dnsProviders = new DnsProviderStore(App.CertsProtector).Load().Providers.Count;
        int trackedDomains = new DomainExpiryStore().Load().Domains.Count(d => d.Enabled);
        return new OnboardingFacts(
            App.ViewModel.AllHosts.Count,
            App.KeePass.IsConfigured,
            App.Monitors.Items.Count,
            !string.IsNullOrWhiteSpace(App.Alerts.Settings.WebhookUrl),
            certs.Targets.Count,
            certs.ProtectedCloudflareToken is not null,
            KeePassUnlocked: App.KeePass.IsUnlocked,
            LocalSshKeyCount: _keys.Count,
            SshAgentKeyCount: _agentKeys,
            TunnelCount: App.Tunnels.Saved.Count,
            AiConfigured: OpsDesk.Core.Ai.AiProviderCatalog.IsConfigured(App.AiConfigStore.LoadSnapshot(), App.ViewModel.AllHosts.Count),
            DnsProviderCount: dnsProviders,
            TrackedDomainCount: trackedDomains);
    }

    public static IEnumerable<string> DetectedIds => Detected.Values.SelectMany(d => d.Services.Select(s => s.Id));

    public static IReadOnlyList<HostCardViewModel> HostsWith(OnboardingTopic topic) =>
        App.ViewModel.AllHosts.Where(h => Detected.TryGetValue(h.Id, out ServiceDetection? d) && d.Services.Any(s => topic.DetectIds.Contains(s.Id))).ToList();

    public static int DetectedHostCount => Detected.Count;

    /// <summary>Runs the read-only service probe on every host (4 at a time); unreachable hosts are skipped.</summary>
    public static async Task DetectAllAsync()
    {
        using var gate = new SemaphoreSlim(4);
        await Task.WhenAll(App.ViewModel.AllHosts.ToList().Select(async host =>
        {
            await gate.WaitAsync();
            try
            {
                CommandExecutionResult r = await App.Ssh.ExecuteCommandAsync(host.Config.Clone(), ServiceDetector.Script, TimeSpan.FromSeconds(30));
                if (r.StdOut.Contains("@@"))
                {
                    ServiceDetection d = ServiceDetector.Parse(r.StdOut);
                    Detected[host.Id] = d;
                    App.Detection.Set(host.Id, d.Services.Select(s => s.Id));
                }
            }
            catch (Exception) { }
            finally { gate.Release(); }
        }));
    }
}

/// <summary>Step-by-step dialog for one onboarding topic. Always reopenable from the Setup page, Ctrl+K or the dashboard.</summary>
public static class OnboardingWizard
{
    public static async Task ShowAsync(XamlRoot root, string topicId)
    {
        string currentTopicId = topicId;
        int index = 0;
        string? navigate = null;
        var body = new StackPanel { Spacing = 10, MinWidth = 520, MaxWidth = 620 };
        var dlg = new ContentDialog
        {
            XamlRoot = root,
            Title = string.Empty,
            Content = new ScrollViewer { Content = body, MaxHeight = 480, VerticalScrollBarVisibility = ScrollBarVisibility.Auto },
            CloseButtonText = "Close",
            DefaultButton = ContentDialogButton.Primary
        };

        void SwitchTopic(string nextId)
        {
            if (OnboardingCatalog.Find(nextId) is null) return;
            currentTopicId = nextId;
            index = 0;
        }

        void Render()
        {
            if (OnboardingCatalog.Find(currentTopicId) is not { } topic) return;
            dlg.Title = topic.Title;
            OnboardingStep step = topic.Steps[index];
            bool last = index == topic.Steps.Count - 1;
            body.Children.Clear();

            OnboardingFacts facts = SetupState.Facts();
            foreach (string reqId in topic.Prerequisites)
            {
                if (OnboardingCatalog.Find(reqId) is not { } req) continue;
                OnboardingStatus reqStatus = OnboardingEvaluator.Evaluate(req, App.Onboarding.Progress, facts);
                if (reqStatus != OnboardingStatus.Done)
                {
                    var reqRow = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
                    reqRow.Children.Add(PageKit.Text($"Prerequisite: {req.Title}", 12, true, PageKit.Warn));
                    reqRow.Children.Add(PageKit.LinkButton($"Set up {req.Title} →", () => { SwitchTopic(req.Id); Render(); }));
                    body.Children.Add(PageKit.Card(reqRow));
                }
            }

            body.Children.Add(PageKit.Text($"Step {index + 1} of {topic.Steps.Count}", 11, fg: PageKit.Muted));
            body.Children.Add(PageKit.Text(step.Title, 16, true));
            body.Children.Add(PageKit.Text(step.Body, 13));
            if (step.Form is not null) body.Children.Add(BuildForm(topic, step.Form, tag => { navigate = tag; dlg.Hide(); }, nextId => { SwitchTopic(nextId); Render(); }));
            if (step.PageTag is { } tag)
            {
                var open = new Button { Content = step.PageLabel ?? "Open page" };
                open.Click += (_, _) => { navigate = tag; dlg.Hide(); };
                body.Children.Add(open);
            }

            var skip = new HyperlinkButton { Content = "Skip this topic", Padding = new Thickness(0) };
            skip.Click += (_, _) => { App.Onboarding.Set(topic.Id, OnboardingStatus.Skipped); dlg.Hide(); };
            body.Children.Add(skip);

            dlg.PrimaryButtonText = last ? "Finish" : "Next";
            dlg.SecondaryButtonText = index > 0 ? "Back" : "";
        }

        dlg.PrimaryButtonClick += (_, a) =>
        {
            if (OnboardingCatalog.Find(currentTopicId) is not { } topic) return;
            if (index < topic.Steps.Count - 1) { a.Cancel = true; index++; Render(); }
            else App.Onboarding.Set(topic.Id, OnboardingStatus.Done);
        };
        dlg.SecondaryButtonClick += (_, a) => { a.Cancel = true; index--; Render(); };

        if (OnboardingCatalog.Find(currentTopicId) is null) return;
        Render();
        await DialogGate.ShowAsync(dlg);
        if (navigate is not null) App.MainWindowInstance?.NavigateToTag(navigate);
    }

    private static UIElement BuildForm(OnboardingTopic topic, string form, Action<string> requestNavigate, Action<string> switchTopic)
    {
        if (form.StartsWith("check:", StringComparison.Ordinal)) return CheckForm(topic, form[6..], requestNavigate, switchTopic);
        return form switch
        {
            "keepass" => KeePassForm(requestNavigate),
            "ai" => AiForm(requestNavigate),
            "certs" => CertsForm(),
            "cloudflare" => CloudflareForm(),
            "monitor" => MonitorForm(),
            "alerts" => AlertsForm(),
            "retention" => RetentionPanel.Build(),
            _ => new TextBlock()
        };
    }

    private static StackPanel FormShell(out TextBlock status)
    {
        status = PageKit.Text("", 12, fg: PageKit.Muted);
        return new StackPanel { Spacing = 8 };
    }

    private static UIElement CheckForm(OnboardingTopic topic, string checkId, Action<string> requestNavigate, Action<string> switchTopic)
    {
        StackPanel panel = FormShell(out TextBlock status);
        if (App.ViewModel.AllHosts.Count == 0)
        {
            panel.Children.Add(PageKit.Text("Prerequisite: add or import at least one SSH host before running this check.", 12, true, PageKit.Warn));
            var navRow = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
            var discoverBtn = new Button { Content = "Open Discover & Import →" };
            discoverBtn.Click += (_, _) => requestNavigate("discover");
            navRow.Children.Add(discoverBtn);
            navRow.Children.Add(PageKit.LinkButton("Set up Hosts topic →", () => switchTopic("hosts")));
            panel.Children.Add(navRow);
            return panel;
        }

        var combo = new ComboBox { Header = "Host", HorizontalAlignment = HorizontalAlignment.Stretch };
        PageKit.FillHostPicker(combo);
        // Prefer a host where detection found this service.
        HostCardViewModel? suggested = SetupState.HostsWith(topic).FirstOrDefault();
        if (suggested is not null)
            for (int i = 0; i < combo.Items.Count; i++)
                if (combo.Items[i] is ComboBoxItem { Tag: HostCardViewModel h } && h.Id == suggested.Id) combo.SelectedIndex = i;

        var output = new TextBox { IsReadOnly = true, AcceptsReturn = true, MinHeight = 60, MaxHeight = 140, FontFamily = new FontFamily("Cascadia Mono, Consolas"), FontSize = 11, Visibility = Visibility.Collapsed };
        var run = new Button { Content = "Run read-only check" };
        run.Click += (_, _) => UiSafe.Fire(RunAsync(), "OnboardingRunCheck");
        async Task RunAsync()
        {
            if (PageKit.SelectedHost(combo) is not { } host || OnboardingChecks.Command(checkId) is not { } cmd) return;
            run.IsEnabled = false;
            status.Text = $"Checking {host.Name}…";
            try
            {
                CommandExecutionResult r = await App.Ssh.ExecuteCommandAsync(host.Config.Clone(), cmd, TimeSpan.FromSeconds(20));
                output.Text = r.CombinedOutput.Trim();
                output.Visibility = Visibility.Visible;
                status.Text = r.Success ? "Check finished." : $"Command exited with code {r.ExitCode}; see output.";
                status.Foreground = r.Success ? PageKit.Good : PageKit.Warn;
            }
            catch (Exception ex)
            {
                status.Text = "Could not run the check: " + PageKit.Why(ex);
                status.Foreground = PageKit.Bad;
            }
            finally { run.IsEnabled = true; }
        }
        panel.Children.Add(combo);
        panel.Children.Add(run);
        panel.Children.Add(output);
        panel.Children.Add(status);
        return panel;
    }

    private static UIElement KeePassForm(Action<string> requestNavigate)
    {
        StackPanel panel = FormShell(out TextBlock status);
        var db = new TextBox { Header = "Database (.kdbx)", PlaceholderText = @"%USERPROFILE%\Documents\passwords.kdbx", Text = App.KeePass.Settings.DbPath };
        var key = new TextBox { Header = "Key file (optional)", Text = App.KeePass.Settings.KeyFilePath ?? "" };
        var cli = new TextBox { Header = "keepassxc-cli path (optional)", PlaceholderText = "auto-detected", Text = App.KeePass.Settings.CliPath ?? "" };
        var save = new Button { Content = "Save" };
        var openPageLink = PageKit.LinkButton("Open KeePass page to unlock →", () => requestNavigate("keepass"));
        save.Click += (_, _) =>
        {
            if (string.IsNullOrWhiteSpace(db.Text)) { status.Text = "Enter the database path."; status.Foreground = PageKit.Warn; return; }
            if (!File.Exists(db.Text.Trim())) { status.Text = "That file does not exist."; status.Foreground = PageKit.Bad; return; }
            App.KeePass.Configure(db.Text.Trim(), NullIfBlank(key.Text), NullIfBlank(cli.Text));
            status.Text = "Saved. Click Open KeePass page below to unlock and test.";
            status.Foreground = PageKit.Good;
        };
        panel.Children.Add(db);
        panel.Children.Add(key);
        panel.Children.Add(cli);
        var btnRow = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 10 };
        btnRow.Children.Add(save);
        btnRow.Children.Add(openPageLink);
        panel.Children.Add(btnRow);
        panel.Children.Add(status);
        return panel;
    }

    private static UIElement AiForm(Action<string> requestNavigate)
    {
        StackPanel panel = FormShell(out TextBlock status);
        var current = App.AiConfigStore.LoadSnapshot();

        var combo = new ComboBox { Header = "Provider", HorizontalAlignment = HorizontalAlignment.Stretch };
        int idx = 0;
        var list = OpsDesk.Core.Ai.AiProviderCatalog.All.Where(p => p.Preset != OpsDesk.Core.Ai.AiProviderPreset.HermesSsh).ToList();
        for (int i = 0; i < list.Count; i++)
        {
            combo.Items.Add(new ComboBoxItem { Content = list[i].DisplayName, Tag = list[i] });
            if (list[i].Preset == current.Preset) idx = i;
        }
        combo.SelectedIndex = idx;

        var baseUrl = new TextBox { Header = "API Base URL", Text = current.BaseUrl };
        var model = new TextBox { Header = "Model", Text = current.Model };
        var apiKey = new PasswordBox
        {
            Header = "API Key (DPAPI-encrypted)",
            PlaceholderText = !string.IsNullOrEmpty(current.ProtectedApiKey) ? "Saved — leave blank to keep" : "Paste API key (optional for Ollama / LM Studio)"
        };
        var hint = PageKit.Text("", 11, fg: PageKit.Muted);
        var envBtn = new Button { Content = "Import from env", Visibility = Visibility.Collapsed };
        string? envSecret = null;

        void Refresh()
        {
            if ((combo.SelectedItem as ComboBoxItem)?.Tag is not OpsDesk.Core.Ai.AiProviderDescriptor d) return;
            if (d.Preset != OpsDesk.Core.Ai.AiProviderPreset.Custom) baseUrl.Text = d.DefaultBaseUrl;
            model.Text = d.DefaultModel;
            hint.Text = d.ApiKeyHint;
            var env = OpsDesk.Core.Ai.AiProviderCatalog.DetectEnvironmentApiKey(d.Preset);
            if (env is { } match)
            {
                envSecret = match.Value;
                envBtn.Content = $"Import ${match.EnvVar}";
                envBtn.Visibility = Visibility.Visible;
            }
            else
            {
                envSecret = null;
                envBtn.Visibility = Visibility.Collapsed;
            }
        }

        combo.SelectionChanged += (_, _) => Refresh();
        Refresh();
        if (!string.IsNullOrWhiteSpace(current.BaseUrl) && current.Preset != OpsDesk.Core.Ai.AiProviderPreset.HermesSsh)
            baseUrl.Text = current.BaseUrl;
        if (!string.IsNullOrWhiteSpace(current.Model))
            model.Text = current.Model;

        envBtn.Click += (_, _) => { if (!string.IsNullOrEmpty(envSecret)) apiKey.Password = envSecret; };

        var saveBtn = new Button { Content = "Save & Test" };
        saveBtn.Click += (_, _) => UiSafe.Fire(SaveAsync(), "OnboardingAiSave");
        async Task SaveAsync()
        {
            if ((combo.SelectedItem as ComboBoxItem)?.Tag is not OpsDesk.Core.Ai.AiProviderDescriptor d) return;
            var cfg = current.Clone();
            cfg.Preset = d.Preset;
            cfg.BaseUrl = OpsDesk.Core.Ai.AiProviderCatalog.NormalizeBaseUrl(baseUrl.Text, d.Preset);
            if (!UrlInput.IsHttpUrl(cfg.BaseUrl))
            {
                status.Text = "Enter a full http:// or https:// API base URL.";
                status.Foreground = PageKit.Warn;
                return;
            }
            cfg.Model = string.IsNullOrWhiteSpace(model.Text) ? d.DefaultModel : model.Text.Trim();
            if (!string.IsNullOrWhiteSpace(apiKey.Password))
                cfg.ProtectedApiKey = App.AiProtector.Protect(apiKey.Password.Trim());

            if (d.RequiresApiKey && string.IsNullOrWhiteSpace(cfg.ProtectedApiKey))
            {
                status.Text = $"Paste an API key for {d.DisplayName}, or choose Ollama / LM Studio.";
                status.Foreground = PageKit.Warn;
                return;
            }

            await App.AiConfigStore.SaveAsync(cfg);
            current = cfg;
            apiKey.Password = string.Empty;
            App.Onboarding.Set("ai", OnboardingStatus.Done);
            status.Text = "Testing connection…";
            status.Foreground = PageKit.Muted;
            (bool ok, string msg) = await App.AiClient.TestConnectionAsync(cfg);
            status.Text = ok ? $"Saved & connected: {msg}" : $"Saved (connection test: {msg})";
            status.Foreground = ok ? PageKit.Good : PageKit.Warn;
        }

        var row = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        row.Children.Add(saveBtn);
        row.Children.Add(envBtn);
        row.Children.Add(PageKit.LinkButton("Full AI Setup Wizard →", () => requestNavigate("ai")));

        panel.Children.Add(combo);
        panel.Children.Add(baseUrl);
        panel.Children.Add(model);
        panel.Children.Add(apiKey);
        panel.Children.Add(hint);
        panel.Children.Add(row);
        panel.Children.Add(status);
        return panel;
    }

    private static UIElement CertsForm()
    {
        StackPanel panel = FormShell(out TextBlock status);
        var box = new TextBox { AcceptsReturn = true, MinHeight = 80, Header = "Domains (one per line, optional :port)", PlaceholderText = "example.com\napp.example.com:8443" };
        var add = new Button { Content = "Watch these domains" };
        add.Click += (_, _) =>
        {
            var store = new CertSettingsStore();
            CertSettings settings = store.Load();
            int added = 0, skipped = 0;
            foreach (string raw in box.Text.Split(['\n', '\r', ',', ' '], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                if (!UrlInput.TryParseHostPort(raw, out string host, out int port)) { skipped++; continue; }
                if (settings.Targets.Any(t => string.Equals(t.Host, host, StringComparison.OrdinalIgnoreCase) && t.Port == port)) continue;
                settings.Targets.Add(new CertTarget { Host = host, Port = port });
                added++;
            }

            if (added > 0) store.Save(settings);
            status.Text = added > 0 ? $"Added {added} domain(s). They are checked on the Certificates page." : skipped > 0 ? "Could not read those entries. Use example.com or example.com:8443." : "Nothing new to add.";
            status.Foreground = added > 0 ? PageKit.Good : skipped > 0 ? PageKit.Warn : PageKit.Muted;
        };
        panel.Children.Add(box);
        panel.Children.Add(add);
        panel.Children.Add(status);
        return panel;
    }

    private static UIElement CloudflareForm()
    {
        StackPanel panel = FormShell(out TextBlock status);
        var store = new CertSettingsStore();
        if (store.Load().ProtectedCloudflareToken is not null)
        {
            status.Text = "A token is already saved. Replace it below or manage it on the Certificates page.";
            status.Foreground = PageKit.Good;
        }

        var token = new PasswordBox { Header = "Cloudflare API token (DNS read)", PlaceholderText = "paste token" };
        var save = new Button { Content = "Save token" };
        save.Click += (_, _) =>
        {
            string? protectedToken = CertSettingsStore.Protect(App.CertsProtector, token.Password);
            if (protectedToken is null) { status.Text = "Paste a token first, or skip this step."; status.Foreground = PageKit.Warn; return; }
            CertSettings settings = store.Load();
            settings.ProtectedCloudflareToken = protectedToken;
            store.Save(settings);
            token.Password = "";
            status.Text = "Token saved (DPAPI-protected). Zones load on the Certificates page.";
            status.Foreground = PageKit.Good;
        };
        panel.Children.Add(token);
        panel.Children.Add(save);
        panel.Children.Add(status);
        return panel;
    }

    private static UIElement MonitorForm()
    {
        StackPanel panel = FormShell(out TextBlock status);
        var name = new TextBox { Header = "Name", PlaceholderText = "My site" };
        var url = new TextBox { Header = "URL", PlaceholderText = "https://example.com" };
        var add = new Button { Content = "Add HTTP monitor" };
        add.Click += (_, _) =>
        {
            if (!Uri.TryCreate(url.Text.Trim(), UriKind.Absolute, out Uri? uri) || uri.Scheme is not ("http" or "https"))
            {
                status.Text = "Enter a full http:// or https:// URL.";
                status.Foreground = PageKit.Warn;
                return;
            }

            App.Monitors.Add(new MonitorDefinition { Name = string.IsNullOrWhiteSpace(name.Text) ? uri.Host : name.Text.Trim(), Kind = MonitorKind.Http, Target = uri.ToString(), IntervalSeconds = 60 });
            status.Text = $"Monitor added for {uri.Host}; first result in a few seconds.";
            status.Foreground = PageKit.Good;
            name.Text = "";
            url.Text = "";
        };
        panel.Children.Add(name);
        panel.Children.Add(url);
        panel.Children.Add(add);
        panel.Children.Add(status);
        return panel;
    }

    private static UIElement AlertsForm()
    {
        StackPanel panel = FormShell(out TextBlock status);
        var toast = new CheckBox { Content = "Windows notifications", IsChecked = App.Notifications.Store.Settings.Enabled };
        var hook = new TextBox { Header = "Webhook URL (optional: ntfy, Slack, Discord)", PlaceholderText = "https://ntfy.example.com/your-topic", Text = App.Alerts.Settings.WebhookUrl };
        var save = new Button { Content = "Save" };
        var test = new Button { Content = "Send test notification" };

        void Apply()
        {
            App.Notifications.Store.Update(settings => settings.Enabled = toast.IsChecked == true);
            App.Alerts.Settings.WebhookUrl = hook.Text.Trim();
            App.Alerts.Save();
        }

        save.Click += (_, _) =>
        {
            if (hook.Text.Trim().Length > 0 && !UrlInput.IsHttpUrl(hook.Text))
            {
                status.Text = "The webhook must be an http(s) URL.";
                status.Foreground = PageKit.Warn;
                return;
            }

            Apply();
            status.Text = "Saved.";
            status.Foreground = PageKit.Good;
        };
        test.Click += (_, _) => UiSafe.Fire(TestAsync(), "OnboardingAlertsTest");
        async Task TestAsync()
        {
            if (hook.Text.Trim().Length > 0 && !UrlInput.IsHttpUrl(hook.Text))
            {
                status.Text = "The webhook must be an http(s) URL.";
                status.Foreground = PageKit.Warn;
                return;
            }

            Apply();
            status.Text = "Sending…";
            bool ok = await App.Alerts.SendTestAsync();
            status.Text = ok ? "Test sent." : "The webhook did not accept the message. Check the URL.";
            status.Foreground = ok ? PageKit.Good : PageKit.Bad;
        }
        panel.Children.Add(toast);
        panel.Children.Add(hook);
        var row = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        row.Children.Add(save);
        row.Children.Add(test);
        panel.Children.Add(row);
        panel.Children.Add(status);
        return panel;
    }

    private static string? NullIfBlank(string s) => string.IsNullOrWhiteSpace(s) ? null : s.Trim();
}
