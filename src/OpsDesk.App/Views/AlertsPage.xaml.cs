using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using OpsDesk.App.ViewModels;
using OpsDesk.Core.Alerts;
using OpsDesk.Core.Certificates;
using OpsDesk.Core.Logging;

namespace OpsDesk.App.Views;

public sealed partial class AlertsPage : Page
{
    public AlertCenter Center => App.Alerts;
    private bool _loading = true;

    public AlertsPage()
    {
        InitializeComponent();
        ToastSwitch.IsOn = Center.Settings.ToastEnabled;
        BackgroundSwitch.IsOn = Center.Settings.RunInBackground;
        StartupSwitch.IsEnabled = false;
        UiSafe.Fire(LoadStartupStateAsync(), "AlertsStartupState");
        WebhookBox.Text = Center.Settings.WebhookUrl;
        MinSeverityBox.ItemsSource = Enum.GetValues<AlertSeverity>();
        MinSeverityBox.SelectedItem = Center.Settings.WebhookMinSeverity;
        CooldownBox.Value = Center.Settings.CooldownMinutes;
        QuietSwitch.IsOn = Center.Settings.QuietHoursEnabled;
        QuietStartBox.Value = Center.Settings.QuietStartHour;
        QuietEndBox.Value = Center.Settings.QuietEndHour;
        RefreshSnoozeHosts();
        UpdateSnoozeStatus();
        RefreshRules();
        RefreshChannels();
        Loaded += (_, _) => { PageKit.PopulateContextNav(ContextNavHost, "alerts", XamlRoot); RefreshSnoozeHosts(); UpdateSnoozeStatus(); AttachIncidents(); };
        Unloaded += (_, _) => DetachIncidents();
        Center.Recent.CollectionChanged += OnRecentChanged;
        Unloaded += (_, _) =>
        {
            Center.Recent.CollectionChanged -= OnRecentChanged;
            Bindings?.StopTracking();
            RecentRepeater.ItemsSource = null;
        };
        NoEventsText.Visibility = Center.Recent.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        _loading = false;
    }

    private async Task LoadStartupStateAsync()
    {
        bool on = false;
        try { on = await Task.Run(StartupRegistration.IsEnabled); }
        catch (Exception ex) { AppLog.Warn("Settings", LogEvents.ActionFailed, "Reading Start with Windows failed: " + ex.Message); }
        _loading = true;
        StartupSwitch.IsOn = on;
        _loading = false;
        StartupSwitch.IsEnabled = true;
    }

    private void RefreshSnoozeHosts()
    {
        SnoozeHostBox.Items.Clear();
        IReadOnlyList<TrackedDomain> domains = new DomainExpiryStore().Load().Domains.Where(d => d.Enabled).ToList();
        IReadOnlyList<DdnsWatch> ddns = new DdnsSettingsStore().Load().Watches.Where(w => w.Enabled).ToList();
        IReadOnlyList<AlertEvent> acme = Center.ActiveExternalSnapshot().Where(e => e.RuleName == "ACME").ToList();
        if (App.ViewModel.AllHosts.Count == 0 && domains.Count == 0 && ddns.Count == 0 && acme.Count == 0)
        {
            PageKit.ShowEmptyCombo(SnoozeHostBox, "No hosts, domains, DDNS or ACME sources to snooze");
            SnoozeApplyButton.IsEnabled = false;
            return;
        }

        SnoozeHostBox.IsEnabled = true;
        ToolTipService.SetToolTip(SnoozeHostBox, null);
        foreach (HostCardViewModel h in App.ViewModel.AllHosts)
            SnoozeHostBox.Items.Add(new ComboBoxItem { Content = h.Name, Tag = h.Id });
        foreach (TrackedDomain domain in domains)
            SnoozeHostBox.Items.Add(new ComboBoxItem { Content = domain.Domain + " (registration)", Tag = domain.Id });
        foreach (DdnsWatch watch in ddns)
            SnoozeHostBox.Items.Add(new ComboBoxItem { Content = watch.Hostname + " (DDNS)", Tag = watch.Id });
        foreach (AlertEvent alert in acme)
            SnoozeHostBox.Items.Add(new ComboBoxItem { Content = alert.HostName + " (ACME)", Tag = alert.HostId });
        SnoozeHostBox.SelectedIndex = 0;
        SnoozeApplyButton.IsEnabled = true;
    }

    private void OnRecentChanged(object? sender, System.Collections.Specialized.NotifyCollectionChangedEventArgs e) =>
        NoEventsText.Visibility = Center.Recent.Count == 0 ? Visibility.Visible : Visibility.Collapsed;

    public static string Scope(Guid? hostId)
    {
        if (hostId is null) return "all hosts";
        return App.ViewModel.AllHosts.FirstOrDefault(h => h.Id == hostId)?.Name
            ?? new DomainExpiryStore().Load().Domains.FirstOrDefault(d => d.Id == hostId)?.Domain
            ?? new DdnsSettingsStore().Load().Watches.FirstOrDefault(w => w.Id == hostId)?.Hostname
            ?? App.Alerts.ActiveExternalSnapshot().FirstOrDefault(e => e.HostId == hostId && e.RuleName == "ACME")?.HostName
            ?? "unknown host";
    }

    private void RefreshChannels()
    {
        ChannelsHost.Children.Clear();
        NotificationChannel[] channels = Center.SnapshotChannels();
        if (channels.Length == 0)
        {
            ChannelsHost.Children.Add(PageKit.Text("No extra channels. Add Pushover, Matrix, or an authenticated self-hosted ntfy.", 12, fg: PageKit.Muted));
            return;
        }

        foreach (NotificationChannel ch in channels)
        {
            var row = new Grid { ColumnSpacing = 8 };
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            row.Children.Add(PageKit.Text($"{ch.Name}  ·  {ch.Kind}  ·  {ch.MinSeverity}+", 13, fg: ch.IsUsable ? null : PageKit.Muted));

            var toggle = new ToggleSwitch { IsOn = ch.Enabled, OnContent = "", OffContent = "", MinWidth = 0 };
            toggle.Toggled += (_, _) => { lock (Center.SettingsLock) ch.Enabled = toggle.IsOn; Center.Save(); };
            Grid.SetColumn(toggle, 1);
            row.Children.Add(toggle);

            var delete = new Button { Content = "Remove" };
            delete.Click += (_, _) => { Center.RemoveChannel(ch); Center.Save(); RefreshChannels(); };
            Grid.SetColumn(delete, 2);
            row.Children.Add(delete);
            ChannelsHost.Children.Add(row);
        }
    }

    private void OnAddChannelClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnAddChannelClickCore(sender, e), nameof(OnAddChannelClick));

    private async Task OnAddChannelClickCore(object sender, RoutedEventArgs e)
    {
        try
        {
            var name = new TextBox { Header = "Name", Text = "Phone" };
            var kind = new ComboBox { Header = "Type", ItemsSource = Enum.GetValues<ChannelKind>(), SelectedItem = ChannelKind.Url, HorizontalAlignment = HorizontalAlignment.Stretch };
            var url = new TextBox { PlaceholderText = "https://ntfy.example.com/alerts" };
            var target = new TextBox();
            var username = new TextBox { Header = "SMTP username (also the From address unless set below)", PlaceholderText = "alerts@example.com" };
            var from = new TextBox { Header = "From address (optional)" };
            var token = new PasswordBox();
            var severity = new ComboBox { Header = "Minimum severity", ItemsSource = Enum.GetValues<AlertSeverity>(), SelectedItem = AlertSeverity.Warning, HorizontalAlignment = HorizontalAlignment.Stretch };

            // Labels and visible fields follow the selected channel type.
            void ApplyKind()
            {
                var k = (ChannelKind)kind.SelectedItem;
                (url.Header, target.Header, token.Header) = k switch
                {
                    ChannelKind.Pushover => ("URL (not used)", "Pushover user key", "Pushover app token"),
                    ChannelKind.Matrix => ("Homeserver URL (https://matrix.example.com)", "Room id (!abc:example.com)", "Matrix access token"),
                    ChannelKind.Apprise => ("Apprise notify URL (https://apprise.example.com/notify/<key>)", "(not used)", "Optional bearer token"),
                    ChannelKind.Email => ("SMTP server (host or host:port, STARTTLS, default port 587)", "Recipient address", "SMTP password"),
                    _ => ("URL (ntfy, Gotify, Telegram, Slack or Discord)", "(not used)", "Optional bearer token (self-hosted ntfy)")
                };
                url.Visibility = k == ChannelKind.Pushover ? Visibility.Collapsed : Visibility.Visible;
                target.Visibility = k is ChannelKind.Pushover or ChannelKind.Matrix or ChannelKind.Email ? Visibility.Visible : Visibility.Collapsed;
                username.Visibility = from.Visibility = k == ChannelKind.Email ? Visibility.Visible : Visibility.Collapsed;
            }
            kind.SelectionChanged += (_, _) => ApplyKind();
            ApplyKind();

            var panel = new StackPanel { Spacing = 10, MinWidth = 460 };
            foreach (UIElement c in new UIElement[] { name, kind, url, target, username, from, token, severity }) panel.Children.Add(c);

            var dialog = new ContentDialog
            {
                XamlRoot = XamlRoot,
                Title = "Add notification channel",
                Content = new ScrollViewer { Content = panel, MaxHeight = 480 },
                PrimaryButtonText = "Add",
                CloseButtonText = "Cancel",
                DefaultButton = ContentDialogButton.Primary
            };
            if (await DialogGate.ShowAsync(dialog) != ContentDialogResult.Primary) return;

            var channel = new NotificationChannel
            {
                Name = string.IsNullOrWhiteSpace(name.Text) ? "Channel" : name.Text.Trim(),
                Kind = (ChannelKind)kind.SelectedItem,
                Url = url.Text.Trim(),
                Target = target.Text.Trim(),
                Username = username.Text.Trim(),
                From = from.Text.Trim(),
                ProtectedToken = string.IsNullOrEmpty(token.Password) ? null : App.AlertsProtector.Protect(token.Password),
                MinSeverity = (AlertSeverity)severity.SelectedItem
            };
            if (!channel.IsUsable)
            {
                NotifyStatus.Text = "That channel is missing required fields, so it was not added.";
                return;
            }
            Center.AddChannel(channel);
            Center.Save();
            RefreshChannels();
            NotifyStatus.Text = $"Added {channel.Name}. Use Send test to check delivery.";
        }
        catch (Exception ex)
        {
            AppLog.Warn("Settings", LogEvents.ActionFailed, "Adding a notification channel failed: " + ex.Message);
            NotifyStatus.Text = "Couldn't add the channel: " + ex.Message;
        }
    }

    private void RefreshRules()
    {
        lock (Center.SettingsLock) RulesRepeater.ItemsSource = Center.Settings.Rules.ToList();
    }

    private void OnSettingsChanged(object sender, RoutedEventArgs e)
    {
        if (_loading) return;
        lock (Center.SettingsLock)
        {
            Center.Settings.ToastEnabled = ToastSwitch.IsOn;
            Center.Settings.RunInBackground = BackgroundSwitch.IsOn;
            Center.Settings.QuietHoursEnabled = QuietSwitch.IsOn;
        }
        Center.Save();
    }

    private void OnStartupToggled(object sender, RoutedEventArgs e) => UiSafe.Fire(OnStartupToggledCore(sender, e), nameof(OnStartupToggled));

    private async Task OnStartupToggledCore(object sender, RoutedEventArgs e)
    {
        if (_loading) return;
        bool wanted = StartupSwitch.IsOn;
        StartupSwitch.IsEnabled = false;
        bool actual = wanted;
        try
        {
            // The WinRT startup-task calls must not block the UI thread.
            actual = await Task.Run(() =>
            {
                StartupRegistration.SetEnabled(wanted);
                return StartupRegistration.IsEnabled();
            });
            NotifyStatus.Text = actual == wanted ? "" : "Windows kept this setting unchanged (it may be controlled in Task Manager > Startup apps or by policy).";
        }
        catch (Exception ex)
        {
            AppLog.Warn("Settings", LogEvents.ActionFailed, "Changing Start with Windows failed: " + ex.Message);
            NotifyStatus.Text = "Couldn't change Start with Windows: " + ex.Message;
            try { actual = await Task.Run(StartupRegistration.IsEnabled); } catch { actual = !wanted; }
        }
        _loading = true;
        StartupSwitch.IsOn = actual;
        _loading = false;
        StartupSwitch.IsEnabled = true;
    }

    private void OnDeliveryChanged(object sender, SelectionChangedEventArgs e) => OnDeliveryValueChanged(null!, null!);

    private void OnDeliveryValueChanged(NumberBox sender, NumberBoxValueChangedEventArgs args)
    {
        if (_loading) return;
        lock (Center.SettingsLock)
        {
            if (MinSeverityBox.SelectedItem is AlertSeverity sev) Center.Settings.WebhookMinSeverity = sev;
            if (!double.IsNaN(CooldownBox.Value)) Center.Settings.CooldownMinutes = (int)CooldownBox.Value;
            if (!double.IsNaN(QuietStartBox.Value)) Center.Settings.QuietStartHour = (int)QuietStartBox.Value;
            if (!double.IsNaN(QuietEndBox.Value)) Center.Settings.QuietEndHour = (int)QuietEndBox.Value;
        }
        Center.Save();
    }

    private void OnSnoozeClick(object sender, RoutedEventArgs e)
    {
        if (SnoozeHostBox.SelectedItem is not ComboBoxItem { Tag: Guid id }) return;
        TimeSpan? span = SnoozeDurationBox.SelectedIndex switch
        {
            0 => TimeSpan.FromMinutes(30),
            1 => TimeSpan.FromHours(2),
            2 => TimeSpan.FromHours(8),
            3 => TimeSpan.FromHours(24),
            _ => null
        };
        Center.Snooze(id, span);
        UpdateSnoozeStatus();
    }

    private void UpdateSnoozeStatus()
    {
        List<string> active;
        lock (Center.SettingsLock)
            active = App.ViewModel.AllHosts.Where(h => Center.Settings.SnoozedUntil.TryGetValue(h.Id, out DateTimeOffset t) && t > DateTimeOffset.UtcNow)
                .Select(h => $"{h.Name} until {Center.Settings.SnoozedUntil[h.Id].LocalDateTime:HH:mm}").ToList();
        SnoozeStatus.Text = active.Count == 0 ? "No hosts snoozed." : "Snoozed: " + string.Join(", ", active);
    }

    private void OnSaveWebhookClick(object sender, RoutedEventArgs e)
    {
        lock (Center.SettingsLock) Center.Settings.WebhookUrl = WebhookBox.Text.Trim();
        Center.Save();
        NotifyStatus.Text = "Saved.";
    }

    private void OnTestWebhookClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnTestWebhookClickCore(sender, e), nameof(OnTestWebhookClick));

    private async Task OnTestWebhookClickCore(object sender, RoutedEventArgs e)
    {
        lock (Center.SettingsLock) Center.Settings.WebhookUrl = WebhookBox.Text.Trim();
        NotifyStatus.Text = "Sending…";
        NotifyStatus.Text = await Center.SendTestAsync() ? "Test message delivered." : "Delivery failed. Check the URL.";
    }

    private void OnDeleteRuleClick(object sender, RoutedEventArgs e)
    {
        if (sender is not FrameworkElement { Tag: AlertRule rule }) return;
        Center.RemoveRule(rule);
        Center.Save();
        RefreshRules();
    }

    private void OnAddRuleClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnAddRuleClickCore(sender, e), nameof(OnAddRuleClick));

    private async Task OnAddRuleClickCore(object sender, RoutedEventArgs e)
    {
        ComboBox metric = new() { Header = "Metric", ItemsSource = Enum.GetValues<AlertMetric>(), SelectedIndex = 0, HorizontalAlignment = HorizontalAlignment.Stretch };
        NumberBox threshold = new() { Header = "Threshold (% or load)", Value = 90, Minimum = 0, SpinButtonPlacementMode = NumberBoxSpinButtonPlacementMode.Compact };
        NumberBox seconds = new() { Header = "Must hold for (seconds)", Value = 120, Minimum = 0, SpinButtonPlacementMode = NumberBoxSpinButtonPlacementMode.Compact };
        List<string> hostNames = ["All hosts", .. App.ViewModel.AllHosts.Select(h => h.Name)];
        ComboBox host = new() { Header = "Applies to", ItemsSource = hostNames, SelectedIndex = 0, HorizontalAlignment = HorizontalAlignment.Stretch };
        ComboBox severity = new() { Header = "Severity", ItemsSource = Enum.GetValues<AlertSeverity>(), SelectedItem = AlertSeverity.Warning, HorizontalAlignment = HorizontalAlignment.Stretch };

        ContentDialog dialog = new()
        {
            Title = "Add alert rule",
            Content = new StackPanel { Spacing = 12, MinWidth = 360, Children = { metric, threshold, seconds, host, severity } },
            PrimaryButtonText = "Add",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Primary,
            XamlRoot = XamlRoot
        };

        if (await DialogGate.ShowAsync(dialog) != ContentDialogResult.Primary) return;

        AlertMetric m = (AlertMetric)metric.SelectedItem;
        AlertRule rule = new()
        {
            Name = m == AlertMetric.HostOffline ? "Host unreachable" : $"{m} alert",
            Metric = m,
            Severity = severity.SelectedItem is AlertSeverity sv ? sv : AlertSeverity.Warning,
            Threshold = double.IsNaN(threshold.Value) ? 90 : threshold.Value,
            ForSeconds = double.IsNaN(seconds.Value) ? 0 : (int)seconds.Value,
            HostId = host.SelectedIndex > 0 ? App.ViewModel.AllHosts[host.SelectedIndex - 1].Id : null
        };

        Center.AddRule(rule);
        Center.Save();
        RefreshRules();
    }
}
