using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using OpsDesk.App.ViewModels;
using OpsDesk.Core.Monitoring;

namespace OpsDesk.App.Views;

/// <summary>Add/Edit side panel: type → fields → host link (suggested by hostname) → dual vantage → interval/SLA/threshold → notifications → Test now.</summary>
public sealed partial class MonitorsPage
{
    private MonitorItem? _editing;

    private void CloseEditor()
    {
        EditorPanel.Visibility = Visibility.Collapsed;
        EditorHost.Children.Clear();
        _editing = null;
    }

    private void OpenEditor(MonitorItem? item)
    {
        _editing = item;
        MonitorDefinition draft = item?.Definition.Clone() ?? new MonitorDefinition { Kind = MonitorKind.Http, Target = "https://", IntervalSeconds = 60, TimeoutSeconds = 10 };
        EditorHost.Children.Clear();
        EditorPanel.Visibility = Visibility.Visible;

        var title = new Grid();
        title.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        title.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        title.Children.Add(new TextBlock { Text = item is null ? "Add monitor" : "Edit monitor", Style = (Style)Application.Current.Resources["SubtitleTextBlockStyle"] });
        var close = new Button { Content = new FontIcon { Glyph = "", FontSize = 12 }, Padding = new Thickness(8) };
        AutomationProperties.SetName(close, "Close editor");
        close.Click += (_, _) => CloseEditor();
        Grid.SetColumn(close, 1);
        title.Children.Add(close);
        EditorHost.Children.Add(title);

        var type = new ComboBox { Header = "Type", HorizontalAlignment = HorizontalAlignment.Stretch };
        var kinds = new[] { (MonitorKind.Http, "HTTP(S): status code"), (MonitorKind.Keyword, "HTTP(S): keyword"), (MonitorKind.Tcp, "TCP port"), (MonitorKind.Dns, "DNS name"), (MonitorKind.Ping, "Ping") };
        foreach ((MonitorKind k, string label) in kinds) type.Items.Add(new ComboBoxItem { Content = label, Tag = k });
        type.SelectedIndex = Math.Max(0, Array.FindIndex(kinds, k => k.Item1 == draft.Kind));
        var name = new TextBox { Header = "Name", Text = draft.Name, PlaceholderText = "Shop" };
        var target = new TextBox { Header = "URL", Text = draft.Target };
        var port = new NumberBox { Header = "Port", Value = draft.Port == 0 ? 443 : draft.Port, Minimum = 1, Maximum = 65535, SpinButtonPlacementMode = NumberBoxSpinButtonPlacementMode.Compact };
        var method = new ComboBox { Header = "Method", ItemsSource = new[] { "GET", "HEAD" }, SelectedItem = string.Equals(draft.Method, "HEAD", StringComparison.OrdinalIgnoreCase) ? "HEAD" : "GET", HorizontalAlignment = HorizontalAlignment.Stretch };
        var status = new NumberBox { Header = "Expected status (0 = any 200–399)", Value = draft.ExpectedStatus, Minimum = 0, Maximum = 599, SpinButtonPlacementMode = NumberBoxSpinButtonPlacementMode.Compact };
        var redirects = new CheckBox { Content = "Follow redirects", IsChecked = draft.FollowRedirects };
        var keyword = new TextBox { Header = "Keyword", Text = draft.Keyword };
        var absent = new CheckBox { Content = "Pass when the keyword is absent", IsChecked = draft.KeywordAbsent };
        var dnsExpected = new TextBox { Header = "Expected answer (optional)", Text = draft.DnsExpected, PlaceholderText = "203.0.113.10" };

        var host = new ComboBox { Header = "Linked host", HorizontalAlignment = HorizontalAlignment.Stretch };
        host.Items.Add(new ComboBoxItem { Content = "Not linked", Tag = null });
        foreach (HostCardViewModel h in App.ViewModel.AllHosts) host.Items.Add(new ComboBoxItem { Content = h.Name, Tag = h.Id });
        void SelectHost(Guid? id) => host.SelectedIndex = Math.Max(0, host.Items.Cast<ComboBoxItem>().ToList().FindIndex(i => (Guid?)i.Tag == id));
        SelectHost(draft.HostId);
        var suggestion = new TextBlock { FontSize = 12, Foreground = PageKit.Muted, TextWrapping = TextWrapping.Wrap };
        var container = new TextBox { Header = "Container (optional)", Text = draft.ContainerName ?? "" };
        var dual = new ToggleSwitch { Header = "Also check from the host", IsOn = draft.AlsoCheckFromHost ?? true, OnContent = "On: tells service down from network problems", OffContent = "Off: this PC only" };
        var hostCmd = new TextBlock { FontFamily = new Microsoft.UI.Xaml.Media.FontFamily("Cascadia Mono, Consolas"), FontSize = 11, TextWrapping = TextWrapping.Wrap, Foreground = PageKit.Muted, IsTextSelectionEnabled = true };

        var interval = new NumberBox { Header = "Interval (seconds)", Value = draft.IntervalSeconds, Minimum = 20, Maximum = 86400, SpinButtonPlacementMode = NumberBoxSpinButtonPlacementMode.Compact };
        var timeout = new NumberBox { Header = "Timeout (seconds)", Value = draft.TimeoutSeconds, Minimum = 1, Maximum = 120, SpinButtonPlacementMode = NumberBoxSpinButtonPlacementMode.Compact };
        var sla = new NumberBox { Header = "SLA target (%)", Value = draft.SlaTarget, Minimum = 90, Maximum = 100, SmallChange = 0.1, SpinButtonPlacementMode = NumberBoxSpinButtonPlacementMode.Compact };
        var slow = new NumberBox { Header = "Degraded when p95 over (ms)", Value = draft.DegradedP95Ms, Minimum = 50, Maximum = 60000, SpinButtonPlacementMode = NumberBoxSpinButtonPlacementMode.Compact };
        var notify = new ComboBox { Header = "Notifications", ItemsSource = new[] { "Default", "Critical only", "Off" }, SelectedIndex = (int)draft.Notify, HorizontalAlignment = HorizontalAlignment.Stretch };

        var test = new Button { Content = "Test now" };
        var testResult = new StackPanel { Spacing = 4 };
        var error = new TextBlock { FontSize = 12, Foreground = PageKit.Bad, TextWrapping = TextWrapping.Wrap };
        var save = new Button { Content = item is null ? "Add monitor" : "Save", Style = (Style)Application.Current.Resources["AccentButtonStyle"] };
        var cancel = new Button { Content = "Cancel" };
        cancel.Click += (_, _) => CloseEditor();

        MonitorKind Kind() => type.SelectedItem is ComboBoxItem { Tag: MonitorKind k } ? k : MonitorKind.Http;

        MonitorDefinition Read()
        {
            MonitorDefinition d = draft.Clone();
            d.Kind = Kind();
            d.Name = name.Text.Trim();
            d.Target = target.Text.Trim();
            d.Port = d.Kind == MonitorKind.Tcp ? (int)(double.IsNaN(port.Value) ? 0 : port.Value) : 0;
            d.Method = method.SelectedItem as string ?? "GET";
            d.ExpectedStatus = double.IsNaN(status.Value) ? 0 : (int)status.Value;
            d.FollowRedirects = redirects.IsChecked == true;
            d.Keyword = keyword.Text.Trim();
            d.KeywordAbsent = absent.IsChecked == true;
            d.DnsExpected = dnsExpected.Text.Trim();
            d.HostId = (host.SelectedItem as ComboBoxItem)?.Tag as Guid?;
            d.ContainerName = string.IsNullOrWhiteSpace(container.Text) ? null : container.Text.Trim();
            d.AlsoCheckFromHost = dual.IsOn ? null : false;
            d.IntervalSeconds = (int)(double.IsNaN(interval.Value) ? 60 : interval.Value);
            d.TimeoutSeconds = (int)(double.IsNaN(timeout.Value) ? 10 : timeout.Value);
            d.SlaTarget = double.IsNaN(sla.Value) ? 99.9 : Math.Round(sla.Value, 3);
            d.DegradedP95Ms = (int)(double.IsNaN(slow.Value) ? 1000 : slow.Value);
            d.Notify = (MonitorNotifyMode)Math.Max(0, notify.SelectedIndex);
            if (d.Name.Length == 0) d.Name = MonitorMigration.HostOf(d) is { Length: > 0 } h ? h : "Monitor";
            return d;
        }

        string? Validate(MonitorDefinition d) => d.Kind switch
        {
            MonitorKind.Http or MonitorKind.Keyword when !Uri.TryCreate(d.Target, UriKind.Absolute, out Uri? u) || u.Scheme is not ("http" or "https") || u.Host.Length == 0 => "Enter a full http:// or https:// URL.",
            MonitorKind.Keyword when d.Keyword.Length == 0 => "Enter the keyword to look for.",
            MonitorKind.Tcp when d.Target.Length == 0 || d.Port is < 1 or > 65535 => "Enter a host name and a port between 1 and 65535.",
            MonitorKind.Dns or MonitorKind.Ping when d.Target.Length == 0 => "Enter a host name.",
            _ => null
        };

        void UpdateFields()
        {
            MonitorKind k = Kind();
            bool http = k is MonitorKind.Http or MonitorKind.Keyword;
            target.Header = http ? "URL" : k == MonitorKind.Dns ? "Name to resolve" : "Host name or address";
            target.PlaceholderText = http ? "https://shop.example.com/health" : "example.com";
            port.Visibility = k == MonitorKind.Tcp ? Visibility.Visible : Visibility.Collapsed;
            method.Visibility = status.Visibility = redirects.Visibility = http ? Visibility.Visible : Visibility.Collapsed;
            keyword.Visibility = absent.Visibility = k == MonitorKind.Keyword ? Visibility.Visible : Visibility.Collapsed;
            dnsExpected.Visibility = k == MonitorKind.Dns ? Visibility.Visible : Visibility.Collapsed;
            MonitorDefinition d = Read();
            bool linked = d.HostId is not null;
            dual.Visibility = container.Visibility = linked ? Visibility.Visible : Visibility.Collapsed;
            dual.IsEnabled = k != MonitorKind.Ping;
            hostCmd.Text = linked && d.DualVantage ? "Runs on the host (read-only): " + HostSideCheck.Describe(d) : "";
            hostCmd.Visibility = hostCmd.Text.Length == 0 ? Visibility.Collapsed : Visibility.Visible;
            Guid? suggested = MonitorMigration.MatchHost(d, MonitorService.HostRefs());
            suggestion.Text = suggested is { } s && s != d.HostId ? $"Suggested: {App.ViewModel.AllHosts.FirstOrDefault(h => h.Id == s)?.Name} (same address)" : "";
            suggestion.Visibility = suggestion.Text.Length == 0 ? Visibility.Collapsed : Visibility.Visible;
            if (suggested is not null && host.SelectedIndex == 0 && item is null) SelectHost(suggested);
        }

        type.SelectionChanged += (_, _) => UpdateFields();
        host.SelectionChanged += (_, _) => UpdateFields();
        target.LostFocus += (_, _) => UpdateFields();
        dual.Toggled += (_, _) => UpdateFields();

        test.Click += (_, _) => UiSafe.Fire(TestAsync(), "MonitorTest");
        async Task TestAsync()
        {
            MonitorDefinition d = Read();
            if (Validate(d) is { } v) { error.Text = v; return; }
            error.Text = string.Empty;
            testResult.Children.Clear();
            testResult.Children.Add(new ProgressBar { IsIndeterminate = true });
            CheckResult pc = await MonitorChecker.RunAsync(d);
            CheckResult? hr = null;
            if (d.DualVantage && HostSideCheck.Command(d) is { } cmd && App.ViewModel.AllHosts.FirstOrDefault(h => h.Id == d.HostId) is { } hv)
            {
                try
                {
                    var r = await PageKit.Quiet(hv, cmd, Math.Clamp(d.TimeoutSeconds, 1, 60) + 15);
                    hr = HostSideCheck.Parse(d, r.StdOut, DateTimeOffset.UtcNow, sshFailed: !r.Success && !r.StdOut.Contains(HostSideCheck.Tag, StringComparison.Ordinal));
                }
                catch (Exception ex) { hr = new CheckResult(DateTimeOffset.UtcNow, false, 0, "Host unreachable: " + PageKit.Why(ex), Vantage: CheckVantage.Host, Skipped: true); }
            }
            testResult.Children.Clear();
            testResult.Children.Add(ResultLine("This PC", pc));
            if (hr is not null) testResult.Children.Add(ResultLine("Host", hr));
            Diagnosis dg = MonitorDiagnosis.Of(pc.Success, hr is null || hr.Skipped ? null : hr.Success);
            if (dg != Diagnosis.Normal) testResult.Children.Add(PageKit.Text("Diagnosis: " + MonitorDiagnosis.Label(dg), 12, true));
        }

        save.Click += (_, _) =>
        {
            MonitorDefinition d = Read();
            if (Validate(d) is { } v) { error.Text = v; return; }
            if (item is null) Service.Add(d);
            else
            {
                CopyInto(d, item.Definition);
                Service.Update(item);
            }
            CloseEditor();
        };

        foreach (UIElement e in new UIElement[] { type, name, target, port, method, status, redirects, keyword, absent, dnsExpected })
            EditorHost.Children.Add(e);
        EditorHost.Children.Add(Section("Where it is checked"));
        foreach (UIElement e in new UIElement[] { host, suggestion, container, dual, hostCmd }) EditorHost.Children.Add(e);
        EditorHost.Children.Add(Section("Timing and targets"));
        var grid = new Grid { ColumnSpacing = 10, RowSpacing = 10 };
        grid.ColumnDefinitions.Add(new ColumnDefinition());
        grid.ColumnDefinitions.Add(new ColumnDefinition());
        grid.RowDefinitions.Add(new RowDefinition());
        grid.RowDefinitions.Add(new RowDefinition());
        Place(grid, interval, 0, 0); Place(grid, timeout, 0, 1); Place(grid, sla, 1, 0); Place(grid, slow, 1, 1);
        EditorHost.Children.Add(grid);
        EditorHost.Children.Add(notify);
        EditorHost.Children.Add(PageKit.Text("An incident opens after 2 failed checks in a row and closes after 2 good ones.", 12, fg: PageKit.Muted));
        EditorHost.Children.Add(test);
        EditorHost.Children.Add(testResult);
        EditorHost.Children.Add(error);
        var buttons = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        buttons.Children.Add(save);
        buttons.Children.Add(cancel);
        EditorHost.Children.Add(buttons);
        UpdateFields();
        name.Focus(FocusState.Programmatic);
    }

    private static void CopyInto(MonitorDefinition from, MonitorDefinition to)
    {
        to.Kind = from.Kind; to.Name = from.Name; to.Target = from.Target; to.Port = from.Port; to.Method = from.Method;
        to.ExpectedStatus = from.ExpectedStatus; to.FollowRedirects = from.FollowRedirects; to.Keyword = from.Keyword; to.KeywordAbsent = from.KeywordAbsent;
        to.DnsExpected = from.DnsExpected; to.HostId = from.HostId; to.ContainerName = from.ContainerName; to.AlsoCheckFromHost = from.AlsoCheckFromHost;
        to.IntervalSeconds = from.IntervalSeconds; to.TimeoutSeconds = from.TimeoutSeconds; to.SlaTarget = from.SlaTarget; to.DegradedP95Ms = from.DegradedP95Ms; to.Notify = from.Notify;
    }

    private static TextBlock Section(string text) => new() { Text = text, Style = (Style)Application.Current.Resources["SectionLabelStyle"], Margin = new Thickness(0, 6, 0, 0) };

    private static void Place(Grid g, FrameworkElement e, int row, int col)
    {
        Grid.SetRow(e, row);
        Grid.SetColumn(e, col);
        g.Children.Add(e);
    }

    private static UIElement ResultLine(string vantage, CheckResult r)
    {
        var line = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
        MonitorHealth h = r.Skipped ? MonitorHealth.Pending : r.Success ? MonitorHealth.Up : MonitorHealth.Down;
        line.Children.Add(new FontIcon { Glyph = r.Skipped ? "" : r.Success ? "" : "", FontSize = 12, Foreground = StatusBrush(h) });
        line.Children.Add(new TextBlock { Text = $"{vantage}: {(r.Skipped ? "skipped" : r.Success ? "OK" : "Failed")} · {r.Message}{(r.Success ? " · " + MonitorFormat.Ms(r.LatencyMs) : "")}", FontSize = 12, TextWrapping = TextWrapping.Wrap });
        return line;
    }

    // ---------------- Import from hosts ----------------

    private async Task ShowImportAsync(bool demo = false)
    {
        var hosts = App.ViewModel.AllHosts.Where(h => h.Config.Enabled && h.IsOnline).ToList();
        var status = new TextBlock { Text = demo ? "Debug: sample discovery output." : $"Looking at {hosts.Count} online host(s): web server sites, Traefik labels and published container ports (read-only).", TextWrapping = TextWrapping.Wrap, FontSize = 12 };
        var list = new StackPanel { Spacing = 4 };
        var panel = new StackPanel { Spacing = 10, MinWidth = 520 };
        panel.Children.Add(status);
        panel.Children.Add(new ScrollViewer { Content = list, MaxHeight = 380 });
        var dialog = new ContentDialog { XamlRoot = XamlRoot, Title = "Import from hosts", Content = panel, PrimaryButtonText = "Create monitors", CloseButtonText = "Cancel", DefaultButton = ContentDialogButton.Primary, IsPrimaryButtonEnabled = false };
        var picks = new List<(CheckBox Box, ImportCandidate C, Guid HostId)>();
        Task<ContentDialogResult> shown = DialogGate.ShowAsync(dialog);

        var existing = Service.Items.Select(i => ServiceImport.KeyFor(i.Definition.Kind, i.Definition.Target, i.Definition.Port)).ToHashSet();
        int skipped = 0;
        List<string> unread = App.ViewModel.AllHosts.Where(h => h.Config.Enabled && !h.IsOnline).Select(h => h.Name).ToList();
        if (demo)
        {
            Guid hid = hosts.FirstOrDefault()?.Id ?? Guid.Empty;
            const string sample = "@@NGINX\nserver {\nlisten 443 ssl;\nserver_name shop.example.com;\n@@DOCKER\ngitea|0.0.0.0:3000->3000/tcp|traefik.http.routers.git.rule=Host(`git.example.com`)\npostgres|0.0.0.0:5432->5432/tcp|\n@@END";
            foreach (ImportCandidate c in ServiceImport.Parse(sample, "203.0.113.10")) AddPick(c, hid, "web-01");
        }
        else
        {
            foreach (HostCardViewModel h in hosts)
            {
                try
                {
                    var r = await PageKit.Quiet(h, ServiceImport.Script, 45, elevate: true);
                    if (!r.StdOut.Contains("@@END", StringComparison.Ordinal)) unread.Add(h.Name);
                    foreach (ImportCandidate c in ServiceImport.Parse(r.StdOut, h.Config.Hostname)) AddPick(c, h.Id, h.Name);
                }
                catch (Exception ex)
                {
                    list.Children.Add(PageKit.Text($"{h.Name}: could not read services ({PageKit.Why(ex)})", 12, fg: PageKit.Warn));
                }
            }
        }

        void AddPick(ImportCandidate c, Guid hostId, string hostName)
        {
            if (existing.Contains(c.Key) || picks.Any(p => p.C.Key == c.Key)) { skipped++; return; }
            var box = new CheckBox { IsChecked = true, Content = $"{c.Name} · {(c.Kind == MonitorKind.Tcp ? $"TCP {c.Target}:{c.Port}" : c.Target)}" };
            ToolTipService.SetToolTip(box, $"{c.Source} on {hostName}{(c.ContainerName is null ? "" : $", container {c.ContainerName}")}");
            picks.Add((box, c, hostId));
            list.Children.Add(box);
        }

        string missing = demo || unread.Count == 0 ? "" : $"Could not read {string.Join(", ", unread)}. ";
        bool nothingRead = !demo && unread.Count > 0 && unread.Count >= App.ViewModel.AllHosts.Count(h => h.Config.Enabled);
        status.Text = nothingRead && picks.Count == 0 ? missing + "Try again when a server can be reached."
            : missing + (picks.Count == 0
            ? $"Nothing new found{(skipped > 0 ? $" ({skipped} already monitored)" : "")}. Import looks for nginx, Apache and Caddy sites, Traefik Host() labels and container ports published on a public address; SSH is never added because Fleet already checks it."
            : $"Found {picks.Count} service(s){(skipped > 0 ? $"; {skipped} already monitored were skipped" : "")}. New monitors check from this PC and from their host.");
        dialog.IsPrimaryButtonEnabled = picks.Count > 0;
        if (await shown != ContentDialogResult.Primary) return;
        foreach ((CheckBox box, ImportCandidate c, Guid hostId) in picks.Where(p => p.Box.IsChecked == true))
            Service.Add(new MonitorDefinition
            {
                Name = c.Name,
                Kind = c.Kind,
                Target = c.Target,
                Port = c.Port,
                HostId = hostId == Guid.Empty ? null : hostId,
                ContainerName = c.ContainerName
            });
    }
}
