using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Controls.Primitives;
using OpsDesk.App.ViewModels;
using OpsDesk.Core.Monitoring;

namespace OpsDesk.App.Views;

/// <summary>Alerts centre: monitor incidents with live duration and Open / Acknowledge / Snooze / Add note. Resolved ones move to history.</summary>
public sealed partial class AlertsPage
{
    private bool _monitorsOnly = true;
    private DispatcherTimer? _incidentTimer;

    private void AttachIncidents()
    {
        App.Monitors.Changed += OnMonitorsChanged;
        if (_incidentTimer is null)
        {
            _incidentTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(30) };
            _incidentTimer.Tick += (_, _) => RenderIncidents();
        }
        _incidentTimer.Start();
        RenderIncidents();
    }

    private void DetachIncidents()
    {
        App.Monitors.Changed -= OnMonitorsChanged;
        _incidentTimer?.Stop();
    }

    private void OnMonitorsChanged() => DispatcherQueue.TryEnqueue(RenderIncidents);

    private void RenderIncidents()
    {
        if (IncidentsPanel is null) return;
        IncidentsPanel.Children.Clear();
        DateTimeOffset now = DateTimeOffset.UtcNow;

        var head = new Grid { ColumnSpacing = 8 };
        head.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        head.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        head.Children.Add(new TextBlock { Text = "Incidents", Style = (Style)Application.Current.Resources["SectionLabelStyle"], VerticalAlignment = VerticalAlignment.Center });
        var monitorsChip = new ToggleButton { Content = "Only monitors", IsChecked = _monitorsOnly, Padding = new Thickness(10, 2, 10, 2) };
        ToolTipService.SetToolTip(monitorsChip, "Show only uptime monitor incidents");
        monitorsChip.Click += (_, _) => { _monitorsOnly = monitorsChip.IsChecked == true; RenderIncidents(); };
        Grid.SetColumn(monitorsChip, 1);
        head.Children.Add(monitorsChip);
        IncidentsPanel.Children.Add(head);

        var monitors = App.Monitors.Items.ToDictionary(m => m.Definition.Id);
        var open = App.Monitors.Incidents.Where(i => i.IsOpen && monitors.ContainsKey(i.MonitorId)).OrderBy(i => i.IsOutage ? 0 : 1).ThenBy(i => i.StartUtc).ToList();
        var resolved = App.Monitors.Incidents.Where(i => !i.IsOpen && i.EndUtc > now.AddDays(-7)).OrderByDescending(i => i.EndUtc).Take(10).ToList();

        if (open.Count == 0)
            IncidentsPanel.Children.Add(PageKit.Text("No open incidents. A monitor opens one after 2 failed checks in a row and closes it after 2 good ones.", 12, fg: PageKit.Muted));
        foreach (Incident i in open) IncidentsPanel.Children.Add(BuildIncident(i, monitors.GetValueOrDefault(i.MonitorId), now, live: true));

        if (resolved.Count > 0)
        {
            var history = new StackPanel { Spacing = 6 };
            foreach (Incident i in resolved) history.Children.Add(BuildIncident(i, monitors.GetValueOrDefault(i.MonitorId), now, live: false));
            IncidentsPanel.Children.Add(new Expander { Header = $"Resolved in the last 7 days ({resolved.Count})", Content = history, HorizontalAlignment = HorizontalAlignment.Stretch, HorizontalContentAlignment = HorizontalAlignment.Stretch });
        }
        if (!_monitorsOnly)
            IncidentsPanel.Children.Add(PageKit.Text("Host and metric alerts are listed under Recent events below.", 12, fg: PageKit.Muted));
    }

    private UIElement BuildIncident(Incident i, MonitorItem? m, DateTimeOffset now, bool live)
    {
        string name = m?.Definition.Name ?? "Deleted monitor";
        string host = m?.Definition.HostId is { } hid ? App.ViewModel.AllHosts.FirstOrDefault(h => h.Id == hid)?.Name ?? "" : "";
        var grid = new Grid { ColumnSpacing = 10 };
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(96) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        var sev = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6, VerticalAlignment = VerticalAlignment.Top };
        MonitorHealth health = !live ? MonitorHealth.Up : i.IsOutage ? MonitorHealth.Down : MonitorHealth.Degraded;
        sev.Children.Add(new FontIcon { Glyph = live ? (i.IsOutage ? "" : "") : "", FontSize = 12, Foreground = MonitorsPage.StatusBrush(health) });
        sev.Children.Add(new TextBlock { Text = !live ? "Resolved" : i.IsOutage ? "Critical" : "Warning", FontSize = 12, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold });
        grid.Children.Add(sev);

        var text = new StackPanel { Spacing = 2 };
        text.Children.Add(new TextBlock { Text = string.IsNullOrEmpty(host) ? name : $"{name} · {host}", FontWeight = Microsoft.UI.Text.FontWeights.SemiBold, TextTrimming = TextTrimming.CharacterEllipsis });
        string state = i.AcknowledgedUtc is not null ? " · acknowledged" : i.SnoozedUntilUtc > now ? $" · snoozed until {i.SnoozedUntilUtc.Value.LocalDateTime:t}" : "";
        var meta = new TextBlock
        {
            Text = $"{MonitorDiagnosis.Label(i.Diagnosis)} · {i.FirstCause} · started {i.StartUtc.LocalDateTime:g} · {(live ? "ongoing " : "lasted ")}{MonitorFormat.Duration(i.Duration(now))}{state}",
            FontSize = 12,
            Foreground = PageKit.Muted,
            TextWrapping = TextWrapping.Wrap
        };
        ToolTipService.SetToolTip(meta, $"Detected from {i.DetectedFrom}");
        text.Children.Add(meta);
        if (!string.IsNullOrWhiteSpace(i.Note)) text.Children.Add(new TextBlock { Text = "Note: " + i.Note, FontSize = 12, TextWrapping = TextWrapping.Wrap });
        Grid.SetColumn(text, 1);
        grid.Children.Add(text);

        var actions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 4, VerticalAlignment = VerticalAlignment.Top };
        Button Btn(string label, Action a, string what)
        {
            var b = new Button { Content = label, Padding = new Thickness(8, 2, 8, 2) };
            Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(b, $"{what} for {name}");
            b.Click += (_, _) => a();
            actions.Children.Add(b);
            return b;
        }
        if (m is not null) Btn("Open", () => App.MainWindowInstance?.NavigateTo("monitors", m.Definition.Id), "Open monitor");
        if (live)
        {
            Btn("Acknowledge", () => App.Monitors.Acknowledge(i, "From the Alerts page"), "Acknowledge incident").IsEnabled = i.AcknowledgedUtc is null;
            Btn("Snooze 1h", () => App.Monitors.Snooze(i, TimeSpan.FromHours(1), "From the Alerts page"), "Snooze incident");
        }
        Btn("Note…", () => UiSafe.Fire(EditNoteAsync(i), "IncidentNote"), "Add note");
        Grid.SetColumn(actions, 2);
        grid.Children.Add(actions);
        return grid;
    }

    private async Task EditNoteAsync(Incident i)
    {
        var box = new TextBox { AcceptsReturn = true, TextWrapping = TextWrapping.Wrap, MinHeight = 80, MaxLength = 500, Header = "Note (kept with the incident)", Text = i.Note };
        var dialog = new ContentDialog { XamlRoot = XamlRoot, Title = "Incident note", Content = box, PrimaryButtonText = "Save", CloseButtonText = "Cancel", DefaultButton = ContentDialogButton.Primary };
        if (await DialogGate.ShowAsync(dialog) == ContentDialogResult.Primary) App.Monitors.SetNote(i, box.Text.Trim());
    }
}
