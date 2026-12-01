using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using OpsDesk.Core.Storage;

namespace OpsDesk.App.Views;

/// <summary>Retention pickers for locally stored history; shared by Settings and the setup wizard.</summary>
public static class RetentionPanel
{
    public static StackPanel Build()
    {
        var panel = new StackPanel { Spacing = 10 };
        panel.Children.Add(PageKit.Text("How long OpsDesk keeps history on this PC. Nothing leaves your machine. Shortening a period deletes older data at the next cleanup (every few hours, or press Clean up now).", 12, fg: PageKit.Muted));

        RetentionSettings s = App.Retention.Settings;
        var status = PageKit.Text("", 12, fg: PageKit.Muted);

        void UpdateStatus()
        {
            long total = App.History.DiskBytes() + App.Monitors.HistoryDiskBytes() + App.Activity.DiskBytes();
            status.Text = $"History on disk: {PageKit.Bytes(total)}";
        }

        ComboBox Picker(string header, Func<int> get, Action<int> set)
        {
            var box = new ComboBox { Header = header, HorizontalAlignment = HorizontalAlignment.Stretch };
            int current = RetentionSettings.Clamp(get());
            var values = RetentionSettings.Options.Contains(current) ? RetentionSettings.Options : RetentionSettings.Options.Append(current).OrderBy(x => x).ToArray();
            foreach (int d in values) box.Items.Add(new ComboBoxItem { Content = RetentionSettings.Describe(d), Tag = d });
            box.SelectedIndex = Array.IndexOf(values, current);
            box.SelectionChanged += (_, _) =>
            {
                if (box.SelectedItem is not ComboBoxItem { Tag: int days }) return;
                set(days);
                App.Retention.Save();
            };
            return box;
        }

        panel.Children.Add(Picker("Server metrics (CPU, memory, disk, network charts)", () => s.MetricsDays, d => s.MetricsDays = d));
        panel.Children.Add(Picker("Monitor results (uptime, latency, beat strip)", () => s.MonitorDays, d => s.MonitorDays = d));
        panel.Children.Add(Picker("Activity log (actions run against hosts)", () => s.ActivityDays, d => s.ActivityDays = d));

        var clean = new Button { Content = "Clean up now" };
        clean.Click += (_, _) =>
        {
            App.History.Prune();
            App.Activity.Prune();
            App.Monitors.PruneHistory();
            UpdateStatus();
        };
        var row = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 12, VerticalAlignment = VerticalAlignment.Center };
        row.Children.Add(clean);
        row.Children.Add(status);
        panel.Children.Add(row);
        UpdateStatus();
        return panel;
    }
}
