using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using OpsDesk.App.ViewModels;

namespace OpsDesk.App.Views;

/// <summary>"Monitors" section on Host detail: the uptime monitors linked to this host, problems first.</summary>
public sealed partial class HostDetailPage
{
    private void RenderMonitors()
    {
        if (MonitorsPanel is null || Host is null) return;
        MonitorsPanel.Children.Clear();
        var linked = App.Monitors.Items.Where(m => m.Definition.HostId == Host.Id).OrderBy(m => m.SortRank).ThenBy(m => m.Definition.Name).ToList();
        MonitorsCard.Visibility = linked.Count == 0 ? Visibility.Collapsed : Visibility.Visible;
        if (linked.Count == 0) return;

        var header = new Grid();
        header.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        header.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        header.Children.Add(new TextBlock { Text = "Monitors", Style = (Style)Application.Current.Resources["SectionLabelStyle"] });
        var open = new HyperlinkButton { Content = "Open Monitors", Padding = new Thickness(4, 0, 4, 0) };
        open.Click += (_, _) => App.MainWindowInstance?.NavigateTo("monitors");
        Grid.SetColumn(open, 1);
        header.Children.Add(open);
        MonitorsPanel.Children.Add(header);

        foreach (MonitorItem m in linked)
        {
            var row = new Grid { ColumnSpacing = 10 };
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(110) });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            var status = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
            status.Children.Add(new FontIcon { Glyph = m.StatusGlyph, FontSize = 12, Foreground = MonitorsPage.StatusBrush(m.Health) });
            status.Children.Add(new TextBlock { Text = m.StatusWord, FontSize = 12 });
            row.Children.Add(status);
            var name = new HyperlinkButton { Content = $"{m.Definition.Name} · {m.TypeName}", Padding = new Thickness(0), FontSize = 12 };
            Guid id = m.Definition.Id;
            name.Click += (_, _) => App.MainWindowInstance?.NavigateTo("monitors", id);
            AutomationPropertiesHelper.SetName(name, $"Open monitor {m.Definition.Name}");
            Grid.SetColumn(name, 1);
            row.Children.Add(name);
            var up = new TextBlock { Text = $"{m.UptimeText} · p95 {m.P95Text}", FontSize = 12, Foreground = PageKit.Muted, VerticalAlignment = VerticalAlignment.Center };
            ToolTipService.SetToolTip(up, "Uptime 24 h · 7 d · 30 d, response time p95 over 24 h");
            Grid.SetColumn(up, 2);
            row.Children.Add(up);
            MonitorsPanel.Children.Add(row);
        }
    }
}

internal static class AutomationPropertiesHelper
{
    public static void SetName(DependencyObject d, string name) => Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(d, name);
}
