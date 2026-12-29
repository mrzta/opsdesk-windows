using System.ComponentModel;
using Microsoft.UI;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Shapes;
using OpsDesk.App.ViewModels;
using OpsDesk.Core.Monitoring;
using Windows.Foundation;

namespace OpsDesk.App.Views;

/// <summary>Host (or type) header inside the flat monitor list.</summary>
public sealed class MonitorGroupRow(string title)
{
    public string Title { get; } = title;
    public override string ToString() => Title;
}

/// <summary>The inline expanded panel that follows its monitor row.</summary>
public sealed class MonitorDetailRow(MonitorItem item)
{
    public MonitorItem Item { get; } = item;
    public override string ToString() => $"Details of {Item.Definition.Name}";
}

public sealed class MonitorRowSelector : DataTemplateSelector
{
    public DataTemplate? Group { get; set; }
    public DataTemplate? Monitor { get; set; }
    public DataTemplate? Detail { get; set; }

    protected override DataTemplate? SelectTemplateCore(object item) => item switch
    {
        MonitorGroupRow => Group,
        MonitorDetailRow => Detail,
        _ => Monitor
    };

    protected override DataTemplate? SelectTemplateCore(object item, DependencyObject container) => SelectTemplateCore(item);
}

/// <summary>Shared column layout of the header and every row, so they always line up.</summary>
internal static class MonitorColumns
{
    public static bool Narrow
    {
        get;
        set
        {
            if (field == value) return;
            field = value;
            Changed?.Invoke();
        }
    }

    /// <summary>The list reuses its rows, so the ones it has must follow the header.</summary>
    public static event Action? Changed;

    public static readonly string[] Headers = ["Status", "Monitor", "Host / container", "Uptime 24h · 7d · 30d", "Response 24h · p95", "Last 90 checks", "Last check", ""];

    public static void Apply(Grid g)
    {
        g.ColumnDefinitions.Clear();
        g.ColumnSpacing = 12;
        double[] fixedW = [100, -1.3, Narrow ? 0 : 130, 150, Narrow ? 0 : 120, -1, 96, 72];
        foreach (double w in fixedW)
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = w < 0 ? new GridLength(-w, GridUnitType.Star) : new GridLength(w), MinWidth = w == -1 ? 120 : 0 });
    }
}

/// <summary>One dense 44 px monitor row. Built in code and updated in place when the item changes (rows are recycled).</summary>
public sealed partial class MonitorRowView : Grid
{
    public static readonly DependencyProperty ItemProperty = DependencyProperty.Register(nameof(Item), typeof(MonitorItem), typeof(MonitorRowView),
        new PropertyMetadata(null, (d, e) => ((MonitorRowView)d).OnItemChanged(e.OldValue as MonitorItem, e.NewValue as MonitorItem)));

    public MonitorItem? Item
    {
        get => (MonitorItem?)GetValue(ItemProperty);
        set => SetValue(ItemProperty, value);
    }

    private readonly FontIcon _statusIcon = new() { FontSize = 13 };
    private readonly TextBlock _statusWord = new() { FontSize = 13, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold, VerticalAlignment = VerticalAlignment.Center };
    private readonly FontIcon _typeIcon = new() { FontSize = 12, Foreground = PageKit.Muted };
    private readonly TextBlock _name = new() { FontSize = 13, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold, TextTrimming = TextTrimming.CharacterEllipsis };
    private readonly TextBlock _target = new() { FontSize = 11, Foreground = PageKit.Muted, TextTrimming = TextTrimming.CharacterEllipsis };
    private readonly HyperlinkButton _tls = new() { Padding = new Thickness(4, 0, 4, 0), FontSize = 11, Visibility = Visibility.Collapsed };
    private readonly HyperlinkButton _host = new() { Padding = new Thickness(0), FontSize = 12, HorizontalAlignment = HorizontalAlignment.Left };
    private readonly TextBlock _uptime = new() { FontSize = 12, VerticalAlignment = VerticalAlignment.Center, TextTrimming = TextTrimming.CharacterEllipsis };
    private readonly Polyline _spark = new() { StrokeThickness = 1.5, Height = 18, Width = 64, Stretch = Stretch.None };
    private readonly TextBlock _p95 = new() { FontSize = 12, VerticalAlignment = VerticalAlignment.Center };
    private readonly Canvas _beats = new() { Height = 18, Background = new SolidColorBrush(Colors.Transparent) };
    private readonly TextBlock _beatLabel = new() { FontSize = 10, Foreground = PageKit.Muted };
    private readonly TextBlock _last = new() { FontSize = 12, TextTrimming = TextTrimming.CharacterEllipsis };
    private readonly TextBlock _interval = new() { FontSize = 11, Foreground = PageKit.Muted };
    private readonly Button _check = new() { Padding = new Thickness(6), Background = new SolidColorBrush(Colors.Transparent), BorderThickness = new Thickness(0) };
    private readonly Button _more = new() { Padding = new Thickness(6), Background = new SolidColorBrush(Colors.Transparent), BorderThickness = new Thickness(0) };

    /// <summary>Raised for the ⋯ menu and Check now; the page owns the actions.</summary>
    public static event Action<MonitorItem, string>? ActionRequested;

    public MonitorRowView()
    {
        Height = 44;
        MonitorColumns.Apply(this);
        Loaded += (_, _) =>
        {
            MonitorColumns.Changed -= ApplyColumns;
            MonitorColumns.Changed += ApplyColumns;
            ApplyColumns();
        };
        Unloaded += (_, _) => MonitorColumns.Changed -= ApplyColumns;

        var status = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6, VerticalAlignment = VerticalAlignment.Center };
        status.Children.Add(_statusIcon);
        status.Children.Add(_statusWord);
        Children.Add(status);

        var nameLine = new Grid { ColumnSpacing = 6 };
        nameLine.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        nameLine.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        nameLine.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        nameLine.Children.Add(_typeIcon);
        Grid.SetColumn(_name, 1);
        nameLine.Children.Add(_name);
        Grid.SetColumn(_tls, 2);
        nameLine.Children.Add(_tls);
        _tls.Click += (_, _) => App.MainWindowInstance?.NavigateTo("certs");
        var name = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
        name.Children.Add(nameLine);
        name.Children.Add(_target);
        Add(name, 1);

        _host.Click += (_, _) => { if (Item?.Definition.HostId is { } h) App.MainWindowInstance?.NavigateTo("hostdetail", $"overview:{h}"); };
        var host = new Grid { VerticalAlignment = VerticalAlignment.Center };
        host.Children.Add(_host);
        Add(host, 2);
        Add(_uptime, 3);

        var latency = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, VerticalAlignment = VerticalAlignment.Center };
        latency.Children.Add(_spark);
        latency.Children.Add(_p95);
        Add(latency, 4);

        var beats = new StackPanel { VerticalAlignment = VerticalAlignment.Center, Spacing = 2 };
        beats.Children.Add(_beats);
        beats.Children.Add(_beatLabel);
        _beats.SizeChanged += (_, _) => DrawBeats();
        Add(beats, 5);

        var last = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
        last.Children.Add(_last);
        last.Children.Add(_interval);
        Add(last, 6);

        _check.Content = new FontIcon { Glyph = "", FontSize = 14 };
        ToolTipService.SetToolTip(_check, "Check now (Ctrl+R)");
        _check.Click += (_, _) => { if (Item is { } i) ActionRequested?.Invoke(i, "check"); };
        _more.Content = new FontIcon { Glyph = "", FontSize = 14 };
        ToolTipService.SetToolTip(_more, "More actions");
        _more.Click += (_, _) => { if (Item is { } i) ActionRequested?.Invoke(i, "menu:" + GetHashCode()); };
        var actions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 2, VerticalAlignment = VerticalAlignment.Center, HorizontalAlignment = HorizontalAlignment.Right };
        actions.Children.Add(_check);
        actions.Children.Add(_more);
        Add(actions, 7);
    }

    /// <summary>The ⋯ button, so the page can anchor its menu flyout to the right row.</summary>
    public Button MoreButton => _more;

    private void Add(FrameworkElement e, int col)
    {
        SetColumn(e, col);
        Children.Add(e);
    }

    private void ApplyColumns() => MonitorColumns.Apply(this);

    private void OnItemChanged(MonitorItem? old, MonitorItem? now)
    {
        if (old is not null) old.PropertyChanged -= OnItemPropertyChanged;
        if (now is not null) now.PropertyChanged += OnItemPropertyChanged;
        Update();
    }

    private void OnItemPropertyChanged(object? sender, PropertyChangedEventArgs e) => DispatcherQueue?.TryEnqueue(Update);

    private void Update()
    {
        if (Item is not { } m) return;
        Brush status = MonitorsPage.StatusBrush(m.Health);
        _statusIcon.Glyph = m.StatusGlyph;
        _statusIcon.Foreground = status;
        _statusWord.Text = m.StatusWord;
        _typeIcon.Glyph = m.TypeGlyph;
        ToolTipService.SetToolTip(_typeIcon, m.TypeName);
        _name.Text = m.Definition.Name;
        _target.Text = m.OpenIncident is not null || m.IsSlow ? $"{m.DiagnosisText} · {m.TargetText}" : m.TargetText;
        ToolTipService.SetToolTip(_target, m.TargetText);
        _tls.Content = m.TlsBadge;
        _tls.Visibility = m.TlsBadge.Length == 0 ? Visibility.Collapsed : Visibility.Visible;
        ToolTipService.SetToolTip(_tls, "Certificate details in Certs & DNS");
        AutomationProperties.SetName(_tls, $"{m.TlsBadge}, open Certs & DNS");

        HostCardViewModel? host = m.Definition.HostId is { } hid ? App.ViewModel.AllHosts.FirstOrDefault(h => h.Id == hid) : null;
        _host.Content = host is null ? (m.Definition.HostId is null ? "Not linked" : "Removed host") : m.Definition.ContainerName is { Length: > 0 } c ? $"{host.Name} › {c}" : host.Name;
        _host.IsEnabled = host is not null;
        AutomationProperties.SetName(_host, host is null ? "Not linked to a host" : $"Open host {host.Name}");

        _uptime.Inlines.Clear();
        _uptime.Inlines.Add(new Microsoft.UI.Xaml.Documents.Run { Text = $"{MonitorItem.Pct(m.Uptime24)} · {MonitorItem.Pct(m.Uptime7)} · " });
        _uptime.Inlines.Add(new Microsoft.UI.Xaml.Documents.Run
        {
            Text = MonitorItem.Pct(m.Uptime30) + (m.Uptime30BelowSla ? " ▼" : ""),
            Foreground = m.Uptime30BelowSla ? new SolidColorBrush(Theming.StatusColors.Critical) : m.Uptime30 is null ? PageKit.Muted : new SolidColorBrush(Theming.StatusColors.Ok),
            FontWeight = Microsoft.UI.Text.FontWeights.SemiBold
        });
        ToolTipService.SetToolTip(_uptime, $"Uptime 24 h · 7 d · 30 d. SLA target {m.Definition.SlaTarget:0.###}%{(m.Uptime30BelowSla ? " (below target)" : "")}. Gaps and maintenance are not counted.");

        DrawSpark(m);
        _p95.Text = m.P95Text;
        ToolTipService.SetToolTip(_p95, m.P50 is { } p50 ? $"p50 {MonitorFormat.Ms(p50)} · p95 {m.P95Text} over 24 h" : "No successful checks in 24 h");
        _beatLabel.Text = m.Beats.Count == 0 ? "no checks yet" : $"{m.Beats.Count} checks · ~{MonitorFormat.Duration(TimeSpan.FromSeconds(m.Beats.Count * (double)m.Definition.IntervalSeconds))}";
        DrawBeats();
        _last.Text = m.LastCheckText;
        ToolTipService.SetToolTip(_last, m.LastCheckTooltip);
        _interval.Text = m.IntervalText;
        AutomationProperties.SetName(_check, $"Check {m.Definition.Name} now");
        AutomationProperties.SetName(_more, $"More actions for {m.Definition.Name}");
        AutomationProperties.SetName(this, $"{m.Definition.Name}, {m.StatusWord}, {m.TargetText}");
    }

    private void DrawSpark(MonitorItem m)
    {
        _spark.Points.Clear();
        IReadOnlyList<int> v = m.Sparkline;
        _spark.Stroke = MonitorsPage.StatusBrush(m.IsSlow ? MonitorHealth.Degraded : MonitorHealth.Up);
        if (v.Count < 2) return;
        int max = Math.Max(1, v.Max()), min = v.Min();
        double w = _spark.Width, h = _spark.Height - 2;
        for (int i = 0; i < v.Count; i++)
            _spark.Points.Add(new Point(i * w / (v.Count - 1), 1 + h - (max == min ? h / 2 : (v[i] - min) * h / (max - min))));
    }

    private static Brush HatchBrush()
    {
        var b = new LinearGradientBrush { StartPoint = new Point(0, 0), EndPoint = new Point(4, 4), MappingMode = BrushMappingMode.Absolute, SpreadMethod = GradientSpreadMethod.Repeat };
        Windows.UI.Color n = Theming.StatusColors.Neutral;
        b.GradientStops.Add(new GradientStop { Color = n, Offset = 0 });
        b.GradientStops.Add(new GradientStop { Color = n, Offset = 0.5 });
        b.GradientStops.Add(new GradientStop { Color = Colors.Transparent, Offset = 0.5 });
        b.GradientStops.Add(new GradientStop { Color = Colors.Transparent, Offset = 1 });
        return b;
    }

    private void DrawBeats()
    {
        _beats.Children.Clear();
        if (Item is not { } m || _beats.ActualWidth <= 0) return;
        const int slots = 90;
        // All of them always fit: in a narrow window the bars and the space between them get thinner.
        double pitch = _beats.ActualWidth / slots, gap = Math.Min(1.5, pitch * 0.4), w = pitch - gap;
        int offset = slots - m.Beats.Count;
        Brush up = new SolidColorBrush(Theming.StatusColors.Ok), down = new SolidColorBrush(Theming.StatusColors.Critical),
            deg = new SolidColorBrush(Theming.StatusColors.Warning), none = new SolidColorBrush(Theming.StatusColors.Neutral) { Opacity = 0.45 };
        Brush? hatch = null;
        for (int i = 0; i < slots; i++)
        {
            var r = new Rectangle { Width = w, Height = 18, RadiusX = 1, RadiusY = 1 };
            if (i < offset)
            {
                r.Fill = none;
                r.Opacity = 0.35;
            }
            else
            {
                BeatItem b = m.Beats[i - offset];
                r.Fill = b.Kind switch { BeatKind.Up => up, BeatKind.Down => down, BeatKind.Degraded => deg, BeatKind.Maintenance => hatch ??= HatchBrush(), _ => none };
                ToolTipService.SetToolTip(r, b.Tooltip);
            }
            Canvas.SetLeft(r, i * (w + gap));
            _beats.Children.Add(r);
        }
    }
}
