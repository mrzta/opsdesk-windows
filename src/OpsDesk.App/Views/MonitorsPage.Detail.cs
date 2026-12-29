using System.Globalization;
using Microsoft.UI;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Shapes;
using OpsDesk.App.Theming;
using OpsDesk.App.ViewModels;
using OpsDesk.Core.Monitoring;
using Windows.Foundation;

namespace OpsDesk.App.Views;

/// <summary>Inline expanded panel: latency chart (24h/7d/30d, p50/p95, threshold, incidents, gaps, maintenance, PC and host series),
/// incidents, last response, config and SLA.</summary>
public sealed partial class MonitorDetailView : Grid
{
    public static readonly DependencyProperty ItemProperty = DependencyProperty.Register(nameof(Item), typeof(MonitorItem), typeof(MonitorDetailView),
        new PropertyMetadata(null, (d, _) => ((MonitorDetailView)d).Build()));

    public MonitorItem? Item
    {
        get => (MonitorItem?)GetValue(ItemProperty);
        set => SetValue(ItemProperty, value);
    }

    private TimeSpan _range = TimeSpan.FromHours(24);
    private Canvas _chart = new();

    public MonitorDetailView()
    {
        Padding = new Thickness(12, 4, 12, 16);
    }

    private static TextBlock Label(string t) => new() { Text = t, Style = (Style)Application.Current.Resources["SectionLabelStyle"] };
    private static TextBlock Small(string t, Brush? fg = null) => new() { Text = t, FontSize = 12, TextWrapping = TextWrapping.Wrap, Foreground = fg ?? ThemeBrushes.Get("TextFillColorPrimaryBrush"), IsTextSelectionEnabled = true };

    private static Border Panel(UIElement content) => new()
    {
        Background = ThemeBrushes.Get("CardBackgroundFillColorDefaultBrush"),
        BorderBrush = ThemeBrushes.Get("CardStrokeColorDefaultBrush"),
        BorderThickness = new Thickness(1),
        CornerRadius = new CornerRadius(6),
        Padding = new Thickness(14, 12, 14, 12),
        Child = content
    };

    private void Build()
    {
        Children.Clear();
        ColumnDefinitions.Clear();
        if (Item is not { } m) return;
        ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(2, GridUnitType.Star) });
        ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star), MinWidth = 260 });
        ColumnSpacing = 12;

        var left = new StackPanel { Spacing = 12 };
        // Chart
        var chartBox = new StackPanel { Spacing = 8 };
        var chartHead = new Grid();
        chartHead.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        chartHead.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        chartHead.Children.Add(Label("Response time"));
        var ranges = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 4 };
        foreach ((string text, TimeSpan span) in new[] { ("24h", TimeSpan.FromHours(24)), ("7d", TimeSpan.FromDays(7)), ("30d", TimeSpan.FromDays(30)) })
        {
            var b = new Microsoft.UI.Xaml.Controls.Primitives.ToggleButton { Content = text, IsChecked = span == _range, Padding = new Thickness(10, 2, 10, 2) };
            AutomationProperties.SetName(b, $"Show {text} of response times");
            b.Click += (_, _) => { _range = span; Build(); };
            ranges.Children.Add(b);
        }
        Grid.SetColumn(ranges, 1);
        chartHead.Children.Add(ranges);
        chartBox.Children.Add(chartHead);
        // A new one each time: the previous chart can still belong to its old frame, and an element with two parents ends the app.
        var chart = new Canvas { Height = 170 };
        chart.SizeChanged += (_, _) => { if (ReferenceEquals(chart, _chart)) DrawChart(); };
        _chart = chart;
        chartBox.Children.Add(chart);
        chartBox.Children.Add(Small("Solid: p95 from this PC · thin: p50 · dashed: from host · red band: incident · grey: no data (OpsDesk closed or PC asleep) · hatched: maintenance · line: degraded threshold", PageKit.Muted));
        left.Children.Add(Panel(chartBox));

        // Incidents
        var inc = new StackPanel { Spacing = 6 };
        inc.Children.Add(Label("Incidents (30 days)"));
        var list = App.Monitors.Incidents.Where(i => i.MonitorId == m.Definition.Id && (i.IsOpen || i.EndUtc > DateTimeOffset.UtcNow.AddDays(-30))).OrderByDescending(i => i.StartUtc).ToList();
        if (list.Count == 0) inc.Children.Add(Small("No incidents in 30 days.", PageKit.Muted));
        foreach (Incident i in list.Take(12)) inc.Children.Add(IncidentRow(m, i));
        left.Children.Add(Panel(inc));
        Children.Add(left);

        var right = new StackPanel { Spacing = 12 };
        // SLA
        var sla = new StackPanel { Spacing = 4 };
        sla.Children.Add(Label("SLA"));
        sla.Children.Add(Small($"Target {m.Definition.SlaTarget:0.###}% · actual 30 d {MonitorItem.Pct(m.Uptime30)}"));
        sla.Children.Add(Small(m.BudgetAllowedMin <= 0 ? "No error budget (100% target)" : $"Error budget: {m.BudgetText} (of {MonitorFormat.Minutes(m.BudgetAllowedMin)})",
            m.BudgetRemainingMin < m.BudgetAllowedMin * 0.25 ? new SolidColorBrush(Theming.StatusColors.Critical) : null));
        right.Children.Add(Panel(sla));

        // Last response
        var resp = new StackPanel { Spacing = 4 };
        resp.Children.Add(Label("Last response"));
        if (m.LastPc is { } pc)
        {
            resp.Children.Add(Small($"This PC · {pc.TimeUtc.LocalDateTime:G} · {(pc.Success ? "OK" : "Failed")} · {pc.Message} · {MonitorFormat.Ms(pc.LatencyMs)}"));
            if (m.LastHost is { } h) resp.Children.Add(Small(h.Skipped ? $"Host · {h.Message}" : $"Host · {h.TimeUtc.LocalDateTime:T} · {(h.Success ? "OK" : "Failed")} · {h.Message}"));
            if (!string.IsNullOrWhiteSpace(pc.Detail))
                resp.Children.Add(new TextBlock { Text = pc.Detail, FontFamily = new FontFamily("Cascadia Mono, Consolas"), FontSize = 11, TextWrapping = TextWrapping.Wrap, IsTextSelectionEnabled = true, MaxLines = 14, Foreground = PageKit.Muted });
            if (m.CertDays is { } d) resp.Children.Add(Small($"TLS certificate: {(d < 0 ? "expired" : $"{d} days left")} (details in Certs & DNS)"));
        }
        else resp.Children.Add(Small("Not checked yet.", PageKit.Muted));
        right.Children.Add(Panel(resp));

        // Config
        MonitorDefinition def = m.Definition;
        var cfg = new StackPanel { Spacing = 3 };
        cfg.Children.Add(Label("Configuration"));
        cfg.Children.Add(Small($"{m.TypeName} · {def.Describe()}"));
        cfg.Children.Add(Small($"Every {def.IntervalSeconds}s · timeout {def.TimeoutSeconds}s · incident after 2 failures, closed after 2 successes"));
        string expected = def.Kind switch
        {
            MonitorKind.Http => def.ExpectedStatus > 0 ? $"Expect HTTP {def.ExpectedStatus}" : "Expect HTTP 200–399",
            MonitorKind.Keyword => $"Keyword \"{def.Keyword}\" {(def.KeywordAbsent ? "absent" : "present")}",
            MonitorKind.Dns => string.IsNullOrWhiteSpace(def.DnsExpected) ? "Must resolve" : $"Must resolve to {def.DnsExpected}",
            MonitorKind.Tcp => "Port must accept connections",
            _ => "Reply expected"
        };
        cfg.Children.Add(Small(expected));
        cfg.Children.Add(Small($"SLA {def.SlaTarget:0.###}% · degraded when p95 > {MonitorFormat.Ms(def.DegradedP95Ms)} for 15 min"));
        cfg.Children.Add(Small("Notifications: " + def.Notify switch { MonitorNotifyMode.CriticalOnly => "Critical only", MonitorNotifyMode.Off => "Off", _ => "Default" }));
        cfg.Children.Add(Small(def.DualVantage ? "Also checked from host (15 s after this PC):" : def.HostId is null ? "Checked from this PC only (not linked to a host)" : "Checked from this PC only (host check turned off)"));
        if (def.DualVantage)
            cfg.Children.Add(new TextBlock { Text = HostSideCheck.Describe(def), FontFamily = new FontFamily("Cascadia Mono, Consolas"), FontSize = 11, TextWrapping = TextWrapping.Wrap, IsTextSelectionEnabled = true });
        right.Children.Add(Panel(cfg));
        SetColumn(right, 1);
        Children.Add(right);
    }

    private UIElement IncidentRow(MonitorItem m, Incident i)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        var g = new Grid { ColumnSpacing = 8 };
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        string ack = i.AcknowledgedUtc is not null ? " · acknowledged" : i.SnoozedUntilUtc > now ? " · snoozed" : "";
        var t = Small($"{(i.IsOpen ? "Ongoing · " : "")}{i.StartUtc.LocalDateTime:g} · {MonitorFormat.Duration(i.Duration(now))} · {i.FirstCause} · from {i.DetectedFrom} · {MonitorDiagnosis.Label(i.Diagnosis)}{ack}" +
            (string.IsNullOrWhiteSpace(i.Note) ? "" : $"\nNote: {i.Note}"), i.IsOpen ? new SolidColorBrush(i.IsOutage ? Theming.StatusColors.Critical : Theming.StatusColors.Warning) : null);
        g.Children.Add(t);
        var actions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 4 };
        if (i.IsOpen && i.AcknowledgedUtc is null)
        {
            var ackBtn = new HyperlinkButton { Content = "Acknowledge", Padding = new Thickness(4, 0, 4, 0), FontSize = 12 };
            ackBtn.Click += (_, _) => { App.Monitors.Acknowledge(i, "From the Monitors page"); Build(); };
            actions.Children.Add(ackBtn);
        }
        var note = new HyperlinkButton { Content = "Note…", Padding = new Thickness(4, 0, 4, 0), FontSize = 12 };
        AutomationProperties.SetName(note, "Edit incident note");
        note.Click += (_, _) => UiSafe.Fire(EditNoteAsync(i), "MonitorIncidentNote");
        actions.Children.Add(note);
        SetColumn(actions, 1);
        g.Children.Add(actions);
        return g;
    }

    private async Task EditNoteAsync(Incident i)
    {
        var box = new TextBox { AcceptsReturn = true, TextWrapping = TextWrapping.Wrap, MinHeight = 80, MaxLength = 500, Header = "Note (kept with the incident)", Text = i.Note };
        var dialog = new ContentDialog { XamlRoot = XamlRoot, Title = "Incident note", Content = box, PrimaryButtonText = "Save", CloseButtonText = "Cancel", DefaultButton = ContentDialogButton.Primary };
        if (await DialogGate.ShowAsync(dialog) == ContentDialogResult.Primary) { App.Monitors.SetNote(i, box.Text.Trim()); Build(); }
    }

    private void DrawChart()
    {
        _chart.Children.Clear();
        if (Item is not { } m || _chart.ActualWidth < 50) return;
        double W = _chart.ActualWidth, H = _chart.ActualHeight, left = 44, bottom = 18, top = 6;
        double plotW = W - left - 4, plotH = H - bottom - top;
        DateTimeOffset now = DateTimeOffset.UtcNow, from = now - _range;
        const int slots = 72;
        double slotSpan = _range.TotalSeconds / slots;
        double X(DateTimeOffset t) => left + Math.Clamp((t - from).TotalSeconds / _range.TotalSeconds, 0, 1) * plotW;

        var pc = new List<int>[slots];
        var host = new List<int>[slots];
        var maint = new bool[slots];
        for (int s = 0; s < slots; s++) { pc[s] = []; host[s] = []; }
        foreach (CheckResult r in m.History)
        {
            if (r.TimeUtc < from) continue;
            int s = Math.Clamp((int)((r.TimeUtc - from).TotalSeconds / slotSpan), 0, slots - 1);
            if (r.Maintenance) { maint[s] = true; continue; }
            if (!r.Success || r.Skipped) continue;
            (r.Vantage == CheckVantage.Pc ? pc[s] : host[s]).Add(r.LatencyMs);
        }
        // Older than the raw window: use the 5-minute buckets.
        foreach (MonitorBucket b in m.Buckets.Where(b => b.StartUtc >= from && b.Vantage == CheckVantage.Pc))
        {
            int s = Math.Clamp((int)((b.StartUtc - from).TotalSeconds / slotSpan), 0, slots - 1);
            if (pc[s].Count == 0 && b.P95Ms > 0) { pc[s].Add(b.AvgMs); pc[s].Add(b.P95Ms); }
            if (b.Maintenance > 0 && b.Up + b.Down + b.Degraded == 0) maint[s] = true;
        }

        var p95 = pc.Select(l => MonitorStats.Percentile(l, 95)).ToArray();
        var p50 = pc.Select(l => MonitorStats.Percentile(l, 50)).ToArray();
        var hp = host.Select(l => MonitorStats.Percentile(l, 50)).ToArray();
        int max = new[] { p95.Where(v => v is not null).Select(v => v!.Value).DefaultIfEmpty(0).Max(), hp.Where(v => v is not null).Select(v => v!.Value).DefaultIfEmpty(0).Max(), m.Definition.DegradedP95Ms }.Max();
        max = (int)(Math.Ceiling(max * 1.15 / 100.0) * 100);
        double Y(int ms) => top + plotH - ms * plotH / Math.Max(1, max);

        // Bands: gaps, incidents, maintenance.
        foreach (MonitorGap g in App.Monitors.Gaps.Where(g => g.EndUtc > from))
            AddBand(X(g.StartUtc < from ? from : g.StartUtc), X(g.EndUtc), new SolidColorBrush(Theming.StatusColors.Neutral) { Opacity = 0.25 }, top, plotH, $"No data: {g.Reason} ({g.StartUtc.LocalDateTime:t}–{g.EndUtc.LocalDateTime:t})");
        foreach (Incident i in App.Monitors.Incidents.Where(i => i.MonitorId == m.Definition.Id && (i.EndUtc ?? now) > from))
            AddBand(X(i.StartUtc < from ? from : i.StartUtc), X(i.EndUtc ?? now), new SolidColorBrush(i.IsOutage ? Theming.StatusColors.Critical : Theming.StatusColors.Warning) { Opacity = 0.22 }, top, plotH,
                $"Incident: {i.FirstCause} · {MonitorDiagnosis.Label(i.Diagnosis)} · {MonitorFormat.Duration(i.Duration(now))}");
        for (int s = 0; s < slots; s++)
            if (maint[s]) AddBand(left + s * plotW / slots, left + (s + 1) * plotW / slots, new SolidColorBrush(Theming.StatusColors.Neutral) { Opacity = 0.45 }, top, plotH, "Maintenance");

        // Axes and threshold.
        Brush muted = PageKit.Muted;
        _chart.Children.Add(new Line { X1 = left, X2 = left + plotW, Y1 = top + plotH, Y2 = top + plotH, Stroke = muted, StrokeThickness = 0.5 });
        foreach (int tick in new[] { 0, max / 2, max })
        {
            var tb = new TextBlock { Text = MonitorFormat.Ms(tick), FontSize = 10, Foreground = muted };
            Canvas.SetLeft(tb, 0);
            Canvas.SetTop(tb, Y(tick) - 7);
            _chart.Children.Add(tb);
        }
        _chart.Children.Add(new Line { X1 = left, X2 = left + plotW, Y1 = Y(m.Definition.DegradedP95Ms), Y2 = Y(m.Definition.DegradedP95Ms), Stroke = new SolidColorBrush(Theming.StatusColors.Warning), StrokeThickness = 1, StrokeDashArray = new DoubleCollection { 4, 3 } });
        string fmt = _range.TotalDays > 1.5 ? "d MMM" : "HH:mm";
        for (int k = 0; k <= 4; k++)
        {
            DateTimeOffset t = from + _range * (k / 4.0);
            var tb = new TextBlock { Text = t.LocalDateTime.ToString(fmt, CultureInfo.CurrentCulture), FontSize = 10, Foreground = muted };
            Canvas.SetLeft(tb, Math.Min(W - 40, left + plotW * k / 4.0 - (k == 0 ? 0 : 16)));
            Canvas.SetTop(tb, top + plotH + 3);
            _chart.Children.Add(tb);
        }

        AddSeries(p95, slots, left, plotW, Y, new SolidColorBrush(Theming.StatusColors.Ok), 2, null);
        AddSeries(p50, slots, left, plotW, Y, new SolidColorBrush(Theming.StatusColors.Ok) { Opacity = 0.6 }, 1, null);
        if (m.Definition.DualVantage) AddSeries(hp, slots, left, plotW, Y, ThemeBrushes.Get("AccentTextFillColorPrimaryBrush"), 1.5, new DoubleCollection { 3, 2 });
    }

    private void AddBand(double x1, double x2, Brush fill, double top, double h, string tip)
    {
        var r = new Rectangle { Width = Math.Max(2, x2 - x1), Height = h, Fill = fill };
        ToolTipService.SetToolTip(r, tip);
        Canvas.SetLeft(r, x1);
        Canvas.SetTop(r, top);
        _chart.Children.Add(r);
    }

    private void AddSeries(int?[] values, int slots, double left, double plotW, Func<int, double> y, Brush stroke, double thickness, DoubleCollection? dash)
    {
        Polyline? line = null;
        for (int s = 0; s < slots; s++)
        {
            if (values[s] is not { } v) { line = null; continue; }
            if (line is null)
            {
                line = new Polyline { Stroke = stroke, StrokeThickness = thickness, StrokeLineJoin = PenLineJoin.Round };
                if (dash is not null) line.StrokeDashArray = dash;
                _chart.Children.Add(line);
            }
            line.Points.Add(new Point(left + (s + 0.5) * plotW / slots, y(v)));
        }
    }
}
