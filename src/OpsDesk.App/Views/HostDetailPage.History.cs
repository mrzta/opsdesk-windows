using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Shapes;
using OpsDesk.Core.History;
using Windows.UI;

namespace OpsDesk.App.Views;

public sealed partial class HostDetailPage
{
    private DispatcherTimer? _historyTimer;

    private void StartHistory()
    {
        RenderHistory();
        _historyTimer?.Stop();
        _historyTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(30) };
        _historyTimer.Tick += (_, _) => RenderHistory();
        _historyTimer.Start();
    }

    private void StopHistory()
    {
        _historyTimer?.Stop();
        _historyTimer = null;
    }

    private void OnHistoryWindowChanged(object sender, SelectionChangedEventArgs e)
    {
        if (HistoryPanel is not null) RenderHistory();
    }

    private TimeSpan HistoryWindow =>
        HistoryWindowCombo.SelectedItem is ComboBoxItem { Tag: string hours } && int.TryParse(hours, out int h)
            ? TimeSpan.FromHours(h)
            : TimeSpan.FromHours(6);

    private static readonly TimeSpan GapThreshold = TimeSpan.FromMinutes(3);

    private void RenderHistory()
    {
        TimeSpan window = HistoryWindow;
        IReadOnlyList<MetricSample> all = App.History.Query(Host.Id, window);
        int online = all.Count(s => s.Online);
        RenderMonitors();
        HistoryPanel.Children.Clear();

        if (online < 2)
        {
            HistoryPanel.Children.Add(new TextBlock
            {
                Text = "Collecting data… charts appear after a couple of minutes of live monitoring.",
                Style = (Style)Application.Current.Resources["CaptionTextStyle"]
            });
            return;
        }

        DateTimeOffset start = DateTimeOffset.UtcNow - window;
        AddChart("CPU", all, s => s.Cpu, 100, v => $"{v:0}%", Color.FromArgb(255, 59, 130, 246), start, window);
        AddChart("Memory", all, s => s.Mem, 100, v => $"{v:0}%", Color.FromArgb(255, 139, 92, 246), start, window);
        AddChart("Disk", all, s => s.Disk, 100, v => $"{v:0}%", Color.FromArgb(255, 245, 158, 11), start, window);
        AddChart("Network", all, s => s.Rx + s.Tx, null, FormatRate, Color.FromArgb(255, 16, 185, 129), start, window);
        AddChart("Load (1m)", all, s => s.Load1, null, v => v.ToString("0.00"), Color.FromArgb(255, 239, 68, 68), start, window);
        AddTimeAxis(all, start, window);
    }

    private static string AxisTime(DateTimeOffset t, TimeSpan window) =>
        t.ToLocalTime().ToString(window <= TimeSpan.FromHours(24) ? "HH:mm" : "ddd HH:mm");

    // Shared x-axis under the stack, plus a note when recorded history does not cover the whole window.
    private void AddTimeAxis(IReadOnlyList<MetricSample> all, DateTimeOffset start, TimeSpan window)
    {
        Grid axis = new();
        axis.ColumnDefinitions.Add(new ColumnDefinition());
        axis.ColumnDefinitions.Add(new ColumnDefinition());
        axis.ColumnDefinitions.Add(new ColumnDefinition());
        (string text, HorizontalAlignment align)[] ticks =
        [
            (AxisTime(start, window), HorizontalAlignment.Left),
            (AxisTime(start + window / 2, window), HorizontalAlignment.Center),
            ("now", HorizontalAlignment.Right),
        ];
        for (int i = 0; i < ticks.Length; i++)
        {
            TextBlock t = new() { Text = ticks[i].text, HorizontalAlignment = ticks[i].align, Style = (Style)Application.Current.Resources["CaptionTextStyle"], Opacity = 0.7 };
            Grid.SetColumn(t, i);
            axis.Children.Add(t);
        }

        HistoryPanel.Children.Add(axis);

        DateTimeOffset first = all[0].T;
        if (first - start > window * 0.1)
        {
            HistoryPanel.Children.Add(new TextBlock
            {
                Text = $"Recorded history starts {AxisTime(first, window)}; earlier time has no data (OpsDesk records while it is running). Gaps in a line mean the host was offline or OpsDesk was closed.",
                Style = (Style)Application.Current.Resources["CaptionTextStyle"],
                TextWrapping = TextWrapping.Wrap,
                Opacity = 0.7
            });
        }
        else
        {
            HistoryPanel.Children.Add(new TextBlock
            {
                Text = "Gaps in a line mean the host was offline or OpsDesk was closed.",
                Style = (Style)Application.Current.Resources["CaptionTextStyle"],
                Opacity = 0.7
            });
        }
    }

    private static string FormatRate(double bytesPerSec) => bytesPerSec switch
    {
        >= 1_048_576 => $"{bytesPerSec / 1_048_576:0.0} MB/s",
        >= 1024 => $"{bytesPerSec / 1024:0} KB/s",
        _ => $"{bytesPerSec:0} B/s"
    };

    private void AddChart(string label, IReadOnlyList<MetricSample> all, Func<MetricSample, double> pick, double? fixedMax,
        Func<double, string> format, Color color, DateTimeOffset start, TimeSpan window)
    {
        List<MetricSample> samples = all.Where(s => s.Online).ToList();
        double max = fixedMax ?? Math.Max(samples.Max(pick) * 1.15, 0.01);
        MetricSample lastSample = samples[^1];
        TimeSpan age = DateTimeOffset.UtcNow - lastSample.T;

        TextBlock caption = new() { Style = (Style)Application.Current.Resources["CaptionTextStyle"], Text = label };
        TextBlock value = new() { FontWeight = Microsoft.UI.Text.FontWeights.SemiBold, HorizontalAlignment = HorizontalAlignment.Right };
        string nowText = age > GapThreshold
            ? $"last {format(pick(lastSample))} ({PageKit.Duration((long)age.TotalSeconds)} ago)"
            : $"now {format(pick(lastSample))}";
        value.Text = $"{nowText} · peak {format(samples.Max(pick))}";

        value.TextTrimming = TextTrimming.CharacterEllipsis;
        Grid header = new() { ColumnSpacing = 12 };
        header.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        header.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        Grid.SetColumn(value, 1);
        header.Children.Add(caption);
        header.Children.Add(value);

        const double chartHeight = 56;
        Canvas canvas = new() { Height = chartHeight };
        Border frame = new()
        {
            Child = canvas,
            Background = (Brush)Application.Current.Resources["SubtleFillColorSecondaryBrush"],
            CornerRadius = new CornerRadius(6),
            Height = chartHeight
        };

        void Draw()
        {
            double w = canvas.ActualWidth, h = canvas.ActualHeight;
            if (w <= 0) return;
            canvas.Children.Clear();

            // Average samples into fixed-width buckets so long windows stay light and readable;
            // an offline sample marks its bucket as a gap.
            int buckets = Math.Clamp((int)(w / 3), 20, 300);
            TimeSpan span = window / buckets;
            double[] sum = new double[buckets];
            int[] count = new int[buckets];
            bool[] offline = new bool[buckets];
            foreach (MetricSample s in all)
            {
                int i = Math.Clamp((int)((s.T - start) / span), 0, buckets - 1);
                if (!s.Online) { offline[i] = true; continue; }
                sum[i] += pick(s);
                count[i]++;
            }

            // Split into runs; break the line when the time between buckets with data exceeds the gap threshold.
            TimeSpan maxGap = span * 2 > GapThreshold ? span * 2 : GapThreshold;
            List<List<Windows.Foundation.Point>> runs = [];
            List<Windows.Foundation.Point>? run = null;
            int prev = -1, lastOffline = -1;
            for (int i = 0; i < buckets; i++)
            {
                if (offline[i]) lastOffline = i;
                if (count[i] == 0) continue;
                double x = (i + 0.5) / buckets * w;
                double y = h - 2 - Math.Clamp(sum[i] / count[i] / max, 0, 1) * (h - 4);
                if (run is null || prev < 0 || lastOffline > prev || span * (i - prev) > maxGap)
                {
                    run = [];
                    runs.Add(run);
                }

                run.Add(new Windows.Foundation.Point(x, y));
                prev = i;
            }

            SolidColorBrush stroke = new(color);
            SolidColorBrush fillBrush = new(Color.FromArgb(40, color.R, color.G, color.B));
            foreach (List<Windows.Foundation.Point> r in runs)
            {
                if (r.Count == 1)
                {
                    Ellipse dot = new() { Width = 4, Height = 4, Fill = stroke };
                    Canvas.SetLeft(dot, r[0].X - 2);
                    Canvas.SetTop(dot, r[0].Y - 2);
                    canvas.Children.Add(dot);
                    continue;
                }

                PointCollection line = [.. r];
                PointCollection fill = [new Windows.Foundation.Point(r[0].X, h), .. r, new Windows.Foundation.Point(r[^1].X, h)];
                canvas.Children.Add(new Polygon { Points = fill, Fill = fillBrush });
                canvas.Children.Add(new Polyline { Points = line, Stroke = stroke, StrokeThickness = 1.5, StrokeLineJoin = PenLineJoin.Round });
            }
        }

        canvas.SizeChanged += (_, _) => Draw();
        Draw();

        StackPanel row = new() { Spacing = 4, Children = { header, frame } };
        HistoryPanel.Children.Add(row);
    }
}
