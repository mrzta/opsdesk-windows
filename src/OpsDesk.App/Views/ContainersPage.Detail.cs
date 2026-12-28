using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Documents;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Shapes;
using OpsDesk.App.Theming;
using OpsDesk.App.ViewModels;
using OpsDesk.Core.Abstractions;
using OpsDesk.Core.Activity;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.Containers;
using OpsDesk.Core.Docker;
using OpsDesk.Core.Models;
using OpsDesk.Core.Transfers;

namespace OpsDesk.App.Views;

public sealed partial class ContainersPage
{
    private static readonly Regex SecretName = new("(pass|secret|token|key|auth|credential|private|dsn|cert)", RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private HostCardViewModel? _dHost;
    private ContainerInfo? _dC;
    private string _dTab = "overview";
    private string? _inspectJson;
    private string _inspectFor = "";
    private CancellationTokenSource? _logCts;
    private readonly HashSet<string> _revealed = [];

    private static string ContainerKey(HostCardViewModel h, ContainerInfo c) => h.Id + "|" + c.Name;

    private void OpenDetail(RowVm r)
    {
        _selectedKey = r.Key;
        _dHost = r.Host;
        _dC = r.C;
        DetailPanel.Visibility = Visibility.Visible;
        DetailColumn.Width = new GridLength(440);
        DetailTitle.Text = $"{r.C!.Label} · {r.Host.Name}";
        _inspectJson = null;
        _revealed.Clear();
        StopLogFollow();
        RenderDetail();
    }

    private void CloseDetail()
    {
        StopLogFollow();
        _dHost = null;
        _dC = null;
        _selectedKey = null;
        DetailPanel.Visibility = Visibility.Collapsed;
        DetailColumn.Width = new GridLength(0);
    }

    private void OnCloseDetail(object sender, RoutedEventArgs e)
    {
        CloseDetail();
        RowsList.SelectedItem = null;
    }

    private void OnDetailTabChanged(SelectorBar sender, SelectorBarSelectionChangedEventArgs args)
    {
        if (sender.SelectedItem?.Tag is not string tag || tag == _dTab) return;
        _dTab = tag;
        StopLogFollow();
        RenderDetail();
    }

    private void SelectDetailTab(string tag)
    {
        foreach (SelectorBarItem item in DetailTabs.Items.Cast<SelectorBarItem>())
            if ((string)item.Tag == tag) { DetailTabs.SelectedItem = item; break; }
        if (_dTab != tag) { _dTab = tag; StopLogFollow(); RenderDetail(); }
    }

    private void RefreshDetailIfOpen()
    {
        if (_dHost is null || _dC is null) return;
        ContainerInfo? fresh = App.Containers.For(_dHost.Id).Inventory.Containers.FirstOrDefault(c => c.Name == _dC.Name);
        if (fresh is null) return;
        bool changed = !ReferenceEquals(fresh, _dC);
        _dC = fresh;
        // Overview and Stats follow live data; Logs/Inspect/Config hold user state, so they are left alone.
        if (changed && _dTab is "overview" or "stats") RenderDetail();
    }

    private void RenderDetail()
    {
        DetailBody.Children.Clear();
        if (_dHost is null || _dC is null) return;
        switch (_dTab)
        {
            case "overview": RenderOverview(); break;
            case "logs": RenderLogs(); break;
            case "stats": RenderStats(); break;
            case "inspect": RenderInspect(); break;
            case "config": RenderConfig(); break;
        }
    }

    private static UIElement KV(string k, string v, Brush? fg = null)
    {
        var g = new Grid { ColumnSpacing = 8 };
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(110) });
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        g.Children.Add(PageKit.Text(k, 12, false, PageKit.Muted));
        TextBlock val = PageKit.Text(v.Length == 0 ? "—" : v, 12, false, fg);
        val.IsTextSelectionEnabled = true;
        Grid.SetColumn(val, 1);
        g.Children.Add(val);
        return g;
    }

    private async Task<JsonElement?> LoadInspectAsync()
    {
        if (_dHost is null || _dC is null) return null;
        string key = ContainerKey(_dHost, _dC);
        if (_inspectJson is null || _inspectFor != key)
        {
            CommandExecutionResult r = await PageKit.Quiet(_dHost, $"{E(_dHost)} inspect {Q(_dC.Id)} 2>&1", 30, default, true);
            _inspectJson = r.StdOut;
            _inspectFor = key;
        }

        try
        {
            using JsonDocument doc = JsonDocument.Parse(_inspectJson);
            JsonElement root = doc.RootElement.ValueKind == JsonValueKind.Array && doc.RootElement.GetArrayLength() > 0 ? doc.RootElement[0] : doc.RootElement;
            return root.Clone();
        }
        catch (JsonException) { return null; }
    }

    // ---- Overview ----

    private void RenderOverview()
    {
        HostCardViewModel host = _dHost!;
        ContainerInfo c = _dC!;
        HostContainers hc = App.Containers.For(host.Id);
        var now = DateTimeOffset.UtcNow;
        (string glyph, SolidColorBrush brush) = StatusIcon(hc, c);
        var head = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        head.Children.Add(new FontIcon { Glyph = glyph, Foreground = brush });
        head.Children.Add(PageKit.Text(StatusWord(c), 14, true));
        DetailBody.Children.Add(head);
        foreach (ContainerIssue i in hc.Issues.Where(i => i.ContainerName == c.Name))
            DetailBody.Children.Add(PageKit.Text(i.Detail, 12, true, i.Severity == ContainerSeverity.Critical ? PageKit.Bad : PageKit.Warn));

        DetailBody.Children.Add(KV("Host", $"{host.Name} · {hc.Inventory.Runtime}"));
        DetailBody.Children.Add(KV("Stack / service", c.HasStack ? $"{c.Project} / {c.Service}" : "standalone"));
        DetailBody.Children.Add(KV("ID", ContainerFormat.ShortId(c.Id)));
        DetailBody.Children.Add(KV("Image", c.Image));
        string us = App.Containers.UpdateFor(host.Id, c) switch { UpdateStatus.Available => "Update available", UpdateStatus.UpToDate => "Up to date", _ => "Unknown (run Check for updates)" };
        DetailBody.Children.Add(KV("Update", us));
        DetailBody.Children.Add(KV("Started", c.StartedAt is { } s ? $"{s.ToLocalTime():yyyy-MM-dd HH:mm} ({ContainerFormat.Ago(s, now)})" : ""));
        if (!c.IsRunning) DetailBody.Children.Add(KV("Exit code", $"{c.ExitCode}{(c.OomKilled ? " · OOMKilled" : "")}", c.ExitCode != 0 ? PageKit.Bad : null));
        DetailBody.Children.Add(KV("Restart policy", $"{(c.RestartPolicy.Length == 0 ? "no" : c.RestartPolicy)} · restarted {c.RestartCount}×"));
        DetailBody.Children.Add(KV("Ports", c.Ports.Count == 0 ? "" : string.Join(", ", c.Ports.Select(p => p.Display + (p.IsLoopbackOnly ? " (loopback)" : "")))));
        DetailBody.Children.Add(KV("Networks", string.Join(", ", c.Networks)));
        DetailBody.Children.Add(KV("Mounts", string.Join("\n", c.Mounts.Select(m => $"{m.Type}: {m.Source} → {m.Destination}"))));
        if (c.MemLimitBytes > 0) DetailBody.Children.Add(KV("Memory limit", ContainerFormat.Bytes(c.MemLimitBytes)));
        var health = PageKit.Text("", 12, false, PageKit.Muted);
        var labels = PageKit.Text("", 11, false, PageKit.Muted);
        var hb = new StackPanel { Spacing = 4 };
        hb.Children.Add(KV("Health", c.Health == ContainerHealth.None ? "No health check" : c.Health.ToString()));
        hb.Children.Add(health);
        DetailBody.Children.Add(hb);
        DetailBody.Children.Add(PageKit.Text("Labels", 12, true));
        DetailBody.Children.Add(labels);
        UiSafe.Fire(FillOverviewExtrasAsync(health, labels, c.Name), "ContainersOverviewExtras");
    }

    private async Task FillOverviewExtrasAsync(TextBlock health, TextBlock labels, string forName)
    {
        JsonElement? root = await LoadInspectAsync();
        if (root is not { } r || _dC?.Name != forName) return;
        if (r.TryGetProperty("State", out JsonElement st) && st.TryGetProperty("Health", out JsonElement h) && h.TryGetProperty("Log", out JsonElement log) && log.ValueKind == JsonValueKind.Array && log.GetArrayLength() > 0)
        {
            JsonElement last = log[log.GetArrayLength() - 1];
            string output = last.TryGetProperty("Output", out JsonElement o) ? o.GetString() ?? "" : "";
            health.Text = $"Last check: {(last.TryGetProperty("ExitCode", out JsonElement ec) ? "exit " + ec.GetInt32() : "")}\n{Truncate(output.Trim(), 400)}";
        }

        if (r.TryGetProperty("Config", out JsonElement cfg) && cfg.TryGetProperty("Labels", out JsonElement l) && l.ValueKind == JsonValueKind.Object)
            labels.Text = string.Join("\n", l.EnumerateObject().Select(p => $"{p.Name} = {Truncate(p.Value.GetString() ?? "", 90)}"));
    }

    private static string Truncate(string s, int max) => s.Length <= max ? s : s[..max] + "…";

    // ---- Logs ----

    private ComboBox? _logSince, _logStreams;
    private CheckBox? _logTs, _logWrap, _logFollow;
    private TextBox? _logSearch;
    private RichTextBlock? _logView;
    private TextBlock? _logStatus;
    private readonly List<string> _logLines = [];
    private string _lastLogTs = "";
    private ScrollViewer? _logScroll;

    private void RenderLogs()
    {
        _logLines.Clear();
        _lastLogTs = "";
        _logSince = new ComboBox { Width = 110, Header = null };
        foreach (string s in new[] { "Last 15 min", "Last 1 hour", "Last 24 hours", "Last 500 lines" }) _logSince.Items.Add(s);
        _logSince.SelectedIndex = 3;
        AutomationProperties.SetName(_logSince, "Log time range");
        _logStreams = new ComboBox { Width = 110 };
        foreach (string s in new[] { "stdout + stderr", "stdout", "stderr" }) _logStreams.Items.Add(s);
        _logStreams.SelectedIndex = 0;
        AutomationProperties.SetName(_logStreams, "Log streams");
        _logTs = new CheckBox { Content = "Timestamps", IsChecked = false, MinWidth = 0 };
        _logWrap = new CheckBox { Content = "Wrap", IsChecked = true, MinWidth = 0 };
        _logFollow = new CheckBox { Content = "Follow", IsChecked = false, MinWidth = 0 };
        _logSearch = new TextBox { PlaceholderText = "Search logs" };
        AutomationProperties.SetName(_logSearch, "Search logs");
        _logStatus = PageKit.Text("", 11, false, PageKit.Muted);
        _logView = new RichTextBlock { FontFamily = new FontFamily("Cascadia Mono, Consolas"), FontSize = 11, IsTextSelectionEnabled = true, TextWrapping = TextWrapping.Wrap };
        _logScroll = new ScrollViewer { Content = _logView, Height = 380, HorizontalScrollBarVisibility = ScrollBarVisibility.Auto, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };

        var row1 = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
        row1.Children.Add(_logSince);
        row1.Children.Add(_logStreams);
        var row2 = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
        row2.Children.Add(_logTs);
        row2.Children.Add(_logWrap);
        row2.Children.Add(_logFollow);
        var row3 = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
        row3.Children.Add(IconButton("\uE8C8", "Copy logs", () => ClipboardHelper.Copy(VisibleLogText(), false)));
        row3.Children.Add(IconButton("\uE896", "Download logs", () => UiSafe.Fire(DownloadLogsAsync(), "ContainersLogDownload")));
        row3.Children.Add(IconButton("\uE72C", "Reload logs", () => UiSafe.Fire(LoadLogsAsync(true), "ContainersLogReload")));
        DetailBody.Children.Add(row1);
        DetailBody.Children.Add(row2);
        DetailBody.Children.Add(_logSearch);
        DetailBody.Children.Add(row3);
        DetailBody.Children.Add(_logScroll);
        DetailBody.Children.Add(_logStatus);

        _logSince.SelectionChanged += (_, _) => UiSafe.Fire(LoadLogsAsync(true), "ContainersLogSince");
        _logStreams.SelectionChanged += (_, _) => UiSafe.Fire(LoadLogsAsync(true), "ContainersLogStreams");
        _logTs.Click += (_, _) => RenderLogText();
        _logWrap.Click += (_, _) =>
        {
            _logView!.TextWrapping = _logWrap.IsChecked == true ? TextWrapping.Wrap : TextWrapping.NoWrap;
        };
        _logSearch.TextChanged += (_, _) => RenderLogText();
        _logFollow.Click += (_, _) =>
        {
            if (_logFollow.IsChecked == true) StartLogFollow(); else StopLogFollow();
        };
        UiSafe.Fire(LoadLogsAsync(true), "ContainersLogInitial");
    }

    private string LogCommand(bool incremental)
    {
        string since = incremental && _lastLogTs.Length > 0 ? $"--since {Q(_lastLogTs)}" : _logSince!.SelectedIndex switch
        {
            0 => "--since 15m",
            1 => "--since 1h",
            2 => "--since 24h",
            _ => "--tail 500"
        };
        // Timestamps are always requested so follow mode can resume exactly; they're hidden on screen unless ticked.
        string redir = _logStreams!.SelectedIndex switch { 1 => "2>/dev/null", 2 => "2>&1 >/dev/null", _ => "2>&1" };
        string tail = !incremental && _logSince!.SelectedIndex != 3 ? " --tail 2000" : "";
        return $"{E(_dHost!)} logs -t {since}{tail} {Q(_dC!.Id)} {redir}";
    }

    private async Task LoadLogsAsync(bool reset)
    {
        if (_dHost is null || _dC is null || _logView is null) return;
        HostCardViewModel host = _dHost;
        string name = _dC.Name;
        if (reset) { _logLines.Clear(); _lastLogTs = ""; }
        _logStatus!.Text = "Loading…";
        CommandExecutionResult r = await PageKit.Quiet(host, LogCommand(!reset), 45, default, true);
        if (_dC?.Name != name || _logView is null) return;
        AppendLogLines(r.CombinedOutput);
        _logStatus.Text = $"{_logLines.Count} line{(_logLines.Count == 1 ? "" : "s")} · {DateTime.Now:HH:mm:ss}{(_logFollow?.IsChecked == true ? " · following" : "")}";
        RenderLogText();
    }

    private void AppendLogLines(string output)
    {
        foreach (string raw in output.Split('\n'))
        {
            string line = raw.TrimEnd('\r');
            if (line.Length == 0) continue;
            int sp = line.IndexOf(' ');
            string ts = sp > 20 && char.IsDigit(line[0]) ? line[..sp] : "";
            // Resumed requests re-return the boundary line; skip anything already shown.
            if (ts.Length > 0 && _lastLogTs.Length > 0 && string.CompareOrdinal(ts, _lastLogTs) <= 0) continue;
            if (ts.Length > 0) _lastLogTs = ts;
            _logLines.Add(line);
        }

        if (_logLines.Count > 4000) _logLines.RemoveRange(0, _logLines.Count - 4000);
    }

    private string LineText(string l)
    {
        if (_logTs?.IsChecked == true) return l;
        int sp = l.IndexOf(' ');
        return sp > 20 && char.IsDigit(l[0]) ? l[(sp + 1)..] : l;
    }

    private string VisibleLogText() => string.Join("\n", _logLines.Select(LineText));

    private void RenderLogText()
    {
        if (_logView is null) return;
        string term = _logSearch?.Text.Trim() ?? "";
        _logView.Blocks.Clear();
        var p = new Paragraph();
        int shown = 0;
        foreach (string raw in _logLines.TakeLast(1500))
        {
            string line = LineText(raw);
            if (term.Length > 0 && line.IndexOf(term, StringComparison.OrdinalIgnoreCase) < 0) continue;
            shown++;
            int pos = 0;
            while (term.Length > 0)
            {
                int i = line.IndexOf(term, pos, StringComparison.OrdinalIgnoreCase);
                if (i < 0) break;
                if (i > pos) p.Inlines.Add(new Run { Text = line[pos..i] });
                p.Inlines.Add(new Run { Text = line.Substring(i, term.Length), Foreground = new SolidColorBrush(Microsoft.UI.Colors.Gold), FontWeight = Microsoft.UI.Text.FontWeights.Bold });
                pos = i + term.Length;
            }

            p.Inlines.Add(new Run { Text = line[pos..] });
            p.Inlines.Add(new LineBreak());
        }

        _logView.Blocks.Add(p);
        if (term.Length > 0 && _logStatus is not null) _logStatus.Text = $"{shown} matching line{(shown == 1 ? "" : "s")}";
        if (_logFollow?.IsChecked == true) _logScroll?.ChangeView(null, _logScroll.ScrollableHeight, null);
    }

    private void StartLogFollow()
    {
        StopLogFollow();
        _logCts = new CancellationTokenSource();
        CancellationToken ct = _logCts.Token;
        UiSafe.Fire(FollowLoopAsync(ct), "ContainersLogFollow");
    }

    private async Task FollowLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            await Task.Delay(3000, ct);
            await LoadLogsAsync(false);
        }
    }

    private void StopLogFollow()
    {
        _logCts?.Cancel();
        _logCts = null;
        _logView = null;
    }

    private async Task DownloadLogsAsync()
    {
        if (_dC is null) return;
        string dir = System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads");
        Directory.CreateDirectory(dir);
        string file = System.IO.Path.Combine(dir, $"{_dC.Name}-{DateTime.Now:yyyyMMdd-HHmmss}.log");
        await File.WriteAllTextAsync(file, string.Join("\n", _logLines));
        _logStatus!.Text = "Saved " + file;
    }

    // ---- Stats ----

    private void RenderStats()
    {
        HostCardViewModel host = _dHost!;
        ContainerInfo c = _dC!;
        HostContainers hc = App.Containers.For(host.Id);
        ContainerStat? st = hc.Inventory.StatFor(c);
        DetailBody.Children.Add(PageKit.Text("Last 30 minutes, sampled on each refresh (memory only; nothing is stored).", 11, false, PageKit.Muted));
        if (st is null || !c.IsRunning) { DetailBody.Children.Add(PageKit.Text("No live stats: the container isn't running.", 12)); return; }
        DetailBody.Children.Add(Chart("CPU (share of host)", hc.Tracker.CpuHistory(c.Name), v => ContainerFormat.Percent(v), 100, StatusColors.Ok));
        var mem = hc.Tracker.MemHistory(c.Name);
        DetailBody.Children.Add(Chart("Memory", mem, v => ContainerFormat.Bytes(v), c.MemLimitBytes > 0 ? c.MemLimitBytes : 0, StatusColors.Neutral));
        var io = hc.Tracker.IoHistory(c.Name);
        DetailBody.Children.Add(Chart("Network (rx + tx per second)", Rates(io.Select(x => (x.At, x.Net)).ToList()), v => ContainerFormat.Bytes(v) + "/s", 0, StatusColors.Neutral));
        DetailBody.Children.Add(Chart("Block I/O (read + write per second)", Rates(io.Select(x => (x.At, x.Block)).ToList()), v => ContainerFormat.Bytes(v) + "/s", 0, StatusColors.Neutral));
        DetailBody.Children.Add(KV("Net total", $"↓ {ContainerFormat.Bytes(st.NetRxBytes)}  ↑ {ContainerFormat.Bytes(st.NetTxBytes)}"));
        DetailBody.Children.Add(KV("Block total", $"read {ContainerFormat.Bytes(st.BlockReadBytes)}  write {ContainerFormat.Bytes(st.BlockWriteBytes)}"));
        DetailBody.Children.Add(KV("Processes", st.Pids.ToString()));
        DetailBody.Children.Add(KV("CPU basis", ContainerMath.CpuTooltip(st.CpuPercent, hc.Inventory.Host.Cores)));
    }

    private static List<double> Rates(List<(DateTimeOffset At, long V)> s)
    {
        var l = new List<double>();
        for (int i = 1; i < s.Count; i++)
        {
            double dt = Math.Max(1, (s[i].At - s[i - 1].At).TotalSeconds);
            l.Add(Math.Max(0, (s[i].V - s[i - 1].V) / dt));
        }

        return l;
    }

    private static UIElement Chart(string title, IReadOnlyList<double> values, Func<double, string> fmt, double fixedMax, Windows.UI.Color color)
    {
        var p = new StackPanel { Spacing = 2 };
        double now = values.Count > 0 ? values[^1] : 0;
        p.Children.Add(PageKit.Text($"{title}: {(values.Count > 0 ? fmt(now) : "collecting…")}", 12, true));
        const double w = 392, h = 56;
        var canvas = new Canvas { Width = w, Height = h, Background = new SolidColorBrush(Windows.UI.Color.FromArgb(18, 128, 128, 128)) };
        if (values.Count >= 2)
        {
            double max = Math.Max(fixedMax > 0 ? fixedMax : values.Max() * 1.15, 1e-9);
            var line = new Polyline { Stroke = new SolidColorBrush(color), StrokeThickness = 1.6 };
            for (int i = 0; i < values.Count; i++)
                line.Points.Add(new Windows.Foundation.Point(i * w / Math.Max(1, values.Count - 1), h - Math.Min(1, values[i] / max) * (h - 4) - 2));
            canvas.Children.Add(line);
            p.Children.Add(canvas);
            p.Children.Add(PageKit.Text($"peak {fmt(values.Max())} · scale 0–{fmt(max)}", 10, false, PageKit.Muted));
        }
        else p.Children.Add(PageKit.Text("Needs at least two refreshes.", 11, false, PageKit.Muted));

        AutomationProperties.SetName(p, $"{title} chart, current {(values.Count > 0 ? fmt(now) : "no data")}");
        return p;
    }

    // ---- Inspect ----

    private void RenderInspect()
    {
        var search = new TextBox { PlaceholderText = "Search keys and values" };
        AutomationProperties.SetName(search, "Search inspect output");
        var tree = new TreeView { SelectionMode = TreeViewSelectionMode.None, MaxHeight = 420 };
        var env = new StackPanel { Spacing = 2 };
        var copy = IconButton("\uE8C8", "Copy inspect JSON (secrets masked)", () => { });
        var head = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
        head.Children.Add(search);
        head.Children.Add(copy);
        DetailBody.Children.Add(head);
        DetailBody.Children.Add(PageKit.Text("Environment (values masked)", 12, true));
        DetailBody.Children.Add(env);
        DetailBody.Children.Add(PageKit.Text("Full inspect", 12, true));
        DetailBody.Children.Add(tree);

        JsonElement? root = null;
        void Fill()
        {
            if (root is not { } r) return;
            string term = search.Text.Trim();
            tree.RootNodes.Clear();
            foreach (TreeViewNode n in BuildNodes(r, "", term, 0)) tree.RootNodes.Add(n);
            foreach (TreeViewNode n in tree.RootNodes) n.IsExpanded = term.Length > 0;
        }

        search.TextChanged += (_, _) => Fill();
        UiSafe.Fire(LoadAsync(), "ContainersInspect");

        async Task LoadAsync()
        {
            root = await LoadInspectAsync();
            if (root is not { } r) { env.Children.Add(PageKit.Text("Couldn't read inspect output.", 12, false, PageKit.Bad)); return; }
            BuildEnv(env, r);
            Fill();
            copy.Click += (_, _) => ClipboardHelper.Copy(MaskedJson(r), false);
        }
    }

    private static IEnumerable<TreeViewNode> BuildNodes(JsonElement e, string path, string term, int depth)
    {
        switch (e.ValueKind)
        {
            case JsonValueKind.Object:
                foreach (JsonProperty p in e.EnumerateObject())
                {
                    string childPath = path + "." + p.Name;
                    // Env is rendered, masked, in its own section.
                    if (childPath == ".Config.Env") continue;
                    TreeViewNode? n = Node(p.Name, p.Value, childPath, term, depth);
                    if (n is not null) yield return n;
                }

                break;
            case JsonValueKind.Array:
                int i = 0;
                foreach (JsonElement x in e.EnumerateArray())
                {
                    TreeViewNode? n = Node($"[{i++}]", x, path + "[" + i + "]", term, depth);
                    if (n is not null) yield return n;
                }

                break;
        }
    }

    private static TreeViewNode? Node(string label, JsonElement v, string path, string term, int depth)
    {
        if (v.ValueKind is JsonValueKind.Object or JsonValueKind.Array)
        {
            var node = new TreeViewNode { Content = label + (v.ValueKind == JsonValueKind.Array ? $" [{v.GetArrayLength()}]" : "") };
            foreach (TreeViewNode ch in BuildNodes(v, path, term, depth + 1)) node.Children.Add(ch);
            bool selfMatch = term.Length > 0 && label.Contains(term, StringComparison.OrdinalIgnoreCase);
            if (term.Length > 0 && node.Children.Count == 0 && !selfMatch) return null;
            node.IsExpanded = term.Length > 0 || depth == 0 && label is "State" or "NetworkSettings";
            return node;
        }

        string text = v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : v.ToString();
        if (SecretName.IsMatch(label) && text.Length > 0) text = "••••••";
        string line = $"{label}: {text}";
        if (term.Length > 0 && line.IndexOf(term, StringComparison.OrdinalIgnoreCase) < 0) return null;
        return new TreeViewNode { Content = line };
    }

    private void BuildEnv(StackPanel env, JsonElement root)
    {
        if (!(root.TryGetProperty("Config", out JsonElement cfg) && cfg.TryGetProperty("Env", out JsonElement arr) && arr.ValueKind == JsonValueKind.Array)) { env.Children.Add(PageKit.Text("None", 12, false, PageKit.Muted)); return; }
        foreach (JsonElement item in arr.EnumerateArray())
        {
            string s = item.GetString() ?? "";
            int eq = s.IndexOf('=');
            string k = eq < 0 ? s : s[..eq], v = eq < 0 ? "" : s[(eq + 1)..];
            bool secret = SecretName.IsMatch(k);
            string revealKey = _dC!.Name + "|" + k;
            var row = new Grid { ColumnSpacing = 6 };
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            TextBlock t = PageKit.Text(secret || !_revealed.Contains(revealKey) ? $"{k} = ••••••" : $"{k} = {v}", 11, false, null, false);
            t.TextTrimming = TextTrimming.CharacterEllipsis;
            t.FontFamily = new FontFamily("Cascadia Mono, Consolas");
            row.Children.Add(t);
            if (!secret)
            {
                var b = new Button { Content = _revealed.Contains(revealKey) ? "Hide" : "Reveal", Padding = new Thickness(6, 0, 6, 0), MinHeight = 24, FontSize = 11 };
                AutomationProperties.SetName(b, $"{(_revealed.Contains(revealKey) ? "Hide" : "Reveal")} value of {k}");
                b.Click += (_, _) =>
                {
                    if (!_revealed.Add(revealKey)) _revealed.Remove(revealKey);
                    else App.Activity.Append(new ActivityEntry(DateTimeOffset.UtcNow, _dHost!.Name, $"Revealed environment variable {k} of {_dC.Name}", true, null, 0, _dHost.Config.Hostname));
                    RenderDetail();
                };
                Grid.SetColumn(b, 1);
                row.Children.Add(b);
            }
            else
            {
                var lk = new FontIcon { Glyph = "\uE72E", FontSize = 11, Foreground = PageKit.Muted };
                ToolTipService.SetToolTip(lk, "Looks like a secret: always masked");
                Grid.SetColumn(lk, 1);
                row.Children.Add(lk);
            }

            env.Children.Add(row);
        }
    }

    private static string MaskedJson(JsonElement root)
    {
        var sb = new StringBuilder();
        using var w = new Utf8JsonWriter(new MemoryStreamWriter(sb), new JsonWriterOptions { Indented = true });
        void Write(JsonElement e, string name)
        {
            switch (e.ValueKind)
            {
                case JsonValueKind.Object:
                    w.WriteStartObject();
                    foreach (JsonProperty p in e.EnumerateObject()) { w.WritePropertyName(p.Name); Write(p.Value, p.Name); }
                    w.WriteEndObject();
                    break;
                case JsonValueKind.Array:
                    w.WriteStartArray();
                    foreach (JsonElement x in e.EnumerateArray())
                    {
                        if (name == "Env" && x.ValueKind == JsonValueKind.String) { string s = x.GetString() ?? ""; int eq = s.IndexOf('='); w.WriteStringValue(eq < 0 ? s : s[..eq] + "=••••••"); }
                        else Write(x, name);
                    }

                    w.WriteEndArray();
                    break;
                case JsonValueKind.String:
                    w.WriteStringValue(SecretName.IsMatch(name) ? "••••••" : e.GetString());
                    break;
                default:
                    e.WriteTo(w);
                    break;
            }
        }

        Write(root, "");
        w.Flush();
        return sb.ToString();
    }

    private sealed class MemoryStreamWriter(StringBuilder sb) : System.Buffers.IBufferWriter<byte>
    {
        private byte[] _buf = new byte[1024];
        public void Advance(int count) => sb.Append(Encoding.UTF8.GetString(_buf, 0, count));
        public Memory<byte> GetMemory(int sizeHint = 0) { if (sizeHint > _buf.Length) _buf = new byte[sizeHint]; return _buf; }
        public Span<byte> GetSpan(int sizeHint = 0) => GetMemory(sizeHint).Span;
    }

    // ---- Config (compose file) ----

    private void RenderConfig()
    {
        HostCardViewModel host = _dHost!;
        ContainerInfo c = _dC!;
        if (!c.HasStack || c.WorkingDir.Length == 0 && c.ConfigFiles.Length == 0)
        {
            DetailBody.Children.Add(PageKit.Text("This container isn't part of a compose stack, so there is no compose file to show.", 12, false, PageKit.Muted));
            return;
        }

        string file = c.ConfigFiles.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).FirstOrDefault() ?? c.WorkingDir.TrimEnd('/') + "/compose.yaml";
        DetailBody.Children.Add(KV("File", file));
        var editor = new TextBox
        {
            AcceptsReturn = true,
            TextWrapping = TextWrapping.NoWrap,
            FontFamily = new FontFamily("Cascadia Mono, Consolas"),
            FontSize = 11,
            Height = 360,
            IsReadOnly = true,
            Text = "Loading…"
        };
        ScrollViewer.SetHorizontalScrollBarVisibility(editor, ScrollBarVisibility.Auto);
        ScrollViewer.SetVerticalScrollBarVisibility(editor, ScrollBarVisibility.Auto);
        AutomationProperties.SetName(editor, "Compose file");
        var status = PageKit.Text("", 11, false, PageKit.Muted);
        var edit = new Button { Content = "Edit" };
        var save = new Button { Content = "Review & save…", IsEnabled = false };
        var apply = new Button { Content = "Apply (compose up -d)", IsEnabled = false };
        var bar = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
        bar.Children.Add(edit);
        bar.Children.Add(save);
        bar.Children.Add(apply);
        DetailBody.Children.Add(bar);
        DetailBody.Children.Add(editor);
        DetailBody.Children.Add(status);

        FtpProfile profile = FtpProfile.FromHostConfig(host.Config);
        string original = "";
        bool loaded = false;
        UiSafe.Fire(LoadAsync(), "ContainersConfigLoad");

        async Task LoadAsync()
        {
            try
            {
                (string text, bool binary, bool truncated) = await App.FileTransferService.ReadTextPreviewDetailedAsync(profile, file, ComposeEditSafety.MaxEditBytes);
                if (binary || truncated) { editor.Text = ""; status.Text = $"{file} is {(binary ? "not a text file" : "larger than 256 KB")}; editing is disabled."; return; }
                original = text;
                editor.Text = text;
                loaded = true;
            }
            catch (Exception ex) { editor.Text = ""; status.Text = "Couldn't read the compose file: " + PageKit.Why(ex); }
        }

        edit.Click += (_, _) =>
        {
            if (!loaded) return;
            editor.IsReadOnly = false;
            save.IsEnabled = true;
            status.Text = "Editing. Saving shows a diff first and writes a .bak copy before overwriting.";
        };
        editor.TextChanged += (_, _) => save.IsEnabled = loaded && !editor.IsReadOnly && !string.Equals(editor.Text, original, StringComparison.Ordinal);
        save.Click += (_, _) => UiSafe.Fire(SaveAsync(), "ContainersConfigSave");
        apply.Click += (_, _) => UiSafe.Fire(StackActionAsync(host, new StackUpdatePlanner.StackTarget(c.Project, c.WorkingDir, c.ConfigFiles), "Apply", "up -d", false), "ContainersConfigApply");

        async Task SaveAsync()
        {
            string diff = SafeConfigEdit.UnifiedDiff(original, editor.Text, file);
            var tb = new TextBox { IsReadOnly = true, AcceptsReturn = true, TextWrapping = TextWrapping.NoWrap, FontFamily = new FontFamily("Cascadia Mono, Consolas"), FontSize = 11, MaxHeight = 320, MinWidth = 560, Text = diff };
            ScrollViewer.SetHorizontalScrollBarVisibility(tb, ScrollBarVisibility.Auto);
            ScrollViewer.SetVerticalScrollBarVisibility(tb, ScrollBarVisibility.Auto);
            var panel = new StackPanel { Spacing = 8 };
            panel.Children.Add(PageKit.Text($"Writes {file} on {host.Name} ({host.EndpointLabel}). The current version is saved to {file}.bak first.", 12));
            panel.Children.Add(tb);
            var dlg = new ContentDialog { XamlRoot = XamlRoot, Title = "Save compose file?", Content = panel, PrimaryButtonText = "Save", CloseButtonText = "Cancel", DefaultButton = ContentDialogButton.Close };
            if (await DialogGate.ShowAsync(dlg) != ContentDialogResult.Primary) return;
            try
            {
                await App.FileTransferService.WriteTextFileAsync(profile, file + ".bak", original);
                await App.FileTransferService.WriteTextFileAsync(profile, file, editor.Text);
            }
            catch (Exception ex)
            {
                status.Text = "Save failed (nothing overwritten if the backup failed): " + PageKit.Why(ex);
                return;
            }

            original = editor.Text;
            editor.IsReadOnly = true;
            save.IsEnabled = false;
            apply.IsEnabled = true;
            status.Text = "Saved with a .bak backup. Apply to recreate the stack.";
            App.Activity.Append(new ActivityEntry(DateTimeOffset.UtcNow, host.Name, $"Compose edit {file}", true, 0, 0, host.Config.Hostname));
        }
    }
}
