using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Shapes;
using OpsDesk.App.ViewModels;
using OpsDesk.Core.Abstractions;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.Docker;
using OpsDesk.Core.Logging;
using OpsDesk.Core.Transfers;

namespace OpsDesk.App.Views;

public sealed partial class DockerPage
{
    private readonly ContainerHistory _hist = new();
    private DockerTopologySnapshot? _topo;
    private Microsoft.UI.Xaml.DispatcherTimer? _live;
    private bool _liveBusy;

    private void OnLiveChanged(object sender, RoutedEventArgs e)
    {
        if (LiveToggle.IsChecked == true) StartLive();
        else StopLive();
    }

    private void StartLive()
    {
        _live ??= new Microsoft.UI.Xaml.DispatcherTimer { Interval = TimeSpan.FromSeconds(10) };
        _live.Tick -= OnLiveTick;
        _live.Tick += OnLiveTick;
        _live.Start();
        UiSafe.Fire(LiveTickAsync(), "DockerLive");
    }

    private void StopLive()
    {
        if (_live is null) return;
        _live.Stop();
        _live.Tick -= OnLiveTick;
    }

    private void OnLiveTick(object? sender, object e) => UiSafe.Fire(LiveTickAsync(), "DockerLiveTick");

    // Stats-only refresh: re-renders the container list so sparklines grow without touching the rest of the page.
    private async Task LiveTickAsync()
    {
        if (_liveBusy || Host is not { } host) return;
        _liveBusy = true;
        int gen = _gen;
        try
        {
            CommandExecutionResult r = await Quiet(host, DockerDepthCommands.StatsOnly, 20);
            if (gen != _gen || _snap is null) return;
            DockerDepthSnapshot fresh = DockerDepthParser.ParseOverview(r.StdOut);
            if (fresh.Stats.Count == 0) return;
            _snap = _snap with { Stats = fresh.Stats };
            _hist.Add(DateTimeOffset.UtcNow, fresh.Stats);
            RenderStats(host);
        }
        catch (Exception ex) { AppLog.Warn("Docker", LogEvents.ActionFailed, $"live refresh: {ex.Message}"); }
        finally { _liveBusy = false; }
    }

    private void RenderStats(HostCardViewModel host)
    {
        if (_snap is not { } s) return;
        StatsPanel.Children.Clear();
        if (s.Stats.Count == 0) StatsPanel.Children.Add(PageKit.Text("No running containers.", 12, fg: PageKit.Muted));
        foreach (DockerStat st in s.Stats.OrderBy(x => x.Name, StringComparer.OrdinalIgnoreCase)) StatsPanel.Children.Add(BuildStat(host, st));
    }

    private async Task ScanTopologyAsync(HostCardViewModel host, int gen)
    {
        try
        {
            CommandExecutionResult r = await Quiet(host, DockerTopologyCommands.Scan, 60);
            if (gen != _gen) return;
            _topo = DockerTopologyParser.Parse(r.StdOut);
            RenderTopology(host);
        }
        catch (Exception ex)
        {
            AppLog.Warn("Docker", LogEvents.ActionFailed, $"{host.Name}: topology scan: {ex.Message}");
        }
    }

    private static void Show(FrameworkElement section, bool visible) => section.Visibility = visible ? Visibility.Visible : Visibility.Collapsed;

    // Sections with nothing to report stay hidden.
    private void RenderTopology(HostCardViewModel host)
    {
        if (_topo is not { } t) return;
        CrashPanel.Children.Clear();
        NetworkPanel.Children.Clear();
        RegistryPanel.Children.Clear();
        PodmanPanel.Children.Clear();

        foreach (ContainerCrash c in t.Crashes.OrderByDescending(c => c.OomKilled).ThenByDescending(c => c.ExitCode != 0).ThenBy(c => c.Name).Take(40))
        {
            var report = new ContainerHealthReport(c.Name, c.ExitCode, c.OomKilled, c.Error, c.FinishedAt, c.Health, []);
            var stack = new StackPanel { Spacing = 2 };
            var head = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 10 };
            head.Children.Add(PageKit.Text(c.Name, 12, true, wrap: false));
            head.Children.Add(PageKit.Text(c.OomKilled ? "OOMKilled" : $"exit {c.ExitCode}", 11, fg: c.OomKilled || c.ExitCode != 0 ? PageKit.Bad : PageKit.Muted, wrap: false));
            if (c.Restarts > 0) head.Children.Add(PageKit.Text($"{c.Restarts} restart(s)", 11, fg: PageKit.Warn, wrap: false));
            var logs = new Button { Content = "Logs", Padding = new Thickness(6, 2, 6, 2), FontSize = 11 };
            logs.Click += (_, _) => UiSafe.Fire(ContainerLogsAsync(host, c.Name), "DockerCrashLogs");
            head.Children.Add(logs);
            var inspect = new Button { Content = "Inspect", Padding = new Thickness(6, 2, 6, 2), FontSize = 11 };
            inspect.Click += (_, _) => UiSafe.Fire(ContainerInspectAsync(host, c.Name), "DockerCrashInspect");
            head.Children.Add(inspect);
            stack.Children.Add(head);
            stack.Children.Add(PageKit.Text(DockerForensics.CrashSummary(report), 11, fg: PageKit.Muted));
            if (!string.IsNullOrWhiteSpace(c.Error)) stack.Children.Add(PageKit.Text(c.Error, 11, fg: PageKit.Warn));
            CrashPanel.Children.Add(stack);
        }
        Show(CrashSection, CrashPanel.Children.Count > 0);

        foreach (NetworkClash c in t.Clashes)
        {
            string right = c.RightIsHost ? $"host route {c.RightSubnet}" : $"network {c.Right} ({c.RightSubnet})";
            NetworkPanel.Children.Add(PageKit.Text($"Clash: network {c.Left} ({c.LeftSubnet}) overlaps {right}", 12, fg: PageKit.Bad));
        }
        foreach (DockerNetwork n in t.Networks.OrderBy(n => n.Name))
        {
            var row = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 12 };
            row.Children.Add(PageKit.Text(n.Name, 12, true, wrap: false));
            row.Children.Add(PageKit.Text($"{n.Driver}{(n.Scope.Length > 0 ? " · " + n.Scope : "")}", 11, fg: PageKit.Muted, wrap: false));
            row.Children.Add(PageKit.Text(n.Subnets.Count > 0 ? string.Join(", ", n.Subnets) : "no subnet", 11, fg: PageKit.Muted, wrap: false));
            if (n.Containers > 0) row.Children.Add(PageKit.Text($"{n.Containers} container(s)", 11, fg: PageKit.Muted, wrap: false));
            NetworkPanel.Children.Add(row);
        }
        Show(NetworkSection, NetworkPanel.Children.Count > 0);

        foreach (RegistryAuthFile f in t.Registries)
        {
            var head = PageKit.Text(f.Path + (f.CredsStore.Length > 0 ? $"  ·  credential store: {f.CredsStore}" : ""), 11, fg: PageKit.Muted, wrap: false);
            head.TextTrimming = TextTrimming.CharacterEllipsis;
            RegistryPanel.Children.Add(head);
            foreach (RegistryEntry e in f.Entries)
            {
                var row = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 12 };
                row.Children.Add(PageKit.Text(e.Host, 12, true, wrap: false));
                row.Children.Add(PageKit.Text(e.InlineCredentials ? "inline credentials in file (base64, not encrypted)" : e.Storage, 11, fg: e.InlineCredentials ? PageKit.Warn : PageKit.Muted, wrap: false));
                RegistryPanel.Children.Add(row);
            }
        }
        Show(RegistrySection, RegistryPanel.Children.Count > 0);

        bool podman = t.Engine.IsPodman || t.Engine.PodmanInstalled || t.Quadlets.Count > 0;
        if (podman)
        {
            string who = t.Engine.Rootless ? $"rootless as {t.Engine.User}" : "rootful (root)";
            PodmanPanel.Children.Add(PageKit.Text($"Engine in use: {t.Engine.Engine} · {who}" + (t.Engine.IsPodman ? " · docker commands on this page run through podman" : ""), 12, fg: PageKit.Muted));
            if (t.Engine.Rootless)
            {
                PodmanPanel.Children.Add(PageKit.Text("Rootless Podman only sees this user's containers. Keep the host's privilege mode at None for it.", 11, fg: PageKit.Muted));
                if (t.Linger == "no")
                {
                    var row = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 10 };
                    row.Children.Add(PageKit.Text("Linger is off: user services stop when you log out.", 11, fg: PageKit.Warn, wrap: false));
                    var enable = new Button { Content = "Enable linger…", Padding = new Thickness(6, 2, 6, 2), FontSize = 11 };
                    enable.Click += (_, _) => UiSafe.Fire(EnableLingerAsync(host, t.Engine.User), "DockerLinger");
                    row.Children.Add(enable);
                    PodmanPanel.Children.Add(row);
                }
            }
            foreach (QuadletUnit q in t.Quadlets) PodmanPanel.Children.Add(BuildQuadletRow(host, q));
            if (t.Quadlets.Count == 0) PodmanPanel.Children.Add(PageKit.Text("No Quadlet units found.", 11, fg: PageKit.Muted));
        }
        Show(PodmanSection, podman);
    }

    private UIElement BuildQuadletRow(HostCardViewModel host, QuadletUnit q)
    {
        bool user = q.Scope == "user";
        var row = new Grid { ColumnSpacing = 10 };
        row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        var name = PageKit.Text($"{q.Unit}  ·  {q.Kind}  ·  {q.Scope}", 12, wrap: false);
        name.TextTrimming = TextTrimming.CharacterEllipsis;
        ToolTipService.SetToolTip(name, q.File);
        row.Children.Add(name);
        var state = PageKit.Text(q.State, 11, fg: q.State == "active" ? PageKit.Good : q.State is "failed" ? PageKit.Bad : PageKit.Muted, wrap: false);
        Grid.SetColumn(state, 1);
        row.Children.Add(state);
        var actions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 4 };
        Grid.SetColumn(actions, 2);
        void Add(string label, Func<Task> run)
        {
            var b = new Button { Content = label, Padding = new Thickness(6, 2, 6, 2), FontSize = 11 };
            b.Click += (_, _) => UiSafe.Fire(run(), "DockerQuadlet");
            actions.Children.Add(b);
        }
        Add("Status", () => ShowOutputAsync($"Status — {q.Unit}", QuadletCommands.Action(q.Unit, "status", user)));
        Add("Logs", () => ShowOutputAsync($"Logs — {q.Unit}", QuadletCommands.Logs(q.Unit, user), 90));
        Add(q.State == "active" ? "Restart" : "Start", () => QuadletActionAsync(host, q, q.State == "active" ? "restart" : "start"));
        if (q.State == "active") Add("Stop", () => QuadletActionAsync(host, q, "stop"));
        row.Children.Add(actions);
        return row;
    }

    private async Task QuadletActionAsync(HostCardViewModel host, QuadletUnit q, string verb)
    {
        string raw = QuadletCommands.Action(q.Unit, verb, q.Scope == "user");
        string cmd = RemoteActionCommands.Elevate(raw, host.Config.ElevationMode);
        if (!await PageKit.ConfirmScriptAsync(XamlRoot, $"{char.ToUpperInvariant(verb[0])}{verb[1..]} {q.Unit}?", verb == "stop" ? $"Stops the container on {host.Name}." : $"This runs on {host.Name}.", cmd, char.ToUpperInvariant(verb[0]) + verb[1..], verb == "stop")) return;
        AppLog.Info("Docker", LogEvents.ActionOk, $"{host.Name}: quadlet {verb} {q.Unit}");
        await ShowOutputAsync($"{verb} — {q.Unit}", raw, 90, $"Quadlet {verb} {q.Unit}");
        await RefreshAsync();
    }

    private async Task EnableLingerAsync(HostCardViewModel host, string user)
    {
        string raw = QuadletCommands.EnableLinger(user);
        string cmd = RemoteActionCommands.Elevate(raw, host.Config.ElevationMode);
        if (!await PageKit.ConfirmScriptAsync(XamlRoot, "Enable linger?", $"Lets {user}'s Podman services keep running after logout on {host.Name}. Needs privileges on some systems.", cmd, "Enable", false)) return;
        await ShowOutputAsync("Enable linger", raw, 30, $"loginctl enable-linger {user}");
        await RefreshAsync();
    }

    private async void OnNewQuadletClick(object sender, RoutedEventArgs e)
    {
        try { await NewQuadletAsync(); }
        catch (Exception ex)
        {
            AppLog.Warn("Docker", LogEvents.ActionFailed, "new quadlet: " + ex.Message);
            try { SubText.Text = "Quadlet install failed: " + PageKit.Why(ex); } catch { }
        }
    }

    private async Task NewQuadletAsync()
    {
        if (Host is not { } host || _topo is not { } topo) return;
        bool rootless = topo.Engine.Rootless;
        var name = new TextBox { Header = "Name", PlaceholderText = "web" };
        var image = new TextBox { Header = "Image", PlaceholderText = "docker.io/library/nginx:1.27" };
        var ports = new TextBox { Header = "Ports (one per line: [ip:]host:container[/proto])", AcceptsReturn = true, Height = 70 };
        var vols = new TextBox { Header = "Volumes (one per line: /host/path:/path[:ro,Z] or name:/path)", AcceptsReturn = true, Height = 70 };
        var env = new TextBox { Header = "Environment (KEY=value per line; stored in the unit file, mode 0600)", AcceptsReturn = true, Height = 70 };
        var restart = new ComboBox { Header = "Restart", ItemsSource = new[] { "always", "on-failure", "no" }, SelectedIndex = 0 };
        var auto = new CheckBox { Content = "Auto-update from registry (podman-auto-update.timer)", IsChecked = true };
        var start = new CheckBox { Content = "Start after install", IsChecked = true };
        var status = PageKit.Text(rootless ? $"Installs for user {topo.Engine.User} (rootless)." : "Installs system-wide (rootful).", 11, fg: PageKit.Muted);
        var panel = new StackPanel { Spacing = 8, MinWidth = 460 };
        foreach (UIElement el in new UIElement[] { name, image, ports, vols, env, restart, auto, start, status }) panel.Children.Add(el);
        var dlg = new ContentDialog
        {
            Title = "New Quadlet container",
            Content = new ScrollViewer { Content = panel, MaxHeight = 560 },
            PrimaryButtonText = "Validate & install",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Primary,
            XamlRoot = XamlRoot
        };
        if (await DialogGate.ShowAsync(dlg) != ContentDialogResult.Primary) return;

        static string[] Lines(string s) => s.Replace("\r", "").Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        QuadletSpec spec;
        string text;
        try
        {
            var envList = Lines(env.Text).Select(l => l.IndexOf('=') is var i and > 0 ? (l[..i], l[(i + 1)..]) : throw new ArgumentException($"Environment line '{l}' needs KEY=value.")).ToList();
            QuadletRestart rs = restart.SelectedIndex switch { 1 => QuadletRestart.OnFailure, 2 => QuadletRestart.No, _ => QuadletRestart.Always };
            spec = new QuadletSpec(name.Text.Trim(), image.Text.Trim(), rootless, Lines(ports.Text), Lines(vols.Text), envList, rs, auto.IsChecked == true);
            text = QuadletBuilder.Render(spec);
        }
        catch (ArgumentException ex) { SubText.Text = "Quadlet not created: " + PageKit.Why(ex); return; }

        FtpProfile profile = FtpProfile.FromHostConfig(host.Config);
        string staged = await App.FileTransferService.StageTextAsync(profile, text);
        try
        {
            CommandExecutionResult v = await Quiet(host, QuadletCommands.Validate(staged, spec.Name, rootless), 60);
            if (!v.Success)
            {
                SubText.Text = "Quadlet validation failed: " + v.CombinedOutput.Trim();
                await Quiet(host, "rm -f -- " + RemoteActionCommands.ShellQuote(staged), 15);
                return;
            }

            string raw = QuadletCommands.Install(staged, spec, start.IsChecked == true);
            string shown = RemoteActionCommands.Elevate(raw, host.Config.ElevationMode);
            if (!await PageKit.ConfirmScriptAsync(XamlRoot, $"Install {spec.Name}.container?", $"The check passed. This writes {QuadletBuilder.FilePath(spec)} on {host.Name} and reloads systemd.", text.TrimEnd() + "\n\n# Install\n" + shown, "Install", false))
            {
                await Quiet(host, "rm -f -- " + RemoteActionCommands.ShellQuote(staged), 15);
                return;
            }

            AppLog.Info("Docker", LogEvents.ActionOk, $"{host.Name}: install quadlet {spec.Name}");
            await ShowOutputAsync($"Install — {spec.Name}", raw, 120, $"Quadlet install {spec.Name}");
            await RefreshAsync();
        }
        catch
        {
            try { await Quiet(host, "rm -f -- " + RemoteActionCommands.ShellQuote(staged), 15); } catch { /* best effort */ }
            throw;
        }
    }

    private static UIElement SparkRow(ContainerHistory.Series s)
    {
        var row = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 14, Margin = new Thickness(0, 0, 0, 4) };
        void One(string label, List<double> v, double? fixedMax, Brush brush)
        {
            var cell = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 4 };
            cell.Children.Add(PageKit.Text(label, 10, fg: PageKit.Muted, wrap: false));
            cell.Children.Add(Spark(v, fixedMax, brush));
            row.Children.Add(cell);
        }
        One("CPU", s.Cpu, null, PageKit.Good);
        One("MEM", s.Mem, 100, PageKit.Warn);
        One("NET/s", s.Net, null, PageKit.Muted);
        One("I/O/s", s.Block, null, PageKit.Muted);
        return row;
    }

    private static UIElement Spark(List<double> v, double? fixedMax, Brush brush)
    {
        const double w = 70, h = 16;
        double max = fixedMax ?? Math.Max(v.Max(), 1e-9);
        var pts = new PointCollection();
        for (int i = 0; i < v.Count; i++)
            pts.Add(new Windows.Foundation.Point(v.Count == 1 ? 0 : i * w / (v.Count - 1), h - 1 - Math.Clamp(v[i] / max, 0, 1) * (h - 2)));
        var line = new Polyline { Points = pts, Stroke = brush, StrokeThickness = 1.2 };
        var canvas = new Canvas { Width = w, Height = h };
        canvas.Children.Add(line);
        ToolTipService.SetToolTip(canvas, $"last {v[^1]:0.##}, peak {v.Max():0.##}");
        return canvas;
    }

    private async Task VolumeExportAsync(HostCardViewModel host, string volume)
    {
        string dir = VolumeCommands.DefaultExportDir;
        string rawCmd;
        try { rawCmd = VolumeCommands.Export(volume, dir); }
        catch (Exception ex) { SubText.Text = "Cannot export: " + PageKit.Why(ex); return; }

        CommandExecutionResult users = await Quiet(host, $"docker ps -a --filter volume={RemoteActionCommands.ShellQuote(VolumeCommands.ValidateName(volume))} --format '{{{{.Names}}}} ({{{{.State}}}})' 2>/dev/null", 20);
        string using_ = users.StdOut.Trim();
        string warn = using_.Length > 0
            ? $"\n\nIn use by: {using_.Replace("\n", ", ")}. A running container may write during the export, so the archive can be inconsistent; stop it first for a clean copy."
            : "";
        string cmd = RemoteActionCommands.Elevate(rawCmd, host.Config.ElevationMode);
        if (!await PageKit.ConfirmScriptAsync(XamlRoot, $"Export volume {volume}?", $"Writes a .tar.zst (or .tar.gz) of the volume into {dir} on {host.Name} (root-only, with a sha256).{warn}", cmd, "Export", false)) return;
        AppLog.Info("Docker", LogEvents.ActionOk, $"{host.Name}: export volume {volume}");
        await ShowOutputAsync($"Export — {volume}", rawCmd, 900, $"Docker volume export {volume}");
    }
}
