using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using OpsDesk.App.ViewModels;
using OpsDesk.Core.Abstractions;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.Docker;
using OpsDesk.Core.Logging;
using OpsDesk.Core.Models;
using OpsDesk.Core.Transfers;

namespace OpsDesk.App.Views;

public sealed partial class DockerPage : Page
{
    private static Guid? _lastHost;
    private bool _filling;
    private int _gen;
    private DockerDepthSnapshot? _snap;
    private readonly Dictionary<string, ImageUpdate> _updates = [];

    public DockerPage()
    {
        InitializeComponent();
        Results.Progress = Busy;
        Unloaded += (_, _) => StopLive();
        Loaded += (_, _) =>
        {
            _filling = true;
            PageKit.FillHostPicker(HostCombo);
            HostNav.Select(HostCombo, _navHostId ?? _lastHost);

            _filling = false;
            if (LiveToggle.IsChecked == true) StartLive();
            PageKit.PopulateContextNav(ContextNavHost, "docker", XamlRoot, Host?.Id);
            UiSafe.Fire(RefreshAsync(), "DockerLoaded");
        };
    }

    private Guid? _navHostId;

    protected override void OnNavigatedTo(Microsoft.UI.Xaml.Navigation.NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        _navHostId = HostNav.Parse(e.Parameter);
    }

    private HostCardViewModel? Host => PageKit.SelectedHost(HostCombo);

    private void OnHostChanged(object sender, SelectionChangedEventArgs e) => UiSafe.Fire(OnHostChangedCore(sender, e), nameof(OnHostChanged));

    private async Task OnHostChangedCore(object sender, SelectionChangedEventArgs e)
    {
        if (_filling) return;
        _lastHost = Host?.Id;
        _updates.Clear();
        _hist.Clear();
        _topo = null;
        foreach (FrameworkElement sec in new FrameworkElement[] { CrashSection, NetworkSection, RegistrySection, PodmanSection }) Show(sec, false);
        PageKit.PopulateContextNav(ContextNavHost, "docker", XamlRoot, Host?.Id);
        await RefreshAsync();
    }

    private void OnRefreshClick(object sender, RoutedEventArgs e) => UiSafe.Fire(RefreshAsync(force: true), nameof(OnRefreshClick));

    private Task<CommandExecutionResult> Quiet(HostCardViewModel host, string command, int seconds = 45, CancellationToken ct = default) =>
        PageKit.Quiet(host, DockerTopologyCommands.EngineShim + command, seconds, ct, elevate: true);

    private async Task RefreshAsync(bool force = false)
    {
        if (Host is not { } host) return;
        if (!force && host.OfflineReason is { } offline)
        {
            Results.ShowProblem(host.Name, offline, () => RefreshAsync(force: true));
            return;
        }
        Results.ShowReading(host, () => RefreshAsync(force: true));
        int gen = ++_gen;
        Busy.Visibility = Visibility.Visible;
        Task scan = ScanTopologyAsync(host, gen);
        try
        {
            CommandExecutionResult r = await Quiet(host, DockerDepthCommands.Overview);
            if (gen != _gen) return;
            _snap = DockerDepthParser.ParseOverview(r.StdOut);
            if (_snap.Usage.Count == 0 && _snap.Stats.Count == 0)
            {
                SubText.Text = "";
                ClearAll();
                Results.ShowProblem(host.Name, r.StdErr.Trim().Length > 0 ? r.StdErr : "Docker or Podman is not installed, or this user may not use it.", () => RefreshAsync(force: true));
                await scan;
                return;
            }

            _hist.Add(DateTimeOffset.UtcNow, _snap.Stats);
            SubText.Text = $"{_snap.Stats.Count} running · {_snap.Volumes.Count} volume(s) · {_snap.Images.Count} image(s) · updated {DateTime.Now:HH:mm:ss}";
            Render(host);
            Results.ShowResults();
            await scan;
        }
        catch (Exception ex)
        {
            Results.ShowProblem(host.Name, PageKit.Why(ex), () => RefreshAsync(force: true));
        }
        finally
        {
            Busy.Visibility = Visibility.Collapsed;
        }
    }

    private void ClearAll()
    {
        UsagePanel.Children.Clear();
        StatsPanel.Children.Clear();
        ComposePanel.Children.Clear();
        VolumePanel.Children.Clear();
        ImagePanel.Children.Clear();
    }

    private void Render(HostCardViewModel host)
    {
        if (_snap is not { } s) return;
        ClearAll();

        foreach (DockerDiskUsage u in s.Usage)
        {
            var row = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 12 };
            row.Children.Add(PageKit.Text(u.Type, 12, true, wrap: false));
            row.Children.Add(PageKit.Text($"{u.Total} total ({u.Active} active) · {u.Size}", 12, fg: PageKit.Muted, wrap: false));
            row.Children.Add(PageKit.Text($"reclaimable {u.Reclaimable}", 12, fg: u.Reclaimable.StartsWith('0') ? PageKit.Muted : PageKit.Warn, wrap: false));
            UsagePanel.Children.Add(row);
        }

        if (s.Stats.Count == 0) StatsPanel.Children.Add(PageKit.Text("No running containers.", 12, fg: PageKit.Muted));
        foreach (DockerStat st in s.Stats.OrderBy(x => x.Name, StringComparer.OrdinalIgnoreCase)) StatsPanel.Children.Add(BuildStat(host, st));

        var projects = host.ComposeProjects;
        if (projects.Count == 0) ComposePanel.Children.Add(PageKit.Text("No compose projects found (refresh the host from its card first).", 12, fg: PageKit.Muted));
        foreach (DockerComposeProjectInfo p in projects)
            ComposePanel.Children.Add(BuildComposeRow(host, p));

        foreach (DockerVolume v in s.Volumes.OrderByDescending(v => v.Dangling).ThenBy(v => v.Name))
        {
            var row = new Grid { ColumnSpacing = 12 };
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            TextBlock name = PageKit.Text(v.Name, 12, wrap: false);
            name.TextTrimming = TextTrimming.CharacterEllipsis;
            ToolTipService.SetToolTip(name, v.Name);
            row.Children.Add(name);
            TextBlock tag = PageKit.Text(v.Dangling ? "unused" : "in use", 11, fg: v.Dangling ? PageKit.Warn : PageKit.Good, wrap: false);
            Grid.SetColumn(tag, 1);
            row.Children.Add(tag);
            var inspect = new Button { Content = "Inspect", Padding = new Thickness(8, 2, 8, 2) };
            inspect.Click += (_, _) => UiSafe.Fire(ShowOutputAsync($"Volume — {v.Name}", DockerDepthCommands.VolumeInspect(v.Name)), "DockerVolumeInspect");
            Grid.SetColumn(inspect, 2);
            row.Children.Add(inspect);
            var browse = new Button { Content = "Browse", Padding = new Thickness(8, 2, 8, 2) };
            browse.Click += (_, _) => UiSafe.Fire(ShowOutputAsync($"Files — {v.Name}", VolumeCommands.Browse(v.Name), 60), "DockerVolumeBrowse");
            Grid.SetColumn(browse, 3);
            row.Children.Add(browse);
            var export = new Button { Content = "Export…", Padding = new Thickness(8, 2, 8, 2) };
            export.Click += (_, _) => UiSafe.Fire(VolumeExportAsync(host, v.Name), "DockerVolumeExport");
            Grid.SetColumn(export, 4);
            row.Children.Add(export);
            VolumePanel.Children.Add(row);
        }

        if (s.Volumes.Count == 0) VolumePanel.Children.Add(PageKit.Text("No volumes.", 12, fg: PageKit.Muted));

        foreach (DockerImage i in s.Images.OrderByDescending(i => i.IsDangling).ThenBy(i => i.Display).Take(80))
        {
            var row = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 12 };
            row.Children.Add(PageKit.Text(i.Size, 11, fg: PageKit.Muted, wrap: false));
            row.Children.Add(PageKit.Text(i.IsDangling ? $"{i.Id} (dangling)" : i.Display, 12, fg: i.IsDangling ? PageKit.Warn : null, wrap: false));
            row.Children.Add(PageKit.Text(i.Age, 11, fg: PageKit.Muted, wrap: false));
            ImagePanel.Children.Add(row);
        }
    }

    private UIElement BuildStat(HostCardViewModel host, DockerStat st)
    {
        var grid = new Grid { ColumnSpacing = 12 };
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star), MinWidth = 120 });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(70) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.2, GridUnitType.Star) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        TextBlock name = PageKit.Text(st.Name, 12, true, wrap: false);
        name.TextTrimming = TextTrimming.CharacterEllipsis;
        ToolTipService.SetToolTip(name, st.Name);
        grid.Children.Add(name);

        TextBlock cpu = PageKit.Text($"{st.CpuPercent:0.#}%", 12, fg: st.CpuPercent >= 80 ? PageKit.Bad : st.CpuPercent >= 40 ? PageKit.Warn : PageKit.Muted, wrap: false);
        Grid.SetColumn(cpu, 1);
        grid.Children.Add(cpu);

        TextBlock mem = PageKit.Text($"{st.MemUsage} ({st.MemPercent:0.#}%)", 12, fg: st.MemPercent >= 85 ? PageKit.Bad : PageKit.Muted, wrap: false);
        mem.TextTrimming = TextTrimming.CharacterEllipsis;
        Grid.SetColumn(mem, 2);
        grid.Children.Add(mem);

        var cellActions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 4 };
        Grid.SetColumn(cellActions, 3);
        grid.Children.Add(cellActions);
        void AddSmall(string label, string tip, Func<Task> run)
        {
            var b = new Button { Content = label, Padding = new Thickness(6, 2, 6, 2), FontSize = 11 };
            ToolTipService.SetToolTip(b, tip);
            b.Click += (_, _) => UiSafe.Fire(run(), "DockerContainer");
            cellActions.Children.Add(b);
        }
        AddSmall("Logs", $"Last 200 log lines for {st.Name}", () => ContainerLogsAsync(host, st.Name));
        AddSmall("Inspect", $"Crash decode, health and masked env for {st.Name}", () => ContainerInspectAsync(host, st.Name));

        if (_updates.TryGetValue(st.Name, out ImageUpdate? u) && u.State != ImageUpdateState.Current)
        {
            if (u.State == ImageUpdateState.UpdateAvailable)
            {
                var pull = new Button { Content = "Update available · Pull", Padding = new Thickness(8, 2, 8, 2), FontSize = 11 };
                ToolTipService.SetToolTip(pull, $"docker pull {u.Image} (does not restart the container)");
                pull.Click += (_, _) => UiSafe.Fire(PullAsync(host, u), "DockerPull");
                cellActions.Children.Add(pull);
            }
            else
            {
                TextBlock unk = PageKit.Text("unknown", 11, fg: PageKit.Muted, wrap: false);
                ToolTipService.SetToolTip(unk, "Locally built image or registry not reachable");
                cellActions.Children.Add(unk);
            }
        }
        else if (u is not null)
        {
            TextBlock ok = PageKit.Text("up to date", 11, fg: PageKit.Good, wrap: false);
            cellActions.Children.Add(ok);
        }

        ContainerHistory.Series? series = _hist.Get(st.Name);
        if (series is null || series.Cpu.Count < 2) return grid;
        var wrap = new StackPanel { Spacing = 2 };
        wrap.Children.Add(grid);
        wrap.Children.Add(SparkRow(series));
        return wrap;
    }

    private async Task ContainerLogsAsync(HostCardViewModel host, string container)
    {
        string rawCmd;
        try { rawCmd = $"docker logs --tail 200 --timestamps -- {RemoteActionCommands.ShellQuote(RemoteActionCommands.ValidateToken(container, "Container"))} 2>&1"; }
        catch (Exception ex) { SubText.Text = "Invalid container name: " + PageKit.Why(ex); return; }
        await ShowOutputAsync($"Logs — {container}", rawCmd, 120);
    }

    private async Task ContainerInspectAsync(HostCardViewModel host, string container)
    {
        string rawCmd;
        try { rawCmd = DockerComposeCommands.ContainerInspect(container); }
        catch (Exception ex) { SubText.Text = "Invalid container name: " + PageKit.Why(ex); return; }
        Busy.Visibility = Visibility.Visible;
        try
        {
            CommandExecutionResult res = await Quiet(host, rawCmd, 30);
            if (!res.Success) { SubText.Text = $"Inspect failed: {res.CombinedOutput.Trim()}"; return; }
            var report = DockerForensics.ParseInspect(container, res.StdOut);
            if (report is null) { SubText.Text = "Could not parse docker inspect output."; return; }
            string summary = DockerForensics.CrashSummary(report);
            string envCmd = DockerComposeCommands.ContainerEnv(container);
            CommandExecutionResult envRes = await Quiet(host, envCmd, 30);
            var env = DockerForensics.ParseEnvMasked(envRes.StdOut);
            var panel = new StackPanel { Spacing = 8, MinWidth = 480 };
            panel.Children.Add(PageKit.Text(summary, 12, wrap: true));
            if (report.HealthLog.Count > 0)
            {
                panel.Children.Add(PageKit.Text("Health log:", 12, true));
                foreach (string h in report.HealthLog.TakeLast(5)) panel.Children.Add(PageKit.Text(h, 11, fg: PageKit.Muted, wrap: true));
            }
            if (env.Count > 0)
            {
                panel.Children.Add(PageKit.Text($"Environment ({env.Count}, values masked):", 12, true));
                foreach ((string k, string v) in env.Take(30)) panel.Children.Add(PageKit.Text($"{k}={v}", 11, wrap: true));
            }
            var dlg = new ContentDialog
            {
                Title = $"Inspect — {container}",
                Content = new ScrollViewer { Content = panel, MaxHeight = 520 },
                CloseButtonText = "Close",
                XamlRoot = XamlRoot
            };
            await DialogGate.ShowAsync(dlg);
        }
        finally { Busy.Visibility = Visibility.Collapsed; }
    }

    private void OnCheckUpdatesClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnCheckUpdatesClickCore(sender, e), nameof(OnCheckUpdatesClick));

    private async Task OnCheckUpdatesClickCore(object sender, RoutedEventArgs e)
    {
        if (Host is not { } host) return;
        Busy.Visibility = Visibility.Visible;
        SubText.Text = "Comparing image digests with the registries…";
        try
        {
            CommandExecutionResult r = await Quiet(host, DockerDepthCommands.ImageUpdateCheck, 240);
            IReadOnlyList<ImageUpdate> list = DockerDepthParser.ParseUpdates(r.StdOut);
            _updates.Clear();
            foreach (ImageUpdate u in list) _updates[u.Container] = u;
            int n = list.Count(u => u.State == ImageUpdateState.UpdateAvailable);
            SubText.Text = $"{n} of {list.Count} container image(s) have updates · pulling does not restart anything; recreate the stack from the host page afterwards";
            AppLog.Info("Docker", LogEvents.ActionOk, $"{host.Name}: image update check, {n} update(s) of {list.Count}");
            Render(host);
        }
        catch (Exception ex)
        {
            SubText.Text = "Update check failed: " + PageKit.Why(ex);
        }
        finally
        {
            Busy.Visibility = Visibility.Collapsed;
        }
    }

    private UIElement BuildComposeRow(HostCardViewModel host, DockerComposeProjectInfo p)
    {
        var outer = new StackPanel { Spacing = 4 };
        var head = new Grid { ColumnSpacing = 12 };
        head.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(160) });
        head.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        head.Children.Add(PageKit.Text(p.Name, 12, true, wrap: false));
        TextBlock detail = PageKit.Text($"{p.Status}  ·  {p.ConfigFile}", 12, fg: PageKit.Muted, wrap: false);
        detail.TextTrimming = TextTrimming.CharacterEllipsis;
        ToolTipService.SetToolTip(detail, p.ConfigFile);
        Grid.SetColumn(detail, 1);
        head.Children.Add(detail);
        outer.Children.Add(head);

        var actions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
        void Add(string label, string tip, Func<Task> run)
        {
            var b = new Button { Content = label, Padding = new Thickness(8, 2, 8, 2), FontSize = 11 };
            ToolTipService.SetToolTip(b, tip);
            b.Click += (_, _) => UiSafe.Fire(run(), "DockerCompose");
            actions.Children.Add(b);
        }
        Add("Pull", $"docker compose pull for {p.Name} (downloads images, restarts nothing)", () => ComposePullAsync(host, p));
        Add("Up -d", $"Recreate changed containers for {p.Name}", () => ComposeUpAsync(host, p));
        Add("Pull + Up", $"Pull new images, then recreate only the containers whose image changed in {p.Name}", () => ComposePullUpAsync(host, p));
        Add("Restart", $"Restart all services in {p.Name}", () => ComposeRestartAsync(host, p));
        Add("Logs", $"Last 200 log lines for {p.Name}", () => ComposeLogsAsync(host, p));
        Add("Edit…", $"Edit compose.yaml + .env with dry-run validation for {p.Name}", () => ComposeEditAsync(host, p));
        Add("Rollback", $"Restore the .bak copies of compose.yaml / .env saved by the editor for {p.Name}", () => ComposeRollbackAsync(host, p));
        Add("Down", $"Stop and remove containers for {p.Name} (guarded)", () => ComposeDownAsync(host, p));
        var scroller = new ScrollViewer
        {
            HorizontalScrollBarVisibility = ScrollBarVisibility.Auto,
            VerticalScrollBarVisibility = ScrollBarVisibility.Disabled,
            Content = actions
        };
        outer.Children.Add(scroller);
        return outer;
    }

    private async Task ComposePullAsync(HostCardViewModel host, DockerComposeProjectInfo p)
    {
        string rawCmd = DockerComposeCommands.Pull(p.Name, p.ConfigFile);
        string cmd = RemoteActionCommands.Elevate(rawCmd, host.Config.ElevationMode);
        if (!await PageKit.ConfirmScriptAsync(XamlRoot, $"Pull images — {p.Name}?",
            $"Downloads newer images for stack {p.Name} on {host.Name}. Running containers keep the old image until recreated (Up -d).", cmd, "Pull", false)) return;
        AppLog.Info("Docker", LogEvents.ActionOk, $"{host.Name}: compose pull {p.Name}");
        await ShowOutputAsync($"Pull — {p.Name}", rawCmd, 600, $"Docker compose pull {p.Name}");
        await RefreshAsync();
    }

    private async Task ComposeUpAsync(HostCardViewModel host, DockerComposeProjectInfo p)
    {
        string rawCmd = DockerComposeCommands.Up(p.Name, p.ConfigFile);
        string cmd = RemoteActionCommands.Elevate(rawCmd, host.Config.ElevationMode);
        if (!await PageKit.ConfirmScriptAsync(XamlRoot, $"Recreate stack — {p.Name}?",
            $"Changed services of {p.Name} on {host.Name} restart with the new image. Containers that are no longer in the file are removed.", cmd, "Recreate", true)) return;
        AppLog.Info("Docker", LogEvents.ActionOk, $"{host.Name}: compose up -d {p.Name}");
        await ShowOutputAsync($"Up -d — {p.Name}", rawCmd, 600, $"Docker compose up {p.Name}");
        await RefreshAsync();
    }

    private async Task ComposePullUpAsync(HostCardViewModel host, DockerComposeProjectInfo p)
    {
        string rawCmd = DockerComposeCommands.PullAndRecreate(p.Name, p.ConfigFile);
        string cmd = RemoteActionCommands.Elevate(rawCmd, host.Config.ElevationMode);
        if (!await PageKit.ConfirmScriptAsync(XamlRoot, $"Pull and recreate — {p.Name}?",
            $"Downloads newer images for {p.Name} on {host.Name}, then recreates the containers whose image changed. Those services restart; if the pull fails nothing is recreated.", cmd, "Pull and recreate", true)) return;
        AppLog.Info("Docker", LogEvents.ActionOk, $"{host.Name}: compose pull + up {p.Name}");
        await ShowOutputAsync($"Pull + Up — {p.Name}", rawCmd, 900, $"Docker compose pull+up {p.Name}");
        await RefreshAsync();
    }

    private async Task ComposeRollbackAsync(HostCardViewModel host, DockerComposeProjectInfo p)
    {
        string mainFile = p.ConfigFile.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).FirstOrDefault() ?? "";
        if (mainFile.Length == 0) { SubText.Text = $"Cannot roll back {p.Name}: no compose file path known."; return; }
        string dir = mainFile.Contains('/') ? mainFile[..mainFile.LastIndexOf('/')] : ".";
        if (dir.Length == 0) dir = "/";
        string rawCmd = ComposeEditSafety.RollbackScript(mainFile, dir.TrimEnd('/') + "/.env");
        string cmd = RemoteActionCommands.Elevate(rawCmd, host.Config.ElevationMode);
        if (!await PageKit.ConfirmScriptAsync(XamlRoot, $"Roll back files — {p.Name}?",
            $"Swaps compose.yaml and .env on {host.Name} with their .bak copies from the last editor save (the current versions become the new .bak, so this can be undone). Containers are not touched; run Up -d to apply.", cmd, "Roll back", true)) return;
        AppLog.Warn("Docker", LogEvents.ActionOk, $"{host.Name}: compose files rolled back {p.Name}");
        await ShowOutputAsync($"Rollback — {p.Name}", rawCmd, 60, $"Docker compose rollback {p.Name}");
    }

    private async Task ComposeRestartAsync(HostCardViewModel host, DockerComposeProjectInfo p)
    {
        string rawCmd = DockerComposeCommands.Restart(p.Name, p.ConfigFile);
        string cmd = RemoteActionCommands.Elevate(rawCmd, host.Config.ElevationMode);
        if (!await PageKit.ConfirmScriptAsync(XamlRoot, $"Restart stack — {p.Name}?",
            $"Restarts every service in {p.Name} on {host.Name}. Brief downtime per container.", cmd, "Restart", false)) return;
        await ShowOutputAsync($"Restart — {p.Name}", rawCmd, 300, $"Docker compose restart {p.Name}");
    }

    private async Task ComposeDownAsync(HostCardViewModel host, DockerComposeProjectInfo p)
    {
        string rawCmd = DockerComposeCommands.Down(p.Name, p.ConfigFile);
        string cmd = RemoteActionCommands.Elevate(rawCmd, host.Config.ElevationMode);
        if (!await PageKit.ConfirmScriptAsync(XamlRoot, $"Stop stack — {p.Name}?",
            $"The containers of {p.Name} on {host.Name} stop and are removed. Volumes and images are kept.", cmd, "Stop stack", true)) return;
        AppLog.Warn("Docker", LogEvents.ActionOk, $"{host.Name}: compose down {p.Name}");
        await ShowOutputAsync($"Down — {p.Name}", rawCmd, 300, $"Docker compose down {p.Name}");
        await RefreshAsync();
    }

    private async Task ComposeLogsAsync(HostCardViewModel host, DockerComposeProjectInfo p)
    {
        string rawCmd = DockerComposeCommands.Logs(p.Name, p.ConfigFile);
        await ShowOutputAsync($"Logs — {p.Name}", rawCmd, 120);
    }

    private async Task ComposeEditAsync(HostCardViewModel host, DockerComposeProjectInfo p)
    {
        FtpProfile profile = FtpProfile.FromHostConfig(host.Config);
        string mainFile = p.ConfigFile.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).FirstOrDefault() ?? "";
        if (mainFile.Length == 0) { SubText.Text = $"Cannot edit {p.Name}: no compose file path known."; return; }
        string dir = mainFile.Contains('/') ? mainFile[..mainFile.LastIndexOf('/')] : ".";
        if (dir.Length == 0) dir = "/";
        string envFile = dir.TrimEnd('/') + "/.env";
        Busy.Visibility = Visibility.Visible;
        string composeText, envText;
        try
        {
            (string cText, bool cBinary, bool cTruncated) = await App.FileTransferService.ReadTextPreviewDetailedAsync(profile, mainFile, ComposeEditSafety.MaxEditBytes);
            if (cBinary || cTruncated)
            {
                SubText.Text = $"{mainFile} is {(cBinary ? "not a text file" : "larger than 256 KB")}; editing is disabled to avoid overwriting it with partial content.";
                return;
            }

            composeText = cText;
            (string eText, bool eBinary, bool eTruncated) = (string.Empty, false, false);
            try { (eText, eBinary, eTruncated) = await App.FileTransferService.ReadTextPreviewDetailedAsync(profile, envFile, ComposeEditSafety.MaxEditBytes); }
            catch { /* no .env */ }
            if (eBinary || eTruncated)
            {
                SubText.Text = $"{envFile} is {(eBinary ? "not a text file" : "larger than 256 KB")}; editing is disabled to avoid overwriting it with partial content.";
                return;
            }

            envText = eText;
        }
        catch (Exception ex)
        {
            SubText.Text = $"Could not read {mainFile}: {PageKit.Why(ex)}";
            return;
        }
        finally { Busy.Visibility = Visibility.Collapsed; }

        var state = new ComposeEditState();
        string curCompose = composeText, curEnv = envText;
        bool envRevealed = string.IsNullOrEmpty(envText);
        while (true)
        {
            var composeBox = new TextBox { Header = "compose.yaml (" + mainFile + ")", AcceptsReturn = true, FontFamily = new Microsoft.UI.Xaml.Media.FontFamily("Cascadia Mono, Consolas"), Height = 320, Text = curCompose };
            ScrollViewer.SetHorizontalScrollBarVisibility(composeBox, ScrollBarVisibility.Auto);
            ScrollViewer.SetVerticalScrollBarVisibility(composeBox, ScrollBarVisibility.Auto);
            var envBox = new TextBox
            {
                Header = ".env (" + envFile + ")" + (envRevealed ? string.Empty : " - values hidden"),
                IsReadOnly = !envRevealed,
                AcceptsReturn = true,
                FontFamily = new Microsoft.UI.Xaml.Media.FontFamily("Cascadia Mono, Consolas"),
                Height = 140,
                Text = envRevealed ? curEnv : ComposeEditSafety.MaskEnv(curEnv)
            };
            var revealBtn = new Button { Content = "Reveal and edit .env values", Padding = new Thickness(8, 2, 8, 2), FontSize = 11, Visibility = envRevealed ? Visibility.Collapsed : Visibility.Visible };
            revealBtn.Click += (_, _) =>
            {
                envRevealed = true;
                envBox.Header = ".env (" + envFile + ")";
                envBox.Text = curEnv;
                envBox.IsReadOnly = false;
                revealBtn.Visibility = Visibility.Collapsed;
            };
            string CurrentEnv() => envRevealed ? envBox.Text : curEnv;
            var status = PageKit.Text("Validate runs docker compose config -q on the host against staged copies; saving keeps .bak backups.", 11, fg: PageKit.Muted);
            var panel = new StackPanel { Spacing = 8, MinWidth = 560 };
            panel.Children.Add(composeBox);
            panel.Children.Add(envBox);
            panel.Children.Add(revealBtn);
            panel.Children.Add(status);
            var dlg = new ContentDialog
            {
                Title = $"Edit stack — {p.Name}",
                Content = new ScrollViewer { Content = panel, MaxHeight = 620 },
                PrimaryButtonText = "Validate",
                SecondaryButtonText = "Save",
                CloseButtonText = "Close",
                XamlRoot = XamlRoot
            };
            composeBox.TextChanged += (_, _) => state.Invalidate();
            envBox.TextChanged += (_, _) => state.Invalidate();
            dlg.PrimaryButtonClick += async (_, args) =>
            {
                ContentDialogButtonClickDeferral deferral = args.GetDeferral();
                args.Cancel = true;
                try { await ComposeValidateAsync(host, profile, dir, composeBox.Text, CurrentEnv(), status, state); }
                finally { deferral.Complete(); }
            };
            dlg.SecondaryButtonClick += (_, args) =>
            {
                if (!state.IsValidFor(composeBox.Text, CurrentEnv()))
                {
                    args.Cancel = true;
                    status.Text = "Run Validate first — saving is enabled after a clean dry-run.";
                    status.Foreground = PageKit.Warn;
                }
            };
            ContentDialogResult result = await DialogGate.ShowAsync(dlg);
            curCompose = composeBox.Text;
            curEnv = CurrentEnv();
            state.Invalidate();
            if (result != ContentDialogResult.Secondary) return;

            if (XamlRoot is null) return;
            bool envChanged = !string.Equals(envText, curEnv, StringComparison.Ordinal) && !string.IsNullOrWhiteSpace(curEnv);
            bool composeChanged = !string.Equals(composeText, curCompose, StringComparison.Ordinal);
            if (!composeChanged && !envChanged) { SubText.Text = "No changes to save."; return; }
            var confirm = new ContentDialog
            {
                Title = $"Overwrite files for {p.Name}?",
                Content = PageKit.Text($"Writes {(composeChanged ? mainFile : string.Empty)}{(composeChanged && envChanged ? " and " : string.Empty)}{(envChanged ? envFile : string.Empty)} on {host.Name}. Previous versions are kept as .bak files; .env files are written with mode 0600.", 12, wrap: true),
                PrimaryButtonText = "Overwrite",
                CloseButtonText = "Back to editor",
                DefaultButton = ContentDialogButton.Close,
                XamlRoot = XamlRoot
            };
            if (await DialogGate.ShowAsync(confirm) != ContentDialogResult.Primary) continue;

            SubText.Text = await ComposeSaveAsync(host, profile, mainFile, envFile, composeText, envText, curCompose, curEnv);
            return;
        }
    }

    private sealed class ComposeEditState
    {
        private int _version;
        private string? _validCompose;
        private string? _validEnv;

        public int Version => _version;

        public void Invalidate()
        {
            _version++;
            _validCompose = null;
            _validEnv = null;
        }

        public void MarkValid(int version, string compose, string env)
        {
            if (version != _version) return;
            _validCompose = compose;
            _validEnv = env;
        }

        public bool IsValidFor(string compose, string env) =>
            _validCompose is not null && string.Equals(_validCompose, compose, StringComparison.Ordinal) && string.Equals(_validEnv, env, StringComparison.Ordinal);
    }

    private async Task ComposeValidateAsync(HostCardViewModel host, FtpProfile profile, string dir, string composeText, string envText, TextBlock status, ComposeEditState state)
    {
        // Edits or a newer validation bump the version; stale results are dropped.
        state.Invalidate();
        int version = state.Version;
        status.Text = "Validating on host…";
        status.Foreground = PageKit.Muted;
        var staged = new List<string>();
        try
        {
            string stagedCompose = await App.FileTransferService.StageTextAsync(profile, composeText);
            staged.Add(stagedCompose);
            string stagedEnv = string.Empty;
            if (!string.IsNullOrEmpty(envText))
            {
                stagedEnv = await App.FileTransferService.StageTextAsync(profile, envText);
                staged.Add(stagedEnv);
            }

            string check = string.IsNullOrEmpty(stagedEnv)
                ? DockerComposeCommands.ConfigCheck(stagedCompose, dir)
                : $"docker compose --env-file {RemoteActionCommands.ShellQuote(stagedEnv)} -f {RemoteActionCommands.ShellQuote(stagedCompose)} --project-directory {RemoteActionCommands.ShellQuote(dir)} config -q 2>&1";
            string cmd = RemoteActionCommands.Elevate(check, host.Config.ElevationMode);
            CommandExecutionResult res = await App.Ssh.ExecuteCommandAsync(host.Config.Clone(), cmd, TimeSpan.FromSeconds(60));
            if (version != state.Version) return;
            if (res.Success)
            {
                status.Text = "Dry-run passed: configuration is valid. You can Save now.";
                status.Foreground = PageKit.Good;
                state.MarkValid(version, composeText, envText);
            }
            else
            {
                status.Text = "Validation failed:\n" + res.CombinedOutput.Trim();
                status.Foreground = PageKit.Bad;
            }
        }
        catch (Exception ex)
        {
            if (version != state.Version) return;
            status.Text = "Validation error: " + PageKit.Why(ex);
            status.Foreground = PageKit.Bad;
        }
        finally
        {
            if (staged.Count > 0)
            {
                try { await App.Ssh.ExecuteCommandAsync(host.Config.Clone(), "rm -f -- " + string.Join(' ', staged.Select(RemoteActionCommands.ShellQuote)), TimeSpan.FromSeconds(15)); } catch { /* best effort */ }
            }
        }
    }

    // Secret-bearing files go through a 0600 staged file and mv, so they are never world-readable on disk.
    private async Task WritePrivateAsync(HostCardViewModel host, FtpProfile profile, string dest, string content)
    {
        string staged = await App.FileTransferService.StageTextAsync(profile, content);
        CommandExecutionResult res;
        try
        {
            res = await App.Ssh.ExecuteCommandAsync(host.Config.Clone(), ComposeEditSafety.InstallPrivateFile(staged, dest), TimeSpan.FromSeconds(30));
        }
        catch
        {
            try { await App.Ssh.ExecuteCommandAsync(host.Config.Clone(), "rm -f -- " + RemoteActionCommands.ShellQuote(staged), TimeSpan.FromSeconds(15)); } catch { /* best effort */ }
            throw;
        }

        if (!res.Success) throw new IOException($"could not install {dest}: {res.CombinedOutput.Trim()}");
    }

    private async Task<string> ComposeSaveAsync(HostCardViewModel host, FtpProfile profile, string mainFile, string envFile, string origCompose, string origEnv, string newCompose, string newEnv)
    {
        try
        {
            if (!string.Equals(origCompose, newCompose, StringComparison.Ordinal))
            {
                try { await App.FileTransferService.WriteTextFileAsync(profile, mainFile + ".bak", origCompose); }
                catch (Exception bex) { return "Save aborted: could not write the .bak backup of compose file: " + bex.Message; }
                await App.FileTransferService.WriteTextFileAsync(profile, mainFile, newCompose);
            }
            if (!string.Equals(origEnv ?? string.Empty, newEnv ?? string.Empty, StringComparison.Ordinal) && !string.IsNullOrWhiteSpace(newEnv))
            {
                if (!string.IsNullOrEmpty(origEnv))
                {
                    try { await WritePrivateAsync(host, profile, envFile + ".bak", origEnv); }
                    catch (Exception bex) { return "Save aborted: could not write the .bak backup of .env: " + bex.Message; }
                }
                await WritePrivateAsync(host, profile, envFile, newEnv!);
            }
            App.Activity.Append(new OpsDesk.Core.Activity.ActivityEntry(DateTimeOffset.UtcNow, host.Name, $"Compose edit {mainFile}", true, 0, 0, host.Config.Hostname));
            AppLog.Info("Docker", LogEvents.ActionOk, $"{host.Name}: edited {mainFile}");
            return "Saved (.bak backups kept). Recreate the stack (Up -d) to apply.";
        }
        catch (Exception ex)
        {
            return "Save failed: " + PageKit.Why(ex);
        }
    }
    private async Task PullAsync(HostCardViewModel host, ImageUpdate u)
    {
        string rawCmd = DockerDepthCommands.PullImage(u.Image);
        string cmd = RemoteActionCommands.Elevate(rawCmd, host.Config.ElevationMode);
        if (!await PageKit.ConfirmScriptAsync(XamlRoot, $"Pull {u.Image}?", $"Downloads the newer image on {host.Name}. The running container keeps the old image until its stack is recreated.", cmd, "Pull", false)) return;
        AppLog.Info("Docker", LogEvents.ActionOk, $"{host.Name}: pull {u.Image}");
        await ShowOutputAsync($"Pull — {u.Image}", rawCmd, 600, $"Docker pull {u.Image}");
        _updates.Remove(u.Container);
        await RefreshAsync();
    }

    private void OnPruneClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OnPruneClickCore(sender, e), nameof(OnPruneClick));

    private async Task OnPruneClickCore(object sender, RoutedEventArgs e)
    {
        if (Host is not { } host || sender is not FrameworkElement { Tag: string tag } || !Enum.TryParse(tag, out DockerPruneKind kind)) return;
        string rawCmd = DockerDepthCommands.Prune(kind);
        string cmd = RemoteActionCommands.Elevate(rawCmd, host.Config.ElevationMode);
        bool risky = kind == DockerPruneKind.UnusedVolumes;
        string title = kind switch
        {
            DockerPruneKind.DanglingImages => "Remove dangling images?",
            DockerPruneKind.StoppedContainers => "Remove stopped containers?",
            DockerPruneKind.BuildCache => "Clear the build cache?",
            _ => "Remove unused volumes?"
        };
        string desc = DockerDepthCommands.PruneDescription(kind) + $"\n\nHost: {host.Name}";
        if (kind == DockerPruneKind.UnusedVolumes && _snap is { } sn)
        {
            int n = sn.Volumes.Count(v => v.Dangling);
            desc += $"\n{n} volume(s) are currently unused. Inspect them first if unsure.";
        }

        if (!await PageKit.ConfirmScriptAsync(XamlRoot, title, desc, cmd, "Clean up", risky)) return;
        AppLog.Warn("Docker", LogEvents.ActionOk, $"{host.Name}: {rawCmd}");
        await ShowOutputAsync($"Cleanup — {kind}", rawCmd, 300, $"Docker prune {kind}");
        await RefreshAsync();
    }

    private async Task ShowOutputAsync(string title, string cmd, int seconds = 60, string? activity = null)
    {
        if (Host is not { } host) return;
        var dlg = new OutputViewerDialog(title, async ct =>
        {
            CommandExecutionResult res = await Quiet(host, cmd, seconds, ct);
            if (activity is not null)
                App.Activity.Append(new OpsDesk.Core.Activity.ActivityEntry(DateTimeOffset.UtcNow, host.Name, activity, res.Success, res.ExitCode, res.DurationMs, host.Config.Hostname));
            return res;
        }) { XamlRoot = XamlRoot };
        await DialogGate.ShowAsync(dlg);
    }
}
