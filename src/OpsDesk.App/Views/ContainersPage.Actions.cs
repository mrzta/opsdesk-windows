using System.Text;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using OpsDesk.App.ViewModels;
using OpsDesk.Core.Abstractions;
using OpsDesk.Core.Activity;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.Containers;
using OpsDesk.Core.Monitoring;
using static OpsDesk.Core.Containers.StackUpdatePlanner;

namespace OpsDesk.App.Views;

public sealed partial class ContainersPage
{
    private static string E(HostCardViewModel h) => Engine(h);

    private static string Q(string s) => RemoteActionCommands.ShellQuote(s);

    private Button ContainerMenuButton(HostCardViewModel host, ContainerInfo c)
    {
        var b = new Button
        {
            Content = new FontIcon { Glyph = "\uE712", FontSize = 13 },
            Padding = new Thickness(6, 4, 6, 4),
            MinHeight = 28,
            MinWidth = 32,
            Background = new Microsoft.UI.Xaml.Media.SolidColorBrush(Microsoft.UI.Colors.Transparent),
            BorderThickness = new Thickness(0)
        };
        AutomationProperties.SetName(b, $"More actions for {c.Label}");
        var m = new MenuFlyout();
        void Add(string text, Action a, bool enabled = true) => m.Items.Add(new MenuFlyoutItem { Text = text, IsEnabled = enabled }.With(a));

        Add("Restart", () => UiSafe.Fire(SimpleActionAsync(host, c, "Restart", $"{E(host)} restart {Q(c.Id)}", false), "ContainerRestart"));
        if (c.State == ContainerRunState.Running)
            Add("Stop", () => UiSafe.Fire(SimpleActionAsync(host, c, "Stop", $"{E(host)} stop {Q(c.Id)}", true), "ContainerStop"));
        else
            Add("Start", () => UiSafe.Fire(SimpleActionAsync(host, c, "Start", $"{E(host)} start {Q(c.Id)}", false), "ContainerStart"));
        if (c.State == ContainerRunState.Paused)
            Add("Unpause", () => UiSafe.Fire(SimpleActionAsync(host, c, "Unpause", $"{E(host)} unpause {Q(c.Id)}", false), "ContainerUnpause"));
        else
            Add("Pause", () => UiSafe.Fire(SimpleActionAsync(host, c, "Pause", $"{E(host)} pause {Q(c.Id)}", false), "ContainerPause"), c.State == ContainerRunState.Running);
        m.Items.Add(new MenuFlyoutSeparator());
        Add("Update (pull + recreate)", () => UiSafe.Fire(UpdateContainerAsync(host, c), "ContainerUpdate"), c.HasStack && c.WorkingDir.Length > 0);
        Add("Inspect", () => { SelectContainer(host, c); SelectDetailTab("inspect"); });
        Add("Create monitor for port…", () => UiSafe.Fire(CreateMonitorAsync(host, c), "ContainerMonitor"), c.Ports.Count > 0);
        Add("Copy ID", () => ClipboardHelper.Copy(c.Id, false));
        m.Items.Add(new MenuFlyoutSeparator());
        Add("Remove…", () => UiSafe.Fire(RemoveContainerAsync(host, c), "ContainerRemove"));
        b.Flyout = m;
        return b;
    }

    private Button StackMenuButton(HostCardViewModel host, ContainerStack s)
    {
        var b = new Button
        {
            Content = new FontIcon { Glyph = "\uE712", FontSize = 13 },
            Padding = new Thickness(6, 4, 6, 4),
            MinHeight = 28,
            MinWidth = 32,
            Background = new Microsoft.UI.Xaml.Media.SolidColorBrush(Microsoft.UI.Colors.Transparent),
            BorderThickness = new Thickness(0)
        };
        AutomationProperties.SetName(b, $"More actions for stack {s.Name}");
        var t = new StackTarget(s.Name, s.WorkingDir, s.Members.Select(m => m.ConfigFiles).FirstOrDefault(f => f.Length > 0) ?? "");
        var m = new MenuFlyout();
        void Add(string text, Action a) => m.Items.Add(new MenuFlyoutItem { Text = text }.With(a));
        Add("Restart stack", () => UiSafe.Fire(StackActionAsync(host, t, "Restart", "restart", false), "StackRestart"));
        Add("Stop stack", () => UiSafe.Fire(StackActionAsync(host, t, "Stop", "stop", false), "StackStop"));
        Add("Start stack", () => UiSafe.Fire(StackActionAsync(host, t, "Start", "start", false), "StackStart"));
        Add("View / edit compose", () => { ContainerInfo first = s.Members[0]; SelectContainer(host, first); SelectDetailTab("config"); });
        Add("Logs (all services)", () => UiSafe.Fire(StackLogsAsync(host, t), "StackLogs"));
        m.Items.Add(new MenuFlyoutSeparator());
        Add("Down…", () => UiSafe.Fire(StackDownAsync(host, t), "StackDown"));
        b.Flyout = m;
        return b;
    }

    private void Log(HostCardViewModel host, string label, string cmd, CommandExecutionResult r) =>
        App.Activity.Append(new ActivityEntry(DateTimeOffset.UtcNow, host.Name, label + " · " + cmd, r.Success, r.ExitCode, r.DurationMs, host.Config.Hostname));

    /// <summary>Single-container action. Tier 2 confirm (exact command + host) for anything that interrupts service.</summary>
    private async Task SimpleActionAsync(HostCardViewModel host, ContainerInfo c, string verb, string command, bool confirm)
    {
        bool prod = IsProduction(host);
        if (confirm || prod)
        {
            bool ok = await PageKit.ConfirmScriptAsync(XamlRoot, $"{verb} {c.Label}?",
                $"Runs on {host.Name} ({host.EndpointLabel}){(prod ? " — a PRODUCTION host" : "")}.", command, verb, prod);
            if (!ok) return;
        }

        SetBusy(true);
        try
        {
            CommandExecutionResult r = await PageKit.Quiet(host, command, 60, default, true);
            Log(host, $"Container {verb.ToLowerInvariant()} {c.Name}", command, r);
            if (!r.Success) await ShowMessageAsync($"{verb} failed", r.CombinedOutput);
        }
        finally { SetBusy(false); }

        await App.Containers.RefreshAsync(host);
    }

    private async Task RemoveContainerAsync(HostCardViewModel host, ContainerInfo c)
    {
        string cmd = $"{E(host)} rm {(c.IsRunning ? "-f " : "")}{Q(c.Id)}";
        string phrase = c.Name;
        bool ok = await TypedConfirmAsync($"Remove container {c.Name}?",
            $"Runs on {host.Name} ({host.EndpointLabel}). The container is deleted{(c.IsRunning ? " after being force-stopped" : "")}; anonymous volumes are kept, named volumes are not touched. Type the container name to confirm.",
            cmd, phrase, "Remove");
        if (!ok) return;
        CommandExecutionResult r = await PageKit.Quiet(host, cmd, 60, default, true);
        Log(host, "Container remove " + c.Name, cmd, r);
        if (!r.Success) await ShowMessageAsync("Remove failed", r.CombinedOutput);
        CloseDetail();
        await App.Containers.RefreshAsync(host);
    }

    private async Task StackActionAsync(HostCardViewModel host, StackTarget t, string verb, string compose, bool _)
    {
        string cmd = $"cd {Q(t.WorkingDir)} && {E(host)} compose {compose}";
        bool ok = await PageKit.ConfirmScriptAsync(XamlRoot, $"{verb} stack {t.Name}?", $"Runs on {host.Name} ({host.EndpointLabel}) in {t.WorkingDir}.", cmd, verb, IsProduction(host));
        if (!ok) return;
        SetBusy(true);
        try
        {
            CommandExecutionResult r = await PageKit.Quiet(host, cmd, 180, default, true);
            Log(host, $"Stack {verb.ToLowerInvariant()} {t.Name}", cmd, r);
            if (!r.Success) await ShowMessageAsync($"{verb} failed", r.CombinedOutput);
        }
        finally { SetBusy(false); }

        await App.Containers.RefreshAsync(host);
    }

    private async Task StackDownAsync(HostCardViewModel host, StackTarget t)
    {
        string cmd = $"cd {Q(t.WorkingDir)} && {E(host)} compose down";
        bool ok = await TypedConfirmAsync($"Take down stack {t.Name}?",
            $"Stops and removes every container of this stack on {host.Name} ({host.EndpointLabel}). Volumes are kept. Type the stack name to confirm.", cmd, t.Name, "Down");
        if (!ok) return;
        CommandExecutionResult r = await PageKit.Quiet(host, cmd, 180, default, true);
        Log(host, "Stack down " + t.Name, cmd, r);
        if (!r.Success) await ShowMessageAsync("Down failed", r.CombinedOutput);
        await App.Containers.RefreshAsync(host);
    }

    private async Task StackLogsAsync(HostCardViewModel host, StackTarget t)
    {
        // --no-color keeps the service tag prefix ("web-1  | ...") readable in the viewer.
        string cmd = RemoteActionCommands.Elevate($"cd {Q(t.WorkingDir)} && {E(host)} compose logs --no-color --tail 300 -f --timestamps 2>&1", host.Config.ElevationMode);
        await new StreamViewerDialog($"Stack logs · {t.Name}", host, cmd, false) { XamlRoot = XamlRoot }.ShowAsync();
    }

    private async Task OpenShellAsync(HostCardViewModel host, ContainerInfo c)
    {
        if (c.State != ContainerRunState.Running) { await ShowMessageAsync("Shell unavailable", $"{c.Name} isn't running."); return; }
        string e = E(host);
        string id = Q(c.Id);
        string cmd = $"{e} exec -it {id} sh -c 'command -v bash >/dev/null 2>&1 && exec bash || exec sh'";
        App.MainWindowInstance?.NavigateToTerminal(host.Id);
        bool sent = false;
        for (int i = 0; i < 20 && !sent; i++)
        {
            await Task.Delay(500);
            sent = TerminalPage.TrySendToHost(host.Id, cmd + "\n");
        }

        App.Activity.Append(new ActivityEntry(DateTimeOffset.UtcNow, host.Name, "Container shell · " + cmd, sent, null, 0, host.Config.Hostname));
        if (!sent) ClipboardHelper.Copy(cmd, false);
    }

    private async Task CreateMonitorAsync(HostCardViewModel host, ContainerInfo c)
    {
        List<PortMapping> ports = c.Ports.Where(p => !p.IsLoopbackOnly && p.Proto == "tcp").GroupBy(p => p.HostPort).Select(g => g.First()).ToList();
        if (ports.Count == 0) { await ShowMessageAsync("No reachable port", $"{c.Name} publishes no TCP port beyond loopback."); return; }

        var portBox = new ComboBox { HorizontalAlignment = HorizontalAlignment.Stretch, Header = "Port" };
        foreach (PortMapping p in ports) portBox.Items.Add(new ComboBoxItem { Content = p.Display, Tag = p });
        portBox.SelectedIndex = 0;
        var kind = new ComboBox { HorizontalAlignment = HorizontalAlignment.Stretch, Header = "Check" };
        kind.Items.Add("TCP connect");
        kind.Items.Add("HTTP");
        kind.SelectedIndex = 0;
        var name = new TextBox { Header = "Name", Text = $"{host.Name} · {c.Label}" };
        var panel = new StackPanel { Spacing = 10, MinWidth = 340 };
        panel.Children.Add(PageKit.Text($"Pre-filled from {c.Name} on {host.Name}. The monitor checks {host.Config.Hostname} from this PC.", 12, false, PageKit.Muted));
        panel.Children.Add(portBox);
        panel.Children.Add(kind);
        panel.Children.Add(name);
        var dlg = new ContentDialog { XamlRoot = XamlRoot, Title = "Create monitor", Content = panel, PrimaryButtonText = "Create", CloseButtonText = "Cancel", DefaultButton = ContentDialogButton.Primary };
        if (await DialogGate.ShowAsync(dlg) != ContentDialogResult.Primary) return;

        var port = (PortMapping)((ComboBoxItem)portBox.SelectedItem).Tag;
        bool http = kind.SelectedIndex == 1;
        string target = http ? $"{(port.HostPort is 443 or 8443 ? "https" : "http")}://{host.Config.Hostname}:{port.HostPort}" : host.Config.Hostname;
        if (App.Monitors.Items.Any(m => m.Definition.Target == target && (http || m.Definition.Port == port.HostPort)))
        {
            await ShowMessageAsync("Already monitored", "A monitor for this target already exists.");
            return;
        }

        App.Monitors.Add(new MonitorDefinition
        {
            Name = name.Text.Trim().Length > 0 ? name.Text.Trim() : $"{host.Name} · {c.Label}",
            Kind = http ? MonitorKind.Http : MonitorKind.Tcp,
            Target = target,
            Port = http ? 0 : port.HostPort,
            IntervalSeconds = 60,
            TimeoutSeconds = 10
        });
        App.Activity.Append(new ActivityEntry(DateTimeOffset.UtcNow, host.Name, $"Monitor created for {c.Name}:{port.HostPort}", true, null, 0, host.Config.Hostname));
    }

    // ---- Dialog helpers ----

    private async Task ShowMessageAsync(string title, string body)
    {
        var tb = new TextBox { IsReadOnly = true, AcceptsReturn = true, TextWrapping = TextWrapping.Wrap, MaxHeight = 320, MinWidth = 420, Text = body };
        await DialogGate.ShowAsync(new ContentDialog { XamlRoot = XamlRoot, Title = title, Content = tb, CloseButtonText = "Close" });
    }

    /// <summary>Tier 3: shows the exact command and requires typing a phrase before the primary button enables.</summary>
    private async Task<bool> TypedConfirmAsync(string title, string body, string command, string phrase, string button)
    {
        var panel = new StackPanel { Spacing = 10, MaxWidth = 560 };
        panel.Children.Add(PageKit.Text(body));
        panel.Children.Add(new TextBox { IsReadOnly = true, AcceptsReturn = true, TextWrapping = TextWrapping.Wrap, MaxHeight = 160, FontFamily = new Microsoft.UI.Xaml.Media.FontFamily("Cascadia Mono, Consolas"), FontSize = 11, Text = command });
        var input = new TextBox { PlaceholderText = phrase, Header = $"Type \"{phrase}\" to confirm" };
        panel.Children.Add(input);
        var dlg = new ContentDialog { XamlRoot = XamlRoot, Title = title, Content = panel, PrimaryButtonText = button, CloseButtonText = "Cancel", DefaultButton = ContentDialogButton.Close, IsPrimaryButtonEnabled = false };
        input.TextChanged += (_, _) => dlg.IsPrimaryButtonEnabled = string.Equals(input.Text.Trim(), phrase, StringComparison.Ordinal);
        return await DialogGate.ShowAsync(dlg) == ContentDialogResult.Primary;
    }

    /// <summary>Streams a script as a tracked job (Activity + failed-job attention) in a dialog and returns the captured output.</summary>
    private async Task<(int? Exit, string Output)> RunJobAsync(HostCardViewModel host, string title, string script)
    {
        var log = new TextBox
        {
            IsReadOnly = true,
            AcceptsReturn = true,
            TextWrapping = TextWrapping.NoWrap,
            FontFamily = new Microsoft.UI.Xaml.Media.FontFamily("Cascadia Mono, Consolas"),
            FontSize = 11,
            Height = 320,
            MinWidth = 640
        };
        ScrollViewer.SetHorizontalScrollBarVisibility(log, ScrollBarVisibility.Auto);
        ScrollViewer.SetVerticalScrollBarVisibility(log, ScrollBarVisibility.Auto);
        var bar = new ProgressBar { IsIndeterminate = true };
        var panel = new StackPanel { Spacing = 8 };
        panel.Children.Add(bar);
        panel.Children.Add(log);
        var dlg = new ContentDialog { XamlRoot = XamlRoot, Title = title, Content = panel, CloseButtonText = "" };
        Task shown = DialogGate.ShowAsync(dlg);

        var sb = new StringBuilder();
        var dq = DispatcherQueue;
        int? exit = null;
        try
        {
            string wrapped = RemoteActionCommands.Elevate(script, host.Config.ElevationMode);
            exit = await App.ViewModel.StreamHostCommandAsync(host, title, wrapped, line =>
            {
                lock (sb) sb.AppendLine(line);
                dq.TryEnqueue(() =>
                {
                    string text;
                    lock (sb) text = sb.ToString();
                    log.Text = text;
                    log.Select(text.Length, 0);
                });
            }, true, default);
        }
        catch (Exception ex)
        {
            lock (sb) sb.AppendLine("ERROR: " + PageKit.Why(ex));
        }

        bar.IsIndeterminate = false;
        bar.Value = 100;
        dlg.Title = $"{title} — {(exit == 0 ? "finished" : exit is null ? "ended" : $"exit {exit}")}";
        dlg.CloseButtonText = "Close";
        await shown;
        string output;
        lock (sb) output = sb.ToString();
        return (exit, output);
    }

    // ---- Stack updates ----

    private Task UpdateContainerAsync(HostCardViewModel host, ContainerInfo c)
    {
        ContainerInventory inv = App.Containers.For(host.Id).Inventory;
        ContainerStack stack = ContainerGrouping.Stacks(inv.Containers.Where(x => x.Project == c.Project)).First();
        return UpdateStacksAsync(new[] { (host, stack) });
    }

    private sealed class PlannedStack
    {
        public HostCardViewModel Host = null!;
        public ContainerStack Stack = null!;
        public StackTarget Target = null!;
        public bool HasUpdate;
        public bool AnyKnown;
    }

    private async Task UpdateStacksAsync(IEnumerable<(HostCardViewModel Host, ContainerStack Stack)> picked)
    {
        var plan = picked.Where(p => !p.Stack.IsUngrouped && p.Stack.WorkingDir.Length > 0).Select(p =>
        {
            var statuses = p.Stack.Members.Select(m => App.Containers.UpdateFor(p.Host.Id, m)).ToList();
            return new PlannedStack
            {
                Host = p.Host,
                Stack = p.Stack,
                Target = new StackTarget(p.Stack.Name, p.Stack.WorkingDir, p.Stack.Members.Select(m => m.ConfigFiles).FirstOrDefault(f => f.Length > 0) ?? ""),
                HasUpdate = statuses.Contains(UpdateStatus.Available),
                AnyKnown = statuses.Any(s => s != UpdateStatus.Unknown)
            };
        }).ToList();
        if (plan.Count == 0) { await ShowMessageAsync("Nothing to update", "No compose stacks with a known working directory were selected."); return; }

        var stop = new CheckBox { Content = "Stop on first failure", IsChecked = true };
        var skip = new CheckBox { Content = "Skip stacks without updates", IsChecked = plan.Count > 1 };
        var preview = new TextBox
        {
            IsReadOnly = true,
            AcceptsReturn = true,
            TextWrapping = TextWrapping.NoWrap,
            FontFamily = new Microsoft.UI.Xaml.Media.FontFamily("Cascadia Mono, Consolas"),
            FontSize = 11,
            MaxHeight = 260,
            MinWidth = 600
        };
        ScrollViewer.SetHorizontalScrollBarVisibility(preview, ScrollBarVisibility.Auto);
        ScrollViewer.SetVerticalScrollBarVisibility(preview, ScrollBarVisibility.Auto);
        bool prod = plan.Any(p => IsProduction(p.Host));

        List<PlannedStack> Chosen() => plan.Where(p => skip.IsChecked != true || p.HasUpdate || !p.AnyKnown).ToList();
        void Render()
        {
            var sb = new StringBuilder();
            foreach (PlannedStack p in Chosen())
            {
                sb.AppendLine($"# {p.Stack.Name} on {p.Host.Name} ({p.Host.EndpointLabel}){(IsProduction(p.Host) ? "  [PRODUCTION]" : "")}");
                foreach (ContainerInfo m in p.Stack.Members.Where(m => m.Image.Length > 0).DistinctBy(m => m.Image))
                    sb.AppendLine($"#   {m.ImageTag}: {App.Containers.UpdateFor(p.Host.Id, m) switch { UpdateStatus.Available => "new digest available", UpdateStatus.UpToDate => "up to date", _ => "update status unknown" }}");
                sb.AppendLine(CommandFor(p.Target));
                sb.AppendLine();
            }

            if (Chosen().Count == 0) sb.Append("Every selected stack is already up to date.");
            preview.Text = sb.ToString();
        }

        Render();
        skip.Click += (_, _) => Render();
        var panel = new StackPanel { Spacing = 8 };
        panel.Children.Add(PageKit.Text("Sequential: each stack is pulled and recreated in turn. Build-only images are skipped by the pull. Old image IDs are recorded so a stack can be rolled back afterwards.", 12, false, PageKit.Muted));
        panel.Children.Add(preview);
        panel.Children.Add(stop);
        panel.Children.Add(skip);
        TextBox? typed = null;
        if (prod)
        {
            typed = new TextBox { Header = "Production host: type \"update production\" to confirm", PlaceholderText = "update production" };
            panel.Children.Add(typed);
        }

        var dlg = new ContentDialog { XamlRoot = XamlRoot, Title = "Update stacks", Content = panel, PrimaryButtonText = "Update", CloseButtonText = "Cancel", DefaultButton = ContentDialogButton.Close, IsPrimaryButtonEnabled = !prod };
        if (typed is not null) typed.TextChanged += (_, _) => dlg.IsPrimaryButtonEnabled = typed.Text.Trim() == "update production";
        if (await DialogGate.ShowAsync(dlg) != ContentDialogResult.Primary) return;

        List<PlannedStack> run = Chosen();
        if (run.Count == 0) return;
        await RunStackUpdatesAsync(run, stop.IsChecked == true);
    }

    private async Task RunStackUpdatesAsync(List<PlannedStack> run, bool stopOnFailure)
    {
        foreach (IGrouping<Guid, PlannedStack> byHost in run.GroupBy(p => p.Host.Id))
        {
            HostCardViewModel host = byHost.First().Host;
            List<PlannedStack> items = byHost.ToList();
            string script = Script(items.Select(i => i.Target), stopOnFailure);
            (int? exit, string output) = await RunJobAsync(host, $"Update {items.Count} stack{(items.Count == 1 ? "" : "s")}", script);
            StackUpdateSummary summary = Parse(output, items.Select(i => i.Target.Name));
            if (exit is null && summary.Stacks.All(s => s.State == StackUpdateState.NotRun))
                summary = new StackUpdateSummary(summary.Stacks.Select(s => s with { State = StackUpdateState.Failed, Error = "The connection ended before the update started." }).ToList());
            await App.Containers.RefreshAsync(host);
            App.Containers.CheckUpdatesQuiet(host);

            while (true)
            {
                string choice = await ShowStackResultAsync(host, summary);
                if (choice == "retry")
                {
                    HashSet<string> names = RetrySet(summary).ToHashSet();
                    List<PlannedStack> again = items.Where(i => names.Contains(i.Target.Name)).ToList();
                    (int? e2, string o2) = await RunJobAsync(host, $"Retry {again.Count} stack{(again.Count == 1 ? "" : "s")}", Script(again.Select(i => i.Target), stopOnFailure));
                    StackUpdateSummary second = Parse(o2, again.Select(i => i.Target.Name));
                    summary = new StackUpdateSummary(summary.Stacks.Select(s => second.Stacks.FirstOrDefault(x => x.Stack == s.Stack) ?? s).ToList());
                    await App.Containers.RefreshAsync(host);
                    continue;
                }

                if (choice == "rollback")
                {
                    foreach (StackUpdateResult r in summary.Stacks.Where(s => s.State == StackUpdateState.Updated && s.OldImages.Count > 0))
                    {
                        PlannedStack? p = items.FirstOrDefault(i => i.Target.Name == r.Stack);
                        if (p is null) continue;
                        string rb = RollbackScript(p.Target, r);
                        if (!await PageKit.ConfirmScriptAsync(XamlRoot, $"Roll back {r.Stack}?", $"Re-tags the previous image IDs on {host.Name} and recreates the stack. Only works while the old layers still exist.", rb, "Roll back", IsProduction(host)))
                            continue;
                        await RunJobAsync(host, $"Roll back {r.Stack}", rb);
                    }

                    await App.Containers.RefreshAsync(host);
                }

                break;
            }
        }
    }

    private async Task<string> ShowStackResultAsync(HostCardViewModel host, StackUpdateSummary summary)
    {
        var panel = new StackPanel { Spacing = 8, MinWidth = 560 };
        string headline = summary.Outcome switch
        {
            StackUpdateOutcome.Success => "All stacks updated.",
            StackUpdateOutcome.Partial => "Partly updated: some stacks failed.",
            _ => "Update failed."
        };
        panel.Children.Add(PageKit.Text(headline, 14, true, summary.Outcome == StackUpdateOutcome.Success ? PageKit.Good : PageKit.Bad));
        foreach (StackUpdateResult r in summary.Stacks)
        {
            var row = new StackPanel { Spacing = 2 };
            var head = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
            (string glyph, string word, Microsoft.UI.Xaml.Media.Brush brush) = r.State switch
            {
                StackUpdateState.Updated => ("\uE73E", "updated", (Microsoft.UI.Xaml.Media.Brush)PageKit.Good),
                StackUpdateState.Failed => ("\uEA39", "failed", PageKit.Bad),
                StackUpdateState.NotRun => ("\uE7BA", "not run (stopped after a failure)", PageKit.Warn),
                _ => ("\uE739", "skipped", PageKit.Muted)
            };
            head.Children.Add(new FontIcon { Glyph = glyph, FontSize = 13, Foreground = brush });
            head.Children.Add(PageKit.Text($"{r.Stack} — {word}", 13, true, null, false));
            row.Children.Add(head);
            if (r.Error.Length > 0) row.Children.Add(new TextBox { IsReadOnly = true, AcceptsReturn = true, TextWrapping = TextWrapping.Wrap, FontSize = 11, FontFamily = new Microsoft.UI.Xaml.Media.FontFamily("Cascadia Mono, Consolas"), MaxHeight = 90, Text = r.Error });
            panel.Children.Add(row);
        }

        bool canRetry = RetrySet(summary).Count > 0;
        bool canRollback = summary.Stacks.Any(s => s.State == StackUpdateState.Updated && s.OldImages.Count > 0);
        string choice = "close";
        var dlg = new ContentDialog
        {
            XamlRoot = XamlRoot,
            Title = $"Stack update · {host.Name}",
            Content = new ScrollViewer { Content = panel, MaxHeight = 460 },
            PrimaryButtonText = canRetry ? "Retry failed" : "",
            SecondaryButtonText = canRollback ? "Roll back updated…" : "",
            CloseButtonText = "Close"
        };
        dlg.PrimaryButtonClick += (_, _) => choice = "retry";
        dlg.SecondaryButtonClick += (_, _) => choice = "rollback";
        await DialogGate.ShowAsync(dlg);
        return choice;
    }
}

internal static class MenuItemExt
{
    public static MenuFlyoutItem With(this MenuFlyoutItem item, Action click)
    {
        item.Click += (_, _) => click();
        return item;
    }
}
