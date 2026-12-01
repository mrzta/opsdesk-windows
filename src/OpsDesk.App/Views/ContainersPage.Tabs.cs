using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using OpsDesk.App.Theming;
using OpsDesk.App.ViewModels;
using OpsDesk.Core.Containers;
using OpsDesk.Core.Abstractions;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.Models;
using static OpsDesk.Core.Containers.StackUpdatePlanner;

namespace OpsDesk.App.Views;

public sealed partial class ContainersPage
{
    private void BuildTabBody()
    {
        TabBody.Children.Clear();
        List<HostCardViewModel> hosts = ScopeHosts().Where(h => App.Containers.For(h.Id).Inventory.Ok).ToList();
        if (hosts.Count == 0)
        {
            TabBody.Children.Add(PageKit.Text("No readable container hosts in this scope yet.", 12, false, PageKit.Muted));
            return;
        }

        switch (_tab)
        {
            case "stacks": BuildStacksTab(hosts); break;
            case "images": TabBody.Children.Add(DiskCard(hosts)); BuildImagesTab(hosts); break;
            case "volumes": BuildVolumesTab(hosts); break;
            case "networks": BuildNetworksTab(hosts); break;
        }
    }

    private static Grid Table(string[] headers, double[] widths, IEnumerable<UIElement[]> rows, out UIElement wrapped)
    {
        var g = new Grid { ColumnSpacing = 10, RowSpacing = 6, MinWidth = widths.Sum() + 10 * widths.Length };
        foreach (double w in widths) g.ColumnDefinitions.Add(new ColumnDefinition { Width = w <= 0 ? new GridLength(1, GridUnitType.Star) : new GridLength(w) });
        g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        for (int i = 0; i < headers.Length; i++)
        {
            TextBlock t = PageKit.Text(headers[i], 11, true, PageKit.Muted, false);
            Grid.SetColumn(t, i);
            g.Children.Add(t);
        }

        int r = 1;
        foreach (UIElement[] row in rows)
        {
            g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            for (int c = 0; c < row.Length; c++)
            {
                if (row[c] is FrameworkElement fe) fe.VerticalAlignment = VerticalAlignment.Center;
                Grid.SetRow((FrameworkElement)row[c], r);
                Grid.SetColumn((FrameworkElement)row[c], c);
                g.Children.Add(row[c]);
            }

            r++;
        }

        wrapped = new ScrollViewer { Content = g, HorizontalScrollBarVisibility = ScrollBarVisibility.Auto, VerticalScrollBarVisibility = ScrollBarVisibility.Disabled, HorizontalScrollMode = ScrollMode.Auto };
        return g;
    }

    private static TextBlock Cell(string text, Brush? fg = null, bool bold = false)
    {
        TextBlock t = PageKit.Text(text, 12, bold, fg, false);
        t.TextTrimming = TextTrimming.CharacterEllipsis;
        ToolTipService.SetToolTip(t, text);
        return t;
    }

    private UIElement HostTitle(HostCardViewModel h) =>
        PageKit.Text(h.Name + (App.Containers.For(h.Id).DemoLabel is not null ? "  ·  DEMO DATA" : ""), 14, true);

    // ---- Stacks ----

    private void BuildStacksTab(List<HostCardViewModel> hosts)
    {
        var rows = new List<UIElement[]>();
        foreach (HostCardViewModel h in hosts)
        {
            HostContainers hc = App.Containers.For(h.Id);
            foreach (ContainerStack s in ContainerGrouping.Stacks(hc.Inventory.Containers).Where(s => !s.IsUngrouped))
            {
                int upd = s.Members.Count(c => App.Containers.UpdateFor(h.Id, c) == UpdateStatus.Available);
                bool allUp = s.Running == s.Members.Count;
                var state = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 4 };
                state.Children.Add(new FontIcon { Glyph = allUp ? "\uE73E" : "\uE7BA", FontSize = 11, Foreground = Status(true, !allUp) });
                state.Children.Add(Cell(s.Aggregate, Status(true, !allUp)));
                DateTimeOffset? last = s.Members.Where(m => m.StartedAt.HasValue).Select(m => m.StartedAt).Max();
                var acts = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 2 };
                if (s.WorkingDir.Length > 0)
                {
                    acts.Children.Add(IconButton("\uE72C", $"Update stack {s.Name} on {h.Name}", () => UiSafe.Fire(UpdateStacksAsync(new[] { (h, s) }), "StacksTabUpdate")));
                    acts.Children.Add(StackMenuButton(h, s));
                }

                rows.Add([Cell(s.Name, null, true), Cell(h.Name), Cell(s.WorkingDir.Length > 0 ? s.WorkingDir : "unknown"), Cell(string.Join(", ", s.Members.Select(m => m.Label).Take(6)) + (s.Members.Count > 6 ? "…" : "")),
                    state, Cell(upd > 0 ? $"▲ {upd} available" : "—"), Cell(last is { } l ? ContainerFormat.Ago(l, DateTimeOffset.UtcNow) : "—"), acts]);
            }
        }

        var acts2 = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        var all = new Button { Content = "Update stacks with updates…" };
        all.Click += (_, _) => UiSafe.Fire(UpdateStacksAsync(hosts.SelectMany(h => ContainerGrouping.Stacks(App.Containers.For(h.Id).Inventory.Containers)
            .Where(s => !s.IsUngrouped).Select(s => (h, s)))), "StacksTabUpdateAll");
        acts2.Children.Add(all);
        TabBody.Children.Add(acts2);
        Table(["Stack", "Host", "Working dir", "Services", "State", "Updates", "Last started", ""], [150, 120, 230, 260, 140, 110, 110, 110], rows, out UIElement t);
        TabBody.Children.Add(t);
    }

    // ---- Images ----

    private void BuildImagesTab(List<HostCardViewModel> hosts)
    {
        foreach (HostCardViewModel h in hosts)
        {
            ContainerInventory inv = App.Containers.For(h.Id).Inventory;
            TabBody.Children.Add(HostTitle(h));
            TabBody.Children.Add(PageKit.Text($"{inv.ImageCountLabel} — unique image IDs, counted the same way everywhere on this page.", 11, false, PageKit.Muted));
            var rows = new List<UIElement[]>();
            foreach (ImageInfo i in inv.Images.OrderByDescending(i => i.SizeBytes))
            {
                List<string> users = inv.Containers.Where(c => c.ImageId == i.Id || c.ImageId.StartsWith(i.Id, StringComparison.Ordinal)).Select(c => c.Name).ToList();
                bool inUse = users.Count > 0;
                string flags = (i.IsDangling ? "dangling " : "") + (inUse ? "in use" : "unused");
                UpdateStatus us = i.Tags.Count > 0 ? App.Containers.For(h.Id).Updates.GetValueOrDefault(i.Tags[0], UpdateStatus.Unknown) : UpdateStatus.Unknown;
                var acts = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 2 };
                if (!i.IsDangling) acts.Children.Add(IconButton("\uE896", $"Pull latest {i.Display}", () => UiSafe.Fire(PullImageAsync(h, i), "ImagePull")));
                Button rm = IconButton("\uE74D", inUse ? $"Remove {i.Display} (blocked: in use)" : $"Remove {i.Display}", () => UiSafe.Fire(RemoveImageAsync(h, i), "ImageRemove"), inUse);
                acts.Children.Add(rm);
                rows.Add([Cell(i.Display, null, true), Cell(ContainerFormat.ShortId(i.Id)), Cell(ContainerFormat.Bytes(i.SizeBytes)), Cell(i.Created is { } c ? ContainerFormat.Ago(c, DateTimeOffset.UtcNow) : "—"),
                    Cell(users.Count == 0 ? "—" : string.Join(", ", users)), Cell(flags, i.IsDangling ? PageKit.Warn : null), Cell(us switch { UpdateStatus.Available => "▲ update", UpdateStatus.UpToDate => "up to date", _ => "unknown" }), acts]);
            }

            Table(["Repository:tag", "ID", "Size", "Created", "Used by", "Flags", "Update", ""], [230, 110, 90, 110, 220, 120, 100, 80], rows, out UIElement t);
            TabBody.Children.Add(t);
        }
    }

    private async Task PullImageAsync(HostCardViewModel h, ImageInfo i)
    {
        string cmd = $"{E(h)} pull {Q(i.Tags[0])}";
        if (!await PageKit.ConfirmScriptAsync(XamlRoot, $"Pull {i.Tags[0]}?", $"Downloads the latest image on {h.Name} ({h.EndpointLabel}). Running containers keep using the old image until recreated.", cmd, "Pull", false)) return;
        await RunJobAsync(h, "Pull " + i.Tags[0], cmd);
        await App.Containers.RefreshAsync(h);
    }

    private async Task RemoveImageAsync(HostCardViewModel h, ImageInfo i)
    {
        string cmd = $"{E(h)} rmi {Q(i.Id)}";
        if (!await PageKit.ConfirmScriptAsync(XamlRoot, $"Remove image {i.Display}?", $"Deletes the image on {h.Name} ({h.EndpointLabel}). It isn't used by any container. It can be pulled again if it came from a registry.", cmd, "Remove", IsProduction(h))) return;
        CommandExecutionResult r = await PageKit.Quiet(h, cmd, 60, default, true);
        Log(h, "Image remove " + i.Display, cmd, r);
        if (!r.Success) await ShowMessageAsync("Remove failed", r.CombinedOutput);
        await App.Containers.RefreshAsync(h);
    }

    // ---- Volumes ----

    private void BuildVolumesTab(List<HostCardViewModel> hosts)
    {
        TabBody.Children.Add(PageKit.Text("Unused means attached to no container, including stopped ones. Unused volumes can still hold data (databases, uploads): removing one is permanent.", 12, true, PageKit.Warn));
        foreach (HostCardViewModel h in hosts)
        {
            HostContainers hc = App.Containers.For(h.Id);
            ContainerInventory inv = hc.Inventory;
            TabBody.Children.Add(HostTitle(h));
            var rows = new List<UIElement[]>();
            foreach (VolumeInfo v in inv.Volumes.OrderBy(v => v.Name, StringComparer.OrdinalIgnoreCase))
            {
                List<string> users = inv.Containers.Where(c => c.Mounts.Any(m => m.IsVolume && m.Source == v.Name)).Select(c => c.Name).ToList();
                long? size = hc.Disk.VolumeSizes.FirstOrDefault(s => s.Name == v.Name)?.SizeBytes ?? v.SizeBytes;
                var acts = new StackPanel { Orientation = Orientation.Horizontal };
                acts.Children.Add(IconButton("\uE74D", users.Count > 0 ? $"Remove volume {v.Name} (blocked: in use)" : $"Remove volume {v.Name}", () => UiSafe.Fire(RemoveVolumeAsync(h, v), "VolumeRemove"), users.Count > 0));
                rows.Add([Cell(v.Name, null, true), Cell(v.Driver), Cell(size is { } s ? ContainerFormat.Bytes(s) : "scanning…"), Cell(v.Mountpoint),
                    Cell(users.Count == 0 ? "unused — may contain data" : string.Join(", ", users), users.Count == 0 ? PageKit.Warn : null), Cell("not tracked"), acts]);
            }

            Table(["Name", "Driver", "Size", "Mountpoint", "Used by", "Last used", ""], [240, 70, 90, 260, 220, 90, 60], rows, out UIElement t);
            TabBody.Children.Add(t);
        }
    }

    private async Task RemoveVolumeAsync(HostCardViewModel h, VolumeInfo v)
    {
        string cmd = CleanupPlanner.VolumeRemoveCommand(E(h), new[] { v.Name });
        if (cmd.Length == 0) return;
        bool ok = await TypedConfirmAsync($"Delete volume {v.Name}?", $"Permanently deletes the volume and everything in it on {h.Name} ({h.EndpointLabel}). There is no undo. Type the volume name to confirm.", cmd, v.Name, "Delete volume");
        if (!ok) return;
        CommandExecutionResult r = await PageKit.Quiet(h, cmd, 60, default, true);
        Log(h, "Volume remove " + v.Name, cmd, r);
        if (!r.Success) await ShowMessageAsync("Remove failed", r.CombinedOutput);
        await App.Containers.RefreshAsync(h);
        await App.Containers.ScanDiskAsync(h);
    }

    // ---- Networks ----

    private void BuildNetworksTab(List<HostCardViewModel> hosts)
    {
        foreach (HostCardViewModel h in hosts)
        {
            ContainerInventory inv = App.Containers.For(h.Id).Inventory;
            TabBody.Children.Add(HostTitle(h));
            var rows = inv.Networks.OrderBy(n => n.Name, StringComparer.OrdinalIgnoreCase).Select(n =>
            {
                List<string> members = inv.Containers.Where(c => c.Networks.Contains(n.Name)).Select(c => c.Label).ToList();
                return new UIElement[] { Cell(n.Name, null, true), Cell(n.Driver), Cell(n.Scope), Cell(n.Subnets.Count == 0 ? "—" : string.Join(", ", n.Subnets)), Cell(members.Count == 0 ? "—" : string.Join(", ", members)) };
            }).ToList();
            Table(["Name", "Driver", "Scope", "Subnet", "Connected containers"], [180, 90, 80, 200, 400], rows, out UIElement t);
            TabBody.Children.Add(t);
        }
    }

    // ---- Disk usage + Clean up ----

    private UIElement DiskCard(List<HostCardViewModel> hosts)
    {
        var p = new StackPanel { Spacing = 8 };
        p.Children.Add(PageKit.Text("Disk usage", 14, true));
        foreach (HostCardViewModel h in hosts)
        {
            DiskUsageScan d = App.Containers.For(h.Id).Disk;
            p.Children.Add(PageKit.Text(h.Name, 12, true));
            if (d.Categories.Count == 0) { p.Children.Add(PageKit.Text("Scanning…", 11, false, PageKit.Muted)); continue; }
            long max = Math.Max(1, d.TotalBytes);
            string[] names = ["Images", "Containers", "Local Volumes", "Build Cache"];
            var bar = new Grid { Height = 14, ColumnSpacing = 2 };
            var legend = new StackPanel { Spacing = 2 };
            Windows.UI.Color[] colors = [StatusColors.Neutral, StatusColors.Ok, StatusColors.Warning, Windows.UI.Color.FromArgb(255, 150, 120, 220)];
            int col = 0;
            foreach (DiskCategory cat in d.Categories.Where(c => c.SizeBytes > 0))
            {
                int idx = Array.FindIndex(names, n => cat.Type.StartsWith(n[..4], StringComparison.OrdinalIgnoreCase));
                bar.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(Math.Max(0.02, cat.SizeBytes / (double)max), GridUnitType.Star) });
                var seg = new Border { Background = new SolidColorBrush(colors[Math.Max(0, idx) % colors.Length]), CornerRadius = new CornerRadius(2) };
                ToolTipService.SetToolTip(seg, $"{cat.Type}: {ContainerFormat.Bytes(cat.SizeBytes)}, reclaimable {ContainerFormat.Bytes(cat.ReclaimableBytes)}");
                Grid.SetColumn(seg, col++);
                bar.Children.Add(seg);
                legend.Children.Add(PageKit.Text($"■ {cat.Type}: {ContainerFormat.Bytes(cat.SizeBytes)} · reclaimable {ContainerFormat.Bytes(cat.ReclaimableBytes)}", 11, false, new SolidColorBrush(colors[Math.Max(0, idx) % colors.Length]), false));
            }

            p.Children.Add(bar);
            p.Children.Add(legend);
            p.Children.Add(PageKit.Text($"Total {ContainerFormat.Bytes(d.TotalBytes)} · reclaimable {ContainerFormat.Bytes(d.ReclaimableBytes)}. Reclaimable is an estimate; volumes are never counted as safe to remove.", 11, false, PageKit.Muted));
        }

        return PageKit.Card(p);
    }

    private void OnCleanupClick(object sender, RoutedEventArgs e) => UiSafe.Fire(OpenCleanupAsync(), nameof(OnCleanupClick));

    private async Task OpenCleanupAsync()
    {
        List<HostCardViewModel> hosts = ScopeHosts().Where(h => App.Containers.For(h.Id).Inventory.Ok).ToList();
        if (hosts.Count == 0) { await ShowMessageAsync("Clean up", "No readable container hosts in this scope."); return; }

        var hostBox = new ComboBox { Header = "Host", HorizontalAlignment = HorizontalAlignment.Stretch };
        foreach (HostCardViewModel h in hosts) hostBox.Items.Add(new ComboBoxItem { Content = h.Name, Tag = h });
        hostBox.SelectedIndex = 0;
        var itemsPanel = new StackPanel { Spacing = 8 };
        var cmdBox = new TextBox
        {
            IsReadOnly = true,
            AcceptsReturn = true,
            TextWrapping = TextWrapping.NoWrap,
            FontFamily = new FontFamily("Cascadia Mono, Consolas"),
            FontSize = 11,
            MaxHeight = 110
        };
        AutomationProperties.SetName(cmdBox, "Commands that will run");
        var total = PageKit.Text("", 12, true);
        var typed = new TextBox { Header = $"Type \"{CleanupPlanner.VolumePhrase}\" to confirm removing volumes", PlaceholderText = CleanupPlanner.VolumePhrase, Visibility = Visibility.Collapsed };
        var panel = new StackPanel { Spacing = 8, MinWidth = 600, MaxWidth = 700 };
        panel.Children.Add(PageKit.Text("Each category is separate and shows the exact command. There is no single \"prune everything\".", 12, false, PageKit.Muted));
        panel.Children.Add(hostBox);
        panel.Children.Add(itemsPanel);
        panel.Children.Add(PageKit.Text("Commands (run on the host)", 11, true, PageKit.Muted));
        panel.Children.Add(cmdBox);
        panel.Children.Add(total);
        panel.Children.Add(typed);
        var dlg = new ContentDialog
        {
            XamlRoot = XamlRoot,
            Title = "Clean up",
            Content = new ScrollViewer { Content = panel, MaxHeight = 560 },
            PrimaryButtonText = "Run clean up",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Close,
            IsPrimaryButtonEnabled = false
        };

        var checks = new List<(CheckBox Box, CleanupItem Item, List<CheckBox> Volumes)>();
        HostCardViewModel Current() => (HostCardViewModel)((ComboBoxItem)hostBox.SelectedItem).Tag;

        void Update()
        {
            List<CleanupItem> sel = checks.Where(c => c.Box.IsChecked == true).Select(c => c.Item).ToList();
            HashSet<string>? vols = null;
            var volEntry = checks.FirstOrDefault(c => c.Item.Kind == CleanupKind.UnusedVolumes);
            if (volEntry.Item is not null)
                vols = volEntry.Volumes.Where(v => v.IsChecked == true).Select(v => (string)v.Tag).ToHashSet();
            bool volSel = sel.Any(s => s.Kind == CleanupKind.UnusedVolumes);
            typed.Visibility = volSel ? Visibility.Visible : Visibility.Collapsed;
            long est = sel.Sum(s => s.Kind == CleanupKind.UnusedVolumes ? EstimateVolumes(volEntry, s) : s.EstimatedBytes);
            total.Text = sel.Count == 0 ? "Nothing selected." : $"Estimated space freed: {ContainerFormat.Bytes(est)} (estimate; actual is measured after the run)";
            cmdBox.Text = string.Join("\n", sel.Select(s => s.Kind == CleanupKind.UnusedVolumes ? CleanupPlanner.VolumeRemoveCommand(E(Current()), vols ?? []) : s.Command));
            bool typedOk = !volSel || CleanupPlanner.ConfirmationValid(sel, typed.Text);
            bool anyVol = !volSel || (vols?.Count ?? 0) > 0;
            dlg.IsPrimaryButtonEnabled = sel.Count > 0 && typedOk && anyVol;
        }

        long EstimateVolumes((CheckBox Box, CleanupItem Item, List<CheckBox> Volumes) entry, CleanupItem item)
        {
            DiskUsageScan d = App.Containers.For(Current().Id).Disk;
            return entry.Volumes.Where(v => v.IsChecked == true).Sum(v => d.VolumeSizes.FirstOrDefault(s => s.Name == (string)v.Tag)?.SizeBytes ?? 0);
        }

        void Fill()
        {
            itemsPanel.Children.Clear();
            checks.Clear();
            HostCardViewModel h = Current();
            HostContainers hc = App.Containers.For(h.Id);
            foreach (CleanupItem it in CleanupPlanner.Plan(hc.Inventory, hc.Disk))
            {
                var box = new CheckBox { IsChecked = it.DefaultChecked, Content = $"{it.Title} — {(it.EstimatedBytes > 0 || it.Kind != CleanupKind.UnusedVolumes ? "≈ " + ContainerFormat.Bytes(it.EstimatedBytes) : "size unknown")} · Tier {(it.RequiresTypedConfirm ? 3 : 2)}" };
                AutomationProperties.SetName(box, it.Title);
                var vols = new List<CheckBox>();
                var body = new StackPanel { Spacing = 2, Margin = new Thickness(28, 0, 0, 0) };
                body.Children.Add(PageKit.Text(it.Kind == CleanupKind.UnusedVolumes ? "$ per-volume: " + E(h) + " volume rm -- <name>" : "$ " + it.Command, 11, false, PageKit.Muted));
                if (it.Kind == CleanupKind.UnusedVolumes)
                {
                    body.Children.Add(PageKit.Text("⚠ These volumes are attached to no container but may contain data (databases, uploads). Removal is permanent. Untick any you want to keep.", 11, true, PageKit.Warn));
                    DiskUsageScan d = hc.Disk;
                    foreach (string t in it.Targets)
                    {
                        string name = t.Split(' ')[0];
                        var vb = new CheckBox { Content = t, Tag = name, IsChecked = true, MinHeight = 24 };
                        vb.Click += (_, _) => Update();
                        vols.Add(vb);
                        body.Children.Add(vb);
                    }

                    if (it.Targets.Count == 0) body.Children.Add(PageKit.Text("No unused volumes.", 11, false, PageKit.Muted));
                }
                else if (it.Targets.Count > 0)
                {
                    var ex = new Expander { Header = $"{it.Targets.Count} item{(it.Targets.Count == 1 ? "" : "s")} will be removed", Content = PageKit.Text(string.Join("\n", it.Targets.Take(60)) + (it.Targets.Count > 60 ? $"\n…and {it.Targets.Count - 60} more" : ""), 11), HorizontalAlignment = HorizontalAlignment.Stretch };
                    body.Children.Add(ex);
                }
                else body.Children.Add(PageKit.Text(it.Kind == CleanupKind.BuildCache ? "Reclaimable amount comes from the disk scan." : "Nothing to remove.", 11, false, PageKit.Muted));

                box.Click += (_, _) => Update();
                itemsPanel.Children.Add(box);
                itemsPanel.Children.Add(body);
                checks.Add((box, it, vols));
            }

            Update();
        }

        hostBox.SelectionChanged += (_, _) => Fill();
        typed.TextChanged += (_, _) => Update();
        Fill();

        // The dialog is the confirmation: it shows the exact commands and host. Volumes also require the typed phrase.
        if (await DialogGate.ShowAsync(dlg) != ContentDialogResult.Primary) return;
        HostCardViewModel host = Current();
        List<CleanupItem> chosen = checks.Where(c => c.Box.IsChecked == true).Select(c => c.Item).ToList();
        var vol = checks.FirstOrDefault(c => c.Item.Kind == CleanupKind.UnusedVolumes);
        ISet<string>? volumeNames = vol.Item is null ? null : vol.Volumes.Where(v => v.IsChecked == true).Select(v => (string)v.Tag).ToHashSet();
        long estimate = chosen.Sum(s => s.Kind == CleanupKind.UnusedVolumes ? EstimateVolumes(vol, s) : s.EstimatedBytes);
        string script = CleanupPlanner.Script(chosen, App.Containers.For(host.Id).Inventory.Runtime, volumeNames);
        (int? exit, string output) = await RunJobAsync(host, $"Clean up · {host.Name}", script);
        long freed = CleanupPlanner.FreedBytes(output);
        await App.Containers.RefreshAsync(host);
        await App.Containers.ScanDiskAsync(host);
        await ShowMessageAsync("Clean up finished", $"Space freed: {ContainerFormat.Bytes(freed)} (estimated {ContainerFormat.Bytes(estimate)}).{(exit == 0 ? "" : "\nSome steps reported errors; see Activity.")}");
    }
}
