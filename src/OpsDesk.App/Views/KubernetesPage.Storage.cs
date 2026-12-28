using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using OpsDesk.App.ViewModels;
using OpsDesk.Core.Abstractions;
using OpsDesk.Core.Kubernetes;
using OpsDesk.Core.Logging;
using OpsDesk.Core.Transfers;

namespace OpsDesk.App.Views;

public sealed partial class KubernetesPage
{
    private void RenderStorage(
        HostCardViewModel host,
        string ns,
        CommandExecutionResult pv,
        CommandExecutionResult pvc,
        CommandExecutionResult storageClasses,
        CommandExecutionResult helm,
        CommandExecutionResult etcd)
    {
        StoragePanel.Children.Clear();
        StoragePanel.Children.Add(PageKit.Text(
            "Storage and Helm are read-only inventories. Rollback and etcd snapshot actions always show the exact elevated command before running.",
            11, fg: PageKit.Muted));

        RenderPersistentVolumes(pv, StorageClassMap(storageClasses));
        RenderPersistentVolumeClaims(pvc, StorageClassMap(storageClasses));
        RenderStorageClasses(storageClasses);
        RenderHelmReleases(host, helm);
        RenderEtcdSnapshots(host, etcd);
    }

    private void RenderPersistentVolumes(CommandExecutionResult result, IReadOnlyDictionary<string, string> provisioners)
    {
        AddStorageSection("Persistent volumes");
        if (!result.Success)
        {
            StoragePanel.Children.Add(PageKit.Text("Could not read PVs: " + TrimCommandOutput(result.CombinedOutput), 12, fg: PageKit.Warn));
            return;
        }
        IReadOnlyList<K8sPersistentVolume> volumes = K8sParser.ParsePersistentVolumes(result.StdOut);
        if (volumes.Count == 0)
        {
            StoragePanel.Children.Add(PageKit.Text("No persistent volumes.", 12, fg: PageKit.Muted));
            return;
        }
        foreach (K8sPersistentVolume volume in volumes.OrderBy(v => v.Phase is "Bound" ? 1 : 0).ThenBy(v => v.Name, StringComparer.Ordinal).Take(200))
        {
            var body = new StackPanel { Spacing = 4 };
            body.Children.Add(PageKit.Text(volume.Name, 13, true, wrap: false));
            body.Children.Add(PageKit.Text(
                $"{volume.Phase} · {volume.CapacityText} · {(volume.AccessModes.Count > 0 ? string.Join(", ", volume.AccessModes) : "no access modes")}",
                11, fg: volume.Phase == "Bound" ? PageKit.Good : PageKit.Warn));
            if (volume.ClaimRef.Length > 0) body.Children.Add(PageKit.Text("Claim: " + volume.ClaimRef, 12));
            if (volume.StorageClass.Length > 0)
            {
                body.Children.Add(PageKit.Text("Storage class: " + volume.StorageClass, 11, fg: PageKit.Muted));
                if (provisioners.TryGetValue(volume.StorageClass, out string? provisioner))
                    body.Children.Add(PageKit.Text("Provisioner: " + provisioner, 11, fg: PageKit.Muted));
            }
            StoragePanel.Children.Add(PageKit.Card(body));
        }
    }

    private void RenderPersistentVolumeClaims(CommandExecutionResult result, IReadOnlyDictionary<string, string> provisioners)
    {
        AddStorageSection("Persistent volume claims");
        if (!result.Success)
        {
            StoragePanel.Children.Add(PageKit.Text("Could not read PVCs: " + TrimCommandOutput(result.CombinedOutput), 12, fg: PageKit.Warn));
            return;
        }
        IReadOnlyList<K8sPersistentVolumeClaim> claims = K8sParser.ParsePersistentVolumeClaims(result.StdOut);
        if (claims.Count == 0)
        {
            StoragePanel.Children.Add(PageKit.Text("No persistent volume claims in this namespace.", 12, fg: PageKit.Muted));
            return;
        }
        foreach (K8sPersistentVolumeClaim claim in claims.OrderBy(c => c.Phase is "Bound" ? 1 : 0).ThenBy(c => c.Namespace, StringComparer.Ordinal).ThenBy(c => c.Name, StringComparer.Ordinal).Take(250))
        {
            var body = new StackPanel { Spacing = 4 };
            body.Children.Add(PageKit.Text($"{claim.Namespace}/{claim.Name}", 13, true, wrap: false));
            body.Children.Add(PageKit.Text(
                $"{claim.Phase} · {claim.CapacityText} · {(claim.AccessModes.Count > 0 ? string.Join(", ", claim.AccessModes) : "no access modes")}",
                11, fg: claim.Phase == "Bound" ? PageKit.Good : PageKit.Warn));
            if (claim.VolumeName.Length > 0) body.Children.Add(PageKit.Text("Volume: " + claim.VolumeName, 12));
            if (claim.StorageClass.Length > 0)
            {
                body.Children.Add(PageKit.Text("Storage class: " + claim.StorageClass, 11, fg: PageKit.Muted));
                if (provisioners.TryGetValue(claim.StorageClass, out string? provisioner))
                    body.Children.Add(PageKit.Text("Provisioner: " + provisioner, 11, fg: PageKit.Muted));
            }
            StoragePanel.Children.Add(PageKit.Card(body));
        }
    }

    private void RenderStorageClasses(CommandExecutionResult result)
    {
        AddStorageSection("Storage classes");
        if (!result.Success)
        {
            StoragePanel.Children.Add(PageKit.Text("Could not read storage classes: " + TrimCommandOutput(result.CombinedOutput), 12, fg: PageKit.Warn));
            return;
        }
        IReadOnlyList<K8sStorageClass> classes = K8sParser.ParseStorageClasses(result.StdOut);
        if (classes.Count == 0)
        {
            StoragePanel.Children.Add(PageKit.Text("No storage classes.", 12, fg: PageKit.Muted));
            return;
        }
        foreach (K8sStorageClass storageClass in classes)
        {
            var body = new StackPanel { Spacing = 3 };
            body.Children.Add(PageKit.Text(storageClass.Name + (storageClass.IsDefault ? " (default)" : ""), 13, true, wrap: false));
            body.Children.Add(PageKit.Text(
                $"{storageClass.Provisioner} · reclaim {storageClass.ReclaimPolicy} · binding {storageClass.BindingMode} · expansion {(storageClass.AllowVolumeExpansion ? "on" : "off")}",
                11, fg: PageKit.Muted));
            StoragePanel.Children.Add(PageKit.Card(body));
        }
    }

    private void RenderHelmReleases(HostCardViewModel host, CommandExecutionResult result)
    {
        AddStorageSection("Helm releases");
        if (!result.Success || result.CombinedOutput.Contains("helm is not installed", StringComparison.OrdinalIgnoreCase))
        {
            StoragePanel.Children.Add(PageKit.Text(
                result.CombinedOutput.Contains("helm is not installed", StringComparison.OrdinalIgnoreCase)
                    ? "Helm is not installed on this host."
                    : "Could not read Helm releases: " + TrimCommandOutput(result.CombinedOutput),
                12, fg: PageKit.Muted));
            return;
        }
        IReadOnlyList<HelmRelease> releases = K8sParser.ParseHelmList(result.StdOut);
        if (releases.Count == 0)
        {
            StoragePanel.Children.Add(PageKit.Text("No Helm releases.", 12, fg: PageKit.Muted));
            return;
        }
        foreach (HelmRelease release in releases.Take(250))
        {
            var body = new StackPanel { Spacing = 4 };
            body.Children.Add(PageKit.Text($"{release.Namespace}/{release.Name}", 13, true, wrap: false));
            body.Children.Add(PageKit.Text(
                $"revision {release.Revision} · {release.Status} · {release.Chart} · {release.Updated}",
                11, fg: release.Status.Equals("deployed", StringComparison.OrdinalIgnoreCase) ? PageKit.Good : PageKit.Warn));
            var actions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
            var history = SmallAction("History");
            history.Click += (_, _) => UiSafe.Fire(HelmHistoryAsync(host, release), "K8sHelmHistory");
            actions.Children.Add(history);
            var values = SmallAction("Values (sensitive)");
            values.Click += (_, _) => UiSafe.Fire(HelmValuesAsync(host, release), "K8sHelmValues");
            actions.Children.Add(values);
            var diff = SmallAction("Values diff");
            diff.Click += (_, _) => UiSafe.Fire(HelmValuesDiffAsync(host, release), "K8sHelmValuesDiff");
            actions.Children.Add(diff);
            var rollback = SmallAction("Rollback...");
            rollback.Click += (_, _) => UiSafe.Fire(HelmRollbackAsync(host, release), "K8sHelmRollback");
            actions.Children.Add(rollback);
            body.Children.Add(HorizontalActions(actions));
            StoragePanel.Children.Add(PageKit.Card(body));
        }
    }

    private void RenderEtcdSnapshots(HostCardViewModel host, CommandExecutionResult result)
    {
        AddStorageSection("Etcd snapshots (k3s)");
        if (!result.Success || result.CombinedOutput.Contains("k3s is not installed", StringComparison.OrdinalIgnoreCase))
        {
            StoragePanel.Children.Add(PageKit.Text(
                result.CombinedOutput.Contains("k3s is not installed", StringComparison.OrdinalIgnoreCase)
                    ? "k3s is not installed on this host."
                    : "Could not read etcd snapshots: " + TrimCommandOutput(result.CombinedOutput),
                12, fg: PageKit.Muted));
            return;
        }
        IReadOnlyList<EtcdSnapshot> snapshots = K8sParser.ParseEtcdSnapshots(result.StdOut);
        if (snapshots.Count == 0)
            StoragePanel.Children.Add(PageKit.Text("No etcd snapshots reported.", 12, fg: PageKit.Muted));
        foreach (EtcdSnapshot snapshot in snapshots.Take(100))
        {
            var body = new StackPanel { Spacing = 3 };
            body.Children.Add(PageKit.Text(snapshot.Name, 13, true, wrap: false));
            body.Children.Add(PageKit.Text(
                $"{(snapshot.IsReady ? "ready" : snapshot.Status)} · {snapshot.SizeText} · {(snapshot.Created?.ToLocalTime().ToString("yyyy-MM-dd HH:mm") ?? "unknown time")}",
                11, fg: snapshot.IsReady ? PageKit.Good : PageKit.Warn));
            if (snapshot.Location.Length > 0) body.Children.Add(PageKit.Text(snapshot.Location, 11, fg: PageKit.Muted));
            StoragePanel.Children.Add(PageKit.Card(body));
        }
        var actions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
        var save = SmallAction("Save snapshot now");
        save.Click += (_, _) => UiSafe.Fire(SaveEtcdSnapshotAsync(host), "K8sEtcdSave");
        actions.Children.Add(save);
        var prune = SmallAction("Prune on-demand...");
        prune.Click += (_, _) => UiSafe.Fire(PruneEtcdSnapshotsAsync(host, snapshots), "K8sEtcdPrune");
        actions.Children.Add(prune);
        StoragePanel.Children.Add(HorizontalActions(actions));
    }

    private async Task HelmHistoryAsync(HostCardViewModel host, HelmRelease release)
    {
        string raw = Kubectl.HelmHistory(release.Namespace, release.Name);
        await ShowQuietOutputAsync($"Helm history - {release.Namespace}/{release.Name}", host, raw, 60);
    }

    private async Task HelmValuesAsync(HostCardViewModel host, HelmRelease release)
    {
        string raw = Kubectl.HelmValues(release.Namespace, release.Name, all: true);
        await ShowQuietOutputAsync($"Helm values (sensitive) - {release.Namespace}/{release.Name}", host, raw, 60);
    }

    private async Task HelmValuesDiffAsync(HostCardViewModel host, HelmRelease release)
    {
        if (release.Revision <= 1)
        {
            ShowStatus("This release has no previous revision to diff.", InfoBarSeverity.Informational);
            return;
        }
        Task<CommandExecutionResult> currentTask = Quiet(host, Kubectl.HelmValues(release.Namespace, release.Name, release.Revision, all: true), 60);
        Task<CommandExecutionResult> previousTask = Quiet(host, Kubectl.HelmValues(release.Namespace, release.Name, release.Revision - 1, all: true), 60);
        await Task.WhenAll(currentTask, previousTask);
        CommandExecutionResult current = await currentTask;
        CommandExecutionResult previous = await previousTask;
        if (!current.Success || !previous.Success)
        {
            CommandExecutionResult failed = !current.Success ? current : previous;
            ShowStatus("Could not read Helm values: " + TrimCommandOutput(failed.CombinedOutput), InfoBarSeverity.Error);
            return;
        }
        string currentText = BoundedSensitiveText(current.StdOut);
        string previousText = BoundedSensitiveText(previous.StdOut);
        string diff = SafeConfigEdit.UnifiedDiff(previousText, currentText, $"{release.Name} values");
        string display = diff.Length == 0 ? "No changes between these revisions." : BoundedSensitiveText(diff, 150_000);
        var box = new TextBox
        {
            IsReadOnly = true,
            AcceptsReturn = true,
            FontFamily = new Microsoft.UI.Xaml.Media.FontFamily("Consolas"),
            FontSize = 11,
            MinWidth = 720,
            MinHeight = 360,
            Text = display
        };
        var dialog = new ContentDialog
        {
            Title = $"Helm values diff (sensitive) - {release.Namespace}/{release.Name}",
            Content = new ScrollViewer { Content = box, MaxHeight = 520, HorizontalScrollBarVisibility = ScrollBarVisibility.Auto },
            CloseButtonText = "Close",
            XamlRoot = XamlRoot
        };
        await DialogGate.ShowAsync(dialog);
    }

    private static string BoundedSensitiveText(string text, int max = 250_000) =>
        text.Length <= max ? text : text[..max] + "\n# truncated by OpsDesk";

    private async Task HelmRollbackAsync(HostCardViewModel host, HelmRelease release)
    {
        var historyResult = await Quiet(host, Kubectl.HelmHistory(release.Namespace, release.Name), 60);
        if (!historyResult.Success)
        {
            ShowStatus("Could not preflight Helm history: " + TrimCommandOutput(historyResult.CombinedOutput), InfoBarSeverity.Error);
            return;
        }
        IReadOnlyList<HelmRevision> history = K8sParser.ParseHelmHistory(historyResult.StdOut);
        var revisionBox = new NumberBox
        {
            Header = "Revision to restore",
            Minimum = 1,
            Maximum = 10000,
            Value = Math.Max(1, release.Revision - 1),
            SpinButtonPlacementMode = NumberBoxSpinButtonPlacementMode.Compact
        };
        var historyText = PageKit.Text(
            history.Count == 0 ? "No parseable history." : string.Join('\n', history.Take(20).Select(r => $"{r.Revision}: {r.Status} · {r.Chart} · {r.Updated}")),
            11, wrap: true);
        historyText.FontFamily = new Microsoft.UI.Xaml.Media.FontFamily("Consolas");
        var historyView = new ScrollViewer
        {
            Content = historyText,
            MaxHeight = 240,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Auto,
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto
        };
        var dialog = new ContentDialog
        {
            Title = $"Rollback {release.Namespace}/{release.Name}",
            Content = new StackPanel { Spacing = 10, MinWidth = 520, Children = { revisionBox, historyView } },
            PrimaryButtonText = "Review rollback",
            CloseButtonText = "Cancel",
            XamlRoot = XamlRoot
        };
        if (await DialogGate.ShowAsync(dialog) != ContentDialogResult.Primary) return;
        int revision = (int)revisionBox.Value;
        if (!history.Any(r => r.Revision == revision))
        {
            ShowStatus("That revision is not present in Helm history.", InfoBarSeverity.Warning);
            return;
        }
        if (revision == release.Revision)
        {
            ShowStatus("Choose a different revision to roll back to.", InfoBarSeverity.Warning);
            return;
        }
        string raw = Kubectl.HelmRollback(release.Namespace, release.Name, revision);
        string elevated = Kubectl.HelmRollback(release.Namespace, release.Name, revision, host.Config.ElevationMode);
        if (!await PageKit.ConfirmScriptAsync(XamlRoot, $"Rollback {release.Namespace}/{release.Name} to revision {revision}?",
                "Re-read history and check Flux/ArgoCD ownership first. Controllers may re-apply their desired state. The command waits up to 10 minutes for resources.",
                elevated, "Rollback", true))
            return;
        AppLog.Info("Kubernetes", LogEvents.ActionOk, $"{host.Name}: Helm rollback {release.Namespace}/{release.Name} to {revision}");
        await ShowQuietOutputAsync($"Helm rollback - {release.Name} -> {revision}", host, raw, 600);
        await RefreshAsync();
    }

    private async Task SaveEtcdSnapshotAsync(HostCardViewModel host)
    {
        string name = "opsdesk-" + DateTime.Now.ToString("yyyyMMdd-HHmmss", System.Globalization.CultureInfo.InvariantCulture);
        string raw = Kubectl.SaveEtcdSnapshot(name);
        string elevated = Kubectl.SaveEtcdSnapshot(name, host.Config.ElevationMode);
        if (!await PageKit.ConfirmScriptAsync(XamlRoot, $"Save etcd snapshot {name}?",
                "Creates a full etcd snapshot on this k3s server node. It contains the datastore and CA private keys; never print or download it. Automatic local retention is disabled for on-demand snapshots and configured S3 may be used.",
                elevated, "Save snapshot", true))
            return;
        AppLog.Info("Kubernetes", LogEvents.ActionOk, $"{host.Name}: k3s etcd snapshot save {name}");
        await ShowQuietOutputAsync("k3s etcd snapshot save", host, raw, 180);
        await RefreshAsync();
    }

    private async Task PruneEtcdSnapshotsAsync(HostCardViewModel host, IReadOnlyList<EtcdSnapshot> snapshots)
    {
        int matching = snapshots.Count(s => s.Name.StartsWith("on-demand", StringComparison.OrdinalIgnoreCase));
        var retentionBox = new NumberBox
        {
            Header = "Keep this many on-demand snapshots",
            Minimum = 1,
            Maximum = 10000,
            Value = 10,
            SpinButtonPlacementMode = NumberBoxSpinButtonPlacementMode.Compact
        };
        var dialog = new ContentDialog
        {
            Title = "Prune on-demand etcd snapshots",
            Content = new StackPanel
            {
                Spacing = 10,
                MinWidth = 460,
                Children =
                {
                    PageKit.Text($"Currently visible on this node: {matching}. Prune matches the 'on-demand' prefix and is irreversible.", 12, fg: PageKit.Warn),
                    retentionBox,
                    PageKit.Text("Ensure the newest restorable snapshot and an off-node/off-site backup remain before continuing.", 11, fg: PageKit.Muted)
                }
            },
            PrimaryButtonText = "Review prune",
            CloseButtonText = "Cancel",
            XamlRoot = XamlRoot
        };
        if (await DialogGate.ShowAsync(dialog) != ContentDialogResult.Primary) return;
        int retention = (int)retentionBox.Value;
        string raw = Kubectl.PruneEtcdSnapshots(retention);
        string elevated = Kubectl.PruneEtcdSnapshots(retention, host.Config.ElevationMode);
        if (!await PageKit.ConfirmScriptAsync(XamlRoot, "Prune on-demand etcd snapshots?",
                $"Keeps {retention} snapshot(s) matching the 'on-demand' prefix. This is irreversible and can affect local and configured S3 storage.",
                elevated, "Prune snapshots", true))
            return;
        AppLog.Info("Kubernetes", LogEvents.ActionOk, $"{host.Name}: k3s etcd snapshot prune on-demand retention {retention}");
        await ShowQuietOutputAsync("k3s etcd snapshot prune", host, raw, 180);
        await RefreshAsync();
    }

    private static IReadOnlyDictionary<string, string> StorageClassMap(CommandExecutionResult result) =>
        result.Success
            ? K8sParser.ParseStorageClasses(result.StdOut).ToDictionary(c => c.Name, c => c.Provisioner, StringComparer.Ordinal)
            : new Dictionary<string, string>(StringComparer.Ordinal);

    private void AddStorageSection(string title) =>
        StoragePanel.Children.Add(PageKit.Text(title, 11, true, PageKit.Muted, wrap: false));
}
