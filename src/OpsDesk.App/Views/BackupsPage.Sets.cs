using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using OpsDesk.App.ViewModels;
using OpsDesk.Core.Abstractions;
using OpsDesk.Core.Backups;
using OpsDesk.Core.Models;
using static OpsDesk.App.Views.RowKit;

namespace OpsDesk.App.Views;

/// <summary>Backup sets with their repositories: create, install, run, check, remove and adopt.</summary>
public sealed partial class BackupsPage
{
    private void RenderRunMenu(IReadOnlyList<BackupSet> sets)
    {
        RunMenu.Items.Clear();
        foreach (BackupSet set in sets.Where(s => s.Sources.Count > 0)) Add(RunMenu, $"{set.Name} on {set.HostName}", () => RunSetAsync(set));
        RunButton.IsEnabled = RunMenu.Items.Count > 0;
    }

    /// <summary>An app update does not reach the scripts that are already on servers, so say which ones have to be replaced.</summary>
    private void RenderScriptBar(IReadOnlyList<BackupSet> sets)
    {
        List<BackupSet> old = sets.Where(set => set.NeedsScriptUpdate).ToList();
        ScriptBar.IsOpen = old.Count > 0;
        if (old.Count == 0) return;
        ScriptBar.Title = old.Count == 1 ? $"The backup script of {old[0].Name} on {old[0].HostName} has to be updated" : $"The backup scripts of {old.Count} sets have to be updated";
        ScriptBar.Message = "Scripts from before version 2.2.13 can delete backups: when they clean up, only the newest snapshot of the whole set stays for each day. Snapshots and passwords are not changed by the update.";
    }

    private void OnUpdateScriptsClick(object sender, RoutedEventArgs e) => UiSafe.Fire(UpdateScriptsAsync(), nameof(OnUpdateScriptsClick));

    private async Task UpdateScriptsAsync()
    {
        List<BackupSet> old = Sets().Where(set => set.NeedsScriptUpdate).ToList();
        foreach (BackupSet current in old)
        {
            BackupSet set = current.ForReinstall();
            if (HostOf(set) is not { } host) continue;
            if (BackupSets.Validate(set) is { Count: > 0 } errors)
            {
                ShowStatus($"{set.Name} needs a change first", string.Join(" ", errors) + " Use Edit on this set.", InfoBarSeverity.Warning);
                continue;
            }
            if (!await ConfirmAsync($"Update the script of {set.Name} on {host.Name}?",
                "This replaces the backup script and its schedule. Snapshots and passwords stay. If something does not work, the old script is kept.",
                BackupSetCommands.BuildPreview(set), "Update")) return;
            string script = BackupSetCommands.BuildInstallScript(set, null, host.Config.ElevationMode, installTool: true, preserveExistingCredentials: true);
            CommandExecutionResult? done = await RunAsync(set, "Update the script of " + set.Name, script, 600, elevate: false);
            if (done is null) return;
            Log(set, $"Updated the backup script of {set.Name}", done.Success, done.ExitCode);
            if (!done.Success)
            {
                ShowStatus($"The script of {set.Name} was not updated", "The update stopped with an error, so nothing was changed. Fix the cause and try again.", InfoBarSeverity.Error);
                return;
            }
            App.BackupSets.Upsert(set);
        }
        await RefreshAsync();
    }

    private void RenderSets(IReadOnlyList<BackupSet> sets)
    {
        SetsPanel.Children.Clear();
        if (sets.Count == 0)
        {
            SetsPanel.Children.Add(Empty("No backup sets yet", "A backup set says what to back up, where to and how often.",
                Action("New backup set…", () => NewSetAsync(), "New backup set")));
        }

        foreach (BackupSet set in sets)
        {
            BackupSetCard card = BackupSetCard.Create(set, null, DateTimeOffset.UtcNow);
            bool adopted = set.Sources.Count == 0;
            var body = new StackPanel { Spacing = 12 };
            var text = new StackPanel { Spacing = 1 };
            text.Children.Add(Trimmed(set.Name, 15, true));
            if (!adopted) text.Children.Add(PageKit.Text(card.Status, 12, fg: Brush(card.Tone)));
            text.Children.Add(PageKit.Text(adopted ? $"{set.HostName} · written by another tool, OpsDesk only watches it" : card.Details, 12, fg: PageKit.Muted));
            if (!adopted) text.Children.Add(PageKit.Text(card.Retention, 12, fg: PageKit.Muted));

            var menu = new MenuFlyout();
            if (adopted)
            {
                Add(menu, "Stop watching", () => ForgetSetAsync(set));
            }
            else
            {
                Add(menu, "Show snapshots", () => ShowSnapshotsAsync(set));
                Add(menu, "Edit…", () => EditSetAsync(set));
                Add(menu, "Preview what is included", () => DryRunAsync(set));
                menu.Items.Add(new MenuFlyoutSeparator());
                Add(menu, "Uninstall…", () => UninstallAsync(set));
            }
            body.Children.Add(Line(adopted ? Tone.Muted : card.Tone, text, adopted ? null : Action("Back up now", () => RunSetAsync(set), $"Back up {set.Name} now"), menu, set.Name));

            foreach ((BackupRepository repo, BackupRepositoryCard view) in set.Repositories.Zip(card.Repositories))
            {
                body.Children.Add(Divider());
                body.Children.Add(BuildRepository(set, repo, view, adopted));
            }
            SetsPanel.Children.Add(PageKit.Card(body));
        }
    }

    private Grid BuildRepository(BackupSet set, BackupRepository repo, BackupRepositoryCard view, bool adopted)
    {
        var text = new StackPanel { Spacing = 1 };
        text.Children.Add(Trimmed(view.Name, 13, true));
        text.Children.Add(PageKit.Text(view.State, 12, fg: Brush(view.Tone)));
        text.Children.Add(PageKit.Text(view.Details, 12, fg: PageKit.Muted));
        text.Children.Add(PageKit.Text(view.Address, 12, fg: PageKit.Muted));
        var menu = new MenuFlyout();
        if (!adopted)
        {
            Add(menu, "Show password…", () => ShowPasswordAsync(set, repo));
            Add(menu, "Unlock…", () => UnlockAsync(set, repo));
            if (set.Repositories.Count > 1) Add(menu, "Remove from this set…", () => RemoveRepositoryAsync(set, repo));
        }
        return Line(view.Tone, text, adopted ? null : Action("Check", () => CheckAsync(set, repo), $"Check repository {view.Name}"), menu, view.Name);
    }

    private void RenderAdoptions()
    {
        AdoptPanel.Children.Clear();
        HashSet<string> watched = Sets().SelectMany(s => s.Repositories).Select(BackupSetCommands.RepositoryUrl).ToHashSet();
        foreach (HostData data in _hosts.Values)
        {
            foreach (BackupConfigInfo config in data.Inventory.Configs.Where(c => c.IsAdoptable && !watched.Contains(c.Repository)))
            {
                AdoptPanel.Children.Add(Empty($"{data.Host.Name} already has backups made with {config.Kind}",
                    $"{config.Path} writes to {config.Repository}. OpsDesk can watch it without changing anything.",
                    Action("Watch it", () => AdoptAsync(data.Host, config), $"Watch {config.Repository}")));
            }
        }
    }

    // ---- Sets ----

    private async Task NewSetAsync(ProtectedItem? prefill = null)
    {
        // With all hosts in view, ask which one: the set is installed there.
        if (prefill is null && ScopeHost() is null && App.ViewModel.AllHosts.Count > 1)
        {
            var menu = new MenuFlyout();
            foreach (HostCardViewModel choice in App.ViewModel.AllHosts)
            {
                var item = new MenuFlyoutItem { Text = $"On {choice.Name}" };
                item.Click += (_, _) => UiSafe.Fire(EditAsync(choice, null, null), nameof(NewSetAsync));
                menu.Items.Add(item);
            }
            menu.ShowAt(NewSetButton);
            return;
        }

        HostCardViewModel? host = prefill is null
            ? ScopeHost() ?? App.ViewModel.AllHosts.FirstOrDefault()
            : App.ViewModel.AllHosts.FirstOrDefault(h => h.Id.ToString() == prefill.HostId);
        if (host is null)
        {
            ShowStatus("Add a host first", "A backup set is installed on a Linux host.", InfoBarSeverity.Warning);
            return;
        }
        await EditAsync(host, null, prefill);
    }

    private async Task EditSetAsync(BackupSet set)
    {
        if (HostOf(set) is { } host) await EditAsync(host, set, null);
        else ShowStatus("Host not found", $"{set.HostName} is no longer in OpsDesk.", InfoBarSeverity.Warning);
    }

    private async Task EditAsync(HostCardViewModel host, BackupSet? existing, ProtectedItem? prefill)
    {
        List<DetectedBackupItem> detected = _hosts.TryGetValue(host.Id, out HostData? data) ? Detected(data).ToList() : [];
        BackupSetEditorResult? result = await BackupSetEditorDialog.ShowAsync(XamlRoot, host, detected, data is { Error.Length: 0 }, existing, prefill);
        if (result is null) return;

        BackupSet set = result.Set;
        set.ScriptRevision = BackupSetCommands.ScriptRevision;
        if (!await ConfirmAsync($"Install “{set.Name}” on {host.Name}?",
            "This installs the backup job and its schedule. Passwords go into files that only root can read; they are never logged.",
            BackupSetCommands.BuildPreview(set), "Install")) return;

        foreach ((Guid id, RepositoryCredentials credential) in result.Credentials) Secrets[id] = credential;
        // The script holds secrets. It is uploaded as a file and never logged.
        string script = BackupSetCommands.BuildInstallScript(set, result.Credentials, host.Config.ElevationMode, installTool: true, preserveExistingCredentials: existing is not null);
        CommandExecutionResult? done = await RunAsync(set, "Install " + set.Name, script, 600, elevate: false);
        if (done is null) return;
        Log(set, $"Installed backup set {set.Name}", done.Success, done.ExitCode);
        if (!done.Success)
        {
            ShowStatus($"{set.Name} was not installed", "The installation stopped with an error, so the set was not saved. Fix the cause and try again.", InfoBarSeverity.Error);
            return;
        }
        App.BackupSets.Upsert(set);
        await RefreshAsync();
    }

    private async Task RunSetAsync(BackupSet set)
    {
        string command = BackupSetCommands.RunNowScript(set);
        if (!await ConfirmAsync($"Back up {set.Name} now?", $"This runs on {set.HostName} and can take a long time.", command, "Back up now")) return;
        DateTimeOffset started = DateTimeOffset.UtcNow;
        CommandExecutionResult? done = await RunAsync(set, "Backup of " + set.Name, command, 3600);
        if (done is null) return;
        // The host's status file is read next and says which repository failed.
        if (HostOf(set) is { } host) await BackupStatusReader.UpdateAsync(host);
        if (set.LastRunUtc is null || set.LastRunUtc < started.AddMinutes(-1))
        {
            set.LastRunUtc = DateTimeOffset.UtcNow;
            set.LastRunOk = done.Success;
            set.LastRunSummary = done.Success ? "Success" : "Failed";
            App.BackupSets.Upsert(set);
            Record(set, "backup", started, done.Success, set.LastRunSummary);
        }
        Log(set, $"Backup run {set.Name}", done.Success, done.ExitCode);
        await RefreshAsync();
    }

    /// <summary>Lists what a backup would include. It writes no snapshot, so it runs without asking.</summary>
    private Task DryRunAsync(BackupSet set) => RunAsync(set, "Preview of " + set.Name, BackupSetCommands.BuildDryRunScript(set), 900, elevate: false);

    private async Task UninstallAsync(BackupSet set)
    {
        string command = BackupSetCommands.BuildRemoveScript(set);
        if (!await ConfirmAsync($"Uninstall {set.Name}?", "This removes the schedule from the host and the set from OpsDesk. Snapshots, passwords and configuration files stay on the host.", command, "Uninstall", risky: true)) return;
        CommandExecutionResult? done = await RunAsync(set, "Uninstall " + set.Name, command, 120);
        if (done is null) return;
        Log(set, $"Uninstalled backup set {set.Name}", done.Success, done.ExitCode);
        if (!done.Success) return;
        App.BackupSets.Remove(set.Id);
        await RefreshAsync();
    }

    private async Task AdoptAsync(HostCardViewModel host, BackupConfigInfo config)
    {
        BackupSet set = BackupAdoption.CreateSet(config, host.Id, host.Name);
        if (_demo is null)
        {
            App.BackupSets.Upsert(set);
            Log(set, "Watching existing backup repository", true, detail: set.Name);
        }
        await RefreshAsync();
    }

    private async Task ForgetSetAsync(BackupSet set)
    {
        App.BackupSets.Remove(set.Id);
        await RefreshAsync();
    }

    // ---- Repositories ----

    /// <summary>Reads the repository and part of its data. It changes nothing, so it runs without asking.</summary>
    private async Task CheckAsync(BackupSet set, BackupRepository repo)
    {
        string command = BackupSetCommands.BuildCheckScript(set, repo);
        if (await RunAsync(set, "Check of " + repo.DisplayName, command, 1800) is not { } done) return;
        repo.LastCheckUtc = DateTimeOffset.UtcNow;
        repo.LastCheckOk = done.Success;
        App.BackupSets.Upsert(set);
        Log(set, $"Checked repository {repo.DisplayName}", done.Success, done.ExitCode);
        await RefreshAsync();
    }

    private async Task UnlockAsync(BackupSet set, BackupRepository repo)
    {
        string command = BackupSetCommands.BuildUnlockScript(set, repo);
        if (!await ConfirmAsync($"Unlock {repo.DisplayName}?", "Only do this when no backup or check is running. Unlocking while one runs can damage the repository.", command, "Unlock", risky: true)) return;
        if (await RunAsync(set, "Unlock " + repo.DisplayName, command, 60) is not { Success: true }) return;
        repo.StaleLock = false;
        App.BackupSets.Upsert(set);
        Render();
    }

    private async Task ShowPasswordAsync(BackupSet set, BackupRepository repo)
    {
        var panel = new StackPanel { Spacing = 10, MinWidth = 460 };
        panel.Children.Add(PageKit.Text("Without this password nobody can read these backups.", 14, true, PageKit.Bad));
        if (Secrets.TryGetValue(repo.Id, out RepositoryCredentials? known) && known.Password.Length > 0)
        {
            panel.Children.Add(PageKit.Text("Save it in your password manager."));
            panel.Children.Add(Code(known.Password));
        }
        else
        {
            panel.Children.Add(PageKit.Text($"OpsDesk does not keep it. On {set.HostName}, this command shows it; save it in your password manager:"));
            panel.Children.Add(Code("sudo cat '" + BackupSetCommands.EnvPath(set, repo).Replace(".env", ".pass", StringComparison.Ordinal) + "'"));
        }
        var dialog = new ContentDialog { XamlRoot = XamlRoot, Title = "Password of " + repo.DisplayName, Content = panel, PrimaryButtonText = "I saved it", CloseButtonText = "Close" };
        if (await DialogGate.ShowAsync(dialog) != ContentDialogResult.Primary || _demo is not null) return;
        set.KeyAcknowledged = true;
        App.BackupSets.Upsert(set);
        Log(set, $"Repository password saved for {set.Name}", true, detail: repo.DisplayName);
    }

    private async Task RemoveRepositoryAsync(BackupSet set, BackupRepository repo)
    {
        BackupSet changed = set.ForReinstall();
        changed.Repositories = set.Repositories.Where(r => r.Id != repo.Id).ToList();
        if (HostOf(set) is not { } host)
        {
            ShowStatus("Host not found", $"{set.HostName} is no longer in OpsDesk.", InfoBarSeverity.Warning);
            return;
        }
        // The script on the host names every repository, so it has to be installed again.
        string script = BackupSetCommands.BuildInstallScript(changed, null, host.Config.ElevationMode, preserveExistingCredentials: true);
        if (!await ConfirmAsync($"Stop backing up to {repo.DisplayName}?", $"This updates the job on {set.HostName}. The repository and its snapshots are not deleted.", BackupSetCommands.BuildPreview(changed), "Update set")) return;
        if (await RunAsync(changed, "Update " + set.Name, script, 600, elevate: false) is not { Success: true }) return;
        App.BackupSets.Upsert(changed);
        Log(set, $"Removed a repository from {set.Name}", true, detail: repo.DisplayName);
        await RefreshAsync();
    }
}
