using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using OpsDesk.Core.Abstractions;
using OpsDesk.Core.Backups;
using OpsDesk.Core.Models;
using static OpsDesk.App.Views.RowKit;

namespace OpsDesk.App.Views;

/// <summary>Snapshots of one repository, and restores planned by the core.</summary>
public sealed partial class BackupsPage
{
    private const int MaxSnapshots = 200;

    private readonly List<string> _compare = [];
    private List<BackupSnapshot> _snapshots = [];
    private bool _snapshotsLoaded;
    private int _snapshotGeneration;

    private static T? Selected<T>(ComboBox box) where T : class => (box.SelectedItem as ComboBoxItem)?.Tag as T;

    /// <summary>Fills a picker and keeps the selection when the same item is still there.</summary>
    private void Fill<T>(ComboBox box, IEnumerable<T> items, Func<T, string> label, Func<T, bool> selected)
    {
        bool filling = _filling;
        _filling = true;
        box.Items.Clear();
        foreach (T item in items)
        {
            box.Items.Add(new ComboBoxItem { Content = label(item), Tag = item });
            if (selected(item)) box.SelectedIndex = box.Items.Count - 1;
        }
        if (box.SelectedIndex < 0 && box.Items.Count > 0) box.SelectedIndex = 0;
        box.IsEnabled = box.Items.Count > 0;
        _filling = filling;
    }

    // ---- Snapshots ----

    private void FillSnapshotPicker(IReadOnlyList<BackupSet> sets, Guid? wanted = null)
    {
        Guid? id = wanted ?? Selected<BackupSet>(SnapshotSetCombo)?.Id;
        Fill(SnapshotSetCombo, sets.Where(s => s.Sources.Count > 0), s => $"{s.Name} on {s.HostName}", s => s.Id == id);
        FillSnapshotRepositories();
        _snapshotsLoaded = false;
        if (Tabs.SelectedItem == SnapshotsTab) UiSafe.Fire(LoadSnapshotsAsync(), "SnapshotsRefresh");
    }

    private void FillSnapshotRepositories()
    {
        Guid? id = Selected<BackupRepository>(SnapshotRepoCombo)?.Id;
        Fill(SnapshotRepoCombo, Selected<BackupSet>(SnapshotSetCombo)?.Repositories ?? [], r => r.DisplayName, r => r.Id == id);
    }

    private void OnSnapshotSetChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_filling) return;
        FillSnapshotRepositories();
        UiSafe.Fire(LoadSnapshotsAsync(), nameof(OnSnapshotSetChanged));
    }

    private void OnSnapshotRepoChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!_filling) UiSafe.Fire(LoadSnapshotsAsync(), nameof(OnSnapshotRepoChanged));
    }

    private async Task ShowSnapshotsAsync(BackupSet set)
    {
        FillSnapshotPicker(Sets(), set.Id);
        Tabs.SelectedItem = SnapshotsTab;
        await Task.CompletedTask;
    }

    private async Task LoadSnapshotsAsync()
    {
        int generation = ++_snapshotGeneration;
        _snapshotsLoaded = true;
        _snapshots = [];
        _compare.Clear();
        RenderSnapshots();
        if (Selected<BackupSet>(SnapshotSetCombo) is not { } set || Selected<BackupRepository>(SnapshotRepoCombo) is not { } repo)
        {
            SnapshotStatus.Text = "Create a backup set to get snapshots.";
            return;
        }

        SnapshotStatus.Text = "Reading snapshots…";
        try
        {
            IReadOnlyList<BackupSnapshot> found = _demo is not null
                ? DemoSnapshots(set)
                : BackupSnapshotParser.Parse(set.Engine, (await ReadAsync(set, BackupSetCommands.BuildSnapshotsScript(set, repo))).CombinedOutput);
            if (generation != _snapshotGeneration) return;
            _snapshots = found.OrderByDescending(s => s.Time).Take(MaxSnapshots).ToList();
            SnapshotStatus.Text = found.Count switch
            {
                0 => "No snapshots yet.",
                > MaxSnapshots => $"The newest {MaxSnapshots} of {found.Count} snapshots.",
                1 => "1 snapshot.",
                _ => $"{found.Count} snapshots."
            };
            RenderSnapshots();
        }
        catch (Exception ex)
        {
            if (generation == _snapshotGeneration) SnapshotStatus.Text = "Could not read the snapshots: " + PageKit.Why(ex);
        }
    }

    private static List<BackupSnapshot> DemoSnapshots(BackupSet set) =>
        Enumerable.Range(0, 8).Select(i => new BackupSnapshot((i + 1).ToString("x8") + "a1b2c3d4", DateTimeOffset.UtcNow.AddHours(-7 - i * 24), set.HostName,
            new[] { "opsdesk-" + set.Name, i % 2 == 0 ? "src-postgres" : "src-volume" }, 1_200_000_000 + i * 50_000_000, 12, 3, 1_200_000_000)).ToList();

    private void RenderSnapshots()
    {
        CompareButton.IsEnabled = _compare.Count == 2;
        SnapshotsPanel.Children.Clear();
        foreach (BackupSnapshot snapshot in _snapshots)
        {
            var tick = new CheckBox { MinWidth = 0, IsChecked = _compare.Contains(snapshot.Id), VerticalAlignment = VerticalAlignment.Center };
            AutomationProperties.SetName(tick, "Compare snapshot " + snapshot.ShortId);
            tick.Checked += (_, _) => Tick(snapshot.Id, true);
            tick.Unchecked += (_, _) => Tick(snapshot.Id, false);

            var text = new StackPanel { Spacing = 1 };
            text.Children.Add(PageKit.Text(snapshot.Time.ToLocalTime().ToString("ddd d MMM yyyy, HH:mm"), 13, true, wrap: false));
            string size = snapshot.SizeBytes is { } bytes ? " · " + PageKit.Bytes(bytes) : "";
            string what = string.Join(", ", snapshot.Paths is { Count: > 0 } paths ? paths : snapshot.Tags);
            text.Children.Add(Trimmed($"{snapshot.ShortId}{size}{(what.Length > 0 ? " · " + what : "")}", 12));

            var menu = new MenuFlyout();
            Add(menu, "Restore…", () => RestoreSnapshot(snapshot));
            Add(menu, "Delete…", () => DeleteSnapshotAsync(snapshot));
            Grid line = Line(Tone.Muted, text, Action("Browse", () => BrowseAsync(snapshot), "Browse snapshot " + snapshot.ShortId), menu, "snapshot " + snapshot.ShortId);
            line.Children[0] = tick;
            line.ColumnDefinitions[0].Width = GridLength.Auto;
            SnapshotsPanel.Children.Add(new Border { Child = line, Style = (Style)Application.Current.Resources["RowBorderStyle"] });
        }
    }

    private void Tick(string id, bool on)
    {
        _compare.Remove(id);
        if (on) _compare.Add(id);
        CompareButton.IsEnabled = _compare.Count == 2;
    }

    private (BackupSet Set, BackupRepository Repo)? SnapshotPlace() =>
        Selected<BackupSet>(SnapshotSetCombo) is { } set && Selected<BackupRepository>(SnapshotRepoCombo) is { } repo ? (set, repo) : null;

    private async Task BrowseAsync(BackupSnapshot snapshot)
    {
        if (SnapshotPlace() is not { } place) return;
        string text = "db/\n  postgres-umami_db.dump  (2.0 GB)\nsrv/\n  app/\n    compose.yaml  (4.1 KB)";
        if (_demo is null)
        {
            string output = (await ReadAsync(place.Set, BackupSetCommands.BuildListScript(place.Set, place.Repo, snapshot.Id))).CombinedOutput;
            IReadOnlyList<string> lines = BackupTreeFormatter.Format(place.Set.Engine, output);
            text = lines.Count > 0 ? string.Join('\n', lines) : Shorten(output);
        }
        await ShowAsync("Snapshot " + snapshot.ShortId, Code(text, 460));
    }

    private void OnCompareClick(object sender, RoutedEventArgs e) => UiSafe.Fire(CompareAsync(), nameof(OnCompareClick));

    private async Task CompareAsync()
    {
        if (SnapshotPlace() is not { } place) return;
        // From the older one to the newer one, whatever was ticked first.
        List<string> ids = _snapshots.Where(s => _compare.Contains(s.Id)).OrderBy(s => s.Time).Select(s => s.Id).ToList();
        if (ids.Count != 2) return;
        string text = _demo is not null
            ? "M  /srv/app/compose.yaml\n+  /srv/app/new.yaml\n-  /srv/app/old.yaml"
            : Shorten((await ReadAsync(place.Set, BackupSetCommands.BuildDiffScript(place.Set, place.Repo, ids[0], ids[1]))).CombinedOutput);
        await ShowAsync("What changed", Code(text, 460));
    }

    private async Task DeleteSnapshotAsync(BackupSnapshot snapshot)
    {
        if (SnapshotPlace() is not { } place) return;
        string command = BackupSetCommands.BuildForgetScript(place.Set, place.Repo, snapshot.Id);
        if (!await ConfirmAsync($"Delete snapshot {snapshot.ShortId}?", $"This deletes it from {place.Repo.DisplayName}. It cannot be undone.", command, "Delete snapshot", type: snapshot.ShortId)) return;
        if (await RunAsync(place.Set, "Delete snapshot " + snapshot.ShortId, command, 900) is not { } done) return;
        Log(place.Set, $"Deleted snapshot {snapshot.ShortId}", done.Success, done.ExitCode, place.Repo.DisplayName);
        await LoadSnapshotsAsync();
    }

    private static string Shorten(string text) => text.Length <= 30_000 ? text : text[..30_000] + "\n… (shortened)";

    // ---- Restore ----

    private RestoreMode RestoreModeChoice => (RestoreModes.SelectedItem as RadioButton)?.Tag is string tag ? Enum.Parse<RestoreMode>(tag) : RestoreMode.Test;

    private void FillRestoreForm(IReadOnlyList<BackupSet> sets, BackupSet? wanted = null)
    {
        Guid? id = wanted?.Id ?? Selected<BackupSet>(RestoreSetCombo)?.Id;
        Fill(RestoreSetCombo, sets.Where(s => s.Sources.Count > 0 && s.Repositories.Count > 0), s => $"{s.Name} on {s.HostName}", s => s.Id == id);
        FillRestoreChoices();
        RenderPlan();
    }

    private void FillRestoreChoices()
    {
        BackupSet? set = Selected<BackupSet>(RestoreSetCombo);
        Guid? source = Selected<BackupSource>(RestoreSourceCombo)?.Id, repo = Selected<BackupRepository>(RestoreRepoCombo)?.Id;
        Fill(RestoreSourceCombo, set?.Sources.Where(s => s.Enabled) ?? [], s => s.DisplayName, s => s.Id == source);
        Fill(RestoreRepoCombo, set?.Repositories ?? [], r => r.DisplayName, r => r.Id == repo);
    }

    private void OnRestoreSetChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_filling) return;
        RestoreSnapshotBox.Text = "";
        FillRestoreChoices();
        RenderPlan();
    }

    private void OnRestoreInputChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!_filling) RenderPlan();
    }

    private void OnRestoreTextChanged(object sender, TextChangedEventArgs e)
    {
        if (!_filling) RenderPlan();
    }

    private Task OpenRestoreAsync(BackupSet set, ProtectedItem item, RestoreMode mode)
    {
        _filling = true;
        FillRestoreForm(Sets(), set);
        int index = RestoreSourceCombo.Items.ToList().FindIndex(i => (i as ComboBoxItem)?.Tag is BackupSource s && s.DisplayName == item.Name);
        if (index >= 0) RestoreSourceCombo.SelectedIndex = index;
        RestoreModes.SelectedIndex = (int)mode;
        RestoreSnapshotBox.Text = "";
        RestoreTargetBox.Text = "";
        _filling = false;
        Tabs.SelectedItem = RestoreTab;
        RenderPlan();
        return Task.CompletedTask;
    }

    private void RestoreSnapshot(BackupSnapshot snapshot)
    {
        if (SnapshotPlace() is not { } place) return;
        _filling = true;
        FillRestoreForm(Sets(), place.Set);
        int index = place.Set.Repositories.FindIndex(r => r.Id == place.Repo.Id);
        if (index >= 0) RestoreRepoCombo.SelectedIndex = index;
        int source = RestoreSourceCombo.Items.ToList().FindIndex(i => (i as ComboBoxItem)?.Tag is BackupSource s && snapshot.Holds(s, place.Set));
        if (source >= 0) RestoreSourceCombo.SelectedIndex = source;
        RestoreSnapshotBox.Text = snapshot.Id;
        _filling = false;
        Tabs.SelectedItem = RestoreTab;
        RenderPlan();
    }

    /// <summary>Shows the plan for the current choices. Planning contacts no host.</summary>
    private void RenderPlan()
    {
        PlanPanel.Children.Clear();
        RestoreMode mode = RestoreModeChoice;
        BackupSource? source = Selected<BackupSource>(RestoreSourceCombo);
        BackupSet? set = Selected<BackupSet>(RestoreSetCombo);
        BackupRepository? repo = Selected<BackupRepository>(RestoreRepoCombo);
        RestoreForm.Visibility = set is null ? Visibility.Collapsed : Visibility.Visible;
        LastRestoreText.Visibility = Visibility.Collapsed;
        if (set is null || source is null || repo is null)
        {
            PlanPanel.Children.Add(Empty("Nothing to restore yet", "Create a backup set and let it run once."));
            return;
        }

        bool database = source.Kind is BackupSourceKind.Postgres or BackupSourceKind.MariaDb or BackupSourceKind.MySql or BackupSourceKind.Mongo;
        RestoreTargetBox.Visibility = mode == RestoreMode.NewTarget ? Visibility.Visible : Visibility.Collapsed;
        RestoreTargetBox.Header = database ? "New database name" : source.Kind == BackupSourceKind.Sqlite ? "New file" : "New folder";
        RestoreTargetBox.PlaceholderText = database ? "app_restored" : source.Kind == BackupSourceKind.Sqlite ? "/var/restore/app.sqlite" : "/var/restore/app";
        ShowLastTest(set);

        if (mode == RestoreMode.NewTarget && RestoreTargetBox.Text.Trim().Length == 0) return;
        string snapshot = RestoreSnapshotBox.Text.Trim();
        string target = mode == RestoreMode.InPlace ? source.DisplayName : RestoreTargetBox.Text.Trim();
        if (mode == RestoreMode.InPlace && source.Name.Length == 0) target = new[] { source.Database, source.Volume, source.Path }.FirstOrDefault(t => t.Length > 0) ?? "";
        PlanPanel.Children.Add(BuildPlan(set, repo, source, RestorePlanner.Build(set, repo, source, snapshot.Length > 0 ? snapshot : "latest", mode, target, null, DateTimeOffset.UtcNow)));
    }

    private void ShowLastTest(BackupSet set)
    {
        BackupRunRecord? last = App.BackupSets.Runs(set.Id).FirstOrDefault(r => r.Kind == "test-restore");
        string text = last is { Success: false } ? $"The last test restore failed on {last.StartedUtc.ToLocalTime():d MMM yyyy, HH:mm}."
            : set.LastRestoreVerifiedUtc is { } time ? $"The last test restore passed on {time.ToLocalTime():d MMM yyyy, HH:mm}." : "";
        LastRestoreText.Text = text;
        LastRestoreText.Foreground = last is { Success: false } ? PageKit.Bad : PageKit.Good;
        LastRestoreText.Visibility = text.Length > 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    private Border BuildPlan(BackupSet set, BackupRepository repo, BackupSource source, RestorePlan plan)
    {
        var body = new StackPanel { Spacing = 10 };
        body.Children.Add(PageKit.Text(plan.Mode switch
        {
            RestoreMode.Test => $"Test a restore of {plan.SourceName}",
            RestoreMode.NewTarget => $"Restore {plan.SourceName} to {plan.Target}",
            _ => $"Replace the live {plan.SourceName}"
        }, 15, true));
        foreach (string warning in plan.Warnings)
            body.Children.Add(new InfoBar { IsOpen = true, IsClosable = false, Message = warning, Severity = plan.CanRun ? InfoBarSeverity.Warning : InfoBarSeverity.Error });

        if (plan.CanRun)
        {
            var steps = new StackPanel { Spacing = 8 };
            foreach ((RestoreStep step, int number) in plan.Steps.Select((step, i) => (step, i + 1)))
            {
                steps.Children.Add(PageKit.Text($"{number}. {step.Title}", 13, true, step.Destructive ? PageKit.Bad : null));
                steps.Children.Add(Code(step.Command, 120));
            }
            body.Children.Add(new Expander
            {
                Header = $"{plan.Steps.Count} steps, stops at the first error",
                Content = steps,
                HorizontalAlignment = HorizontalAlignment.Stretch,
                HorizontalContentAlignment = HorizontalAlignment.Stretch
            });
            Button run = Action(plan.Mode switch { RestoreMode.Test => "Run test restore", RestoreMode.NewTarget => "Restore", _ => "Replace live data…" },
                () => RunPlanAsync(set, plan), "Run this restore");
            if (plan.Mode != RestoreMode.InPlace) run.Style = (Style)Application.Current.Resources["AccentButtonStyle"];
            body.Children.Add(run);
        }
        return PageKit.Card(body);
    }

    private async Task RunPlanAsync(BackupSet set, RestorePlan plan)
    {
        bool replaces = plan.Mode == RestoreMode.InPlace;
        bool test = plan.Mode == RestoreMode.Test;
        if (!await ConfirmAsync(test ? $"Test a restore of {plan.SourceName}?" : replaces ? $"Replace the live {plan.SourceName}?" : $"Restore to {plan.Target}?",
            replaces ? $"This overwrites live data on {set.HostName}. A new snapshot is made first; if that fails, nothing is changed." : $"This runs on {set.HostName}. It does not change live data.",
            plan.Script, test ? "Run test" : replaces ? "Replace live data" : "Restore", replaces, replaces ? plan.ConfirmationToken : null)) return;

        DateTimeOffset started = DateTimeOffset.UtcNow;
        CommandExecutionResult? done = await RunAsync(set, "Restore of " + plan.SourceName, plan.Script, 3600);
        if (done is null) return;
        if (test)
        {
            if (done.Success) set.LastRestoreVerifiedUtc = DateTimeOffset.UtcNow;
            App.BackupSets.Upsert(set);
        }
        Record(set, test ? "test-restore" : "restore", started, done.Success, done.Success ? "Success" : "Failed");
        Log(set, (test ? "Test restore of " : "Restore of ") + plan.SourceName, done.Success, done.ExitCode, plan.Target);
        await RefreshAsync();
    }
}
