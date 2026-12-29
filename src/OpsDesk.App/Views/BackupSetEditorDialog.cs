using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using OpsDesk.App.Theming;
using OpsDesk.App.ViewModels;
using OpsDesk.Core.Backups;

namespace OpsDesk.App.Views;

public sealed record BackupSetEditorResult(BackupSet Set, IReadOnlyDictionary<Guid, RepositoryCredentials> Credentials);

/// <summary>Side-panel editor for a backup set: sources, repositories, schedule, retention, hooks and install location.</summary>
public static class BackupSetEditorDialog
{
    public static async Task<BackupSetEditorResult?> ShowAsync(
        XamlRoot root,
        HostCardViewModel host,
        IReadOnlyList<DetectedBackupItem> detected, bool hostWasRead,
        BackupSet? existing,
        ProtectedItem? prefill)
    {
        var panel = new StackPanel { Spacing = 12, MinWidth = 540, Padding = new Thickness(0, 4, 12, 0) };
        var error = new InfoBar { IsOpen = false, IsClosable = false, Severity = InfoBarSeverity.Error };
        // The files, the timer and the snapshots on the server carry the name, so it stays.
        var name = new TextBox { Header = existing is null ? "Set name" : "Set name (cannot be changed later)", PlaceholderText = "e.g. nightly", Text = existing?.Name ?? "", IsReadOnly = existing is not null };
        var engine = new ComboBox { Header = "Engine", HorizontalAlignment = HorizontalAlignment.Stretch };
        engine.Items.Add(new ComboBoxItem { Content = "restic (default)", Tag = BackupEngine.Restic });
        engine.Items.Add(new ComboBoxItem { Content = "borg (local/SSH only)", Tag = BackupEngine.Borg });
        engine.SelectedIndex = existing?.Engine == BackupEngine.Borg ? 1 : 0;

        var where = new ComboBox { Header = "Where jobs run", HorizontalAlignment = HorizontalAlignment.Stretch };
        where.Items.Add(new ComboBoxItem { Content = "Scheduled on the host (systemd timer, recommended)", Tag = BackupRunLocation.Host });
        where.Items.Add(new ComboBoxItem { Content = "Run from OpsDesk (only while the app is running)", Tag = BackupRunLocation.OpsDesk });
        where.SelectedIndex = existing?.RunLocation == BackupRunLocation.OpsDesk ? 1 : 0;

        panel.Children.Add(name);
        panel.Children.Add(engine);
        panel.Children.Add(where);

        var schedule = new SchedulePicker(existing?.Schedule ?? BackupSet.DefaultSchedule);
        panel.Children.Add(schedule.View);

        var retention = new Grid { ColumnSpacing = 8 };
        for (int i = 0; i < 4; i++) retention.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        var daily = new NumberBox { Header = "Days", Value = existing?.KeepDaily ?? 7, Minimum = 0, SpinButtonPlacementMode = NumberBoxSpinButtonPlacementMode.Compact };
        var weekly = new NumberBox { Header = "Weeks", Value = existing?.KeepWeekly ?? 4, Minimum = 0, SpinButtonPlacementMode = NumberBoxSpinButtonPlacementMode.Compact };
        var monthly = new NumberBox { Header = "Months", Value = existing?.KeepMonthly ?? 6, Minimum = 0, SpinButtonPlacementMode = NumberBoxSpinButtonPlacementMode.Compact };
        var yearly = new NumberBox { Header = "Years", Value = existing?.KeepYearly ?? 1, Minimum = 0, SpinButtonPlacementMode = NumberBoxSpinButtonPlacementMode.Compact };
        Grid.SetColumn(daily, 0);
        Grid.SetColumn(weekly, 1);
        Grid.SetColumn(monthly, 2);
        Grid.SetColumn(yearly, 3);
        retention.Children.Add(daily);
        retention.Children.Add(weekly);
        retention.Children.Add(monthly);
        retention.Children.Add(yearly);
        panel.Children.Add(PageKit.Text("How many backups to keep", 15, true));
        panel.Children.Add(retention);

        var checks = new StackPanel { Spacing = 4 };
        var checkWeekly = new CheckBox { Content = "Weekly repository check (5% data subset)", IsChecked = existing?.CheckWeekly ?? true };
        var fullMonthly = new CheckBox { Content = "Monthly full check (slow)", IsChecked = existing?.FullCheckMonthly ?? false };
        checks.Children.Add(checkWeekly);
        checks.Children.Add(fullMonthly);
        panel.Children.Add(checks);

        panel.Children.Add(PageKit.Text("What to back up", 15, true));
        panel.Children.Add(PageKit.Text(detected.Count > 0 ? "Found on the host." : hostWasRead ? "Nothing found on the host. Add a path below." : "The host could not be read, so its databases and volumes are not listed. Add a path below, or try again later.", 12, fg: PageKit.Muted));
        var sourcesPanel = new StackPanel { Spacing = 4 };
        panel.Children.Add(sourcesPanel);
        var sourceRows = new List<SourceRow>();

        foreach (DetectedBackupItem item in detected)
        {
            BackupSource? matching = existing?.Sources.FirstOrDefault(s => Matches(s, item));
            bool isPrefill = prefill is not null
                && prefill.HostId == item.HostId
                && prefill.Name == item.Name
                && prefill.Kind == item.Kind;
            var row = new SourceRow(item, matching, isPrefill);
            sourceRows.Add(row);
            sourcesPanel.Children.Add(row.View);
        }

        foreach (BackupSource source in existing?.Sources ?? [])
        {
            if (detected.Any(d => Matches(source, d))) continue;
            var row = new SourceRow(source);
            sourceRows.Add(row);
            sourcesPanel.Children.Add(row.View);
        }

        var manualPath = new TextBox { Header = "Add a path not listed above (absolute)", PlaceholderText = "/srv/app" };
        panel.Children.Add(manualPath);

        panel.Children.Add(PageKit.Text("Where to", 15, true));
        panel.Children.Add(PageKit.Text("Use two repositories if you can, one of them off-site.", 12, fg: PageKit.Muted));
        var reposPanel = new StackPanel { Spacing = 8 };
        panel.Children.Add(reposPanel);
        var repoRows = new List<RepoRow>();
        foreach (BackupRepository repo in existing?.Repositories ?? [])
        {
            var row = new RepoRow(repo);
            repoRows.Add(row);
            reposPanel.Children.Add(row.View);
        }

        if (repoRows.Count == 0)
        {
            var local = new RepoRow(null) { };
            local.KindBox.SelectedIndex = 0;
            local.OffsiteCheck.IsChecked = false;
            repoRows.Add(local);
            reposPanel.Children.Add(local.View);
            var offsite = new RepoRow(null);
            offsite.KindBox.SelectedIndex = 1;
            offsite.OffsiteCheck.IsChecked = true;
            repoRows.Add(offsite);
            reposPanel.Children.Add(offsite.View);
        }

        var addRepo = new Button { Content = "Add repository" };
        addRepo.Click += (_, _) =>
        {
            var row = new RepoRow(null);
            repoRows.Add(row);
            reposPanel.Children.Add(row.View);
        };
        panel.Children.Add(addRepo);

        panel.Children.Add(PageKit.Text("Commands before and after (optional)", 15, true));
        var preHook = new TextBox { Header = "Pre-backup command", PlaceholderText = "e.g. docker exec nextcloud occ maintenance:mode --on", Text = existing?.Hooks.FirstOrDefault(h => h.When == BackupHookWhen.PreBackup)?.Command ?? "" };
        var postHook = new TextBox { Header = "Post-backup command", PlaceholderText = "e.g. docker exec nextcloud occ maintenance:mode --off", Text = existing?.Hooks.FirstOrDefault(h => h.When == BackupHookWhen.PostBackup)?.Command ?? "" };
        panel.Children.Add(preHook);
        panel.Children.Add(postHook);
        panel.Children.Add(error);

        var dlg = new ContentDialog
        {
            XamlRoot = root,
            Title = existing is null ? $"New backup set on {host.Name}" : $"Edit {existing.Name}",
            Content = new ScrollViewer { Content = panel, MaxHeight = 620, VerticalScrollBarVisibility = ScrollBarVisibility.Auto },
            PrimaryButtonText = existing is null ? "Create and install" : "Save and update",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Primary
        };

        dlg.Resources["ContentDialogMaxWidth"] = 680d;

        BackupSetEditorResult? result = null;
        dlg.PrimaryButtonClick += (_, args) =>
        {
            List<string> errors = [];
            if (!BackupSets.IsName(name.Text.Trim())) errors.Add("Name must be 1-32 chars: lowercase letters, digits and dashes.");
            List<BackupSource> sources = sourceRows.Where(r => r.IsSelected).Select(r => r.ToSource()).ToList();
            string manual = manualPath.Text.Trim();
            if (manual.Length > 0)
            {
                if (!manual.StartsWith('/')) errors.Add("Manual path must be absolute.");
                else sources.Add(new BackupSource { Kind = BackupSourceKind.Path, Name = manual, Path = manual });
            }

            if (sources.Count == 0) errors.Add("Select at least one source.");
            List<BackupRepository> repos = [];
            Dictionary<Guid, RepositoryCredentials> credentials = [];
            foreach (RepoRow row in repoRows)
            {
                if (row.LocationBox.Text.Trim().Length == 0) continue;
                BackupRepository repo = row.ToRepository();
                repo.Engine = engine.SelectedItem is ComboBoxItem { Tag: BackupEngine selectedEngine } ? selectedEngine : BackupEngine.Restic;
                if (repo.Engine == BackupEngine.Borg && repo.Kind is BackupRepositoryKind.S3 or BackupRepositoryKind.Azure or BackupRepositoryKind.Gcs or BackupRepositoryKind.Rest)
                    errors.Add("Borg repositories must be local or SSH.");
                repos.Add(repo);
                if (row.PasswordBox.Password.Length > 0 || row.AccessBox.Text.Length > 0)
                    credentials[repo.Id] = new RepositoryCredentials(row.PasswordBox.Password, row.AccessBox.Text, row.SecretBox.Password);
            }

            if (repos.Count == 0) errors.Add("Add at least one repository location.");
            if (!double.IsFinite(daily.Value) || !double.IsFinite(weekly.Value) || !double.IsFinite(monthly.Value) || !double.IsFinite(yearly.Value))
                errors.Add("Retention values must be numbers.");

            if (errors.Count > 0)
            {
                error.Message = string.Join(" ", errors);
                error.IsOpen = true;
                args.Cancel = true;
                return;
            }

            // Start from the saved set, so settings this dialog does not show are kept.
            BackupSet set = existing?.Copy() ?? new BackupSet();
            set.Name = name.Text.Trim();
            set.HostId = host.Id;
            set.HostName = host.Name;
            set.Engine = engine.SelectedItem is ComboBoxItem { Tag: BackupEngine chosenEngine } ? chosenEngine : BackupEngine.Restic;
            set.RunLocation = where.SelectedItem is ComboBoxItem { Tag: BackupRunLocation chosenWhere } ? chosenWhere : BackupRunLocation.Host;
            set.Schedule = schedule.Value;
            set.KeepDaily = (int)daily.Value;
            set.KeepWeekly = (int)weekly.Value;
            set.KeepMonthly = (int)monthly.Value;
            set.KeepYearly = (int)yearly.Value;
            set.CheckWeekly = checkWeekly.IsChecked == true;
            set.FullCheckMonthly = fullMonthly.IsChecked == true;
            set.Sources = sources;
            set.Repositories = repos;
            BackupSetHook? firstPre = existing?.Hooks.FirstOrDefault(h => h.When == BackupHookWhen.PreBackup);
            BackupSetHook? firstPost = existing?.Hooks.FirstOrDefault(h => h.When == BackupHookWhen.PostBackup);
            set.Hooks = existing?.Hooks.Where(h => h != firstPre && h != firstPost).ToList() ?? [];
            if (preHook.Text.Trim().Length > 0) set.Hooks.Add(new BackupSetHook { When = BackupHookWhen.PreBackup, Command = preHook.Text.Trim(), Description = "Maintenance or quiesce" });
            if (postHook.Text.Trim().Length > 0) set.Hooks.Add(new BackupSetHook { When = BackupHookWhen.PostBackup, Command = postHook.Text.Trim(), Description = "Undo maintenance" });

            List<string> validation = BackupSets.Validate(set).ToList();
            if (validation.Count > 0)
            {
                error.Message = string.Join(" ", validation);
                error.IsOpen = true;
                args.Cancel = true;
                return;
            }

            result = new BackupSetEditorResult(set, credentials);
        };

        ContentDialogResult shown = await DialogGate.ShowAsync(dlg);
        return shown == ContentDialogResult.Primary ? result : null;
    }

    private static bool Matches(BackupSource source, DetectedBackupItem item) =>
        source.Kind == item.Kind
        && (source.Name.Length == 0 || item.Name.Length == 0 || string.Equals(source.Name, item.Name, StringComparison.OrdinalIgnoreCase));

    private sealed class SourceRow
    {
        private readonly DetectedBackupItem? _detected;
        private readonly BackupSource? _source;
        private readonly CheckBox _check;
        private readonly TextBox _container;
        private readonly TextBox _database;
        private readonly TextBox _path;
        public UIElement View { get; }

        public bool IsSelected => _check.IsChecked == true;

        public SourceRow(DetectedBackupItem item, BackupSource? existing, bool prefill)
        {
            _detected = item;
            _source = existing;
            _check = new CheckBox { Content = Label(item), IsChecked = existing is not null || prefill };
            // Sets from before 2.2.13 have the container's id, which is gone after the next update of its stack.
            bool isId = existing is { Container.Length: 64 } && existing.Container.All(char.IsAsciiHexDigit) && item.Container.Length > 0;
            _container = new TextBox { Text = existing is null || isId ? item.Container : existing.Container, PlaceholderText = "container (optional)", Visibility = item.Kind is BackupSourceKind.Volume or BackupSourceKind.Postgres or BackupSourceKind.MariaDb or BackupSourceKind.MySql or BackupSourceKind.Mongo or BackupSourceKind.Redis ? Visibility.Visible : Visibility.Collapsed };
            _database = new TextBox { Text = existing?.Database ?? item.Database, PlaceholderText = "database (optional)", Visibility = item.Kind is BackupSourceKind.Postgres or BackupSourceKind.MariaDb or BackupSourceKind.MySql or BackupSourceKind.Mongo ? Visibility.Visible : Visibility.Collapsed };
            _path = new TextBox { Text = existing?.Path ?? item.Path, PlaceholderText = "absolute path", Visibility = item.Kind is BackupSourceKind.Path or BackupSourceKind.Sqlite ? Visibility.Visible : Visibility.Collapsed };
            View = Build();
        }

        public SourceRow(BackupSource source)
        {
            _source = source;
            _check = new CheckBox { Content = $"{source.DisplayName} ({source.Kind})", IsChecked = source.Enabled };
            _container = new TextBox { Text = source.Container, PlaceholderText = "container" };
            _database = new TextBox { Text = source.Database, PlaceholderText = "database" };
            _path = new TextBox { Text = source.Path, PlaceholderText = "absolute path" };
            bool file = source.Kind is BackupSourceKind.Path or BackupSourceKind.Sqlite, database = source.Kind is BackupSourceKind.Postgres or BackupSourceKind.MariaDb or BackupSourceKind.MySql or BackupSourceKind.Mongo;
            _path.Visibility = file ? Visibility.Visible : Visibility.Collapsed;
            _database.Visibility = database ? Visibility.Visible : Visibility.Collapsed;
            _container.Visibility = database || source.Kind == BackupSourceKind.Redis ? Visibility.Visible : Visibility.Collapsed;
            View = Build();
        }

        private static string Label(DetectedBackupItem item) => item.Kind switch
        {
            BackupSourceKind.Volume => "Volume " + item.Volume,
            BackupSourceKind.Path => "Path " + item.Path,
            BackupSourceKind.Redis => "Cache " + item.Name + " (off by default)",
            _ => item.Name
        };

        private UIElement Build()
        {
            var panel = new StackPanel { Spacing = 2 };
            panel.Children.Add(_check);
            var detail = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
            detail.Children.Add(_container);
            detail.Children.Add(_database);
            detail.Children.Add(_path);
            panel.Children.Add(detail);
            void ShowDetail() => detail.Visibility = _check.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
            _check.Checked += (_, _) => ShowDetail();
            _check.Unchecked += (_, _) => ShowDetail();
            ShowDetail();
            return panel;
        }

        public BackupSource ToSource()
        {
            BackupSource source = _source?.Copy() ?? new BackupSource();
            if (_detected is not null)
            {
                source.Kind = _detected.Kind;
                source.Name = _detected.Name;
                source.Volume = _detected.Volume;
                source.Path = string.IsNullOrWhiteSpace(_path.Text) ? _detected.Path : _path.Text.Trim();
                source.SizeBytes = _detected.SizeBytes;
            }

            source.Enabled = _check.IsChecked == true;
            source.Container = _container.Text.Trim();
            source.Database = _database.Text.Trim();
            if (source.Kind == BackupSourceKind.Path || source.Kind == BackupSourceKind.Sqlite) source.Path = _path.Text.Trim();
            if (source.Kind == BackupSourceKind.Volume && source.Volume.Length == 0) source.Volume = _detected?.Volume ?? source.Name;
            if (source.Name.Length == 0) source.Name = source.DisplayName;
            return source;
        }
    }

    private sealed class RepoRow
    {
        private readonly BackupRepository? _source;
        private readonly ComboBox _kind;
        private readonly TextBox _location;
        private readonly TextBox _endpoint;
        private readonly TextBox _region;
        private readonly TextBox _access;
        private readonly PasswordBox _password;
        private readonly PasswordBox _secret;
        public UIElement View { get; }
        public ComboBox KindBox => _kind;
        public TextBox LocationBox => _location;
        public TextBox AccessBox => _access;
        public PasswordBox SecretBox => _secret;
        public PasswordBox PasswordBox => _password;
        public CheckBox OffsiteCheck { get; }

        public RepoRow(BackupRepository? repo)
        {
            _source = repo;
            _kind = new ComboBox { Header = "Type", HorizontalAlignment = HorizontalAlignment.Stretch };
            foreach ((string label, BackupRepositoryKind kind) in new[]
            {
                ("Local path", BackupRepositoryKind.Local),
                ("S3-compatible", BackupRepositoryKind.S3),
                ("SFTP / SSH", BackupRepositoryKind.Sftp),
                ("Borg SSH", BackupRepositoryKind.BorgSsh),
                ("REST server", BackupRepositoryKind.Rest),
                ("rclone", BackupRepositoryKind.Rclone),
                ("Azure Blob Storage", BackupRepositoryKind.Azure),
                ("Google Cloud Storage", BackupRepositoryKind.Gcs)
            })
                _kind.Items.Add(new ComboBoxItem { Content = label, Tag = kind });
            BackupRepositoryKind wanted = repo?.Kind ?? BackupRepositoryKind.Local;
            _kind.SelectedItem = _kind.Items.OfType<ComboBoxItem>().First(i => (BackupRepositoryKind)i.Tag == wanted);

            _location = new TextBox { Header = "Location", PlaceholderText = "/mnt/backup/opsdesk or bucket/prefix or user@host:/path", Text = repo?.Location ?? "" };
            _endpoint = new TextBox { Header = "S3 endpoint (blank = AWS)", PlaceholderText = "s3.example.com:9000", Text = repo?.Endpoint ?? "" };
            _region = new TextBox { Header = "Region", PlaceholderText = "eu-west-1", Text = repo?.Region ?? "" };
            _access = new TextBox { Header = "Access key / username", Text = "" };
            _secret = new PasswordBox { Header = "Secret / credential file" };
            _password = new PasswordBox { Header = "Repository password (leave empty to keep the existing one)", PlaceholderText = "at least 12 characters" };
            OffsiteCheck = new CheckBox { Content = "Off-site (different machine or provider)", IsChecked = repo?.Offsite ?? false };
            _kind.SelectionChanged += (_, _) => UpdateVisibility();
            UpdateVisibility();
            View = Build();
        }

        private void UpdateVisibility()
        {
            bool s3 = _kind.SelectedItem is ComboBoxItem { Tag: BackupRepositoryKind.S3 };
            _endpoint.Visibility = s3 ? Visibility.Visible : Visibility.Collapsed;
            _region.Visibility = s3 ? Visibility.Visible : Visibility.Collapsed;
        }

        private UIElement Build()
        {
            var panel = new StackPanel { Spacing = 4 };
            panel.Children.Add(_kind);
            panel.Children.Add(_location);
            var cloud = new Grid { ColumnSpacing = 8 };
            cloud.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            cloud.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            Grid.SetColumn(_endpoint, 0);
            Grid.SetColumn(_region, 1);
            cloud.Children.Add(_endpoint);
            cloud.Children.Add(_region);
            panel.Children.Add(cloud);
            panel.Children.Add(_access);
            panel.Children.Add(_secret);
            panel.Children.Add(_password);
            panel.Children.Add(OffsiteCheck);
            return new Border { Child = panel, Padding = new Thickness(8), CornerRadius = new CornerRadius(6), BorderThickness = new Thickness(1), BorderBrush = ThemeBrushes.Get("CardStrokeColorDefaultBrush") };
        }

        public BackupRepository ToRepository()
        {
            BackupRepository repo = _source?.Copy() ?? new BackupRepository();
            if (_kind.SelectedItem is ComboBoxItem { Tag: BackupRepositoryKind kind }) repo.Kind = kind;
            repo.Name = _source?.Name ?? repo.Kind.ToString().ToLowerInvariant();
            repo.Location = _location.Text.Trim();
            repo.Endpoint = _endpoint.Text.Trim();
            repo.Region = _region.Text.Trim();
            repo.Offsite = OffsiteCheck.IsChecked == true;
            repo.Engine = repo.Kind == BackupRepositoryKind.BorgSsh ? BackupEngine.Borg : repo.Engine;
            return repo;
        }
    }
}
