using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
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
        IReadOnlyList<DetectedBackupItem> detected,
        BackupSet? existing,
        ProtectedItem? prefill)
    {
        var panel = new StackPanel { Spacing = 12, MinWidth = 540, Padding = new Thickness(0, 4, 12, 0) };
        var error = new InfoBar { IsOpen = false, IsClosable = false, Severity = InfoBarSeverity.Error };
        var name = new TextBox { Header = "Set name", PlaceholderText = "e.g. nightly", Text = existing?.Name ?? "" };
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

        var schedule = new TextBox { Header = "Schedule (systemd OnCalendar)", Text = existing?.Schedule ?? BackupSet.DefaultSchedule };
        panel.Children.Add(schedule);

        var retention = new Grid { ColumnSpacing = 8 };
        for (int i = 0; i < 4; i++) retention.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        var daily = new NumberBox { Header = "Daily", Value = existing?.KeepDaily ?? 7, Minimum = 0, SpinButtonPlacementMode = NumberBoxSpinButtonPlacementMode.Compact };
        var weekly = new NumberBox { Header = "Weekly", Value = existing?.KeepWeekly ?? 4, Minimum = 0, SpinButtonPlacementMode = NumberBoxSpinButtonPlacementMode.Compact };
        var monthly = new NumberBox { Header = "Monthly", Value = existing?.KeepMonthly ?? 6, Minimum = 0, SpinButtonPlacementMode = NumberBoxSpinButtonPlacementMode.Compact };
        var yearly = new NumberBox { Header = "Yearly", Value = existing?.KeepYearly ?? 1, Minimum = 0, SpinButtonPlacementMode = NumberBoxSpinButtonPlacementMode.Compact };
        Grid.SetColumn(daily, 0);
        Grid.SetColumn(weekly, 1);
        Grid.SetColumn(monthly, 2);
        Grid.SetColumn(yearly, 3);
        retention.Children.Add(daily);
        retention.Children.Add(weekly);
        retention.Children.Add(monthly);
        retention.Children.Add(yearly);
        panel.Children.Add(retention);

        var checks = new StackPanel { Spacing = 4 };
        var checkWeekly = new CheckBox { Content = "Weekly repository check (5% data subset)", IsChecked = existing?.CheckWeekly ?? true };
        var fullMonthly = new CheckBox { Content = "Monthly full check (slow)", IsChecked = existing?.FullCheckMonthly ?? false };
        var testRestore = new CheckBox { Content = "Weekly automated test restore", IsChecked = existing?.TestRestoreWeekly ?? true };
        checks.Children.Add(checkWeekly);
        checks.Children.Add(fullMonthly);
        checks.Children.Add(testRestore);
        panel.Children.Add(checks);

        panel.Children.Add(PageKit.Text("SOURCES", 10, true, PageKit.Muted));
        panel.Children.Add(PageKit.Text("Detected from the host. Add databases, volumes and paths; host configuration is a preset.", 11, fg: PageKit.Muted));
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

        panel.Children.Add(PageKit.Text("REPOSITORIES", 10, true, PageKit.Muted));
        panel.Children.Add(PageKit.Text("At least two are recommended, with one off-site. A single repository is allowed with a warning.", 11, fg: PageKit.Muted));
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

        var addRepo = new Button { Content = "Add repository", FontSize = 11, Padding = new Thickness(8, 3, 8, 3) };
        addRepo.Click += (_, _) =>
        {
            var row = new RepoRow(null);
            repoRows.Add(row);
            reposPanel.Children.Add(row.View);
        };
        panel.Children.Add(addRepo);

        panel.Children.Add(PageKit.Text("HOOKS (optional)", 10, true, PageKit.Muted));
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

        BackupSetEditorResult? result = null;
        dlg.PrimaryButtonClick += (_, args) =>
        {
            List<string> errors = [];
            if (!BackupSets.NameRx.IsMatch(name.Text.Trim())) errors.Add("Name must be 1-32 chars: lowercase letters, digits and dashes.");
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
                    credentials[repo.Id] = new RepositoryCredentials(row.PasswordBox.Password, row.AccessBox.Text, row.SecretBox.Text);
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

            var set = new BackupSet
            {
                Id = existing?.Id ?? Guid.NewGuid(),
                Name = name.Text.Trim(),
                HostId = host.Id,
                HostName = host.Name,
                Engine = engine.SelectedItem is ComboBoxItem { Tag: BackupEngine chosenEngine } ? chosenEngine : BackupEngine.Restic,
                RunLocation = where.SelectedItem is ComboBoxItem { Tag: BackupRunLocation chosenWhere } ? chosenWhere : BackupRunLocation.Host,
                Schedule = schedule.Text.Trim(),
                KeepDaily = (int)daily.Value,
                KeepWeekly = (int)weekly.Value,
                KeepMonthly = (int)monthly.Value,
                KeepYearly = (int)yearly.Value,
                CheckWeekly = checkWeekly.IsChecked == true,
                FullCheckMonthly = fullMonthly.IsChecked == true,
                TestRestoreWeekly = testRestore.IsChecked == true,
                Sources = sources,
                Repositories = repos,
                CreatedUtc = existing?.CreatedUtc ?? DateTimeOffset.UtcNow,
                LastRunUtc = existing?.LastRunUtc,
                LastRunOk = existing?.LastRunOk,
                LastRunSummary = existing?.LastRunSummary ?? "",
                LastRestoreVerifiedUtc = existing?.LastRestoreVerifiedUtc,
                KeyAcknowledged = existing?.KeyAcknowledged ?? false
            };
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
            _container = new TextBox { Text = existing?.Container ?? item.Container, PlaceholderText = "container (optional)", FontSize = 11, Visibility = item.Kind is BackupSourceKind.Volume or BackupSourceKind.Postgres or BackupSourceKind.MariaDb or BackupSourceKind.MySql or BackupSourceKind.Mongo or BackupSourceKind.Redis ? Visibility.Visible : Visibility.Collapsed };
            _database = new TextBox { Text = existing?.Database ?? item.Database, PlaceholderText = "database (optional)", FontSize = 11, Visibility = item.Kind is BackupSourceKind.Postgres or BackupSourceKind.MariaDb or BackupSourceKind.MySql or BackupSourceKind.Mongo ? Visibility.Visible : Visibility.Collapsed };
            _path = new TextBox { Text = existing?.Path ?? item.Path, PlaceholderText = "absolute path", FontSize = 11, Visibility = item.Kind is BackupSourceKind.Path or BackupSourceKind.Sqlite ? Visibility.Visible : Visibility.Collapsed };
            View = Build();
        }

        public SourceRow(BackupSource source)
        {
            _source = source;
            _check = new CheckBox { Content = $"{source.DisplayName} ({source.Kind})", IsChecked = source.Enabled };
            _container = new TextBox { Text = source.Container, FontSize = 11, PlaceholderText = "container" };
            _database = new TextBox { Text = source.Database, FontSize = 11, PlaceholderText = "database" };
            _path = new TextBox { Text = source.Path, FontSize = 11, PlaceholderText = "absolute path" };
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
            return panel;
        }

        public BackupSource ToSource()
        {
            BackupSource source = _source is null ? new BackupSource() : new BackupSource
            {
                Id = _source.Id,
                Kind = _source.Kind,
                Name = _source.Name,
                Volume = _source.Volume,
                Path = _source.Path,
                Excludes = _source.Excludes,
                Auth = _source.Auth,
                VolumeHook = _source.VolumeHook,
                VerifyIntegrity = _source.VerifyIntegrity
            };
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
        private readonly TextBox _secret;
        public UIElement View { get; }
        public ComboBox KindBox => _kind;
        public TextBox LocationBox => _location;
        public TextBox AccessBox => _access;
        public TextBox SecretBox => _secret;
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
                ("rclone", BackupRepositoryKind.Rclone)
            })
                _kind.Items.Add(new ComboBoxItem { Content = label, Tag = kind });
            _kind.SelectedIndex = repo is null ? 0 : repo.Kind switch
            {
                BackupRepositoryKind.Local => 0,
                BackupRepositoryKind.S3 => 1,
                BackupRepositoryKind.Sftp => 2,
                BackupRepositoryKind.BorgSsh => 3,
                BackupRepositoryKind.Rest => 4,
                _ => 5
            };

            _location = new TextBox { Header = "Location", PlaceholderText = "/mnt/backup/opsdesk or bucket/prefix or user@host:/path", Text = repo?.Location ?? "" };
            _endpoint = new TextBox { Header = "S3 endpoint (blank = AWS)", PlaceholderText = "s3.example.com:9000", Text = repo?.Endpoint ?? "" };
            _region = new TextBox { Header = "Region", PlaceholderText = "eu-west-1", Text = repo?.Region ?? "" };
            _access = new TextBox { Header = "Access key / username", Text = "" };
            _secret = new TextBox { Header = "Secret / credential file", Text = "" };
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
            return new Border { Child = panel, Padding = new Thickness(8), CornerRadius = new CornerRadius(6), BorderThickness = new Thickness(1), BorderBrush = (Brush)Application.Current.Resources["CardStrokeColorDefaultBrush"] };
        }

        public BackupRepository ToRepository()
        {
            BackupRepository repo = _source is null ? new BackupRepository() : new BackupRepository
            {
                Id = _source.Id,
                PasswordFile = _source.PasswordFile,
                Adopted = _source.Adopted,
                ManageWithOpsDesk = _source.ManageWithOpsDesk,
                StorageHostId = _source.StorageHostId,
                StorageHostName = _source.StorageHostName
            };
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
