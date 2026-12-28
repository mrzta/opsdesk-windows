using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;
using OpsDesk.App.ViewModels;
using OpsDesk.Core.Abstractions;
using OpsDesk.Core.Databases;
using OpsDesk.Core.Logging;
using OpsDesk.Core.Transfers;
using Windows.Storage;
using Windows.Storage.Pickers;

namespace OpsDesk.App.Views;

public sealed partial class DatabasesPage : Page
{
    private readonly List<DatabaseTarget> _manualTargets = [];
    private readonly Dictionary<string, DatabaseProbeResult> _results = new(StringComparer.Ordinal);
    private Guid? _navHostId;
    private int _gen;
    private bool _busy;
    private bool _controlsBuilt;

    public DatabasesPage()
    {
        InitializeComponent();
        Results.Progress = Busy;
        Loaded += (_, _) =>
        {
            PageKit.FillHostPicker(HostCombo);
            HostNav.Select(HostCombo, _navHostId);
            PageKit.PopulateContextNav(ContextNavHost, "databases", XamlRoot, Host?.Id);
            BuildAddPanel();
            UiSafe.Fire(RefreshAsync(), "DatabasesLoaded");
        };
    }

    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        _navHostId = HostNav.Parse(e.Parameter);
    }

    private HostCardViewModel? Host => PageKit.SelectedHost(HostCombo);

    private void OnHostChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!IsLoaded) return;
        _manualTargets.Clear();
        _results.Clear();
        PageKit.PopulateContextNav(ContextNavHost, "databases", XamlRoot, Host?.Id);
        UiSafe.Fire(RefreshAsync(), nameof(OnHostChanged));
    }

    private void OnRefreshClick(object sender, RoutedEventArgs e) => UiSafe.Fire(RefreshAsync(force: true), nameof(OnRefreshClick));

    private void ShowStatus(string message, InfoBarSeverity severity)
    {
        StatusBar.Title = severity == InfoBarSeverity.Error ? "Database error" : "Databases";
        StatusBar.Message = message;
        StatusBar.Severity = severity;
        StatusBar.IsOpen = true;
    }

    private async Task RefreshAsync(bool force = false)
    {
        if (Host is not { } host) return;
        if (_busy) return;
        if (!force && host.OfflineReason is { } offline)
        {
            Results.ShowProblem(host.Name, offline, () => RefreshAsync(force: true));
            return;
        }
        Results.ShowReading(host, () => RefreshAsync(force: true));
        _busy = true;
        int gen = ++_gen;
        Busy.Visibility = Visibility.Visible;
        try
        {
            SubText.Text = $"Health of the databases on {host.Name}, and backups of single databases.";
            CommandExecutionResult discovery = await PageKit.Quiet(host, DatabaseDiscovery.Command(host.Config.ElevationMode), 45);
            if (gen != _gen) return;

            if (discovery.NotReached)
            {
                Results.ShowProblem(host.Name, discovery.StdErr, () => RefreshAsync(force: true));
                return;
            }
            Results.ShowResults();

            IReadOnlyList<DatabaseTarget> discovered = discovery.Success
                ? DatabaseDiscovery.Parse(discovery.StdOut)
                : [];
            var targets = discovered.Concat(_manualTargets)
                .GroupBy(t => t.Id, StringComparer.Ordinal)
                .Select(g => g.First())
                .OrderBy(t => t.Kind)
                .ThenBy(t => t.Name, StringComparer.Ordinal)
                .ToList();

            if (!discovery.Success)
                ShowStatus("Looking for databases did not work: " + Trim(discovery.CombinedOutput), InfoBarSeverity.Warning);
            RenderTargets(host, targets);

            using SemaphoreSlim gate = new(4);
            Task<DatabaseProbeResult?>[] tasks = targets.Select(async target =>
            {
                await gate.WaitAsync();
                try
                {
                    return await ProbeAsync(host, target);
                }
                finally
                {
                    gate.Release();
                }
            }).ToArray();
            DatabaseProbeResult?[] results = await Task.WhenAll(tasks);
            if (gen != _gen) return;
            _results.Clear();
            foreach (DatabaseProbeResult? result in results)
                if (result is not null) _results[result.Target.Id] = result;
            RenderHealth(targets);
            RenderDumps(host, targets);
        }
        catch (Exception ex)
        {
            Results.ShowProblem(host.Name, PageKit.Why(ex), () => RefreshAsync(force: true));
        }
        finally
        {
            if (gen == _gen)
            {
                Busy.Visibility = Visibility.Collapsed;
                _busy = false;
            }
        }
    }

    private async Task<DatabaseProbeResult?> ProbeAsync(HostCardViewModel host, DatabaseTarget target)
    {
        try
        {
            string command = target.Kind switch
            {
                DbKind.Postgres => PostgresProbe.Command(target, host.Config.ElevationMode),
                DbKind.MariaDb => MariaDbProbe.Command(target, host.Config.ElevationMode),
                DbKind.Redis => RedisProbe.Command(target, host.Config.ElevationMode),
                DbKind.Sqlite => SqliteProbe.Command(target, host.Config.ElevationMode),
                DbKind.Mongo => MongoProbe.Command(target, host.Config.ElevationMode),
                _ => throw new ArgumentOutOfRangeException(nameof(target))
            };
            CommandExecutionResult result = await PageKit.Quiet(host, command, 60);
            return target.Kind switch
            {
                DbKind.Postgres => PostgresProbe.Parse(result.CombinedOutput, target),
                DbKind.MariaDb => MariaDbProbe.Parse(result.CombinedOutput, target),
                DbKind.Redis => RedisProbe.Parse(result.CombinedOutput, target),
                DbKind.Sqlite => SqliteProbe.Parse(result.CombinedOutput, target),
                DbKind.Mongo => MongoProbe.Parse(result.CombinedOutput, target),
                _ => null
            };
        }
        catch (Exception ex)
        {
            return new DatabaseProbeResult(target, DatabaseProbeStatus.Unknown, DateTimeOffset.UtcNow, Error: PageKit.Why(ex));
        }
    }

    private void RenderTargets(HostCardViewModel host, IReadOnlyList<DatabaseTarget> targets)
    {
        TargetsPanel.Children.Clear();
        if (targets.Count == 0)
        {
            TargetsPanel.Children.Add(PageKit.Card(PageKit.Text(
                "No database was found on this server. You can add an SQLite file or a specific database below.",
                12, fg: PageKit.Muted)));
            return;
        }
        foreach (DatabaseTarget target in targets)
        {
            var body = new StackPanel { Spacing = 4 };
            var head = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
            head.Children.Add(PageKit.Text(KindLabel(target.Kind), 13, true, wrap: false));
            head.Children.Add(PageKit.Text(target.Name, 13, wrap: false));
            head.Children.Add(PageKit.Text(SourceLabel(target), 11, fg: PageKit.Muted, wrap: false));
            body.Children.Add(head);
            string? fullContainerId = target.ContainerId;
            string shortContainerId = fullContainerId is { Length: > 12 } ? fullContainerId[..12] : fullContainerId ?? target.Name;
            string detail = target.Source switch
            {
                DatabaseSourceKind.Container => $"container {shortContainerId} · runtime {target.Runtime}",
                DatabaseSourceKind.File => target.FilePath ?? "",
                _ => target.Endpoint ?? "local socket / default endpoint"
            };
            if (!string.IsNullOrWhiteSpace(target.Database)) detail += " · database " + target.Database;
            TextBlock detailText = PageKit.Text(detail, 11, fg: PageKit.Muted);
            if (fullContainerId is { Length: > 12 }) ToolTipService.SetToolTip(detailText, "Container ID: " + fullContainerId);
            body.Children.Add(detailText);

            var actions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
            var probe = SmallButton("Probe now");
            probe.Click += (_, _) => UiSafe.Fire(ProbeOneAsync(host, target), "DatabaseProbeOne");
            actions.Children.Add(probe);
            if (_manualTargets.Any(t => t.Id == target.Id))
            {
                var remove = SmallButton("Remove");
                remove.Click += (_, _) =>
                {
                    _manualTargets.RemoveAll(t => t.Id == target.Id);
                    _results.Remove(target.Id);
                    UiSafe.Fire(RefreshAsync(), "DatabaseRemoveTarget");
                };
                actions.Children.Add(remove);
            }
            body.Children.Add(HorizontalActions(actions));
            TargetsPanel.Children.Add(PageKit.Card(body));
        }
    }

    private async Task ProbeOneAsync(HostCardViewModel host, DatabaseTarget target)
    {
        if (_busy) return;
        _busy = true;
        Busy.Visibility = Visibility.Visible;
        try
        {
            DatabaseProbeResult? result = await ProbeAsync(host, target);
            if (result is not null)
            {
                _results[target.Id] = result;
                RenderHealth(_results.Values.Select(r => r.Target).DistinctBy(t => t.Id).ToList());
            }
        }
        finally
        {
            Busy.Visibility = Visibility.Collapsed;
            _busy = false;
        }
    }

    private void RenderHealth(IReadOnlyList<DatabaseTarget> targets)
    {
        HealthPanel.Children.Clear();
        bool any = false;
        foreach (DatabaseTarget target in targets)
        {
            if (!_results.TryGetValue(target.Id, out DatabaseProbeResult? result)) continue;
            any = true;
            var body = new StackPanel { Spacing = 4 };
            var head = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
            head.Children.Add(PageKit.Text(StatusLabel(result.Status), 10, true, StatusBrush(result.Status), wrap: false));
            head.Children.Add(PageKit.Text($"{KindLabel(target.Kind)} {target.Name}", 13, true, wrap: false));
            body.Children.Add(head);
            if (!string.IsNullOrWhiteSpace(result.Version))
                body.Children.Add(PageKit.Text($"Version {result.Version}" + (result.Uptime is { } up ? $" · uptime {Duration(up)}" : ""), 11, fg: PageKit.Muted));
            if (!string.IsNullOrWhiteSpace(result.Error))
                body.Children.Add(PageKit.Text(result.Error, 11, fg: result.Status == DatabaseProbeStatus.Healthy ? PageKit.Muted : PageKit.Warn));

            ConnectionMetrics c = result.Connections;
            if (c.Connected.HasValue || c.Maximum.HasValue || c.Active.HasValue)
                body.Children.Add(PageKit.Text(
                    $"Connections: {(c.Connected?.ToString() ?? "n/a")} connected · {(c.Active?.ToString() ?? "n/a")} active · max {(c.Maximum?.ToString() ?? "n/a")}" +
                    (c.Utilization is { } util ? $" · {util:P0} used" : ""),
                    12, fg: c.Utilization is > 0.9 ? PageKit.Bad : c.Utilization is > 0.75 ? PageKit.Warn : PageKit.Muted));

            if (result.Replication.Role != "unknown" || result.Replication.State != "unknown")
                body.Children.Add(PageKit.Text(
                    $"Replication: {result.Replication.Role} / {result.Replication.State}" +
                    (result.Replication.LagBytes is { } lb ? $" · {PageKit.Bytes(lb)} behind" : "") +
                    (result.Replication.LagSeconds is { } ls ? $" · {ls:0.#}s" : "") +
                    (string.IsNullOrWhiteSpace(result.Replication.LastError) ? "" : " · " + result.Replication.LastError),
                    11, fg: result.Replication.LastError is { Length: > 0 } ? PageKit.Warn : PageKit.Muted));

            if (result.Cache.Ratio is { } ratio)
                body.Children.Add(PageKit.Text($"Cache hit ratio: {ratio:P1}" + (result.Cache.Source.Length > 0 ? $" ({result.Cache.Source})" : ""), 11, fg: PageKit.Muted));

            StorageMetrics s = result.Storage;
            long? dbBytes = s.DatabaseBytes;
            long? tableBytes = s.TableBytes;
            long? indexBytes = s.IndexBytes;
            if (dbBytes is not null || tableBytes is not null || indexBytes is not null)
                body.Children.Add(PageKit.Text(
                    $"Storage: database {Bytes(dbBytes)} · tables {Bytes(tableBytes)} · indexes {Bytes(indexBytes)}" +
                    (s.FreeBytes is { } free ? $" · free {Bytes(free)}" : ""),
                    11, fg: PageKit.Muted));
            foreach (DatabaseStorageItem item in s.TopItems.Take(5))
                body.Children.Add(PageKit.Text($"  {item.Name}: {Bytes(item.Bytes)}" + (item.DeadTuples is { } dead ? $" · dead tuples {dead}" : ""), 11, fg: PageKit.Muted));

            MaintenanceMetrics m = result.Maintenance;
            if (m.DeadTuples is { } deadTuples || m.DeadTupleRatio is { } deadRatio || m.FreePageRatio is { } freeRatio)
                body.Children.Add(PageKit.Text(
                    $"Maintenance: dead tuples {(m.DeadTuples?.ToString() ?? "n/a")}" +
                    (m.DeadTupleRatio is { } dr ? $" ({dr:P1})" : "") +
                    (m.FreePageRatio is { } fp ? $" · free pages {fp:P1}" : "") +
                    (m.LastVacuum is { } lv ? $" · vacuum {lv.ToLocalTime():dd MMM HH:mm}" : ""),
                    11, fg: m.DeadTupleRatio is > 0.2 ? PageKit.Warn : PageKit.Muted));

            if (result.Redis is { } redis)
                body.Children.Add(PageKit.Text(
                    $"Redis memory: {Bytes(redis.UsedBytes)} used · {Bytes(redis.LimitBytes)} limit · policy {redis.Policy}" +
                    (redis.EvictedKeys is { } ev ? $" · evicted {ev}" : "") +
                    $" · persistence {(redis.PersistenceEnabled ? "on" : "off")}",
                    11, fg: redis.LimitBytes is > 0 && redis.UsedBytes > redis.LimitBytes * 0.9 ? PageKit.Warn : PageKit.Muted));

            if (result.LongQueries.Count > 0)
            {
                body.Children.Add(PageKit.Text($"Long / blocking queries: {result.LongQueries.Count}", 11, fg: PageKit.Warn));
                foreach (QueryActivityItem q in result.LongQueries.Take(5))
                    body.Children.Add(PageKit.Text(
                        $"  {q.Id} · {q.User ?? "n/a"} · {q.State} · {(q.AgeSeconds is { } age ? $"{age:0.#}s" : "n/a")}" +
                        (q.WaitEvent is { Length: > 0 } wait ? $" · wait {wait}" : "") +
                        (q.Blockers.Count > 0 ? $" · blocked by {string.Join(",", q.Blockers)}" : ""),
                        11, fg: PageKit.Muted));
            }

            HealthPanel.Children.Add(PageKit.Card(body));
        }
        if (!any)
            HealthPanel.Children.Add(PageKit.Text("No probe results yet.", 12, fg: PageKit.Muted));
    }

    private void RenderDumps(HostCardViewModel host, IReadOnlyList<DatabaseTarget> targets)
    {
        DumpsPanel.Children.Clear();
        DumpsPanel.Children.Add(PageKit.Text(
            "Each dump is confirmed first, written through a private temporary file, verified, and published without overwriting an existing file.",
            11, fg: PageKit.Muted));
        foreach (DatabaseTarget target in targets)
        {
            var body = new StackPanel { Spacing = 4 };
            body.Children.Add(PageKit.Text($"{KindLabel(target.Kind)} {target.Name}", 13, true, wrap: false));
            body.Children.Add(PageKit.Text($"Default format: {FormatLabel(FormatFor(target.Kind))} · destination {DatabaseTargets.DefaultDumpRoot}/", 11, fg: PageKit.Muted));
            var actions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
            var dump = SmallButton("Create dump…");
            dump.Click += (_, _) => UiSafe.Fire(CreateDumpAsync(host, target), "DatabaseDump");
            actions.Children.Add(dump);
            body.Children.Add(HorizontalActions(actions));
            DumpsPanel.Children.Add(PageKit.Card(body));
        }
    }

    private async Task CreateDumpAsync(HostCardViewModel host, DatabaseTarget target)
    {
        DatabaseDumpFormat format = FormatFor(target.Kind);
        string destination = DatabaseTargets.DumpFileName(target, format, DateTimeOffset.UtcNow);
        string command;
        try
        {
            command = DatabaseDumpCommands.Build(target, format, destination, host.Config.ElevationMode);
        }
        catch (Exception ex)
        {
            ShowStatus(PageKit.Why(ex), InfoBarSeverity.Warning);
            return;
        }
        bool risky = target.Kind is DbKind.Redis or DbKind.Mongo;
        string detail = target.Kind switch
        {
            DbKind.Postgres => "Runs pg_dump in custom format, verifies the archive, and publishes it without overwriting.",
            DbKind.MariaDb => "Runs a single-transaction dump, gzip-tests it, and publishes it without overwriting.",
            DbKind.Sqlite => "Uses SQLite's online backup and verifies the copy with quick_check.",
            DbKind.Redis => "Runs BGSAVE, waits for completion, copies the server-managed RDB, and verifies it when redis-check-rdb is available.",
            DbKind.Mongo => "Runs mongodump to a gzip archive and publishes it without overwriting.",
            _ => "Creates a guarded logical dump."
        };
        if (!await PageKit.ConfirmScriptAsync(XamlRoot, $"Dump {KindLabel(target.Kind)} {target.Name}?", detail, command, "Create dump", risky))
            return;

        AppLog.Info("Databases", LogEvents.ActionOk, $"{host.Name}: {KindLabel(target.Kind)} dump {target.Name} -> {destination}");
        CommandExecutionResult result = await PageKit.Quiet(host, command, 600);
        DatabaseDumpResult dumpResult = DatabaseDumpCommands.ParseResult(result.CombinedOutput);
        if (!dumpResult.Success)
        {
            ShowStatus("Dump failed: " + (dumpResult.Error ?? Trim(result.CombinedOutput)), InfoBarSeverity.Error);
            return;
        }
        ShowStatus($"Dump created: {dumpResult.RemotePath ?? destination} ({Bytes(dumpResult.Bytes)})", InfoBarSeverity.Success);
        AddDownloadCard(host, dumpResult);
    }

    private void AddDownloadCard(HostCardViewModel host, DatabaseDumpResult dump)
    {
        if (string.IsNullOrWhiteSpace(dump.RemotePath)) return;
        var body = new StackPanel { Spacing = 4 };
        body.Children.Add(PageKit.Text("Latest dump", 12, true, wrap: false));
        body.Children.Add(PageKit.Text($"{dump.RemotePath} · {Bytes(dump.Bytes)}" + (dump.Sha256 is { Length: > 0 } sha ? $" · sha256 {sha[..Math.Min(16, sha.Length)]}…" : ""), 11, fg: PageKit.Muted));
        var actions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
        var download = SmallButton("Download over SFTP…");
        download.Click += (_, _) => UiSafe.Fire(DownloadDumpAsync(host, dump), "DatabaseDumpDownload");
        actions.Children.Add(download);
        body.Children.Add(HorizontalActions(actions));
        DumpsPanel.Children.Add(PageKit.Card(body));
    }

    private async Task DownloadDumpAsync(HostCardViewModel host, DatabaseDumpResult dump)
    {
        if (string.IsNullOrWhiteSpace(dump.RemotePath) || App.MainWindowInstance is null) return;
        string fileName = dump.RemotePath.Split('/').Last();
        FileSavePicker picker = new() { SuggestedFileName = fileName };
        string ext = Path.GetExtension(fileName);
        picker.FileTypeChoices.Add("Dump", [string.IsNullOrEmpty(ext) ? ".bin" : ext]);
        WinRT.Interop.InitializeWithWindow.Initialize(picker, WinRT.Interop.WindowNative.GetWindowHandle(App.MainWindowInstance));
        StorageFile? target = await picker.PickSaveFileAsync();
        if (target is null) return;
        try
        {
            FtpProfile profile = FtpProfile.FromHostConfig(host.Config);
            await App.FileTransferService.DownloadFileAsync(profile, dump.RemotePath, target.Path, null, CancellationToken.None);
            ShowStatus($"Downloaded {fileName} to {target.Path}", InfoBarSeverity.Success);
        }
        catch (Exception ex)
        {
            ShowStatus("Download failed: " + PageKit.Why(ex), InfoBarSeverity.Error);
        }
    }

    private void BuildAddPanel()
    {
        if (_controlsBuilt) return;
        _controlsBuilt = true;

        var kind = new ComboBox { Header = "Engine", HorizontalAlignment = HorizontalAlignment.Stretch };
        foreach (string label in new[] { "PostgreSQL", "MariaDB/MySQL", "SQLite", "Redis/Valkey", "MongoDB" })
            kind.Items.Add(label);
        kind.SelectedIndex = 0;
        var name = new TextBox { Header = "Label", PlaceholderText = "primary" };
        var database = new TextBox { Header = "Database", PlaceholderText = "postgres" };
        var file = new TextBox { Header = "SQLite file (absolute)", PlaceholderText = "/srv/app/data.db" };
        var container = new TextBox { Header = "Container (optional)", PlaceholderText = "postgres-1" };
        var runtime = new ComboBox { Header = "Container runtime", HorizontalAlignment = HorizontalAlignment.Stretch };
        runtime.Items.Add("Docker");
        runtime.Items.Add("Podman");
        runtime.SelectedIndex = 0;
        var add = new Button { Content = "Add target", VerticalAlignment = VerticalAlignment.Bottom };
        var error = PageKit.Text("", 11, fg: PageKit.Bad);
        error.Visibility = Visibility.Collapsed;

        void ApplyKind()
        {
            bool sqlite = kind.SelectedIndex == 2;
            file.Visibility = sqlite ? Visibility.Visible : Visibility.Collapsed;
            database.Visibility = sqlite ? Visibility.Collapsed : Visibility.Visible;
            database.PlaceholderText = kind.SelectedIndex switch
            {
                1 => "mysql",
                3 => "",
                4 => "admin",
                _ => "postgres"
            };
            container.Visibility = sqlite ? Visibility.Collapsed : Visibility.Visible;
            runtime.Visibility = sqlite ? Visibility.Collapsed : Visibility.Visible;
        }
        kind.SelectionChanged += (_, _) => ApplyKind();
        ApplyKind();

        add.Click += (_, _) =>
        {
            try
            {
                DbKind dbKind = kind.SelectedIndex switch
                {
                    1 => DbKind.MariaDb,
                    2 => DbKind.Sqlite,
                    3 => DbKind.Redis,
                    4 => DbKind.Mongo,
                    _ => DbKind.Postgres
                };
                string label = name.Text.Trim();
                if (label.Length == 0) throw new ArgumentException("Label is required.");
                DatabaseTarget target;
                if (dbKind == DbKind.Sqlite)
                {
                    string path = file.Text.Trim();
                    if (!path.StartsWith('/')) throw new ArgumentException("SQLite file must be an absolute path.");
                    target = new DatabaseTarget($"manual:sqlite:{label}", dbKind, label, DatabaseSourceKind.File, DatabaseRuntime.Native, FilePath: path);
                }
                else if (!string.IsNullOrWhiteSpace(container.Text))
                {
                    DatabaseRuntime rt = runtime.SelectedIndex == 1 ? DatabaseRuntime.Podman : DatabaseRuntime.Docker;
                    target = new DatabaseTarget($"manual:{dbKind}:{label}:{container.Text.Trim()}", dbKind, label,
                        DatabaseSourceKind.Container, rt, ContainerId: container.Text.Trim(), Database: database.Text.Trim());
                }
                else
                {
                    target = new DatabaseTarget($"manual:{dbKind}:{label}", dbKind, label,
                        DatabaseSourceKind.Host, DatabaseRuntime.Native, Database: database.Text.Trim());
                }
                _manualTargets.RemoveAll(t => t.Id == target.Id);
                _manualTargets.Add(target);
                error.Visibility = Visibility.Collapsed;
                name.Text = "";
                UiSafe.Fire(RefreshAsync(), "DatabaseAddTarget");
            }
            catch (Exception ex)
            {
                error.Text = PageKit.Why(ex);
                error.Visibility = Visibility.Visible;
            }
        };

        var form = new StackPanel { Spacing = 6 };
        form.Children.Add(PageKit.Text("Add a SQLite file or a specific host/container database when discovery is too broad or unavailable.", 11, fg: PageKit.Muted));
        form.Children.Add(kind);
        form.Children.Add(name);
        form.Children.Add(database);
        form.Children.Add(file);
        form.Children.Add(container);
        form.Children.Add(runtime);
        form.Children.Add(add);
        form.Children.Add(error);
        AddPanel.Children.Add(PageKit.Card(form));
    }

    private static Button SmallButton(string text) =>
        new() { Content = text, Padding = new Thickness(8, 2, 8, 2), FontSize = 11 };

    private static UIElement HorizontalActions(StackPanel actions) => new ScrollViewer
    {
        Content = actions,
        HorizontalScrollBarVisibility = ScrollBarVisibility.Auto,
        HorizontalScrollMode = ScrollMode.Auto,
        VerticalScrollMode = ScrollMode.Disabled,
        VerticalScrollBarVisibility = ScrollBarVisibility.Disabled
    };

    private static string KindLabel(DbKind kind) => kind switch
    {
        DbKind.Postgres => "PostgreSQL",
        DbKind.MariaDb => "MariaDB/MySQL",
        DbKind.Redis => "Redis/Valkey",
        DbKind.Sqlite => "SQLite",
        DbKind.Mongo => "MongoDB",
        _ => kind.ToString()
    };

    private static string SourceLabel(DatabaseTarget target) => target.Source switch
    {
        DatabaseSourceKind.Container => "container",
        DatabaseSourceKind.File => "file",
        _ => "host"
    };

    private static string StatusLabel(DatabaseProbeStatus status) => status switch
    {
        DatabaseProbeStatus.Healthy => "HEALTHY",
        DatabaseProbeStatus.Degraded => "DEGRADED",
        DatabaseProbeStatus.Unreachable => "UNREACHABLE",
        DatabaseProbeStatus.PermissionDenied => "No permission",
        DatabaseProbeStatus.Unsupported => "UNSUPPORTED",
        _ => "UNKNOWN"
    };

    private static Microsoft.UI.Xaml.Media.Brush StatusBrush(DatabaseProbeStatus status) => status switch
    {
        DatabaseProbeStatus.Healthy => PageKit.Good,
        DatabaseProbeStatus.Degraded => PageKit.Warn,
        DatabaseProbeStatus.Unreachable or DatabaseProbeStatus.PermissionDenied => PageKit.Bad,
        _ => PageKit.Muted
    };

    private static DatabaseDumpFormat FormatFor(DbKind kind) => kind switch
    {
        DbKind.Postgres => DatabaseDumpFormat.PostgresCustom,
        DbKind.MariaDb => DatabaseDumpFormat.MariaSqlGzip,
        DbKind.Sqlite => DatabaseDumpFormat.SqliteSnapshot,
        DbKind.Redis => DatabaseDumpFormat.RedisRdb,
        DbKind.Mongo => DatabaseDumpFormat.MongoArchive,
        _ => DatabaseDumpFormat.PostgresCustom
    };

    private static string FormatLabel(DatabaseDumpFormat format) => format switch
    {
        DatabaseDumpFormat.PostgresCustom => "pg_dump custom archive",
        DatabaseDumpFormat.MariaSqlGzip => "SQL gzip",
        DatabaseDumpFormat.SqliteSnapshot => "SQLite snapshot",
        DatabaseDumpFormat.RedisRdb => "Redis RDB",
        DatabaseDumpFormat.MongoArchive => "MongoDB gzip archive",
        _ => format.ToString()
    };

    private static string Duration(TimeSpan value) =>
        value.TotalDays >= 1 ? $"{(int)value.TotalDays}d {value.Hours}h" : value.TotalHours >= 1 ? $"{(int)value.TotalHours}h {value.Minutes}m" : $"{value.Minutes}m";

    private static string Bytes(long? value) => value is { } b ? PageKit.Bytes(b) : "n/a";

    private static string Trim(string text, int max = 600)
    {
        string value = (text ?? "").Trim();
        return value.Length <= max ? value : value[..max] + "...";
    }
}
