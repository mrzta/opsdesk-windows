using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;
using OpsDesk.App.ViewModels;
using OpsDesk.Core.Abstractions;
using OpsDesk.Core.Databases;
using OpsDesk.Core.Logging;
using OpsDesk.Core.Models;
using OpsDesk.Core.Transfers;
using Windows.Storage;
using Windows.Storage.Pickers;
using static OpsDesk.App.Views.RowKit;

namespace OpsDesk.App.Views;

/// <summary>The databases of one server, each with its health and a dump button.</summary>
public sealed partial class DatabasesPage : Page
{
    private static readonly DatabaseTargetStore Added = new();
    private readonly Dictionary<string, Border> _cards = new(StringComparer.Ordinal);
    private readonly Dictionary<string, DatabaseProbeResult> _results = new(StringComparer.Ordinal);
    private Guid? _navHostId;
    /// <summary>Every reading gets a number. Only the newest one may change the page, so a slow server never fills in for another.</summary>
    private int _gen;

    public DatabasesPage()
    {
        InitializeComponent();
        Results.Progress = Busy;
        Loaded += (_, _) =>
        {
            PageKit.FillHostPicker(HostCombo);
            HostNav.Select(HostCombo, _navHostId);
            ShowHost();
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
        if (IsLoaded) ShowHost();
    }

    private void ShowHost()
    {
        PageKit.PopulateContextNav(ContextNavHost, "databases", XamlRoot, Host?.Id);
        AddButton.IsEnabled = Host is not null;
        StatusBar.IsOpen = false;
        UiSafe.Fire(RefreshAsync(), "DatabasesRefresh");
    }

    private void OnRefreshClick(object sender, RoutedEventArgs e) => UiSafe.Fire(RefreshAsync(force: true), nameof(OnRefreshClick));

    private void OnAddClick(object sender, RoutedEventArgs e) => UiSafe.Fire(AddAsync(), nameof(OnAddClick));

    private void ShowStatus(string title, string message, InfoBarSeverity severity, Button? action = null)
    {
        StatusBar.Title = title;
        StatusBar.Message = message;
        StatusBar.Severity = severity;
        StatusBar.ActionButton = action;
        StatusBar.IsOpen = true;
    }

    private async Task RefreshAsync(bool force = false)
    {
        int gen = ++_gen;
        if (Host is not { } host) { Busy.Visibility = Visibility.Collapsed; return; }
        SubText.Text = "";
        if (!force && host.OfflineReason is { } offline)
        {
            Results.ShowProblem(host.Name, offline, () => RefreshAsync(force: true));
            return;
        }
        Results.ShowReading(host, () => RefreshAsync(force: true));
        Busy.Visibility = Visibility.Visible;
        try
        {
            CommandExecutionResult discovery = await PageKit.Quiet(host, DatabaseDiscovery.Command(host.Config.ElevationMode), 45);
            if (gen != _gen) return;
            if (discovery.NotReached)
            {
                Results.ShowProblem(host.Name, discovery.StdErr, () => RefreshAsync(force: true));
                return;
            }
            if (!discovery.Success)
                ShowStatus("Looking for databases did not work", Trim(discovery.CombinedOutput), InfoBarSeverity.Warning);

            List<DatabaseTarget> targets = (discovery.Success ? DatabaseDiscovery.Parse(discovery.StdOut) : [])
                .Concat(Added.Get(host.Id))
                .DistinctBy(t => t.Id)
                .OrderBy(t => t.Kind).ThenBy(t => t.Name, StringComparer.Ordinal)
                .ToList();
            ShowList(host, targets);
            Results.ShowResults();

            using SemaphoreSlim gate = new(4);
            await Task.WhenAll(targets.Select(async target =>
            {
                await gate.WaitAsync();
                try { if (gen == _gen) await CheckAsync(host, target, gen); }
                finally { gate.Release(); }
            }));
        }
        catch (Exception ex)
        {
            if (gen == _gen) Results.ShowProblem(host.Name, PageKit.Why(ex), () => RefreshAsync(force: true));
        }
        finally
        {
            if (gen == _gen) Busy.Visibility = Visibility.Collapsed;
        }
    }

    /// <summary>Reads the health of one database and shows it, unless the page shows something else by then.</summary>
    private async Task CheckAsync(HostCardViewModel host, DatabaseTarget target, int gen)
    {
        DatabaseProbeResult? result = await ProbeAsync(host, target);
        if (gen != _gen || result is null || !_cards.TryGetValue(target.Id, out Border? card)) return;
        _results[target.Id] = result;
        card.Child = Row(host, target, result);
        ShowCounts(host);
    }

    private async Task CheckAgainAsync(HostCardViewModel host, DatabaseTarget target)
    {
        if (_cards.TryGetValue(target.Id, out Border? card)) card.Child = Row(host, target, null);
        await CheckAsync(host, target, _gen);
    }

    private void ShowList(HostCardViewModel host, IReadOnlyList<DatabaseTarget> targets)
    {
        ListPanel.Children.Clear();
        _cards.Clear();
        _results.Clear();
        foreach (DatabaseTarget target in targets)
        {
            Border card = PageKit.Card(Row(host, target, null));
            _cards[target.Id] = card;
            ListPanel.Children.Add(card);
        }
        if (targets.Count == 0)
            ListPanel.Children.Add(Empty($"No database was found on {host.Name}",
                "OpsDesk looks for PostgreSQL, MariaDB, MySQL, Redis, Valkey and MongoDB, as services and in containers. Add an SQLite file or any other database yourself.",
                Action("Add a database…", AddAsync, "Add a database")));
        ShowCounts(host);
    }

    private void ShowCounts(HostCardViewModel host)
    {
        int problems = _results.Values.Count(r => Health(r).Tone is Tone.Warn or Tone.Bad);
        SubText.Text = _cards.Count == 0 ? "" : $"{_cards.Count} database{(_cards.Count == 1 ? "" : "s")} on {host.Name}"
            + (problems > 0 ? $" · {problems} need{(problems == 1 ? "s" : "")} attention" : _results.Count == _cards.Count ? "" : " · checking…");
    }

    private Grid Row(HostCardViewModel host, DatabaseTarget target, DatabaseProbeResult? result)
    {
        (string status, Tone tone) = result is null ? ("Checking…", Tone.Muted) : Health(result);
        StackPanel text = Lines(target.Source == DatabaseSourceKind.Host && target.Name.EndsWith(".service", StringComparison.Ordinal) ? target.Name[..^8] : target.Name, status, tone, Summary(target, result));

        var menu = new MenuFlyout();
        if (result is not null)
        {
            Add(menu, "Details…", () => ShowTextAsync(XamlRoot, $"{KindLabel(target.Kind)} {target.Name}", Details(target, result)));
            Add(menu, "Check again", () => CheckAgainAsync(host, target));
        }
        if (Added.Get(host.Id).Any(t => t.Id == target.Id))
            Add(menu, "Remove from this list", () =>
            {
                Added.Remove(host.Id, target.Id);
                return RefreshAsync(force: true);
            });
        return Line(tone, text, Action("Dump…", () => CreateDumpAsync(host, target), $"Dump {target.Name}"), menu, target.Name);
    }

    /// <summary>What matters most about a database, in a few words.</summary>
    private static (string Text, Tone Tone) Health(DatabaseProbeResult r)
    {
        switch (r.Status)
        {
            case DatabaseProbeStatus.Unreachable: return ("Does not answer" + Because(r.Error), Tone.Bad);
            case DatabaseProbeStatus.PermissionDenied: return ("OpsDesk may not read it" + Because(r.Error), Tone.Warn);
            case DatabaseProbeStatus.Unsupported: return (Unsupported(r), Tone.Muted);
            case DatabaseProbeStatus.Unknown: return ("Could not be checked" + Because(r.Error), Tone.Warn);
        }
        List<string> problems = [];
        if (r.Connections.Utilization is > 0.75 and { } used) problems.Add($"{used:P0} of the connections are in use");
        if (r.Replication.LastError is { Length: > 0 } replication) problems.Add("Replication: " + replication);
        if (r.Redis is { LimitBytes: > 0 and { } limit, UsedBytes: { } memory } && memory > limit * 0.9) problems.Add("Memory is almost full");
        if (r.Maintenance.DeadTupleRatio is > 0.2) problems.Add("Needs a vacuum");
        if (r.LongQueries.Count > 0) problems.Add(r.LongQueries.Count == 1 ? "1 query runs very long or blocks others" : $"{r.LongQueries.Count} queries run very long or block others");
        if (problems.Count == 0 && r.Status == DatabaseProbeStatus.Degraded) problems.Add(r.Error is { Length: > 0 } why ? why : "Something is wrong. See Details");
        return problems.Count == 0 ? ("Healthy", Tone.Good) : (string.Join(" · ", problems), r.Connections.Utilization is > 0.9 ? Tone.Bad : Tone.Warn);
    }

    private static string Because(string? error) => string.IsNullOrWhiteSpace(error) ? "" : ": " + error;

    private static string Unsupported(DatabaseProbeResult r)
    {
        string why = (r.Error ?? "").Replace('-', ' ').ToLowerInvariant();
        bool missing = why.Length == 0 || why.Contains("not found") || why.Contains("not installed");
        if (!missing || why.Contains("timeout")) return "Health is not available" + Because(r.Error);
        string tool = r.Target.Kind switch { DbKind.Postgres => "psql", DbKind.MariaDb => "mariadb or mysql", DbKind.Redis => "redis-cli", DbKind.Mongo => "mongosh", _ => "sqlite3" };
        return $"Health is not available: {tool} is not installed {(r.Target.Source == DatabaseSourceKind.Container ? "in this container" : "on this server")}";
    }

    private static string Summary(DatabaseTarget target, DatabaseProbeResult? r)
    {
        string id = target.ContainerId ?? "";
        List<string> parts = [KindLabel(target.Kind) + (r?.Version is { Length: > 0 } version ? " " + version : "")];
        parts.Add(target.Source switch
        {
            DatabaseSourceKind.Container => id.Length == 0 || id == target.Name || id.Length > 40 ? "container" : "container " + id,
            DatabaseSourceKind.File => target.FilePath ?? "file",
            _ => "on the server itself"
        });
        if (target.Database is { Length: > 0 } database) parts.Add("database " + database);
        if (r?.Uptime is { } up) parts.Add("up " + Duration(up));
        if (r?.Connections is { Connected: { } connected } c) parts.Add(c.Maximum is { } max ? $"{connected} of {max} connections" : $"{connected} connections");
        if (r?.Storage.DatabaseBytes is { } bytes) parts.Add(Bytes(bytes));
        if (r?.Redis?.UsedBytes is { } memory) parts.Add(Bytes(memory) + " in memory");
        return string.Join(" · ", parts);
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

    /// <summary>Everything that was read about a database.</summary>
    private static StackPanel Details(DatabaseTarget target, DatabaseProbeResult result)
    {
        var body = new StackPanel { Spacing = 6 };
        if (!string.IsNullOrWhiteSpace(result.Version))
            body.Children.Add(PageKit.Text($"Version {result.Version}" + (result.Uptime is { } up ? $" · uptime {Duration(up)}" : ""), 11, fg: PageKit.Muted));
        if (!string.IsNullOrWhiteSpace(result.Error))
            body.Children.Add(PageKit.Text(result.Status == DatabaseProbeStatus.Unsupported ? Unsupported(result) : result.Error, 11, fg: result.Status == DatabaseProbeStatus.Healthy ? PageKit.Muted : PageKit.Warn));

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
        if (target.ContainerId is { Length: > 0 } container) body.Children.Add(PageKit.Text("Container: " + container, 12, fg: PageKit.Muted));
        if (target.Endpoint is { Length: > 0 } endpoint) body.Children.Add(PageKit.Text("Address: " + endpoint, 12, fg: PageKit.Muted));
        body.Children.Add(PageKit.Text($"Checked at {result.ProbedAt.ToLocalTime():HH:mm:ss}", 12, fg: PageKit.Muted));
        return body;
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
            ShowStatus($"{target.Name} cannot be dumped", PageKit.Why(ex), InfoBarSeverity.Warning);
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
        ShowStatus($"Dumping {target.Name} on {host.Name}…", "This can take a few minutes.", InfoBarSeverity.Informational);
        CommandExecutionResult result = await PageKit.Quiet(host, command, 600);
        DatabaseDumpResult dump = DatabaseDumpCommands.ParseResult(result.CombinedOutput);
        if (!dump.Success)
        {
            ShowStatus($"The dump of {target.Name} on {host.Name} failed", dump.Error ?? Trim(result.CombinedOutput), InfoBarSeverity.Error);
            return;
        }
        ShowStatus($"{target.Name} on {host.Name} was dumped", $"{dump.RemotePath ?? destination} ({Bytes(dump.Bytes)})", InfoBarSeverity.Success,
            Action("Download…", () => DownloadDumpAsync(host, dump), "Download the dump of " + target.Name));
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
            ShowStatus("Dump downloaded", target.Path, InfoBarSeverity.Success);
        }
        catch (Exception ex)
        {
            ShowStatus("The dump could not be downloaded", PageKit.Why(ex), InfoBarSeverity.Error);
        }
    }

    private async Task AddAsync()
    {
        if (Host is not { } host) return;
        var kind = new ComboBox { Header = "Type", HorizontalAlignment = HorizontalAlignment.Stretch };
        foreach (DbKind k in Enum.GetValues<DbKind>()) kind.Items.Add(new ComboBoxItem { Content = KindLabel(k), Tag = k });
        var name = new TextBox { Header = "Name in this list", PlaceholderText = "For example: shop" };
        var file = new TextBox { Header = "File on the server", PlaceholderText = "/srv/app/data.db" };
        var container = new TextBox { Header = "Container (empty when it runs on the server itself)", PlaceholderText = "For example: shop-db-1" };
        var podman = new CheckBox { Content = "The container runs in Podman" };
        var database = new TextBox { Header = "Database (optional)" };
        var error = PageKit.Text("", 12, fg: PageKit.Bad);

        DbKind Kind() => (DbKind)((ComboBoxItem)kind.SelectedItem).Tag;
        void Arrange()
        {
            bool sqlite = Kind() == DbKind.Sqlite;
            file.Visibility = sqlite ? Visibility.Visible : Visibility.Collapsed;
            container.Visibility = sqlite ? Visibility.Collapsed : Visibility.Visible;
            database.Visibility = Kind() is DbKind.Sqlite or DbKind.Redis ? Visibility.Collapsed : Visibility.Visible;
            podman.Visibility = !sqlite && container.Text.Trim().Length > 0 ? Visibility.Visible : Visibility.Collapsed;
        }
        kind.SelectedIndex = 0;
        kind.SelectionChanged += (_, _) => Arrange();
        container.TextChanged += (_, _) => Arrange();
        Arrange();

        var form = new StackPanel { Spacing = 10, Width = 420 };
        foreach (UIElement part in new UIElement[] { kind, name, file, container, podman, database, error }) form.Children.Add(part);
        var dialog = new ContentDialog
        {
            XamlRoot = XamlRoot, Title = $"Add a database on {host.Name}", Content = form,
            PrimaryButtonText = "Add", CloseButtonText = "Cancel", DefaultButton = ContentDialogButton.Primary
        };
        dialog.PrimaryButtonClick += (_, args) =>
        {
            try
            {
                string label = name.Text.Trim(), inside = container.Text.Trim();
                if (label.Length == 0) throw new ArgumentException("Give it a name.");
                string? db = database.Visibility == Visibility.Visible && database.Text.Trim() is { Length: > 0 } typed ? DbProbe.ValidateDbName(typed) : null;
                DatabaseTarget target = Kind() == DbKind.Sqlite
                    ? new($"manual:sqlite:{label}", DbKind.Sqlite, label, DatabaseSourceKind.File, DatabaseRuntime.Native, FilePath: file.Text.Trim())
                    : inside.Length > 0
                        ? new($"manual:{Kind()}:{label}:{inside}", Kind(), label, DatabaseSourceKind.Container, podman.IsChecked == true ? DatabaseRuntime.Podman : DatabaseRuntime.Docker, ContainerId: inside, Database: db)
                        : new($"manual:{Kind()}:{label}", Kind(), label, DatabaseSourceKind.Host, DatabaseRuntime.Native, Database: db);
                Added.Add(host.Id, target);
            }
            catch (Exception ex)
            {
                error.Text = PageKit.Why(ex);
                args.Cancel = true;
            }
        };
        if (await DialogGate.ShowAsync(dialog) == ContentDialogResult.Primary && Host?.Id == host.Id) await RefreshAsync(force: true);
    }

    private static string KindLabel(DbKind kind) => kind switch
    {
        DbKind.Postgres => "PostgreSQL",
        DbKind.MariaDb => "MariaDB/MySQL",
        DbKind.Redis => "Redis/Valkey",
        DbKind.Sqlite => "SQLite",
        DbKind.Mongo => "MongoDB",
        _ => kind.ToString()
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

    private static string Duration(TimeSpan value) =>
        value.TotalDays >= 1 ? $"{(int)value.TotalDays}d {value.Hours}h" : value.TotalHours >= 1 ? $"{(int)value.TotalHours}h {value.Minutes}m" : $"{value.Minutes}m";

    private static string Bytes(long? value) => value is { } b ? PageKit.Bytes(b) : "n/a";

    private static string Trim(string text, int max = 600)
    {
        string value = (text ?? "").Trim();
        return value.Length <= max ? value : value[..max] + "...";
    }
}
