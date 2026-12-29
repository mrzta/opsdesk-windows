namespace OpsDesk.Core.Backups;

/// <summary>The DEBUG override states used to exercise every Data &amp; Backups state without a live server.</summary>
public enum BackupDebugState
{
    None,
    NotBackedUp,
    LastRunFailed,
    PartialOffsiteFailed,
    StaleSnapshot,
    RepoCheckFailed,
    StaleLock,
    TestRestoreFailed,
    RestoreVerified,
    RepoUnreachable,
    ResticMissing,
    BorgmaticDetected,
    LegacyDumps,
    DatabaseDown,
    RedisPersistenceFailing
}

/// <summary>Fully rendered demo data for one DEBUG state. Hosts use documentation addresses only.</summary>
public sealed record BackupDebugData(
    BackupDebugState State,
    string Title,
    SafetySummary Summary,
    IReadOnlyList<ProtectedItem> Items,
    IReadOnlyList<BackupSet> Sets,
    BackupInventory Inventory,
    IReadOnlyList<string> Notices);

public static class BackupDebug
{
    public const string EnvironmentVariable = "OPSDESK_BACKUP_DEBUG";
    public const string DemoHostId = "00000000-0000-0000-0000-0000000000a1";
    public const string DemoHostName = "demo-web-01";

    public static BackupDebugState FromEnvironment(string? value = null)
    {
        string text = (value ?? Environment.GetEnvironmentVariable(EnvironmentVariable) ?? "").Trim();
        return Enum.TryParse(text, ignoreCase: true, out BackupDebugState state) && !int.TryParse(text, out _)
            ? state
            : Enum.GetValues<BackupDebugState>().FirstOrDefault(s => string.Equals(s.ToString(), text.Replace("-", "", StringComparison.Ordinal), StringComparison.OrdinalIgnoreCase));
    }

    public static bool Enabled => FromEnvironment() != BackupDebugState.None;

    public static IReadOnlyList<BackupDebugState> States => Enum.GetValues<BackupDebugState>().Where(s => s != BackupDebugState.None).ToList();

    public static BackupDebugData Create(BackupDebugState state, DateTimeOffset? now = null)
    {
        DateTimeOffset clock = now ?? DateTimeOffset.UtcNow;
        Guid hostId = Guid.Parse(DemoHostId);
        BackupRepository local = Repo("local-nas", BackupRepositoryKind.Local, "/mnt/backup/opsdesk", offsite: false, hostId);
        BackupRepository offsite = Repo("s3-offsite", BackupRepositoryKind.S3, "opsdesk-backup/web-01", offsite: true, hostId);
        offsite.Endpoint = "s3.example.com";
        offsite.Region = "eu-west-1";

        local.LastCheckUtc = clock - TimeSpan.FromDays(2);
        local.LastCheckOk = true;
        local.LastSuccessUtc = clock - TimeSpan.FromHours(7);
        local.SnapshotCount = 42;
        local.SizeBytes = 480L * 1024 * 1024 * 1024;
        local.DedupRatio = 2.8;
        local.Reachable = true;
        offsite.LastCheckUtc = clock - TimeSpan.FromDays(3);
        offsite.LastCheckOk = true;
        offsite.LastSuccessUtc = clock - TimeSpan.FromHours(7);
        offsite.SnapshotCount = 40;
        offsite.SizeBytes = 310L * 1024 * 1024 * 1024;
        offsite.DedupRatio = 3.1;
        offsite.Reachable = true;

        var set = new BackupSet
        {
            ScriptRevision = BackupSetCommands.ScriptRevision,
            Id = Guid.Parse("00000000-0000-0000-0000-0000000000b1"),
            Name = "nightly",
            HostId = hostId,
            HostName = DemoHostName,
            Engine = BackupEngine.Restic,
            RunLocation = BackupRunLocation.Host,
            Schedule = BackupSet.DefaultSchedule,
            LastRunUtc = clock - TimeSpan.FromHours(7),
            LastRunOk = true,
            LastRunSummary = "2 repositories · 3 sources · 1.2 GB added",
            LastRestoreVerifiedUtc = clock - TimeSpan.FromDays(5),
            Repositories = [local, offsite],
            Sources =
            [
                Source(BackupSourceKind.Postgres, "umami_db", "umami-db", "umami", 2L * 1024 * 1024 * 1024),
                Source(BackupSourceKind.Volume, "nextcloud_data", "nextcloud", "", 320L * 1024 * 1024 * 1024, volume: "nextcloud_data"),
                Source(BackupSourceKind.Path, "srv-app", "", "", 8L * 1024 * 1024 * 1024, path: "/srv/app"),
                Source(BackupSourceKind.HostConfig, "host-config", "", "", 200L * 1024 * 1024)
            ]
        };

        var unprotected = new List<ProtectedItem>
        {
            Item(hostId, "grafana_db", BackupSourceKind.Postgres, 1L * 1024 * 1024 * 1024, null, null),
            Item(hostId, "immich_uploads", BackupSourceKind.Volume, 120L * 1024 * 1024 * 1024, null, null),
            Item(hostId, "authentik_redis", BackupSourceKind.Redis, 64L * 1024 * 1024, null, null),
            Item(hostId, "nextcloud_redis", BackupSourceKind.Redis, 32L * 1024 * 1024, null, null)
        };

        List<ProtectedItem> items = [.. DemoCovered(set, clock), .. unprotected];
        BackupInventory inventory = Inventory(clock);
        List<string> notices = [];

        switch (state)
        {
            case BackupDebugState.NotBackedUp:
                items = items.Select(i => i with { SetId = null, SetName = null, LastSnapshotUtc = null }).ToList();
                notices.Add("No backup set covers these items. Create your first backup set.");
                break;
            case BackupDebugState.LastRunFailed:
                set.LastRunOk = false;
                set.LastRunUtc = clock - TimeSpan.FromHours(7);
                set.LastRunSummary = "pg_dump exited 1 on umami-db · postgres is not running";
                local.LastSuccessUtc = clock - TimeSpan.FromDays(2);
                offsite.LastSuccessUtc = clock - TimeSpan.FromDays(2);
                items = items.Select(i => i.SetId == set.Id.ToString() ? i with { LastSnapshotUtc = clock - TimeSpan.FromDays(2) } : i).ToList();
                notices.Add("The last backup failed. Fix the database and retry the failed repository.");
                break;
            case BackupDebugState.PartialOffsiteFailed:
                set.LastRunOk = false;
                set.LastRunSummary = "local ok · s3-offsite failed: connection timed out";
                offsite.LastSuccessUtc = clock - TimeSpan.FromDays(2);
                offsite.Reachable = false;
                items = items.Select(i => i.SetId == set.Id.ToString() ? i with { LastSnapshotUtc = clock - TimeSpan.FromHours(7) } : i).ToList();
                notices.Add("One repository succeeded; the off-site copy is behind.");
                break;
            case BackupDebugState.StaleSnapshot:
                set.LastRunUtc = clock - TimeSpan.FromDays(5);
                set.LastRunOk = true;
                local.LastSuccessUtc = clock - TimeSpan.FromDays(5);
                offsite.LastSuccessUtc = clock - TimeSpan.FromDays(5);
                items = items.Select(i => i.SetId == set.Id.ToString() ? i with { LastSnapshotUtc = clock - TimeSpan.FromDays(5), ScheduleEvery = TimeSpan.FromDays(1) } : i).ToList();
                notices.Add("The newest snapshot is 5 days old; the schedule is daily.");
                break;
            case BackupDebugState.RepoCheckFailed:
                offsite.LastCheckOk = false;
                offsite.LastCheckUtc = clock - TimeSpan.FromHours(4);
                set.LastRestoreVerifiedUtc = clock - TimeSpan.FromDays(40);
                notices.Add("Repository check failed on s3-offsite. Do not prune until it is understood.");
                break;
            case BackupDebugState.StaleLock:
                local.StaleLock = true;
                local.Reachable = false;
                notices.Add("A stale lock exists on local-nas. Unlock only when no job is running.");
                break;
            case BackupDebugState.TestRestoreFailed:
                set.LastRestoreVerifiedUtc = null;
                notices.Add("The last test restore failed: pg_restore reported 3 errors.");
                break;
            case BackupDebugState.RestoreVerified:
                set.LastRestoreVerifiedUtc = clock - TimeSpan.FromDays(2);
                local.LastCheckOk = offsite.LastCheckOk = true;
                local.LastCheckUtc = offsite.LastCheckUtc = clock - TimeSpan.FromDays(2);
                set.LastRunOk = true;
                set.LastRunUtc = clock - TimeSpan.FromHours(7);
                items = items.Select(i => i.SetId == set.Id.ToString() ? i with { LastSnapshotUtc = clock - TimeSpan.FromHours(7), LastRestoreVerifiedUtc = clock - TimeSpan.FromDays(2), LastCheckUtc = clock - TimeSpan.FromDays(2), LastCheckOk = true } : i).ToList();
                notices.Add("Verified: 2 repositories including off-site, checked 2 days ago, restore verified 2 days ago.");
                break;
            case BackupDebugState.RepoUnreachable:
                offsite.Reachable = false;
                offsite.LastSuccessUtc = clock - TimeSpan.FromDays(6);
                notices.Add("s3-offsite is unreachable from demo-web-01. Check network, endpoint and credentials.");
                break;
            case BackupDebugState.ResticMissing:
                inventory = Inventory(clock, resticMissing: true);
                set.Engine = BackupEngine.Borg;
                set.Repositories.ForEach(r => r.Engine = BackupEngine.Borg);
                notices.Add("restic is not installed; borg is available on this host.");
                break;
            case BackupDebugState.BorgmaticDetected:
                inventory = Inventory(clock, borgmatic: true);
                notices.Add("Existing borgmatic configuration found. Adopt it read-only first; manage only if you want OpsDesk to take over.");
                break;
            case BackupDebugState.LegacyDumps:
                inventory = Inventory(clock, legacy: true);
                items = items.Select(i => i.SetId is null ? i with { LegacyPlaintext = true } : i).ToList();
                notices.Add("Legacy plain-text dumps found in /var/backups/opsdesk/databases. They are not encrypted or off-site.");
                break;
            case BackupDebugState.DatabaseDown:
                notices.Add("PostgreSQL on umami-db is down: connection refused. The backup will fail until it is running.");
                break;
            case BackupDebugState.RedisPersistenceFailing:
                notices.Add("Redis on authentik_redis reports rdb_last_bgsave_status:err. Caches are off by default; persistence is failing.");
                break;
        }

        return new(state, state switch
        {
            BackupDebugState.None => "Live data",
            _ => string.Concat(state.ToString().Select((c, i) => i > 0 && char.IsUpper(c) ? " " + c : c.ToString())).Trim()
        }, DataSafety.Summarize(items, clock), items, [set], inventory, notices);
    }

    private static BackupRepository Repo(string name, BackupRepositoryKind kind, string location, bool offsite, Guid hostId) => new()
    {
        Id = Guid.NewGuid(),
        Name = name,
        Kind = kind,
        Location = location,
        Offsite = offsite,
        StorageHostId = offsite ? "" : hostId.ToString(),
        StorageHostName = offsite ? "" : DemoHostName,
        PasswordFile = "/etc/opsdesk/backup/nightly/" + name + ".pass"
    };

    private static BackupSource Source(BackupSourceKind kind, string name, string container, string database, long size, string volume = "", string path = "") => new()
    {
        Id = Guid.NewGuid(),
        Kind = kind,
        Name = name,
        Container = container,
        Database = database,
        Volume = volume,
        Path = path,
        SizeBytes = size
    };

    private static ProtectedItem Item(Guid hostId, string name, BackupSourceKind kind, long size, string? setId, string? setName) =>
        new(hostId.ToString(), DemoHostName, name, kind, size, setId, setName, setId is null ? 0 : 2, setId is not null, setId is not null,
            null, TimeSpan.FromDays(1), null, null, null, setId is not null, setId is not null, false, true);

    private static List<ProtectedItem> DemoCovered(BackupSet set, DateTimeOffset clock) =>
    [
        new(set.HostId.ToString(), set.HostName, "umami_db", BackupSourceKind.Postgres, 2L * 1024 * 1024 * 1024,
            set.Id.ToString(), set.Name, 2, true, true, clock - TimeSpan.FromHours(7), TimeSpan.FromDays(1),
            clock - TimeSpan.FromDays(2), true, clock - TimeSpan.FromDays(5), true, true, false, true),
        new(set.HostId.ToString(), set.HostName, "nextcloud_data", BackupSourceKind.Volume, 320L * 1024 * 1024 * 1024,
            set.Id.ToString(), set.Name, 2, true, true, clock - TimeSpan.FromHours(7), TimeSpan.FromDays(1),
            clock - TimeSpan.FromDays(2), true, clock - TimeSpan.FromDays(5), true, true, false, true),
        new(set.HostId.ToString(), set.HostName, "srv-app", BackupSourceKind.Path, 8L * 1024 * 1024 * 1024,
            set.Id.ToString(), set.Name, 2, true, true, clock - TimeSpan.FromHours(7), TimeSpan.FromDays(1),
            clock - TimeSpan.FromDays(2), true, clock - TimeSpan.FromDays(5), true, true, false, true),
        new(set.HostId.ToString(), set.HostName, "host-config", BackupSourceKind.HostConfig, 200L * 1024 * 1024,
            set.Id.ToString(), set.Name, 2, true, true, clock - TimeSpan.FromHours(7), TimeSpan.FromDays(1),
            clock - TimeSpan.FromDays(2), true, clock - TimeSpan.FromDays(5), true, true, false, true)
    ];

    private static BackupInventory Inventory(DateTimeOffset clock, bool resticMissing = false, bool borgmatic = false, bool legacy = false) => new()
    {
        Tools =
        [
            new("restic", resticMissing ? "missing" : "restic 0.18.0 compiled with go1.24", resticMissing ? "" : "/usr/bin/restic"),
            new("borg", "borg 1.4.0", "/usr/bin/borg"),
            new("kopia", "missing", ""),
            new("rclone", "missing", "")
        ],
        Configs = borgmatic ? [new("borgmatic", "/etc/borgmatic/config.yaml", "/mnt/backup/borgmatic")] : [],
        Repositories = borgmatic ? ["/mnt/backup/borgmatic"] : [],
        LegacyDumps = legacy
            ? [new("/var/backups/opsdesk/databases/umami_db-20261128.sql.gz", 620L * 1024 * 1024, clock - TimeSpan.FromDays(3)),
               new("/var/backups/opsdesk/databases/grafana_db-20261127.sql.gz", 82L * 1024 * 1024, clock - TimeSpan.FromDays(4))]
            : [],
        Timers = [],
        ResticVersion = resticMissing ? "" : "restic 0.18.0",
        ProbedUtc = clock
    };
}
