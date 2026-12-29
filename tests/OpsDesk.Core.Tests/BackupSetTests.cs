using System.Text;
using OpsDesk.Core.Backups;
using OpsDesk.Core.Databases;
using Xunit;

namespace OpsDesk.Core.Tests;

public class BackupSetTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 1, 12, 0, 0, TimeSpan.Zero);

    private static BackupSet Set(BackupEngine engine = BackupEngine.Restic, bool offsite = true, bool twoRepos = true)
    {
        var set = new BackupSet
        {
            Name = "nightly",
            HostId = Guid.Parse("11111111-1111-1111-1111-111111111111"),
            HostName = "web-01",
            Engine = engine,
            Schedule = "*-*-* 02:30:00",
            Repositories = [Repo("local", BackupRepositoryKind.Local, "/mnt/backup", false, engine)],
            Sources =
            [
                new BackupSource { Kind = BackupSourceKind.Postgres, Name = "umami_db", Container = "umami-db", Database = "umami", SizeBytes = 2_000_000_000 },
                new BackupSource { Kind = BackupSourceKind.Volume, Name = "nextcloud_data", Volume = "nextcloud_data", SizeBytes = 20_000_000_000 },
                new BackupSource { Kind = BackupSourceKind.Path, Name = "srv-app", Path = "/srv/app", SizeBytes = 500_000_000 },
                new BackupSource { Kind = BackupSourceKind.HostConfig, Name = "host-config" }
            ]
        };
        if (twoRepos) set.Repositories.Add(offsite ? Repo("s3", BackupRepositoryKind.S3, "bucket/prefix", true, engine) : Repo("nas", BackupRepositoryKind.Sftp, "u@nas:/b", false, engine));
        return set;
    }

    private static BackupRepository Repo(string name, BackupRepositoryKind kind, string location, bool offsite, BackupEngine engine) => new()
    {
        Name = name,
        Kind = kind,
        Location = location,
        Offsite = offsite,
        Engine = engine,
        Endpoint = kind == BackupRepositoryKind.S3 ? "s3.example.com" : "",
        Region = kind == BackupRepositoryKind.S3 ? "eu-west-1" : ""
    };

    [Fact]
    public void Validate_AcceptsCompleteSet() => Assert.Empty(BackupSets.Validate(Set()));

    [Fact]
    public void Validate_RejectsUnsafeInput()
    {
        BackupSet set = Set();
        set.Name = "Nightly Backup";
        set.Schedule = "daily; reboot";
        set.Sources[2].Path = "relative";
        set.Repositories[0].Location = "/tmp/'quoted'";
        IReadOnlyList<string> errors = BackupSets.Validate(set);
        Assert.Contains(errors, e => e.StartsWith("Name"));
        Assert.Contains(errors, e => e.Contains("Schedule"));
        Assert.Contains(errors, e => e.Contains("absolute"));
        Assert.Contains(errors, e => e.Contains("unsupported"));
    }

    [Fact]
    public void Validate_RejectsBorgWithCloudRepository()
    {
        BackupSet set = Set(BackupEngine.Borg);
        set.Repositories.Add(Repo("s3", BackupRepositoryKind.S3, "bucket", true, BackupEngine.Borg));
        Assert.Contains(BackupSets.Validate(set), e => e.Contains("Borg supports local and SSH"));
    }

    [Fact]
    public void SingleRepository_WarnsButDoesNotBlock()
    {
        BackupSet set = Set(offsite: false, twoRepos: false);
        Assert.Empty(BackupSets.Validate(set));
        Assert.Contains(BackupSetCommands.Warnings(set), w => w.Contains("Only one repository"));
        Assert.Contains(BackupSetCommands.Warnings(set), w => w.Contains("No off-site"));
    }

    [Fact]
    public void ResticUrl_FormatsEveryBackend()
    {
        Assert.Equal("/mnt/backup", BackupSetCommands.RepositoryUrl(Repo("l", BackupRepositoryKind.Local, "/mnt/backup", false, BackupEngine.Restic)));
        Assert.Equal("sftp:u@nas:/b", BackupSetCommands.RepositoryUrl(Repo("s", BackupRepositoryKind.Sftp, "u@nas:/b", false, BackupEngine.Restic)));
        Assert.Equal("s3:https://s3.example.com/bucket/prefix", BackupSetCommands.RepositoryUrl(Repo("s3", BackupRepositoryKind.S3, "bucket/prefix", true, BackupEngine.Restic)));
        Assert.Equal("rest:https://rest.example.com:8000/r", BackupSetCommands.RepositoryUrl(new BackupRepository { Kind = BackupRepositoryKind.Rest, Location = "rest.example.com:8000/r" }));
        Assert.Equal("rclone:gdrive:backups", BackupSetCommands.RepositoryUrl(new BackupRepository { Kind = BackupRepositoryKind.Rclone, Location = "gdrive:backups" }));
    }

    [Fact]
    public void ResticScript_StreamsDatabaseDumpsAndNeverWritesTempFiles()
    {
        BackupSet set = Set();
        string script = BackupSetCommands.BuildBackupScript(set);
        Assert.Contains("pg_dump", script);
        Assert.Contains("--stdin --stdin-filename", script);
        // restic 0.12 on Ubuntu 22.04 does not know this option, and "auto" is what newer versions do anyway.
        Assert.DoesNotContain("--compression", script);
        Assert.Contains("--keep-daily 7", script);
        Assert.Contains("--keep-yearly 1", script);
        Assert.Contains("restic check --read-data-subset=5%", script);
        Assert.DoesNotContain("mktemp", script);
        Assert.DoesNotContain("hunter2", script);
        Assert.All(BackupSetCommands.DumpPipelines(set.Sources[0], set), p => Assert.DoesNotContain("/", p.FileName));
    }

    [Fact]
    public void BorgScript_UsesZstdAndStdinName()
    {
        BackupSet set = Set(BackupEngine.Borg);
        set.Repositories[0].Kind = BackupRepositoryKind.BorgSsh;
        set.Repositories[0].Location = "u@nas:/mnt/borg";
        set.Repositories.RemoveAt(1);
        string script = BackupSetCommands.BuildBackupScript(set);
        Assert.Contains("borg create --stats --compression 'zstd,6'", script);
        Assert.Contains("--stdin-name", script);
        Assert.Contains("borg prune --glob-archives", script);
        Assert.Contains("--keep-daily 7", script);
        Assert.Contains("borg compact", script);
        Assert.DoesNotContain("restic", script);
    }

    [Fact]
    public void Script_QuotesUntrustedNamesAndPaths()
    {
        BackupSet set = Set();
        set.Sources[2].Path = "/srv/app dir";
        set.Sources[2].Excludes = "/srv/app dir/cache";
        string script = BackupSetCommands.BuildBackupScript(set);
        Assert.Contains("'/srv/app dir'", script);
        Assert.Contains("--exclude '/srv/app dir/cache'", script);
        Assert.DoesNotContain("; rm -rf", script);
    }

    [Fact]
    public void EnvFile_KeepsSecretsOutOfScriptAndUsesPasswordFile()
    {
        BackupSet set = Set();
        string env = BackupSetCommands.BuildEnvFile(set, set.Repositories[0], new RepositoryCredentials("hunter2hunter2"));
        Assert.Contains("RESTIC_PASSWORD_FILE='/etc/opsdesk/backup/nightly/", env);
        Assert.DoesNotContain("hunter2hunter2", env);
        string cloud = BackupSetCommands.BuildEnvFile(set, set.Repositories[1], new RepositoryCredentials("pw", "AKID", "SECRET"));
        Assert.Contains("AWS_ACCESS_KEY_ID='AKID'", cloud);
        Assert.Contains("AWS_SECRET_ACCESS_KEY='SECRET'", cloud);
        Assert.DoesNotContain("pw", cloud.Replace("PASSWORD_FILE", "", StringComparison.Ordinal));
    }

    [Fact]
    public void InstallScript_EmbedsPasswordButPreviewDoesNot()
    {
        BackupSet set = Set();
        var creds = new Dictionary<Guid, RepositoryCredentials> { [set.Repositories[0].Id] = new("hunter2hunter2") };
        string script = BackupSetCommands.BuildInstallScript(set, creds);
        Assert.Contains(Convert.ToBase64String(Encoding.UTF8.GetBytes("hunter2hunter2\n")), script);
        Assert.DoesNotContain("hunter2hunter2", script);
        Assert.Contains("systemctl enable --now", script);
        Assert.Contains("restic init", script);

        string preview = BackupSetCommands.BuildPreview(Set(offsite: false, twoRepos: false));
        Assert.DoesNotContain("hunter2hunter2", preview);
        Assert.Contains("Files", preview);
        Assert.Contains("WARNING", preview);
    }

    [Fact]
    public void BorgInstall_UsesRepokeyBlake2()
    {
        BackupSet set = Set(BackupEngine.Borg);
        set.Repositories[0].Kind = BackupRepositoryKind.BorgSsh;
        set.Repositories[0].Location = "u@nas:/mnt/borg";
        set.Repositories.RemoveAt(1);
        Assert.Contains("borg init --encryption=repokey-blake2", BackupSetCommands.BuildInstallScript(set));
    }

    [Fact]
    public void Units_AreValidSystemd()
    {
        BackupSet set = Set();
        string service = BackupSetCommands.BuildServiceUnit(set);
        string timer = BackupSetCommands.BuildTimerUnit(set);
        Assert.Contains("Type=oneshot", service);
        Assert.Contains("ExecStart=/etc/opsdesk/backup/nightly/backup.sh", service);
        Assert.Contains("OnCalendar=*-*-* 02:30:00", timer);
        Assert.Contains("Persistent=true", timer);
    }

    [Fact]
    public void DataSafety_A_NeedsFreshCheckedVerifiedAndTwoRepos()
    {
        SafetyAssessment a = DataSafety.Assess(Item(), Now);
        Assert.Equal(SafetyGrade.A, a.Grade);
        Assert.Contains("off-site", a.Reason);
    }

    [Fact]
    public void DataSafety_F_WhenUnprotected() =>
        Assert.Equal(SafetyGrade.F, DataSafety.Assess(Item() with { SetId = null, SetName = null }, Now).Grade);

    [Fact]
    public void DataSafety_C_WhenOnlyLocalRepository() =>
        Assert.Equal(SafetyGrade.C, DataSafety.Assess(Item() with { HasOffsite = false, RepositoriesIndependent = false }, Now).Grade);

    [Fact]
    public void DataSafety_D_WhenStale()
    {
        SafetyAssessment result = DataSafety.Assess(Item() with { LastSnapshotUtc = Now - TimeSpan.FromDays(3) }, Now);
        Assert.Equal(SafetyGrade.D, result.Grade);
        Assert.Contains("stale", result.Reason);
    }

    [Fact]
    public void DataSafety_F_WhenCheckFails() =>
        Assert.Equal(SafetyGrade.F, DataSafety.Assess(Item() with { LastCheckOk = false }, Now).Grade);

    [Fact]
    public void DataSafety_B_WhenRestoreNotVerified()
    {
        SafetyAssessment result = DataSafety.Assess(Item() with { LastRestoreVerifiedUtc = Now - TimeSpan.FromDays(45) }, Now);
        Assert.Equal(SafetyGrade.B, result.Grade);
        Assert.Contains("Restore", result.Reason);
    }

    [Fact]
    public void DataSafety_Summary_CountsVolumesDatabasesAndRisk()
    {
        var items = new[]
        {
            Item(),
            Item() with { Name = "db2", SetId = null, SetName = null },
            Item() with { Kind = BackupSourceKind.Volume, Name = "vol", SetId = null, SetName = null }
        };
        SafetySummary summary = DataSafety.Summarize(items, Now);
        Assert.Equal(1, summary.Volumes);
        Assert.Equal(2, summary.Databases);
        Assert.Equal(2, summary.AtRisk);
        Assert.Contains("at risk", summary.Headline);
    }

    private static ProtectedItem Item() => new(
        "11111111-1111-1111-1111-111111111111", "web-01", "umami_db", BackupSourceKind.Postgres, 2_000_000_000,
        "22222222-2222-2222-2222-222222222222", "nightly", 2, true, true,
        Now - TimeSpan.FromHours(4), TimeSpan.FromDays(1),
        Now - TimeSpan.FromDays(2), true, Now - TimeSpan.FromDays(3), true, true, false, true);

    [Fact]
    public void Discovery_ParsesToolsConfigsReposAndLegacyDumps()
    {
        string output = string.Join('\n',
            "@@TOOL|restic|restic 0.18.0|/usr/bin/restic",
            "@@TOOL|borg|borg 1.4.0|/usr/bin/borg",
            "@@TOOL|kopia|missing|",
            "@@CONFIG|borgmatic|/etc/borgmatic/config.yaml|/mnt/backup/borgmatic",
            "@@LEGACY|/var/backups/opsdesk/databases/umami.sql.gz|1024|1795700000",
            "@@TIMER|restic-backup.timer|restic-backup.service|active|@1795800000|@1795713600|success|0|inactive|restic backup");
        BackupInventory inventory = BackupInventory.Parse(output, Now);
        Assert.All(new[] { "restic", "borg" }, tool => Assert.Contains(inventory.Tools, t => t.Name == tool && t.Installed));
        Assert.False(inventory.HasResticProfile);
        Assert.True(inventory.HasBorgmatic);
        Assert.Contains("/mnt/backup/borgmatic", inventory.Repositories);
        Assert.Single(inventory.LegacyDumps);
        Assert.Equal(1024, inventory.LegacyDumps[0].Bytes);
        Assert.Single(inventory.Timers);
    }

    [Fact]
    public void Discovery_ReadOnlyScriptDoesNotReadPassphrases()
    {
        Assert.DoesNotContain("password", BackupInventory.Script, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("sudo cat", BackupInventory.Script, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Snapshots_ParseBorgJsonLines()
    {
        string output = "{\"archive\":\"nightly-20261201\",\"time\":\"2026-12-01T02:30:00Z\"}\nwarning line\n";
        IReadOnlyList<BackupSnapshot> snapshots = BackupSnapshotParser.Parse(BackupEngine.Borg, output);
        Assert.Single(snapshots);
        Assert.Equal("nightly-20261201", snapshots[0].Id);
        Assert.Equal(new DateTimeOffset(2026, 12, 1, 2, 30, 0, TimeSpan.Zero), snapshots[0].Time);
    }

    [Fact]
    public void Snapshots_ReadBorgsOwnListing()
    {
        // `borg list --json` prints one indented document, with the server's local time and no zone.
        string output = """
            Warning: something
            {
                "archives": [
                    { "archive": "nightly-app-db-20261130T023000Z", "id": "80cd", "name": "nightly-app-db-20261130T023000Z", "start": "2026-11-30T03:30:00.000000", "time": "2026-11-30T03:30:00.000000" },
                    { "archive": "nightly-app-db-2-20261201T023000Z", "id": "90cd", "name": "nightly-app-db-2-20261201T023000Z", "time": "2026-12-01T03:30:00.000000" }
                ],
                "encryption": { "mode": "repokey" },
                "repository": { "id": "0cbe", "location": "/mnt/borg" }
            }
            """;
        BackupSnapshot[] found = [.. BackupSnapshotParser.Parse(BackupEngine.Borg, output)];
        Assert.Equal(["nightly-app-db-2-20261201T023000Z", "nightly-app-db-20261130T023000Z"], found.Select(s => s.ShortId));
        Assert.Equal(new DateTimeOffset(2026, 12, 1, 2, 30, 0, TimeSpan.Zero), found[0].Time);

        BackupSet set = Set(BackupEngine.Borg);
        BackupSource source = new() { Kind = BackupSourceKind.Path, Name = "app/db", Path = "/srv/app" };
        Assert.True(found[1].Holds(source, set));
        Assert.False(found[0].Holds(source, set));
    }

    [Fact]
    public void Snapshots_KnowWhichSourceTheyHold()
    {
        BackupSet set = Set();
        BackupSnapshot Of(string path) => new("80cd07219ad725b3", Now, "web-01", [], Paths: [path]);
        Assert.Equal("80cd0721", Of("/x").ShortId);
        Assert.True(Of("/" + BackupSetCommands.DumpPipelines(set.Sources[0], set)[0].FileName).Holds(set.Sources[0], set));
        BackupSource volume = new() { Kind = BackupSourceKind.Volume, Volume = "data" };
        Assert.True(Of("/var/lib/docker/volumes/data/_data").Holds(volume, set));
        Assert.False(Of("/var/lib/docker/volumes/data2/_data").Holds(volume, set));
    }

    [Theory]
    [InlineData("*-*-* 02:30:00", 1)]
    [InlineData("daily", 1)]
    [InlineData("", 1)]
    [InlineData("Mon *-*-* 02:30:00", 7)]
    [InlineData("Mon,Thu *-*-* 02:30:00", 4)]
    [InlineData("Mon..Fri *-*-* 02:30:00", 3)]
    [InlineData("Sat,Sun 03:00", 6)]
    [InlineData("weekly", 7)]
    [InlineData("*-*-01 04:00:00", 31)]
    [InlineData("*-*-1,15 04:00:00", 17)]
    [InlineData("*-01-01", 366)]
    public void A_schedule_tells_how_long_a_backup_may_take_to_come(string schedule, int days)
    {
        Assert.Equal(TimeSpan.FromDays(days), BackupSets.ScheduleEvery(schedule));
        BackupSet set = Set();
        set.Schedule = schedule;
        set.LastRunOk = true;
        set.LastRunUtc = Now - TimeSpan.FromDays(days);
        Assert.DoesNotContain(BackupAttention.Collect([set], null, Now), i => i.Kind == OpsDesk.Core.Notifications.NoticeKind.BackupStale);
        set.LastRunUtc = Now - TimeSpan.FromDays(days + 1.5);
        Assert.Contains(BackupAttention.Collect([set], null, Now), i => i.Kind == OpsDesk.Core.Notifications.NoticeKind.BackupStale);
    }

    [Fact]
    public void A_failed_run_is_not_the_last_backup()
    {
        using var sets = new TempFile();
        using var runs = new TempFile();
        var store = new BackupSetStore(sets.Path, runs.Path, () => Now);
        BackupSet set = Set();
        set.LastRunUtc = Now;
        set.LastRunOk = true;
        store.Upsert(set);
        Assert.Equal(Now, store.LastBackupUtc(set.Id));
        store.RecordRun(new() { SetId = set.Id, StartedUtc = Now.AddDays(-2), FinishedUtc = Now.AddDays(-2), Success = true });
        store.RecordRun(new() { SetId = set.Id, StartedUtc = Now, FinishedUtc = Now, Success = false });
        set.LastRunOk = false;
        store.Upsert(set);
        Assert.Equal(Now.AddDays(-2), store.LastBackupUtc(set.Id));
    }

    [Fact]
    public void Old_scripts_on_servers_are_reported_until_they_are_replaced()
    {
        using var sets = new TempFile();
        using var runs = new TempFile();
        string id = new('a', 64);
        BackupSet old = Set();
        old.LastRunOk = true;
        old.LastRunUtc = Now;
        old.Sources = [new() { Kind = BackupSourceKind.Postgres, Name = "shop-db-1", Container = id }, new() { Kind = BackupSourceKind.Volume, Name = "data", Volume = "data", Container = "app-1" }];
        Assert.True(old.NeedsScriptUpdate);
        Assert.Contains(BackupAttention.Collect([old], null, Now), n => n.Reason.Contains("outdated", StringComparison.Ordinal));

        BackupSet updated = old.ForReinstall();
        Assert.Equal(["shop-db-1", "app-1"], updated.Sources.Select(s => s.Container));
        Assert.Equal(id, old.Sources[0].Container);
        Assert.False(updated.NeedsScriptUpdate);
        Assert.DoesNotContain(BackupAttention.Collect([updated], null, Now), n => n.Reason.Contains("outdated", StringComparison.Ordinal));

        new BackupSetStore(sets.Path, runs.Path, () => Now).Upsert(updated);
        Assert.False(Assert.Single(new BackupSetStore(sets.Path, runs.Path, () => Now).List()).NeedsScriptUpdate);
        Assert.False(new BackupSet().NeedsScriptUpdate);
    }

    [Fact]
    public void A_database_on_the_host_itself_needs_its_name()
    {
        BackupSet set = Set();
        set.Sources = [new BackupSource { Kind = BackupSourceKind.Postgres, Name = "main" }];
        Assert.Contains(BackupSets.Validate(set), e => e.Contains("database name", StringComparison.Ordinal));
        set.Sources[0].Database = "app";
        Assert.Empty(BackupSets.Validate(set));
        Assert.All(BackupSetCommands.DumpPipelines(set.Sources[0], set), dump => Assert.StartsWith("runuser -u postgres -- ", dump.Command));
    }

    [Fact]
    public void RestorePlan_InPlaceRequiresSafetySnapshotAndTypedTarget()
    {
        BackupSet set = Set();
        RestorePlan plan = RestorePlanner.Build(set, set.Repositories[0], set.Sources[0], "abcdef12", RestoreMode.InPlace, "umami_db", null, Now);
        Assert.True(plan.RequiresSafetySnapshot);
        Assert.True(plan.IsDestructive);
        Assert.Equal("umami_db", plan.ConfirmationToken);
        Assert.Contains(plan.Steps, s => s.Title == "Safety snapshot");
        Assert.Contains(plan.Steps, s => s.Command.Contains("restic backup"));
        Assert.Contains(plan.Warnings, w => w.Contains("overwrites live data"));
    }

    [Fact]
    public void RestorePlan_InPlaceRejectsWrongTypedTarget()
    {
        BackupSet set = Set();
        RestorePlan plan = RestorePlanner.Build(set, set.Repositories[0], set.Sources[0], "abcdef12", RestoreMode.InPlace, "umami_prod", null, Now);
        Assert.False(plan.CanRun);
    }

    [Fact]
    public void RestorePlan_TestRestoreUsesTempTargetAndCleanup()
    {
        BackupSet set = Set();
        RestorePlan plan = RestorePlanner.Build(set, set.Repositories[0], set.Sources[0], "abcdef12", RestoreMode.Test, "", null, Now);
        Assert.Equal(RestoreMode.Test, plan.Mode);
        Assert.Contains(plan.Steps, s => s.Title.StartsWith("Remove the temporary", StringComparison.Ordinal));
        Assert.Contains(plan.Target, string.Join('\n', plan.Steps.Select(s => s.Command)));
        Assert.Contains("pg_restore", string.Join('\n', plan.Steps.Select(s => s.Command)));
    }

    [Fact]
    public void RestorePlan_SkipsWhenFreeDiskBelowThreeTimesSize()
    {
        BackupSet set = Set();
        RestorePlan plan = RestorePlanner.Build(set, set.Repositories[0], set.Sources[0], "abcdef12", RestoreMode.Test, "", 1_000_000_000, Now);
        Assert.False(plan.CanRun);
        Assert.Contains(plan.Warnings, w => w.Contains("3×"));
    }

    [Fact]
    public void RestorePlan_NewTargetIsNonDestructive()
    {
        BackupSet set = Set();
        RestorePlan plan = RestorePlanner.Build(set, set.Repositories[0], set.Sources[0], "abcdef12", RestoreMode.NewTarget, "umami_restore_20261201", null, Now);
        Assert.False(plan.IsDestructive);
        Assert.True(plan.CanRun);
        Assert.Contains("umami_restore_20261201", string.Join('\n', plan.Steps.Select(s => s.Command)));
    }

    [Fact]
    public void StatusParser_ReadsHostStatusFile()
    {
        string json = "{\"set\":\"nightly\",\"started\":1795700000,\"finished\":1795703600,\"result\":\"partial\",\"repositories\":[{\"name\":\"local\",\"ok\":true},{\"name\":\"s3\",\"ok\":false}]}";
        BackupRunStatus? status = BackupStatusParser.Parse("noise\n" + json);
        Assert.NotNull(status);
        Assert.True(status!.Partial);
        Assert.Equal(TimeSpan.FromHours(1), status.Duration);
        Assert.Equal(2, status.Repositories.Count);
        Assert.False(status.Repositories[1].Ok);
    }

    [Fact]
    public void Debug_EveryStateRendersAndAvoidsRealHosts()
    {
        foreach (BackupDebugState state in BackupDebug.States)
        {
            BackupDebugData data = BackupDebug.Create(state, Now);
            Assert.Equal(state, data.State);
            Assert.NotEmpty(data.Items);
            Assert.All(data.Items, i => Assert.Equal(BackupDebug.DemoHostName, i.HostName));
            Assert.DoesNotContain("@" + "gmail", string.Join('\n', data.Notices), StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public void Debug_FromEnvironmentAcceptsKebabCase()
    {
        Assert.Equal(BackupDebugState.PartialOffsiteFailed, BackupDebug.FromEnvironment("partial-offsite-failed"));
        Assert.Equal(BackupDebugState.None, BackupDebug.FromEnvironment(""));
    }

    [Fact]
    public void Store_RoundTripsSetsAndRuns()
    {
        using TempFile sets = new();
        using TempFile runs = new();
        var store = new BackupSetStore(sets.Path, runs.Path, () => Now, () => TimeSpan.FromDays(30));
        BackupSet set = Set();
        store.Upsert(set);
        Assert.Single(store.List());
        Assert.NotNull(store.Get(set.Id));

        var reloaded = new BackupSetStore(sets.Path, runs.Path, () => Now, () => TimeSpan.FromDays(30));
        Assert.Equal("nightly", reloaded.List()[0].Name);

        reloaded.RecordRun(new BackupRunRecord { SetId = set.Id, SetName = set.Name, HostName = "web-01", Success = true });
        Assert.Single(reloaded.Runs(set.Id));
        Assert.True(reloaded.Remove(set.Id));
        Assert.Empty(reloaded.List());
    }

    [Fact]
    public void Coverage_MatchesDetectedItemsAndFlagsUnprotectedOnes()
    {
        BackupSet set = Set();
        var detected = new[]
        {
            new DetectedBackupItem(set.HostId.ToString(), set.HostName, "umami_db", BackupSourceKind.Postgres, 2_000_000_000, Container: "umami-db", Database: "umami"),
            new DetectedBackupItem(set.HostId.ToString(), set.HostName, "grafana_db", BackupSourceKind.Postgres, 1_000_000_000, Container: "grafana-db", Database: "grafana")
        };
        IReadOnlyList<ProtectedItem> items = BackupCoverage.Build([set], detected, _ => Now - TimeSpan.FromHours(4), Now);
        Assert.Contains(items, i => i.Name == "umami_db" && i.SetId == set.Id.ToString());
        Assert.Contains(items, i => i.Name == "grafana_db" && i.SetId is null);
        Assert.Contains(items, i => i.Name == "nextcloud_data");
        Assert.Equal(SafetyGrade.F, DataSafety.Assess(items.First(i => i.Name == "grafana_db"), Now).Grade);
    }

    [Fact]
    public void DatabaseDiscovery_FindsRedisAndMongoTargets()
    {
        string output = string.Join('\n',
            "@@DBTARGET|redis|container|docker|authentik_redis|||abc123||",
            "@@DBTARGET|mongo|container|docker|mongo-db|||def456||",
            "@@DBTARGET|redis|host|native|redis-server|local:6379||||",
            "@@DBTARGET|postgres|container|docker|umami-db|||aaa111|umami|");
        IReadOnlyList<DatabaseTarget> targets = DatabaseDiscovery.Parse(output);
        Assert.Contains(targets, t => t.Kind == DbKind.Redis && t.Runtime == DatabaseRuntime.Docker);
        Assert.Contains(targets, t => t.Kind == DbKind.Mongo && t.Runtime == DatabaseRuntime.Docker);
        Assert.Contains(targets, t => t.Kind == DbKind.Redis && t.Runtime == DatabaseRuntime.Native && t.Endpoint == "local:6379");
        Assert.Contains(targets, t => t.Kind == DbKind.Postgres && t.Database == "umami");
    }

    [Fact]
    public void DatabaseDiscovery_ScriptDetectsRedisAndMongoContainers()
    {
        string script = DatabaseDiscovery.Command();
        Assert.Contains("valkey", script);
        Assert.Contains("redis", script);
        Assert.Contains("mongo", script);
        Assert.Contains("27017", script);
        Assert.Contains("6379", script);
    }

    [Fact]
    public void DataSafety_Summary_IgnoresOptionalCaches()
    {
        var items = new[]
        {
            Item(),
            Item() with { Name = "redis", Kind = BackupSourceKind.Redis, SetId = null, SetName = null }
        };
        SafetySummary summary = DataSafety.Summarize(items, Now);
        Assert.Equal(1, summary.Protected);
        Assert.Equal(0, summary.AtRisk);
        Assert.Equal(1, summary.Databases);
    }

    [Fact]
    public void TreeFormatter_RendersIndentedResticAndBorgPaths()
    {
        string restic = string.Join('\n',
            "{\"type\":\"dir\",\"path\":\"/db\"}",
            "{\"type\":\"file\",\"path\":\"/db/umami.dump\",\"size\":2048}");
        IReadOnlyList<string> tree = BackupTreeFormatter.Format(BackupEngine.Restic, restic);
        Assert.Contains(tree, l => l.Contains("umami.dump", StringComparison.Ordinal) && l.Contains("2 KB", StringComparison.Ordinal));
        string borg = "{\"path\":\"etc/ssh/sshd_config\",\"size\":4096,\"type\":\"-\"}";
        Assert.Contains(BackupTreeFormatter.Format(BackupEngine.Borg, borg), l => l.Contains("sshd_config", StringComparison.Ordinal));
    }

    [Fact]
    public void InstallUpdate_WithoutNewCredentials_KeepsThePasswordAndTheKeys()
    {
        BackupSet set = Set();
        string update = BackupSetCommands.BuildInstallScript(set, null, preserveExistingCredentials: true);
        string pass = BackupSetCommands.EnvPath(set, set.Repositories[0]).Replace(".env", ".pass", StringComparison.Ordinal);
        Assert.DoesNotContain("install -m 600 /dev/null " + OpsDesk.Core.Connectors.RemoteActionCommands.ShellQuote(pass), update);
        // The address is written again, because it may have changed; the credentials come from the file on the host.
        Assert.Contains("KEPT=$(grep", update);
        string fresh = BackupSetCommands.BuildInstallScript(set);
        Assert.Contains(BackupSetCommands.EnvPath(set, set.Repositories[0]), fresh);
    }

    [Fact]
    public void Attention_MapsFailedStaleAndCheckFailure()
    {
        BackupSet set = Set();
        set.LastRunUtc = Now - TimeSpan.FromHours(2);
        set.LastRunOk = false;
        set.LastRunSummary = "pg_dump exited 1";
        IReadOnlyList<OpsDesk.Core.Notifications.NoticeIssue> failed = BackupAttention.Collect([set], null, Now);
        Assert.Contains(failed, i => i.Kind == OpsDesk.Core.Notifications.NoticeKind.BackupFailed);
        Assert.Equal(("backups", set.Id.ToString("D")), (failed[0].Target, failed[0].Source));
        Assert.DoesNotContain("//", failed[0].Reason);

        set.LastRunOk = true;
        set.LastRunUtc = Now - TimeSpan.FromDays(5);
        IReadOnlyList<OpsDesk.Core.Notifications.NoticeIssue> stale = BackupAttention.Collect([set], null, Now);
        Assert.Contains(stale, i => i.Kind == OpsDesk.Core.Notifications.NoticeKind.BackupStale);

        set.LastRunUtc = Now - TimeSpan.FromHours(2);
        set.Repositories[1].LastCheckOk = false;
        IReadOnlyList<OpsDesk.Core.Notifications.NoticeIssue> check = BackupAttention.Collect([set], null, Now);
        Assert.Contains(check, i => i.Kind == OpsDesk.Core.Notifications.NoticeKind.BackupFailed && i.Reason.Contains("check failed"));
    }

    private sealed class TempFile : IDisposable
    {
        public string Path { get; } = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "opsdesk-backup-set-tests-" + Guid.NewGuid().ToString("N") + ".json");
        public void Dispose()
        {
            try { File.Delete(Path); } catch (IOException) { }
        }
    }
}
