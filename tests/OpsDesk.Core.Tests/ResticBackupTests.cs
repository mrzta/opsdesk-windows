using System.Text;
using OpsDesk.Core.Backups;
using Xunit;

namespace OpsDesk.Core.Tests;

public class ResticBackupTests
{
    private static BackupPlan Plan(ResticRepoKind kind, string loc) => new()
    {
        Name = "nightly",
        Kind = kind,
        Location = loc,
        Paths = ["/root/docker"],
        Excludes = ["/root/docker/media"]
    };

    [Theory]
    [InlineData(ResticRepoKind.Local, "/mnt/backup/restic", "/mnt/backup/restic")]
    [InlineData(ResticRepoKind.Sftp, "root@storage:/mnt/data/restic", "sftp:root@storage:/mnt/data/restic")]
    [InlineData(ResticRepoKind.Rclone, "gdrive:backups", "rclone:gdrive:backups")]
    [InlineData(ResticRepoKind.B2, "bucket:path", "b2:bucket:path")]
    public void RepositoryUrl_ByKind(ResticRepoKind kind, string loc, string expected) =>
        Assert.Equal(expected, ResticBackupBuilder.RepositoryUrl(Plan(kind, loc)));

    [Fact]
    public void RepositoryUrl_S3_DefaultAndCustomEndpoint()
    {
        BackupPlan aws = Plan(ResticRepoKind.S3, "mybucket/us");
        Assert.Equal("s3:s3.amazonaws.com/mybucket/us", ResticBackupBuilder.RepositoryUrl(aws));

        BackupPlan minio = Plan(ResticRepoKind.S3, "bk");
        minio.Endpoint = "rustfs.lan:9000";
        minio.UseHttp = true;
        Assert.Equal("s3:http://rustfs.lan:9000/bk", ResticBackupBuilder.RepositoryUrl(minio));
    }

    [Fact]
    public void RepositoryUrl_Rest_AddsScheme() =>
        Assert.Equal("rest:https://b.lan:8000/repo", ResticBackupBuilder.RepositoryUrl(Plan(ResticRepoKind.Rest, "b.lan:8000/repo")));

    [Fact]
    public void Validate_AcceptsGoodPlan() => Assert.Empty(ResticBackupBuilder.Validate(Plan(ResticRepoKind.Local, "/mnt/b")));

    [Fact]
    public void Validate_RejectsBadInput()
    {
        BackupPlan p = Plan(ResticRepoKind.S3, "b; rm -rf /");
        p.Name = "Bad Name";
        p.Paths = ["relative"];
        p.Schedule = "daily; reboot";
        IReadOnlyList<string> errors = ResticBackupBuilder.Validate(p);
        Assert.Contains(errors, e => e.StartsWith("Name"));
        Assert.Contains(errors, e => e.Contains("Location"));
        Assert.Contains(errors, e => e.Contains("access key"));
        Assert.Contains(errors, e => e.Contains("absolute"));
        Assert.Contains(errors, e => e.Contains("Schedule"));
    }

    [Fact]
    public void EnvFile_HoldsCloudCredentials()
    {
        BackupPlan p = Plan(ResticRepoKind.S3, "bk");
        p.AccessKey = "AK";
        p.SecretKey = "SK";
        p.Region = "eu-west-2";
        string env = ResticBackupBuilder.BuildEnvFile(p);
        Assert.Contains("AWS_ACCESS_KEY_ID='AK'", env);
        Assert.Contains("AWS_SECRET_ACCESS_KEY='SK'", env);
        Assert.Contains("AWS_DEFAULT_REGION='eu-west-2'", env);
        Assert.Contains("RESTIC_PASSWORD_FILE='/etc/opsdesk-backup/nightly/password'", env);
    }

    [Fact]
    public void InstallScript_KeepsSecretsOutOfPlainText_AndPreviewHidesThem()
    {
        BackupPlan p = Plan(ResticRepoKind.S3, "bk");
        p.AccessKey = "AKIDEXAMPLE";
        p.SecretKey = "TopSecretValue";
        p.RepoPassword = "hunter2hunter2";
        string script = ResticBackupBuilder.BuildInstallScript(p);
        Assert.DoesNotContain("TopSecretValue", script);
        Assert.DoesNotContain("hunter2hunter2", script);
        Assert.Contains("systemctl enable --now opsdesk-backup-nightly.timer", script);
        Assert.Contains("restic init", script);

        string preview = ResticBackupBuilder.BuildPreview(p);
        Assert.DoesNotContain("TopSecretValue", preview);
        Assert.DoesNotContain("hunter2hunter2", preview);
    }

    [Fact]
    public void InstallScript_GeneratesPasswordWhenEmpty() =>
        Assert.Contains("openssl rand", ResticBackupBuilder.BuildInstallScript(Plan(ResticRepoKind.Local, "/mnt/b")));

    [Fact]
    public void BackupScript_HasExcludesRetentionAndQuotedPaths()
    {
        BackupPlan p = Plan(ResticRepoKind.Local, "/mnt/b");
        string s = ResticBackupBuilder.BuildBackupScript(p);
        Assert.Contains("--exclude '/root/docker/media'", s);
        Assert.Contains("--keep-daily 7 --keep-weekly 4 --keep-monthly 6", s);
        Assert.Contains("'/root/docker'", s);
    }

    [Fact]
    public void Timer_UsesSchedule() =>
        Assert.Contains("OnCalendar=*-*-* 02:30:00", ResticBackupBuilder.BuildTimerUnit(Plan(ResticRepoKind.Local, "/mnt/b")));

    [Fact]
    public void ParseInventory_ReadsTimersAndPlans()
    {
        string output = string.Join('\n',
            "@@TIMER|restic-backup.timer|restic-backup.service|active|@1795700000|@1795624341|success|0|inactive|restic backup of /root/docker",
            "@@TIMER|opsdesk-backup-web.timer|opsdesk-backup-web.service|active||@1795624341|exit-code|1|inactive|restic backup web",
            "@@RESTIC|restic 0.18.0 compiled with go1.24",
            "@@PLAN|web");
        (IReadOnlyList<BackupTimerInfo> timers, string? version) = BackupParser.ParseInventory(output);
        Assert.Equal(2, timers.Count);
        Assert.False(timers[0].Failed);
        Assert.False(timers[0].IsOpsDesk);
        Assert.NotNull(timers[0].Next);
        Assert.True(timers[1].Failed);
        Assert.True(timers[1].IsOpsDesk);
        Assert.Equal("web", timers[1].PlanName);
        Assert.Null(timers[1].Next);
        Assert.StartsWith("restic 0.18.0", version);
        Assert.Equal(["web"], BackupParser.ParsePlans(output));
    }

    [Fact]
    public void ParseSnapshots_SortsNewestFirst_AndSkipsWarnings()
    {
        string json = """
            warning: something
            [{"id":"aaaaaaaaaaaa","time":"2026-11-23T11:52:30Z","hostname":"us","paths":["/root/docker"],"tags":["homelab-docker"]},
             {"id":"bbbbbbbbbbbb","time":"2026-11-25T02:00:00Z","hostname":"us","paths":["/root/docker"],"tags":[]}]
            """;
        IReadOnlyList<ResticSnapshot> snaps = BackupParser.ParseSnapshots(json);
        Assert.Equal("bbbbbbbb", snaps[0].ShortId);
        Assert.Equal(["homelab-docker"], snaps[1].Tags);
    }

    [Fact]
    public void ParseSnapshots_SurfacesResticError()
    {
        var ex = Assert.Throws<FormatException>(() => BackupParser.ParseSnapshots("Fatal: wrong password or no key found"));
        Assert.Contains("wrong password", ex.Message);
    }

    [Fact]
    public void RemovePlan_RejectsInjection() =>
        Assert.Throws<ArgumentException>(() => ResticBackupBuilder.RemovePlan("x; reboot"));

    [Fact]
    public void CheckRepo_PropagatesFailureBeforeStats()
    {
        string script = ResticBackupBuilder.CheckRepo("nightly");
        Assert.Contains("CHECK FAILED rc=$rc", script, StringComparison.Ordinal);
        Assert.Contains("exit $rc", script, StringComparison.Ordinal);
        Assert.DoesNotContain("restic stats --mode raw-data 2>&1 | tail", script, StringComparison.Ordinal);
    }

    [Fact]
    public void Base64Roundtrip_UsedForFiles()
    {
        string script = ResticBackupBuilder.BuildInstallScript(Plan(ResticRepoKind.Local, "/mnt/b"));
        string b64 = script.Split('\n').First(l => l.Contains("repo.env") && l.Contains("base64")).Split('\'')[1];
        Assert.Contains("RESTIC_REPOSITORY='/mnt/b'", Encoding.UTF8.GetString(Convert.FromBase64String(b64)));
    }
}
