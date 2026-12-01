using System.ComponentModel;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using OpsDesk.Core.Backups;
using Xunit;

namespace OpsDesk.Core.Tests;

public class BackupPlanHooksTests
{
    private static BackupPlan Plan(ResticRepoKind kind = ResticRepoKind.Local, string location = "/mnt/backup/repository") => new()
    {
        Name = "nightly",
        Kind = kind,
        Location = location,
        Paths = ["/var/www", "/etc/example"],
        Excludes = ["/var/www/cache"],
        Tag = "",
        KeepDaily = 10,
        KeepWeekly = 5,
        KeepMonthly = 12,
        Schedule = "*-*-* 03:15:00",
        InstallRestic = true
    };

    private static BackupHookSet Hooks(bool includeDump = true) => new()
    {
        DatabaseDumps = includeDump
            ? [new DatabaseDumpHook(BackupDatabaseEngine.PostgreSql, "appdb", BackupDumpFormat.PostgresCustom, BackupPlanSafety.DatabaseDumpRoot + "/appdb")]
            : [],
        ContainerFreezes = [new ContainerFreezeHook(ContainerRuntime.Docker, ["db-one", "db-two"])]
    };

    [Fact]
    public void Manifest_FromPlan_RedactsCredentialsAndRoundTripsSafeFields()
    {
        BackupPlan plan = Plan(ResticRepoKind.S3, "example-bucket/prefix");
        plan.Endpoint = "s3.example.com";
        plan.Region = "us-test-1";
        plan.AccessKey = "FAKE_ACCESS_VALUE";
        plan.SecretKey = "FAKE_SECRET_VALUE";
        plan.RepoPassword = "FAKE_REPOSITORY_PASSWORD";
        BackupHookSet hooks = Hooks();
        BackupVerificationSettings verification = new()
        {
            Enabled = true,
            ReadDataSubset = true,
            SubsetPercent = 25,
            Schedule = "Sun *-*-* 04:00:00"
        };

        BackupPlanManifest manifest = BackupPlanManifest.FromPlan(plan, BackupTargetKind.Offsite, hooks, verification);
        string json = manifest.ToJson();
        Assert.DoesNotContain("FAKE_ACCESS_VALUE", json, StringComparison.Ordinal);
        Assert.DoesNotContain("FAKE_SECRET_VALUE", json, StringComparison.Ordinal);
        Assert.DoesNotContain("FAKE_REPOSITORY_PASSWORD", json, StringComparison.Ordinal);
        Assert.DoesNotContain("repo.env", json, StringComparison.Ordinal);
        Assert.Contains("\"hasRepositoryPassword\": true", json, StringComparison.Ordinal);
        Assert.Contains("\"hasAccessKey\": true", json, StringComparison.Ordinal);
        Assert.Contains("\"hasSecretKey\": true", json, StringComparison.Ordinal);
        Assert.Contains("\"hasEnvironmentFile\": true", json, StringComparison.Ordinal);
        Assert.Contains("\"repoKind\": \"S3\"", json, StringComparison.Ordinal);
        Assert.Contains("\"target\": \"Offsite\"", json, StringComparison.Ordinal);
        Assert.All(json, character => Assert.True(character <= 127));
    }

    [Theory]
    [InlineData(ResticRepoKind.Local, BackupTargetKind.Local)]
    [InlineData(ResticRepoKind.Sftp, BackupTargetKind.Offsite)]
    public void Manifest_TargetClassificationIsExplicit(ResticRepoKind kind, BackupTargetKind expected)
    {
        string location = kind == ResticRepoKind.Local ? "/mnt/backup/repository" : "backup@storage.example.com:/srv/repository";
        BackupPlanManifest manifest = BackupPlanManifest.FromPlan(Plan(kind, location));
        Assert.Equal(expected, manifest.Target);
    }
}
