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
            ? [new DatabaseDumpHook(BackupDatabaseEngine.PostgreSql, "appdb", BackupDumpFormat.PostgresCustom, "/var/backups/opsdesk/databases/appdb")]
            : [],
        ContainerFreezes = [new ContainerFreezeHook(ContainerRuntime.Docker, ["db-one", "db-two"])]
    };

}
