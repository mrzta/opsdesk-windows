using OpsDesk.Core.Connectors;
using OpsDesk.Core.Models;
using Xunit;

namespace OpsDesk.Core.Tests;

public sealed class LinuxAuditParserTests
{
    [Fact]
    public void Parse_ComprehensiveServerAudit_ExtractsAllSections()
    {
        const string sample = """
            ===SYSTEM===
            Static hostname: us
            Operating System: Debian GNU/Linux 13 (trixie)
            Kernel: Linux 6.12.118+deb13-amd64
            Architecture: x86-64
            Hardware Vendor: Supermicro
            Hardware Model: Super Server
            Firmware Version: 2.2.V1
            PRETTY_NAME="Debian GNU/Linux 13 (trixie)"
            ===HARDWARE===
            Architecture: x86_64
            CPU(s): 8
            Thread(s) per core: 2
            Core(s) per socket: 4
            Socket(s): 1
            Model name: Intel(R) Xeon(R) D-2123IT CPU @ 2.20GHz
            ===UPDATES===
            REBOOT_REQUIRED=no
            UPGRADABLE_PKGS=3
            ===LSBLK===
            sda 3.6T disk   HGST\x20HUS726T4TALA6L1
            ===MDSTAT===
            md3 : active raid0 sda3[0] sdb3[1]
                  7802232832 blocks super 1.2 512k chunks
            md2 : active raid1 sdb2[1] sda2[0]
                  1046528 blocks super 1.2 [2/2] [UU]
            ===SMART===
            /dev/sda|PASSED|41|40004|0|0
            ===DOCKER_PS===
            DOCKER_AVAILABLE=yes
            gitea|gitea/gitea:latest|Up 4 hours|22/tcp, 3000/tcp
            caddy|caddy:latest|Up 6 hours (healthy)|0.0.0.0:443->443/tcp
            ===DOCKER_COMPOSE===
            [{"Name":"gitea","Status":"running(1)","ConfigFiles":"/root/docker/gitea/docker-compose.yml"}]
            ===DOCKER_DF===
            Images|30|22|24.8GB|7.532GB (30%)
            ===SYSTEMD_FAILED===
            ● restic-backup-notify@personal.service loaded failed failed ntfy alert for failed restic backup
            ===SYSTEMD_SERVICES===
            docker.service loaded active running Docker Application Container Engine
            ===SYSTEMD_TIMERS===
            Thu 2026-11-26 02:00:00 UTC 10h Wed 2026-11-25 02:00:00 UTC 13h ago restic-backup.timer restic-backup.service
            ===CRON===
            /etc/cron.d/e2scrub_all|30 3 * * 0 root /usr/libexec/e2fsprogs/e2scrub_all_cron
            /etc/cron.daily|@periodic|apt-compat
            ===BACKUP_TOOLS===
            restic
            rsync
            ===BACKUP_UNITS===
            restic-backup.timer|Daily restic backup at 02:00 UK time|active|waiting|success|||Thu 2026-11-26 02:00:00 UTC|{ OnCalendar=*-*-* 02:00:00 Europe/London ; next_elapse=... }
            restic-backup-personal.service|restic backup to personal-01|activating|start|success|Wed 2026-11-25 09:45:54 UTC|||
            ===BACKUP_LOGS===
            2026-11-25T09:45:54+00:00 host backup.sh[123]: dump appdb
            ===NET_IFACES===
            eno1np0 UP 192.0.2.10/24
            wg0 UNKNOWN 10.9.0.1/24
            ===NET_LISTEN===
            tcp LISTEN 0 128 0.0.0.0:2222 0.0.0.0:* users:(("sshd",pid=852,fd=6))
            ===FIREWALL===
            nftables active (8 tables)
            ===FAIL2BAN===
            Not installed
            ===SSHD===
            port 2222
            permitrootlogin without-password
            passwordauthentication no
            pubkeyauthentication yes
            maxauthtries 3
            ===TOP_CPU===
            545620 root 106 1.2 restic
            ===TOP_MEM===
            545620 root 106 1.2 restic
            """;

        // Seen on the day of the sample: its backup would otherwise be too old a week later.
        HostAuditSnapshot audit = LinuxAuditParser.Parse(Guid.NewGuid(), sample, 850) with { CollectedAtUtc = new(2026, 11, 25, 16, 0, 0, TimeSpan.Zero) };

        Assert.True(audit.Success);
        Assert.Equal("Supermicro", audit.HardwareVendor);
        Assert.Equal("Intel(R) Xeon(R) D-2123IT CPU @ 2.20GHz", audit.CpuModel);
        Assert.Equal(8, audit.CpuCores);
        Assert.Equal(4, audit.PhysicalCores);
        Assert.Equal(3, audit.UpgradablePackagesCount);
        Assert.False(audit.RebootRequired);

        Assert.Single(audit.BlockDevices);
        Assert.Equal("HGST HUS726T4TALA6L1", audit.BlockDevices[0].Model);
        Assert.Equal(2, audit.RaidArrays.Count);
        Assert.False(audit.RaidArrays[0].IsRedundant);
        Assert.Equal("[2/2] [UU]", audit.RaidArrays[1].HealthSummary);
        Assert.Single(audit.SmartDisks);
        Assert.True(audit.SmartDisks[0].IsHealthy);

        Assert.True(audit.DockerAvailable);
        Assert.Equal(2, audit.Containers.Count);
        Assert.Single(audit.ComposeProjects);
        Assert.Single(audit.DockerDiskUsage);

        Assert.Single(audit.FailedUnits);
        Assert.Single(audit.RunningServices);
        Assert.Single(audit.Timers);
        Assert.Equal("restic-backup.timer", audit.Timers[0].TimerUnit);

        Assert.Equal(2, audit.CronJobs.Count);
        Assert.Equal(2, audit.BackupTools.Count);
        Assert.Equal(2, audit.BackupJobs.Count);
        Assert.Contains(audit.BackupJobs, b => b.Name == "restic-backup-personal.service" && b.IsRunning);
        Assert.Single(audit.RecentBackupLogs);

        Assert.Equal(2, audit.Interfaces.Count);
        Assert.Single(audit.ListeningPorts);
        Assert.Equal("sshd", audit.ListeningPorts[0].Process);
        Assert.Equal("2222", audit.SshConfig.Port);
        Assert.Equal("no", audit.SshConfig.PasswordAuthentication);

        // Fresh backup (< 7 days old) suppresses the RAID 0 warning; failed unit + 3 upgradable packages remain.
        Assert.Equal(2, audit.HealthWarnings.Count);
        Assert.DoesNotContain(audit.HealthWarnings, w => w.Contains("RAID 0", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Parse_RebootRequired_ListsPackagesInWarning()
    {
        const string sample = "===UPDATES===\nREBOOT_REQUIRED=yes\nREBOOT_PKGS=linux-image-6.17.0-5-generic,libc6\nUPGRADABLE_PKGS=0\n";
        HostAuditSnapshot audit = LinuxAuditParser.Parse(Guid.NewGuid(), sample, 10);
        Assert.True(audit.RebootRequired);
        Assert.Contains(audit.HealthWarnings, w => w.Contains("reboot is required", StringComparison.OrdinalIgnoreCase) && w.Contains("linux-image-6.17.0-5-generic,libc6"));
    }

    [Fact]
    public void HealthWarnings_Raid0_WarnsOnlyWhenMissingOrOldestBackupExceedsSevenDays()
    {
        DateTimeOffset now = new(2026, 11, 25, 16, 0, 0, TimeSpan.Zero);
        RaidArrayInfo raid0 = new("/dev/md3", "active", "raid0", "sda3[0], sdb3[1]", "");

        // 1. No data backups -> warns
        HostAuditSnapshot noBackup = new()
        {
            CollectedAtUtc = now,
            RaidArrays = [raid0],
            BackupJobs = [new BackupJobInfo("dpkg-db-backup.service", "dpkg", "inactive", "dead", "success", "Wed 2026-11-25 00:00:00 UTC", "Wed 2026-11-25 00:00:01 UTC", "", "")]
        };
        Assert.Contains(noBackup.HealthWarnings, w => w.Contains("RAID 0") && w.Contains("no verified data backup"));

        // 2. All data backups <= 7 days old -> clean (no warning)
        HostAuditSnapshot fresh = new()
        {
            CollectedAtUtc = now,
            RaidArrays = [raid0],
            BackupJobs =
            [
                new BackupJobInfo("restic-backup.service", "docker", "inactive", "dead", "success", "Wed 2026-11-25 02:00:00 UTC", "Wed 2026-11-25 02:04:16 UTC", "", ""),
                new BackupJobInfo("restic-backup-personal.service", "media", "activating", "start", "success", "Tue 2026-11-24 03:00:00 UTC", "", "", "")
            ]
        };
        Assert.Empty(fresh.HealthWarnings);

        // 3. Oldest data backup > 7 days old -> warns with job name & age
        HostAuditSnapshot stale = new()
        {
            CollectedAtUtc = now,
            RaidArrays = [raid0],
            BackupJobs =
            [
                new BackupJobInfo("restic-backup.service", "docker", "inactive", "dead", "success", "Wed 2026-11-25 02:00:00 UTC", "Wed 2026-11-25 02:04:16 UTC", "", ""),
                new BackupJobInfo("restic-backup-personal.service", "media", "inactive", "dead", "success", "Mon 2026-11-16 03:00:00 UTC", "Mon 2026-11-16 04:00:00 UTC", "", "")
            ]
        };
        Assert.Contains(stale.HealthWarnings, w => w.Contains("RAID 0") && w.Contains("restic-backup-personal.service") && w.Contains("9 days old"));
    }
}
