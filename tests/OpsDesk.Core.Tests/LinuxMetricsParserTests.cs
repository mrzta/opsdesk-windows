using OpsDesk.Core.Connectors;
using OpsDesk.Core.Models;
using Xunit;

namespace OpsDesk.Core.Tests;

public sealed class LinuxMetricsParserTests
{
    [Fact]
    public void ParseRunningJobs_ReadsUnitElapsedAndDescription()
    {
        List<RunningJobInfo> jobs = LinuxMetricsParser.ParseRunningJobs(
        [
            "restic-backup-personal.service|7322|restic backup of /root/docker | to personal-01",
            "",
            "apt-daily.service|bad|"
        ]);

        Assert.Equal(2, jobs.Count);
        Assert.Equal("restic-backup-personal.service", jobs[0].Unit);
        Assert.Equal(7322, jobs[0].ElapsedSeconds);
        Assert.Contains("| to personal-01", jobs[0].Description);
        Assert.Equal(0, jobs[1].ElapsedSeconds);
    }

    [Fact]
    public void ComposeStackUpdate_RunsAsNamedTransientUnit()
    {
        string cmd = RemoteActionCommands.ComposeStackUpdate(new DockerComposeProjectInfo("gitea", "running(1)", "/root/docker/gitea/docker-compose.yml"), recreate: true);
        Assert.Contains("systemd-run", cmd);
        Assert.Contains("opsdesk-stack-gitea", cmd);
        Assert.Contains("up -d", cmd);
    }

    [Fact]
    public void Parse_ValidProbeOutput_ExtractsAllMetricsAccurately()
    {
        const string sample = """
            ===HOSTNAME===
            prod-web-01
            ===UNAME===
            6.12.8-generic
            x86_64
            ===OS===
            NAME="Ubuntu"
            PRETTY_NAME="Ubuntu 24.04.2 LTS"
            ===UPTIME===
            93784.52 340012.11
            ===LOAD===
            0.42 0.31 0.19 2/412 9821
            ===CORES===
            8
            ===CPU1===
            cpu  1000 0 500 8000 500 0 0 0 0 0
            ===CPU2===
            cpu  1200 0 600 8650 550 0 0 0 0 0
            ===MEM===
            MemTotal:       16384000 kB
            MemFree:         2048000 kB
            MemAvailable:    8192000 kB
            Buffers:          512000 kB
            Cached:          5632000 kB
            SwapTotal:       4096000 kB
            SwapFree:        3072000 kB
            ===DISK===
            Filesystem     1B-blocks        Used   Available Capacity Mounted on
            /dev/nvme0n1p2 500000000000 200000000000 300000000000 40% /
            /dev/sda1      2000000000000 1500000000000 500000000000 75% /data
            tmpfs          8000000000 1000000 7999000000 1% /run
            """;

        Guid hostId = Guid.NewGuid();
        HostMetrics metrics = LinuxMetricsParser.Parse(hostId, sample, 42);

        Assert.True(metrics.IsOnline);
        Assert.Equal(hostId, metrics.HostId);
        Assert.Equal(42, metrics.LatencyMs);
        Assert.Equal("prod-web-01", metrics.RemoteHostname);
        Assert.Equal("Ubuntu 24.04.2 LTS", metrics.OsName);
        Assert.Equal("6.12.8-generic", metrics.KernelVersion);
        Assert.Equal("x86_64", metrics.Architecture);
        Assert.Equal(8, metrics.CpuCores);

        // Delta total = 1000 (200+100+650+50), delta idle = 700 (650+50) => 30.0%
        Assert.Equal(30.0, metrics.CpuUsagePercent);
        Assert.Equal(0.42, metrics.LoadAverage1);
        Assert.Equal(0.31, metrics.LoadAverage5);
        Assert.Equal(0.19, metrics.LoadAverage15);
        Assert.Equal(50.0, metrics.MemoryUsagePercent);
        Assert.Equal(25.0, metrics.SwapUsagePercent);
        Assert.Equal("1d 2h 3m", metrics.FormattedUptime);

        Assert.Equal(2, metrics.Disks.Count);
        Assert.Equal("/", metrics.Disks[0].MountPoint);
        Assert.Equal(40.0, metrics.Disks[0].UsagePercent);
        Assert.Equal("/data", metrics.Disks[1].MountPoint);
        Assert.Equal(75.0, metrics.Disks[1].UsagePercent);
    }

    [Fact]
    public void Parse_BusyBoxKilobyteDfFallback_ScalesBytesCorrectly()
    {
        const string sample = """
            ===HOSTNAME===
            alpine-edge
            ===UNAME===
            6.12.1-lts
            aarch64
            ===OS===
            NAME="Alpine Linux"
            ===UPTIME===
            3660.0 3600.0
            ===LOAD===
            0.05 0.02 0.01 1/60 44
            ===CORES===
            2
            ===CPU1===
            cpu 100 0 100 800 0
            ===CPU2===
            cpu 150 0 150 900 0
            ===MEM===
            MemTotal:       1048576 kB
            MemFree:         524288 kB
            Buffers:          65536 kB
            Cached:          196608 kB
            ===DISK===
            Filesystem           1024-blocks    Used Available Use% Mounted on
            /dev/mmcblk0p2         10000000 2500000   7500000  25% /
            """;

        HostMetrics metrics = LinuxMetricsParser.Parse(Guid.NewGuid(), sample, 15);

        Assert.Equal("Alpine Linux", metrics.OsName);
        Assert.Equal("1h 1m", metrics.FormattedUptime);
        Assert.Equal(50.0, metrics.CpuUsagePercent);
        Assert.Single(metrics.Disks);
        Assert.Equal(10000000L * 1024L, metrics.Disks[0].TotalBytes);
        Assert.Equal(25.0, metrics.Disks[0].UsagePercent);
    }

    [Fact]
    public void StreamSessionState_ComputesDeltaCpuAndNetworkThroughputAcrossFrames()
    {
        LinuxMetricsParser.StreamSessionState session = new(Guid.NewGuid(), 45);
        session.ApplyInit("""
            ===HOSTNAME===
            us
            ===UNAME===
            6.12.118+deb13-amd64
            x86_64
            ===OS===
            PRETTY_NAME="Debian GNU/Linux 13 (trixie)"
            ===CORES===
            8
            """);

        DateTimeOffset t0 = new(2026, 11, 25, 16, 0, 0, TimeSpan.Zero);
        HostMetrics f1 = session.ParseFrame("""
            ===UPTIME===
            7200.0 14400.0
            ===LOAD===
            1.25 1.10 0.95 1/200 100
            ===CPU===
            cpu  1000 0 500 8500 0 0 0 0
            ===MEM===
            MemTotal:       1048576 kB
            MemAvailable:    524288 kB
            ===NET===
            Inter-|   Receive |  Transmit
             face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
                lo: 1000 10 0 0 0 0 0 0 1000 10 0 0 0 0 0 0
            eno1np0: 1000000 100 0 0 0 0 0 0 2000000 200 0 0 0 0 0 0
            ===DISK===
            Filesystem 1B-blocks Used Available Capacity Mounted on
            /dev/md3 1000000000 300000000 700000000 30% /
            """, t0);

        Assert.True(f1.IsStreaming);
        Assert.Equal(0, f1.CpuUsagePercent);
        Assert.Equal(30.0, f1.PrimaryDiskUsagePercent);

        HostMetrics f2 = session.ParseFrame("""
            ===UPTIME===
            7202.0 14404.0
            ===LOAD===
            1.50 1.15 0.96 2/200 101
            ===CPU===
            cpu  1300 0 600 9100 0 0 0 0
            ===MEM===
            MemTotal:       1048576 kB
            MemAvailable:    524288 kB
            ===NET===
            Inter-|   Receive |  Transmit
             face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
                lo: 2000 20 0 0 0 0 0 0 2000 20 0 0 0 0 0 0
            eno1np0: 3000000 300 0 0 0 0 0 0 12000000 400 0 0 0 0 0 0
            """, t0.AddSeconds(2));

        // Delta CPU: total=1000 (300+100+600), idle=600 => 40.0%
        Assert.Equal(40.0, f2.CpuUsagePercent);
        // Delta Net over 2s: rx=2,000,000/2 = 1,000,000 B/s, tx=10,000,000/2 = 5,000,000 B/s
        Assert.Equal(1_000_000, f2.NetworkRxBytesPerSec);
        Assert.Equal(5_000_000, f2.NetworkTxBytesPerSec);
        // Disks cached across non-df ticks
        Assert.Equal(30.0, f2.PrimaryDiskUsagePercent);
    }

    [Fact]
    public void StreamSessionState_RustParserCachesJobsAndDisksWithNonce()
    {
        const string nonce = "0a1b2c3d";
        using LinuxMetricsParser.StreamSessionState session = new(Guid.NewGuid(), 12, nonce);
        session.ApplyInit($"""
            ==={nonce}:HOSTNAME===
            rust-host
            ===HOSTNAME===
            spoofed
            ==={nonce}:UNAME===
            6.12.0
            x86_64
            ==={nonce}:OS===
            PRETTY_NAME="Rust Linux"
            ==={nonce}:CORES===
            4
            """);

        HostMetrics first = session.ParseFrame($"""
            ==={nonce}:UPTIME===
            60.0 120.0
            ==={nonce}:LOAD===
            0.25 0.20 0.10
            ==={nonce}:CPU===
            cpu 1000 0 500 8000 0 0 0 0
            ==={nonce}:MEM===
            MemTotal: 1000 kB
            MemAvailable: 400 kB
            ==={nonce}:NET===
            eno1: 1000 1 0 0 0 0 0 0 2000 1 0 0 0 0 0 0
            ==={nonce}:DISK===
            Filesystem 1B-blocks Used Available Capacity Mounted on
            /dev/sda1 1000 400 600 40% /
            ==={nonce}:JOBS===
            restic.service|75|restic backup
            """, new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero));

        Assert.Equal("rust-host", first.RemoteHostname);
        Assert.Equal("Rust Linux", first.OsName);
        Assert.Equal(4, first.CpuCores);
        Assert.Single(first.Disks);
        Assert.Single(first.RunningJobs);
        Assert.Equal("restic.service", first.RunningJobs[0].Unit);

        HostMetrics second = session.ParseFrame($"""
            ==={nonce}:UPTIME===
            62.0 122.0
            """, new DateTimeOffset(2026, 1, 1, 0, 0, 2, TimeSpan.Zero));

        Assert.Equal(40.0, second.PrimaryDiskUsagePercent);
        Assert.Single(second.RunningJobs);
        Assert.Equal("1m 2s", second.FormattedUptime);
    }
}
