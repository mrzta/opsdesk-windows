using System.Globalization;
using OpsDesk.Core.Models;
using OpsDesk.Core.NativeInterop;

namespace OpsDesk.Core.Connectors;

public static class LinuxMetricsParser
{
    public const string ProbeCommand = """
        export LC_ALL=C LANG=C;
        echo "===HOSTNAME==="; hostname 2>/dev/null || uname -n
        echo "===UNAME==="; uname -r; uname -m
        echo "===OS==="; (grep -E '^(PRETTY_NAME|NAME)=' /etc/os-release 2>/dev/null || echo 'PRETTY_NAME="Linux"')
        echo "===UPTIME==="; cat /proc/uptime 2>/dev/null
        echo "===LOAD==="; cat /proc/loadavg 2>/dev/null
        echo "===CORES==="; nproc 2>/dev/null || grep -c ^processor /proc/cpuinfo 2>/dev/null || echo 1
        echo "===CPU1==="; head -n 1 /proc/stat 2>/dev/null
        (sleep 0.25 2>/dev/null || sleep 1)
        echo "===CPU2==="; head -n 1 /proc/stat 2>/dev/null
        echo "===MEM==="; grep -E '^(MemTotal|MemAvailable|MemFree|Buffers|Cached|SwapTotal|SwapFree):' /proc/meminfo 2>/dev/null
        echo "===DISK==="; (df -B1 -P -x tmpfs -x devtmpfs -x squashfs -x overlay 2>/dev/null || df -k -P 2>/dev/null)
        """;

    public const string FrameEndMarker = "===FRAME_END===";

    public static string BuildProbeCommand(string? nonce = null) =>
        ProbeNonce.Apply(ProbeCommand.Replace("\r\n", "\n"), nonce);

    public static string FrameEndMarkerFor(string? nonce) => ProbeNonce.Header("FRAME_END", nonce);

    public static string InitEndMarkerFor(string? nonce) => ProbeNonce.Header("INIT_END", nonce);

    public static string BuildStreamCommand(double intervalSeconds, string? nonce = null) =>
        ProbeNonce.Apply(BuildStreamCommandCore(intervalSeconds), nonce);

    private static string BuildStreamCommandCore(double intervalSeconds)
    {
        double clamped = Math.Clamp(intervalSeconds, 1.0, 60.0);
        string sleepArg = clamped.ToString("0.##", CultureInfo.InvariantCulture);
        return $$"""
            export LC_ALL=C LANG=C;
            set +e
            echo "===HOSTNAME==="; hostname 2>/dev/null || uname -n
            echo "===UNAME==="; uname -r; uname -m
            echo "===OS==="; (grep -E '^(PRETTY_NAME|NAME)=' /etc/os-release 2>/dev/null || echo 'PRETTY_NAME="Linux"')
            echo "===CORES==="; nproc 2>/dev/null || grep -c ^processor /proc/cpuinfo 2>/dev/null || echo 1
            echo "===INIT_END==="
            tick=0
            while true; do
              echo "===UPTIME==="; cat /proc/uptime 2>/dev/null
              echo "===LOAD==="; cat /proc/loadavg 2>/dev/null
              echo "===CPU==="; head -n 1 /proc/stat 2>/dev/null
              echo "===MEM==="; grep -E '^(MemTotal|MemAvailable|MemFree|Buffers|Cached|SwapTotal|SwapFree):' /proc/meminfo 2>/dev/null
              echo "===NET==="; cat /proc/net/dev 2>/dev/null
              if [ $((tick % 15)) -eq 0 ]; then
                echo "===DISK==="; (df -B1 -P -x tmpfs -x devtmpfs -x squashfs -x overlay 2>/dev/null || df -k -P 2>/dev/null)
              fi
              if [ $((tick % 5)) -eq 0 ]; then
                echo "===JOBS==="
                systemctl list-units --type=service --state=activating,deactivating,reloading --no-legend --plain --no-pager 2>/dev/null | while read -r unit load active sub desc; do
                  [ "$sub" = "auto-restart" ] && continue
                  desc=${desc#start }; desc=${desc#stop }; desc=${desc#reload }
                  pid=$(systemctl show -p MainPID --value "$unit" 2>/dev/null)
                  et=""
                  if [ -n "$pid" ] && [ "$pid" != "0" ]; then et=$(ps -o etimes= -p "$pid" 2>/dev/null | tr -d ' '); fi
                  echo "$unit|${et:-0}|$desc"
                done
                for cp in $(pgrep -x CRON 2>/dev/null || pgrep -x crond 2>/dev/null); do
                  ps -o pid=,etimes=,args= --ppid "$cp" 2>/dev/null | while read -r cpid cet cargs; do
                    case "$cargs" in *"/usr/sbin/sendmail"*) continue;; esac
                    echo "cron:$cpid|$cet|$cargs"
                  done
                done
                ps -eo pid=,etimes=,comm=,args= 2>/dev/null | while read -r ppid pet pcomm pargs; do
                  case "$pcomm" in apt|apt-get|dpkg|dnf|yum|rsync|restic|borg|rclone) grep -q '\.service' "/proc/$ppid/cgroup" 2>/dev/null || echo "$pcomm:$ppid|$pet|$pargs";; esac
                done
              fi
              echo "===FRAME_END==="
              tick=$((tick + 1))
              (sleep {{sleepArg}} 2>/dev/null || sleep 1)
            done
            """.Replace("\r\n", "\n");
    }

    public sealed class StreamSessionState : IDisposable
    {
        private readonly Guid _hostId;
        private readonly long _connectLatencyMs;
        private readonly string? _nonce;
        private nint _session;
        private bool _disposed;

        public StreamSessionState(Guid hostId, long connectLatencyMs, string? nonce = null)
        {
            _hostId = hostId;
            _connectLatencyMs = connectLatencyMs;
            _nonce = nonce;
            _session = RustCore.CreateMetricsStream();
        }

        ~StreamSessionState()
        {
            Dispose(false);
        }

        public void ApplyInit(string initBlock)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            RustCore.ApplyMetricsStreamInit(_session, initBlock, _nonce);
        }

        public HostMetrics ParseFrame(string frameBlock, DateTimeOffset? nowOverride = null)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            DateTimeOffset now = nowOverride ?? DateTimeOffset.UtcNow;
            if (!RustCore.TryParseMetricsFrame(_session, frameBlock, _nonce, now, out RustCore.MetricsNative metrics))
            {
                return new HostMetrics
                {
                    HostId = _hostId,
                    TimestampUtc = now,
                    IsOnline = true,
                    IsStreaming = true,
                    LatencyMs = _connectLatencyMs
                };
            }

            return new HostMetrics
            {
                HostId = _hostId,
                TimestampUtc = now,
                IsOnline = true,
                IsStreaming = metrics.IsStreaming,
                LatencyMs = _connectLatencyMs,
                RemoteHostname = metrics.RemoteHostname,
                OsName = metrics.OsName,
                KernelVersion = metrics.KernelVersion,
                Architecture = metrics.Architecture,
                CpuCores = metrics.CpuCores,
                CpuUsagePercent = metrics.CpuUsagePercent,
                LoadAverage1 = metrics.LoadAverage1,
                LoadAverage5 = metrics.LoadAverage5,
                LoadAverage15 = metrics.LoadAverage15,
                MemoryTotalBytes = metrics.MemoryTotalBytes,
                MemoryUsedBytes = metrics.MemoryUsedBytes,
                MemoryAvailableBytes = metrics.MemoryAvailableBytes,
                SwapTotalBytes = metrics.SwapTotalBytes,
                SwapUsedBytes = metrics.SwapUsedBytes,
                NetworkRxBytesPerSec = metrics.NetworkRxBytesPerSec,
                NetworkTxBytesPerSec = metrics.NetworkTxBytesPerSec,
                Uptime = TimeSpan.FromSeconds(metrics.UptimeSeconds),
                Disks = metrics.Disks.Select(d => new DiskMetric
                {
                    FileSystem = d.FileSystem,
                    MountPoint = d.MountPoint,
                    TotalBytes = d.TotalBytes,
                    UsedBytes = d.UsedBytes,
                    AvailableBytes = d.AvailableBytes
                }).ToList(),
                RunningJobs = metrics.RunningJobs.Select(j => new RunningJobInfo(
                    j.Unit,
                    j.Description,
                    j.ElapsedSeconds)).ToList()
            };
        }

        public void Dispose()
        {
            Dispose(true);
            GC.SuppressFinalize(this);
        }

        private void Dispose(bool disposing)
        {
            if (_disposed) return;
            _disposed = true;
            RustCore.FreeMetricsStream(_session);
            _session = nint.Zero;
        }
    }

    public static List<RunningJobInfo> ParseRunningJobs(List<string> lines)
    {
        return RustCore.TryParseRunningJobs(lines, out IReadOnlyList<RunningJobInfo> jobs)
            ? jobs.ToList()
            : [];
    }

    /// <summary>Bridges, bonds, tunnels and VLAN sub-interfaces re-count traffic already seen on the physical NIC.</summary>
    internal static bool IsVirtualInterface(string iface)
    {
        return RustCore.IsVirtualInterface(iface);
    }

    internal static bool TryParseNetworkBytes(List<string> lines, out ulong totalRx, out ulong totalTx)
    {
        return RustCore.TryParseNetworkBytes(lines, out totalRx, out totalTx);
    }

    public static HostMetrics Parse(Guid hostId, string rawOutput, long latencyMs, string? nonce = null)
    {
        if (!RustCore.TryParseMetrics(rawOutput, nonce, out RustCore.MetricsNative metrics))
        {
            return new HostMetrics
            {
                HostId = hostId,
                TimestampUtc = DateTimeOffset.UtcNow,
                IsOnline = true,
                LatencyMs = latencyMs
            };
        }

        return new HostMetrics
        {
            HostId = hostId,
            TimestampUtc = DateTimeOffset.UtcNow,
            IsOnline = true,
            LatencyMs = latencyMs,
            RemoteHostname = metrics.RemoteHostname,
            OsName = metrics.OsName,
            KernelVersion = metrics.KernelVersion,
            Architecture = metrics.Architecture,
            CpuCores = metrics.CpuCores,
            CpuUsagePercent = metrics.CpuUsagePercent,
            LoadAverage1 = metrics.LoadAverage1,
            LoadAverage5 = metrics.LoadAverage5,
            LoadAverage15 = metrics.LoadAverage15,
            MemoryTotalBytes = metrics.MemoryTotalBytes,
            MemoryUsedBytes = metrics.MemoryUsedBytes,
            MemoryAvailableBytes = metrics.MemoryAvailableBytes,
            SwapTotalBytes = metrics.SwapTotalBytes,
            SwapUsedBytes = metrics.SwapUsedBytes,
            Uptime = TimeSpan.FromSeconds(metrics.UptimeSeconds),
            Disks = metrics.Disks.Select(d => new DiskMetric
            {
                FileSystem = d.FileSystem,
                MountPoint = d.MountPoint,
                TotalBytes = d.TotalBytes,
                UsedBytes = d.UsedBytes,
                AvailableBytes = d.AvailableBytes
            }).ToList()
        };
    }

}
