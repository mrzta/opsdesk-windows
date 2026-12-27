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

    public sealed class StreamSessionState(Guid hostId, long connectLatencyMs, string? nonce = null)
    {
        private string _remoteHostname = string.Empty;
        private string _osName = "Linux";
        private string _kernelVersion = string.Empty;
        private string _architecture = string.Empty;
        private int _cpuCores = 1;
        private IReadOnlyList<DiskMetric> _cachedDisks = [];
        private IReadOnlyList<RunningJobInfo> _cachedJobs = [];

        private bool _hasPrevCpu;
        private ulong _prevCpuTotal;
        private ulong _prevCpuIdle;

        private bool _hasPrevNet;
        private ulong _prevRxBytes;
        private ulong _prevTxBytes;
        private DateTimeOffset _prevNetTime;

        public void ApplyInit(string initBlock)
        {
            Dictionary<string, List<string>> sections = SplitSections(initBlock, nonce);
            _remoteHostname = FirstLine(sections, "HOSTNAME");
            List<string> unameLines = GetLines(sections, "UNAME");
            _kernelVersion = unameLines.Count > 0 ? unameLines[0].Trim() : string.Empty;
            _architecture = unameLines.Count > 1 ? unameLines[1].Trim() : string.Empty;
            _osName = RustCore.ParseOsName(GetLines(sections, "OS"));
            _cpuCores = RustCore.TryParseCores(FirstLine(sections, "CORES"), out int cores)
                ? cores
                : 1;
        }

        public HostMetrics ParseFrame(string frameBlock, DateTimeOffset? nowOverride = null)
        {
            DateTimeOffset now = nowOverride ?? DateTimeOffset.UtcNow;
            Dictionary<string, List<string>> sections = SplitSections(frameBlock, nonce);

            TimeSpan uptime = RustCore.TryParseUptime(FirstLine(sections, "UPTIME"), out long uptimeSeconds)
                ? TimeSpan.FromSeconds(uptimeSeconds)
                : TimeSpan.Zero;
            (double l1, double l5, double l15) = RustCore.TryParseLoad(FirstLine(sections, "LOAD"), out double rustL1, out double rustL5, out double rustL15)
                ? (rustL1, rustL5, rustL15)
                : (0, 0, 0);

            double cpuPercent = 0;
            if (TryParseCpuSample(FirstLine(sections, "CPU"), out ulong total, out ulong idle))
            {
                if (_hasPrevCpu && total > _prevCpuTotal)
                {
                    ulong deltaTotal = total - _prevCpuTotal;
                    ulong deltaIdle = idle >= _prevCpuIdle ? idle - _prevCpuIdle : 0;
                    double busy = deltaTotal >= deltaIdle ? deltaTotal - deltaIdle : 0;
                    cpuPercent = Math.Round(Math.Clamp(100.0 * busy / deltaTotal, 0, 100), 1);
                }

                _prevCpuTotal = total;
                _prevCpuIdle = idle;
                _hasPrevCpu = true;
            }

            (long memTotal, long memUsed, long memAvail, long swapTotal, long swapUsed) =
                RustCore.TryParseMemory(GetLines(sections, "MEM"), out RustCore.MemoryNative memory)
                    ? (memory.Total, memory.Used, memory.Available, memory.SwapTotal, memory.SwapUsed)
                    : (0, 0, 0, 0, 0);

            if (sections.TryGetValue("DISK", out List<string>? diskLines) && diskLines.Count > 1)
            {
                _cachedDisks = RustCore.TryParseDisks(diskLines, out IReadOnlyList<DiskMetric> rustDisks)
                    ? rustDisks
                    : [];
            }

            if (sections.TryGetValue("JOBS", out List<string>? jobLines))
                _cachedJobs = ParseRunningJobs(jobLines);

            double rxRate = 0;
            double txRate = 0;
            if (TryParseNetworkBytes(GetLines(sections, "NET"), out ulong rxBytes, out ulong txBytes))
            {
                if (_hasPrevNet)
                {
                    double elapsedSec = (now - _prevNetTime).TotalSeconds;
                    if (elapsedSec > 0.1)
                    {
                        if (rxBytes >= _prevRxBytes) rxRate = (rxBytes - _prevRxBytes) / elapsedSec;
                        if (txBytes >= _prevTxBytes) txRate = (txBytes - _prevTxBytes) / elapsedSec;
                    }
                }

                _prevRxBytes = rxBytes;
                _prevTxBytes = txBytes;
                _prevNetTime = now;
                _hasPrevNet = true;
            }

            return new HostMetrics
            {
                HostId = hostId,
                TimestampUtc = now,
                IsOnline = true,
                IsStreaming = true,
                LatencyMs = connectLatencyMs,
                RemoteHostname = _remoteHostname,
                OsName = _osName,
                KernelVersion = _kernelVersion,
                Architecture = _architecture,
                CpuCores = _cpuCores,
                CpuUsagePercent = cpuPercent,
                LoadAverage1 = l1,
                LoadAverage5 = l5,
                LoadAverage15 = l15,
                MemoryTotalBytes = memTotal,
                MemoryUsedBytes = memUsed,
                MemoryAvailableBytes = memAvail,
                SwapTotalBytes = swapTotal,
                SwapUsedBytes = swapUsed,
                NetworkRxBytesPerSec = rxRate,
                NetworkTxBytesPerSec = txRate,
                Uptime = uptime,
                Disks = _cachedDisks,
                RunningJobs = _cachedJobs
            };
        }
    }

    public static List<RunningJobInfo> ParseRunningJobs(List<string> lines)
    {
        List<RunningJobInfo> jobs = [];
        foreach (string line in lines)
        {
            string[] parts = line.Split('|', 3);
            if (parts.Length < 2 || string.IsNullOrWhiteSpace(parts[0])) continue;

            long.TryParse(parts[1], NumberStyles.Integer, CultureInfo.InvariantCulture, out long elapsed);
            jobs.Add(new RunningJobInfo(parts[0].Trim(), parts.Length > 2 ? parts[2].Trim() : string.Empty, Math.Max(0, elapsed)));
        }

        return jobs;
    }

    private static readonly string[] VirtualInterfacePrefixes =
    [
        "veth", "docker", "br-", "wg", "virbr", "vmbr", "bond", "tap", "fwbr", "fwpr", "fwln", "vnet",
        "cni", "flannel", "cali", "tailscale", "zt", "tun", "dummy", "macvlan", "ifb"
    ];

    /// <summary>Bridges, bonds, tunnels and VLAN sub-interfaces re-count traffic already seen on the physical NIC.</summary>
    internal static bool IsVirtualInterface(string iface)
    {
        if (iface.Contains('.') || iface.Contains('@')) return true;
        if (iface.Length > 2 && iface.StartsWith("br", StringComparison.OrdinalIgnoreCase) && char.IsDigit(iface[2])) return true;
        foreach (string p in VirtualInterfacePrefixes)
            if (iface.StartsWith(p, StringComparison.OrdinalIgnoreCase)) return true;
        return false;
    }

    internal static bool TryParseNetworkBytes(List<string> lines, out ulong totalRx, out ulong totalTx)
    {
        totalRx = 0;
        totalTx = 0;
        bool foundPhysical = false;
        ulong fallbackRx = 0;
        ulong fallbackTx = 0;
        bool foundFallback = false;

        foreach (string line in lines)
        {
            int colon = line.IndexOf(':');
            if (colon <= 0) continue;

            string iface = line[..colon].Trim();
            if (iface.Equals("lo", StringComparison.OrdinalIgnoreCase)) continue;

            string[] nums = line[(colon + 1)..].Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (nums.Length < 9) continue;
            if (!ulong.TryParse(nums[0], NumberStyles.Integer, CultureInfo.InvariantCulture, out ulong rx)) continue;
            if (!ulong.TryParse(nums[8], NumberStyles.Integer, CultureInfo.InvariantCulture, out ulong tx)) continue;

            bool isVirtual = IsVirtualInterface(iface);

            if (!isVirtual)
            {
                totalRx += rx;
                totalTx += tx;
                foundPhysical = true;
            }
            else
            {
                fallbackRx += rx;
                fallbackTx += tx;
                foundFallback = true;
            }
        }

        if (foundPhysical) return true;
        if (foundFallback)
        {
            totalRx = fallbackRx;
            totalTx = fallbackTx;
            return true;
        }

        return false;
    }

    public static HostMetrics Parse(Guid hostId, string rawOutput, long latencyMs, string? nonce = null)
    {
        Dictionary<string, List<string>> sections = SplitSections(rawOutput, nonce);

        string remoteHostname = FirstLine(sections, "HOSTNAME");
        List<string> unameLines = GetLines(sections, "UNAME");
        string kernel = unameLines.Count > 0 ? unameLines[0].Trim() : string.Empty;
        string arch = unameLines.Count > 1 ? unameLines[1].Trim() : string.Empty;
        string osName = RustCore.ParseOsName(GetLines(sections, "OS"));
        TimeSpan uptime = RustCore.TryParseUptime(FirstLine(sections, "UPTIME"), out long uptimeSeconds)
            ? TimeSpan.FromSeconds(uptimeSeconds)
            : TimeSpan.Zero;
        (double l1, double l5, double l15) = RustCore.TryParseLoad(FirstLine(sections, "LOAD"), out double rustL1, out double rustL5, out double rustL15)
            ? (rustL1, rustL5, rustL15)
            : (0, 0, 0);
        int cores = RustCore.TryParseCores(FirstLine(sections, "CORES"), out int rustCores)
            ? rustCores
            : 1;
        double cpuPercent = RustCore.TryParseCpu(FirstLine(sections, "CPU1"), FirstLine(sections, "CPU2"), out double rustCpuPercent)
            ? rustCpuPercent
            : 0;
        (long memTotal, long memUsed, long memAvail, long swapTotal, long swapUsed) =
            RustCore.TryParseMemory(GetLines(sections, "MEM"), out RustCore.MemoryNative memory)
                ? (memory.Total, memory.Used, memory.Available, memory.SwapTotal, memory.SwapUsed)
                : (0, 0, 0, 0, 0);
        IReadOnlyList<DiskMetric> disks = RustCore.TryParseDisks(GetLines(sections, "DISK"), out IReadOnlyList<DiskMetric> rustDisks)
            ? rustDisks
            : [];

        return new HostMetrics
        {
            HostId = hostId,
            TimestampUtc = DateTimeOffset.UtcNow,
            IsOnline = true,
            LatencyMs = latencyMs,
            RemoteHostname = remoteHostname,
            OsName = osName,
            KernelVersion = kernel,
            Architecture = arch,
            CpuCores = cores,
            CpuUsagePercent = cpuPercent,
            LoadAverage1 = l1,
            LoadAverage5 = l5,
            LoadAverage15 = l15,
            MemoryTotalBytes = memTotal,
            MemoryUsedBytes = memUsed,
            MemoryAvailableBytes = memAvail,
            SwapTotalBytes = swapTotal,
            SwapUsedBytes = swapUsed,
            Uptime = uptime,
            Disks = disks
        };
    }

    private static Dictionary<string, List<string>> SplitSections(string raw, string? nonce)
    {
        Dictionary<string, List<string>> result = new(StringComparer.OrdinalIgnoreCase);
        string? current = null;

        foreach (string rawLine in raw.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            string line = rawLine.Trim();
            if (line.Length > 4096) line = line[..4096];
            if (ProbeNonce.TryParseHeader(line, nonce, out string header))
            {
                current = header;
                result.TryAdd(current, []);
                continue;
            }

            if (current is not null && result[current].Count < 5000)
                result[current].Add(line);
        }

        return result;
    }

    private static List<string> GetLines(Dictionary<string, List<string>> sections, string key) =>
        sections.TryGetValue(key, out List<string>? lines) ? lines : [];

    private static string FirstLine(Dictionary<string, List<string>> sections, string key) =>
        sections.TryGetValue(key, out List<string>? lines) && lines.Count > 0 ? lines[0].Trim() : string.Empty;

    private static string ParseOsName(List<string> lines)
    {
        string? fallback = null;
        foreach (string line in lines)
        {
            int idx = line.IndexOf('=');
            if (idx <= 0) continue;

            string key = line[..idx].Trim();
            string val = line[(idx + 1)..].Trim().Trim('"');
            if (key.Equals("PRETTY_NAME", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(val))
                return val;
            if (key.Equals("NAME", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(val))
                fallback = val;
        }

        return fallback ?? "Linux";
    }

    private static TimeSpan ParseUptime(string line)
    {
        string[] parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length > 0 && double.TryParse(parts[0], NumberStyles.Float, CultureInfo.InvariantCulture, out double seconds) && double.IsFinite(seconds))
            return TimeSpan.FromSeconds(Math.Clamp(seconds, 0, 1e10));
        return TimeSpan.Zero;
    }

    private static (double L1, double L5, double L15) ParseLoadAverage(string line)
    {
        string[] parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        double l1 = parts.Length > 0 && double.TryParse(parts[0], NumberStyles.Float, CultureInfo.InvariantCulture, out double v1) ? v1 : 0;
        double l5 = parts.Length > 1 && double.TryParse(parts[1], NumberStyles.Float, CultureInfo.InvariantCulture, out double v5) ? v5 : 0;
        double l15 = parts.Length > 2 && double.TryParse(parts[2], NumberStyles.Float, CultureInfo.InvariantCulture, out double v15) ? v15 : 0;
        return (l1, l5, l15);
    }

    private static double ParseCpuPercent(string line1, string line2)
    {
        if (!TryParseCpuSample(line1, out ulong total1, out ulong idle1)) return 0;
        if (!TryParseCpuSample(line2, out ulong total2, out ulong idle2)) return 0;

        if (total2 <= total1) return 0;
        ulong deltaTotal = total2 - total1;
        ulong deltaIdle = idle2 >= idle1 ? idle2 - idle1 : 0;
        double busy = deltaTotal >= deltaIdle ? deltaTotal - deltaIdle : 0;
        return Math.Round(Math.Clamp(100.0 * busy / deltaTotal, 0, 100), 1);
    }

    private static bool TryParseCpuSample(string line, out ulong total, out ulong idle)
    {
        total = 0;
        idle = 0;
        string[] parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 5 || !parts[0].StartsWith("cpu", StringComparison.OrdinalIgnoreCase))
            return false;

        ulong[] values = new ulong[parts.Length - 1];
        for (int i = 1; i < parts.Length; i++)
        {
            if (!ulong.TryParse(parts[i], NumberStyles.Integer, CultureInfo.InvariantCulture, out values[i - 1]))
                return false;
            // guest and guest_nice (columns 9-10) are already included in user and nice.
            if (i <= 8) total += values[i - 1];
        }

        // /proc/stat columns: user, nice, system, idle, iowait, irq, softirq, steal...
        idle = values[3] + (values.Length > 4 ? values[4] : 0);
        return true;
    }

    private static (long Total, long Used, long Available, long SwapTotal, long SwapUsed) ParseMemory(List<string> lines)
    {
        Dictionary<string, long> kv = new(StringComparer.OrdinalIgnoreCase);
        foreach (string line in lines)
        {
            int colon = line.IndexOf(':');
            if (colon <= 0) continue;

            string key = line[..colon].Trim();
            string rest = line[(colon + 1)..].Trim();
            string[] tokens = rest.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (tokens.Length > 0 && long.TryParse(tokens[0], NumberStyles.Integer, CultureInfo.InvariantCulture, out long kib)
                && kib is >= 0 and <= long.MaxValue / 1024)
            {
                kv[key] = kib * 1024L;
            }
        }

        long total = kv.GetValueOrDefault("MemTotal");
        long available = kv.TryGetValue("MemAvailable", out long memAvail)
            ? memAvail
            : kv.GetValueOrDefault("MemFree") + kv.GetValueOrDefault("Buffers") + kv.GetValueOrDefault("Cached");
        long used = Math.Max(0, total - available);

        long swapTotal = kv.GetValueOrDefault("SwapTotal");
        long swapFree = kv.GetValueOrDefault("SwapFree");
        long swapUsed = Math.Max(0, swapTotal - swapFree);

        return (total, used, available, swapTotal, swapUsed);
    }

    private static IReadOnlyList<DiskMetric> ParseDisks(List<string> lines)
    {
        if (lines.Count <= 1) return [];

        string header = lines[0];
        long unitMultiplier = header.Contains("1024-blocks", StringComparison.OrdinalIgnoreCase)
            || header.Contains("1K-blocks", StringComparison.OrdinalIgnoreCase)
            ? 1024L
            : 1L;

        List<DiskMetric> disks = [];
        HashSet<string> seenMounts = new(StringComparer.Ordinal);

        for (int i = 1; i < lines.Count; i++)
        {
            string[] parts = lines[i].Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 6) continue;

            string fs = parts[0];
            if (fs.StartsWith("tmpfs", StringComparison.OrdinalIgnoreCase)
                || fs.StartsWith("devtmpfs", StringComparison.OrdinalIgnoreCase)
                || fs.StartsWith("udev", StringComparison.OrdinalIgnoreCase)
                || fs.Equals("efivarfs", StringComparison.OrdinalIgnoreCase)
                || fs.Equals("none", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (!long.TryParse(parts[1], NumberStyles.Integer, CultureInfo.InvariantCulture, out long totalRaw)) continue;
            if (!long.TryParse(parts[2], NumberStyles.Integer, CultureInfo.InvariantCulture, out long usedRaw)) continue;
            if (!long.TryParse(parts[3], NumberStyles.Integer, CultureInfo.InvariantCulture, out long availRaw)) continue;

            if (totalRaw < 0 || usedRaw < 0 || availRaw < 0
                || totalRaw > long.MaxValue / unitMultiplier || usedRaw > long.MaxValue / unitMultiplier || availRaw > long.MaxValue / unitMultiplier) continue;

            string mount = string.Join(' ', parts[5..]);
            if (mount.StartsWith("/snap/", StringComparison.Ordinal) || !seenMounts.Add(mount))
                continue;

            disks.Add(new DiskMetric
            {
                FileSystem = fs,
                MountPoint = mount,
                TotalBytes = totalRaw * unitMultiplier,
                UsedBytes = usedRaw * unitMultiplier,
                AvailableBytes = availRaw * unitMultiplier
            });
        }

        return disks
            .OrderByDescending(d => d.MountPoint == "/")
            .ThenBy(d => d.MountPoint, StringComparer.Ordinal)
            .ToList();
    }
}
