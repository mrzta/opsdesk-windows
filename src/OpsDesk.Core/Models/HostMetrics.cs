namespace OpsDesk.Core.Models;

public sealed record HostMetrics
{
    public Guid HostId { get; init; }
    public DateTimeOffset TimestampUtc { get; init; } = DateTimeOffset.UtcNow;
    public bool IsOnline { get; init; }
    public bool IsStreaming { get; init; }
    public long LatencyMs { get; init; }
    public string? ErrorMessage { get; init; }

    public string RemoteHostname { get; init; } = string.Empty;
    public string OsName { get; init; } = "Linux";
    public string KernelVersion { get; init; } = string.Empty;
    public string Architecture { get; init; } = string.Empty;

    public int CpuCores { get; init; }
    public double CpuUsagePercent { get; init; }
    public double LoadAverage1 { get; init; }
    public double LoadAverage5 { get; init; }
    public double LoadAverage15 { get; init; }

    public long MemoryTotalBytes { get; init; }
    public long MemoryUsedBytes { get; init; }
    public long MemoryAvailableBytes { get; init; }
    public double MemoryUsagePercent => MemoryTotalBytes > 0
        ? Math.Clamp(100.0 * MemoryUsedBytes / MemoryTotalBytes, 0, 100)
        : 0;

    public long SwapTotalBytes { get; init; }
    public long SwapUsedBytes { get; init; }
    public double SwapUsagePercent => SwapTotalBytes > 0
        ? Math.Clamp(100.0 * SwapUsedBytes / SwapTotalBytes, 0, 100)
        : 0;

    public double NetworkRxBytesPerSec { get; init; }
    public double NetworkTxBytesPerSec { get; init; }

    public TimeSpan Uptime { get; init; }
    public IReadOnlyList<DiskMetric> Disks { get; init; } = [];
    public IReadOnlyList<RunningJobInfo> RunningJobs { get; init; } = [];

    public string NetworkRateSummary =>
        $"↓ {FormatRate(NetworkRxBytesPerSec)} · ↑ {FormatRate(NetworkTxBytesPerSec)}";

    private static string FormatRate(double bytesPerSec)
    {
        double v = Math.Max(0, bytesPerSec);
        if (v < 1024) return $"{v:F0} B/s";
        if (v < 1024 * 1024) return $"{v / 1024:F0} KB/s";
        if (v < 1024 * 1024 * 1024) return $"{v / (1024 * 1024):F1} MB/s";
        return $"{v / (1024 * 1024 * 1024):F2} GB/s";
    }

    public DiskMetric? PrimaryDisk =>
        Disks.FirstOrDefault(d => d.MountPoint == "/")
        ?? Disks.OrderByDescending(d => d.TotalBytes).FirstOrDefault();

    public double PrimaryDiskUsagePercent => PrimaryDisk?.UsagePercent ?? 0;

    public string FormattedUptime
    {
        get
        {
            if (Uptime <= TimeSpan.Zero) return "—";
            if (Uptime.TotalDays >= 1)
                return $"{(int)Uptime.TotalDays}d {Uptime.Hours}h {Uptime.Minutes}m";
            if (Uptime.TotalHours >= 1)
                return $"{Uptime.Hours}h {Uptime.Minutes}m";
            return $"{Uptime.Minutes}m {Uptime.Seconds}s";
        }
    }

    public string MemorySummary => MemoryTotalBytes > 0
        ? $"{DiskMetric.FormatBytes(MemoryUsedBytes)} / {DiskMetric.FormatBytes(MemoryTotalBytes)}"
        : "—";

    public string LoadSummary => $"{LoadAverage1:F2} / {LoadAverage5:F2} / {LoadAverage15:F2}";

    /// <summary>Memory in GB with one decimal, so cards never mix MB and GB.</summary>
    public string MemorySummaryGb => MemoryTotalBytes > 0
        ? $"{DiskMetric.FormatGb(MemoryUsedBytes, false)} / {DiskMetric.FormatGb(MemoryTotalBytes)}"
        : "—";

    /// <summary>Load only means something next to the core count (1.5 is idle on 8 cores, saturated on 1).</summary>
    public string LoadSummaryPerCore => CpuCores > 0
        ? $"{LoadSummary} · {CpuCores} core{(CpuCores == 1 ? "" : "s")}"
        : LoadSummary;

    public static HostMetrics Offline(Guid hostId, string error, long latencyMs = 0) => new()
    {
        HostId = hostId,
        TimestampUtc = DateTimeOffset.UtcNow,
        IsOnline = false,
        LatencyMs = latencyMs,
        ErrorMessage = error
    };
}
