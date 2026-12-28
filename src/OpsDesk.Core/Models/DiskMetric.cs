namespace OpsDesk.Core.Models;

public sealed record DiskMetric
{
    public string FileSystem { get; init; } = string.Empty;
    public string MountPoint { get; init; } = "/";
    public long TotalBytes { get; init; }
    public long UsedBytes { get; init; }
    public long AvailableBytes { get; init; }
    public double UsagePercent => TotalBytes > 0 ? Math.Clamp(100.0 * UsedBytes / TotalBytes, 0, 100) : 0;

    public string Summary => $"{FormatBytes(UsedBytes)} / {FormatBytes(TotalBytes)} ({UsagePercent:F0}%)";

    public static string FormatGb(long bytes, bool unit = true)
    {
        string value = (Math.Max(0, bytes) / 1073741824.0).ToString("F1", System.Globalization.CultureInfo.InvariantCulture);
        return unit ? value + " GB" : value;
    }

    public static string FormatBytes(long bytes)
    {
        string[] units = ["B", "KB", "MB", "GB", "TB", "PB"];
        double value = Math.Max(0, bytes);
        int unit = 0;
        while (value >= 1024 && unit < units.Length - 1)
        {
            value /= 1024;
            unit++;
        }

        return unit <= 1 ? $"{value:F0} {units[unit]}" : $"{value:F1} {units[unit]}";
    }
}
