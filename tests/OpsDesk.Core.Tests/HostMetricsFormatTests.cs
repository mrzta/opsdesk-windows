using OpsDesk.Core.Models;
using Xunit;

namespace OpsDesk.Core.Tests;

public class HostMetricsFormatTests
{
    private const long Gb = 1024L * 1024 * 1024;

    [Fact]
    public void MemorySummaryGb_NeverMixesMegabytesAndGigabytes()
    {
        var small = new HostMetrics { MemoryUsedBytes = 513 * 1024 * 1024, MemoryTotalBytes = 2 * Gb };
        var big = new HostMetrics { MemoryUsedBytes = 12 * Gb, MemoryTotalBytes = 31 * Gb };
        Assert.Equal("0.5 / 2.0 GB", small.MemorySummaryGb);
        Assert.Equal("12.0 / 31.0 GB", big.MemorySummaryGb);
    }

    [Fact]
    public void LoadSummaryPerCore_AppendsCoreCount()
    {
        var m = new HostMetrics { LoadAverage1 = 1.5, LoadAverage5 = 1.25, LoadAverage15 = 1, CpuCores = 8 };
        Assert.Equal("1.50 / 1.25 / 1.00 · 8 cores", m.LoadSummaryPerCore);
        Assert.EndsWith("1 core", new HostMetrics { CpuCores = 1 }.LoadSummaryPerCore);
    }

    [Fact]
    public void FormatGb_UsesOneDecimal() => Assert.Equal("1.5 GB", DiskMetric.FormatGb(3 * Gb / 2));
}
