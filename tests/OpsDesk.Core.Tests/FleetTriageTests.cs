using OpsDesk.Core.Fleet;
using Xunit;

namespace OpsDesk.Core.Tests;

public class FleetTriageTests
{
    private static TriageInput Online(double cpu = 10, double mem = 20, double disk = 30) => new(true, true, false, cpu, mem, disk);

    [Fact]
    public void Offline_verified_host_is_critical()
    {
        TriageResult r = FleetTriage.Classify(new(true, false, false, 0, 0, 0));
        Assert.Equal(TriageLevel.Critical, r.Level);
        Assert.True(r.NeedsAttention);
    }

    [Fact]
    public void Offline_unverified_host_is_unverified_not_critical()
    {
        Assert.Equal(TriageLevel.Unverified, FleetTriage.Classify(new(true, false, true, 0, 0, 0)).Level);
        Assert.Equal(TriageLevel.Unverified, FleetTriage.Classify(new(false, false, true, 0, 0, 0)).Level);
    }

    [Fact]
    public void Host_without_samples_is_pending_and_needs_no_attention()
    {
        TriageResult r = FleetTriage.Classify(new(false, false, false, 0, 0, 0));
        Assert.Equal(TriageLevel.Pending, r.Level);
        Assert.False(r.NeedsAttention);
    }

    [Theory]
    [InlineData(10, 20, 30, TriageLevel.Healthy)]
    [InlineData(95, 20, 30, TriageLevel.Warning)]
    [InlineData(10, 86, 30, TriageLevel.Warning)]
    [InlineData(10, 20, 85, TriageLevel.Warning)]
    [InlineData(10, 96, 30, TriageLevel.Critical)]
    [InlineData(10, 20, 99, TriageLevel.Critical)]
    public void Thresholds(double cpu, double mem, double disk, TriageLevel expected) =>
        Assert.Equal(expected, FleetTriage.Classify(Online(cpu, mem, disk)).Level);

    [Fact]
    public void Reason_names_the_worst_resource()
    {
        Assert.Contains("Disk", FleetTriage.Classify(Online(mem: 96, disk: 97)).Reason);
    }

    [Fact]
    public void Levels_sort_most_urgent_first()
    {
        TriageLevel[] sorted = [TriageLevel.Healthy, TriageLevel.Critical, TriageLevel.Unverified, TriageLevel.Warning];
        Assert.Equal([TriageLevel.Critical, TriageLevel.Warning, TriageLevel.Unverified, TriageLevel.Healthy], sorted.Order());
    }

    [Fact]
    public void Labels_carry_a_glyph_and_a_word()
    {
        foreach (TriageLevel l in Enum.GetValues<TriageLevel>())
            Assert.Matches(@"^\S+ \p{L}+", new TriageResult(l, "").Label);
    }
}
