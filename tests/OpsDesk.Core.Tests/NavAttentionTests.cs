using Xunit;
using OpsDesk.Core.Navigation;

namespace OpsDesk.Core.Tests;

public class NavAttentionTests
{
    [Fact]
    public void Certificates_GroupIntoCountedLines()
    {
        var items = NavAttention.Certificates([3, 5, 12, 60, -1], warnDays: 21).ToList();

        Assert.Equal(3, items.Count);
        Assert.Equal("1 certificate has expired", items[0].Text);
        Assert.Equal("2 certificates expire within 7 days", items[1].Text);
        Assert.Equal(AttentionLevel.Critical, items[1].Level);
        Assert.Equal("1 certificate expires within 21 days", items[2].Text);
        Assert.Equal(AttentionLevel.Warning, items[2].Level);
    }

    [Fact]
    public void Security_HighFindingsAreCritical()
    {
        var items = NavAttention.Security([(5, 2), (6, 4), (3, 0), (0, 0)]).ToList();

        Assert.Equal(AttentionLevel.Critical, items[0].Level);
        Assert.Equal("6 high-severity findings on 2 hosts", items[0].Text);
        Assert.Equal("3 lower-severity findings on 1 host", items[1].Text);
    }

    [Fact]
    public void Summarize_TakesWorstLevel_AndCapsLines()
    {
        AttentionItem[] items =
        [
            new(AttentionArea.Fleet, AttentionLevel.Warning, "a"),
            new(AttentionArea.Fleet, AttentionLevel.Critical, "b"),
            new(AttentionArea.Fleet, AttentionLevel.Warning, "c"),
            new(AttentionArea.Fleet, AttentionLevel.Warning, "d"),
            new(AttentionArea.Fleet, AttentionLevel.Warning, "e"),
            new(AttentionArea.Data, AttentionLevel.None, "ignored")
        ];

        var summary = NavAttention.Summarize(items);

        AreaAttention fleet = summary[AttentionArea.Fleet];
        Assert.Equal(AttentionLevel.Critical, fleet.Level);
        Assert.Equal(5, fleet.Count);
        Assert.StartsWith("b\n", fleet.Summary);
        Assert.EndsWith("+1 more", fleet.Summary);
        Assert.False(NavAttention.For(summary, AttentionArea.Data).IsActive);
    }

    [Theory]
    [InlineData("Backup", AttentionArea.Data)]
    [InlineData("Domain expiry", AttentionArea.Certs)]
    [InlineData("ACME", AttentionArea.Certs)]
    [InlineData("DDNS", AttentionArea.Certs)]
    public void AlertRules_MapToAreas(string rule, AttentionArea area) =>
        Assert.Equal(area, NavAttention.AreaForAlertRule(rule));

    [Fact]
    public void MetricAndMonitorAlerts_HaveNoArea()
    {
        Assert.Null(NavAttention.AreaForAlertRule("Monitor"));
        Assert.Null(NavAttention.AreaForAlertRule("High CPU"));
    }

    [Fact]
    public void EveryArea_MapsToASidebarTag()
    {
        foreach (AttentionArea area in Enum.GetValues<AttentionArea>())
            Assert.False(string.IsNullOrEmpty(NavAttention.TagFor(area)));
        Assert.Equal("network", NavAttention.TagFor(AttentionArea.Certs));
    }

    [Fact]
    public void StatusLine_HasOneFixedShape()
    {
        var now = new DateTime(2026, 1, 1, 9, 42, 5);
        Assert.Equal("● LIVE (1s) · 5/5 online · Scan done at 09:41 · updated 09:42:05",
            StatusLine.Compose("● LIVE (1s)", 5, 5, "Scan done at 09:41", now));
        Assert.Equal("Paused · updated 09:42:05", StatusLine.Compose("Paused", 0, 0, null, now));
    }
}

public class SidebarLayoutTests
{
    [Theory]
    [InlineData(1920, false, false, SidebarMode.Expanded)]
    [InlineData(1400, false, false, SidebarMode.Expanded)]
    [InlineData(1366, false, false, SidebarMode.Compact)]
    [InlineData(1000, false, false, SidebarMode.Compact)]
    [InlineData(999, false, false, SidebarMode.Minimal)]
    [InlineData(1920, false, true, SidebarMode.Compact)]
    [InlineData(1366, true, false, SidebarMode.Expanded)]
    [InlineData(900, true, false, SidebarMode.Minimal)]
    public void Resolve_FollowsBreakpointsAndUserChoice(double width, bool pinned, bool collapsed, SidebarMode expected) =>
        Assert.Equal(expected, SidebarLayout.Resolve(width, pinned, collapsed));
}
