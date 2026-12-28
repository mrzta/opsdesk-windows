using OpsDesk.Core.Fleet;
using Xunit;

namespace OpsDesk.Core.Tests;

public sealed class FleetScheduleTests
{
    private static readonly TimeSpan Utc = TimeSpan.Zero;

    [Fact]
    public void IsDue_AfterScheduledTimeOnceOnly()
    {
        ScheduledJob job = new() { Hour = 3, Minute = 0 };
        DateTimeOffset before = new(2026, 11, 25, 2, 59, 0, Utc);
        DateTimeOffset after = new(2026, 11, 25, 3, 5, 0, Utc);

        Assert.False(ScheduleLogic.IsDue(job, before));
        Assert.True(ScheduleLogic.IsDue(job, after));

        job.LastRunUtc = after;
        Assert.False(ScheduleLogic.IsDue(job, after.AddMinutes(10)));
    }

    [Fact]
    public void IsDue_RespectsDaysDisabledAndStaleGrace()
    {
        DateTimeOffset wed = new(2026, 11, 25, 3, 30, 0, Utc);
        Assert.Equal(DayOfWeek.Wednesday, wed.DayOfWeek);

        Assert.False(ScheduleLogic.IsDue(new ScheduledJob { Hour = 3, Days = [DayOfWeek.Monday] }, wed));
        Assert.False(ScheduleLogic.IsDue(new ScheduledJob { Hour = 3, Enabled = false }, wed));
        Assert.False(ScheduleLogic.IsDue(new ScheduledJob { Hour = 3 }, wed.AddHours(5)));
    }

    [Fact]
    public void Build_SkipsStackUpdateWithoutStacks_AndNeedsCustomText()
    {
        Assert.Null(FleetCommands.Build(FleetActionKind.UpdateAllStacks, null, []));
        Assert.Null(FleetCommands.Build(FleetActionKind.Custom, "  ", []));
        Assert.Equal("uptime", FleetCommands.Build(FleetActionKind.Custom, "uptime", []));
    }
}
