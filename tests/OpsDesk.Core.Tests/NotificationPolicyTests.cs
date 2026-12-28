using OpsDesk.Core.Alerts;
using Xunit;

namespace OpsDesk.Core.Tests;

public sealed class NotificationPolicyTests
{
    private static readonly DateTimeOffset Noon = new(2026, 1, 1, 12, 0, 0, TimeSpan.Zero);

    private static AlertEvent Fired(Guid rule, Guid host, AlertSeverity sev = AlertSeverity.Warning) =>
        new(rule, "r", host, "h", AlertEventKind.Fired, 1, "m", Noon, sev);

    private static AlertEvent Resolved(Guid rule, Guid host) =>
        new(rule, "r", host, "h", AlertEventKind.Resolved, 1, "m", Noon);

    private static AlertSettings Settings() => new() { WebhookUrl = "https://ntfy.sh/x", CooldownMinutes = 10 };

    [Fact]
    public void Flapping_rule_is_suppressed_within_cooldown()
    {
        NotificationPolicy p = new();
        Guid r = Guid.NewGuid(), h = Guid.NewGuid();
        Assert.True(p.Decide(Fired(r, h), Settings(), Noon).Toast);
        p.Decide(Resolved(r, h), Settings(), Noon.AddMinutes(1));
        Assert.Equal(NotifyDecision.None, p.Decide(Fired(r, h), Settings(), Noon.AddMinutes(2)));
        Assert.True(p.Decide(Fired(r, h), Settings(), Noon.AddMinutes(30)).Toast);
    }

    [Fact]
    public void Snoozed_host_gets_nothing_and_unannounced_recovery_is_silent()
    {
        NotificationPolicy p = new();
        Guid r = Guid.NewGuid(), h = Guid.NewGuid();
        AlertSettings s = Settings();
        s.SnoozedUntil[h] = Noon.AddHours(1);
        Assert.Equal(NotifyDecision.None, p.Decide(Fired(r, h), s, Noon));
        Assert.Equal(NotifyDecision.None, p.Decide(Resolved(r, h), s, Noon.AddMinutes(5)));
    }

    [Fact]
    public void Maintenance_mutes_fires_but_not_resolves()
    {
        NotificationPolicy p = new();
        Guid r = Guid.NewGuid(), h = Guid.NewGuid();
        AlertSettings s = Settings();
        s.MaintenanceUntil[h] = Noon.AddHours(1);
        Assert.Equal(NotifyDecision.None, p.Decide(Fired(r, h), s, Noon));
        AlertEvent resolved = Resolved(r, h);
        Assert.True(p.Decide(resolved, s, Noon.AddMinutes(5)).Webhook is false);
    }

    [Fact]
    public void Webhook_respects_minimum_severity()
    {
        NotificationPolicy p = new();
        AlertSettings s = Settings();
        s.WebhookMinSeverity = AlertSeverity.Critical;
        Assert.False(p.Decide(Fired(Guid.NewGuid(), Guid.NewGuid()), s, Noon).Webhook);
        Assert.True(p.Decide(Fired(Guid.NewGuid(), Guid.NewGuid(), AlertSeverity.Critical), s, Noon).Webhook);
    }

    [Theory]
    [InlineData(23, 23, 7, true)]
    [InlineData(3, 23, 7, true)]
    [InlineData(12, 23, 7, false)]
    [InlineData(7, 23, 7, false)]
    [InlineData(5, 1, 6, true)]
    public void Quiet_hours_wrap_midnight(int hour, int start, int end, bool expected) =>
        Assert.Equal(expected, NotificationPolicy.InQuietHours(hour, start, end));
}
