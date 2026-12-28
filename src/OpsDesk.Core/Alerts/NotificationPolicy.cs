using System.Text.Json;

namespace OpsDesk.Core.Alerts;

/// <summary>Decides whether an alert goes to the message channels: snooze, flap cooldown, quiet hours and severity. Windows notifications have their own rules.</summary>
public sealed class NotificationPolicy
{
    private readonly NativeInterop.RustCore.NotificationPolicyHandle _native=NativeInterop.RustCore.NotificationPolicyNew();
    private readonly Lock _gate = new();

    public bool Decide(AlertEvent e, AlertSettings settings, DateTimeOffset now)
    {
        lock (_gate)
        {
            var eventJson=JsonSerializer.Serialize(new{rule_id=e.RuleId.ToString("D"),host_id=e.HostId.ToString("D"),kind=(int)e.Kind,severity=(int)e.Severity});
            var settingsJson=JsonSerializer.Serialize(new{cooldown_minutes=settings.CooldownMinutes,quiet_enabled=settings.QuietHoursEnabled,quiet_start=settings.QuietStartHour,quiet_end=settings.QuietEndHour,snoozed=settings.SnoozedUntil.Select(s=>new{host_id=s.Key.ToString("D"),until_ticks=s.Value.UtcTicks}),maintenance=settings.MaintenanceUntil.Select(s=>new{host_id=s.Key.ToString("D"),until_ticks=s.Value.UtcTicks}),targets=settings.Targets().Select(c=>new{minimum_severity=(int)c.MinSeverity})});
            return NativeInterop.RustCore.NotificationPolicyDecide(_native,eventJson,settingsJson,now.UtcTicks,now.LocalDateTime.Hour);
        }
    }

    public static bool InQuietHours(int hour, int start, int end)=>NativeInterop.RustCore.InQuietHours(hour,start,end);
}
