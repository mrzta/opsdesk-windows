namespace OpsDesk.Core.Alerts;

public readonly record struct NotifyDecision(bool Toast, bool Webhook)
{
    public static readonly NotifyDecision None = new(false, false);
}

/// <summary>Decides which channels an alert event may use: snooze, flap cooldown, quiet hours and webhook severity.</summary>
public sealed class NotificationPolicy
{
    private readonly Dictionary<(Guid Rule, Guid Host), DateTimeOffset> _lastNotified = [];
    private readonly HashSet<(Guid Rule, Guid Host)> _announced = [];
    private readonly Lock _gate = new();

    public NotifyDecision Decide(AlertEvent e, AlertSettings settings, DateTimeOffset now)
    {
        lock (_gate)
        {
            var key = (e.RuleId, e.HostId);

            if (e.Kind == AlertEventKind.Resolved)
            {
                // Only announce a recovery for a problem we announced.
                if (!_announced.Remove(key)) return NotifyDecision.None;
            }
            else
            {
                if (settings.SnoozedUntil.TryGetValue(e.HostId, out DateTimeOffset until) && until > now) return NotifyDecision.None;
                // Planned maintenance (one-click 30m/2h): mute everything except explicit resolves.
                if (settings.MaintenanceUntil.TryGetValue(e.HostId, out DateTimeOffset maint) && maint > now) return NotifyDecision.None;
                if (_lastNotified.TryGetValue(key, out DateTimeOffset last) && now - last < TimeSpan.FromMinutes(settings.CooldownMinutes))
                    return NotifyDecision.None;
            }

            bool quiet = settings.QuietHoursEnabled && InQuietHours(now.LocalDateTime.Hour, settings.QuietStartHour, settings.QuietEndHour);
            bool toast = settings.ToastEnabled && !quiet;
            bool webhook = settings.Targets().Any(c => e.Severity >= c.MinSeverity)
                           && (!quiet || e.Severity == AlertSeverity.Critical);

            // A notification nobody receives must not start the cooldown or count as announced.
            if (e.Kind == AlertEventKind.Fired && (toast || webhook))
            {
                _lastNotified[key] = now;
                _announced.Add(key);
            }
            return new NotifyDecision(toast, webhook);
        }
    }

    public static bool InQuietHours(int hour, int start, int end) =>
        start == end ? false : start < end ? hour >= start && hour < end : hour >= start || hour < end;
}
