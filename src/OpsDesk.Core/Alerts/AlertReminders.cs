using OpsDesk.Core.Notifications;

namespace OpsDesk.Core.Alerts;

/// <summary>Alerts that are repeated while they last, because nothing checks them live: domain expiry, DDNS and ACME.</summary>
public static class AlertReminders
{
    public static IEnumerable<AlertEvent> Due(IReadOnlyList<AlertEvent> alerts, IReadOnlyCollection<Guid> muted, int minutes, DateTimeOffset now) =>
        NotificationCore.Call(null, "reminders", new ReminderRequest(alerts, muted, minutes, now), NotificationCoreJson.Default.ReminderRequest, NotificationCoreJson.Default.IReadOnlyListInt32)!
            .Select(index => alerts[index]);
}
