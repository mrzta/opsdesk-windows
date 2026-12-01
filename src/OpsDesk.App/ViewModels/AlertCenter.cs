using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using OpsDesk.Core.Activity;
using OpsDesk.Core.Alerts;
using OpsDesk.Core.Logging;
using OpsDesk.Core.Models;

namespace OpsDesk.App.ViewModels;

public sealed record AlertEventItem(AlertEvent Event)
{
    public string Message => Event.Message;
    public bool IsFired => Event.Kind == AlertEventKind.Fired;
    public string Glyph => IsFired ? "\uE7BA" : "\uE73E";
    public string TimeText => Event.TimeUtc.LocalDateTime.ToString("HH:mm:ss");
}

/// <summary>Owns alert settings and active state; evaluates every metrics frame and notifies via toast and webhook.</summary>
public sealed partial class AlertCenter : ObservableObject
{
    private readonly AlertSettingsStore _store;
    private readonly AlertEngine _engine = new();
    private readonly NotificationPolicy _policy = new();
    private readonly Dictionary<Guid, AlertEvent> _external = [];
    private readonly ActivityLog _activity;
    private DispatcherQueue? _dispatcher;
    private readonly DispatcherTimer _externalReminderTimer = new() { Interval = TimeSpan.FromMinutes(1) };
    private bool _externalReminderStarted;

    /// <summary>Guards Settings.Rules and Settings.SnoozedUntil, which UI and metric threads both touch.</summary>
    public object SettingsLock { get; } = new();

    private Task<bool> SendLocked(string message, AlertSeverity severity)
    {
        NotificationChannel[] targets;
        lock (SettingsLock) targets = [.. Settings.Targets()];
        return WebhookNotifier.SendToChannelsAsync(targets, App.AlertsProtector, message, severity);
    }

    /// <summary>Sends an alert notification and logs the outcome (never the URL or token) so a failed delivery is not silent.</summary>
    private async Task DeliverAsync(string message, AlertSeverity severity, string subject)
    {
        try
        {
            bool ok = await SendLocked(message, severity);
            if (ok) AppLog.Info("Alert", LogEvents.AlertFired, $"Notification delivered: {subject}");
            else AppLog.Warn("Alert", LogEvents.AlertFired, $"Notification delivery FAILED for: {subject}. Check Settings › Notifications and use Send test.");
        }
        catch (Exception ex)
        {
            AppLog.Warn("Alert", LogEvents.AlertFired, $"Notification delivery error for: {subject} ({ex.GetType().Name})");
        }
    }

    public AlertSettings Settings { get; private set; }

    /// <summary>True when a saved notification URL could not be decrypted at startup and must be re-entered.</summary>
    public bool HasUnreadableSecrets => _store.HasUnreadableSecrets;
    public ObservableCollection<AlertEventItem> Recent { get; } = [];

    [ObservableProperty]
    public partial int ActiveCount { get; set; }

    public AlertCenter(AlertSettingsStore store, ActivityLog activity)
    {
        _store = store;
        _activity = activity;
        Settings = store.Load();
    }

    public void Attach(DispatcherQueue dispatcher)
    {
        _dispatcher = dispatcher;
        if (_externalReminderStarted) return;
        _externalReminderStarted = true;
        _externalReminderTimer.Tick += (_, _) => ReannounceExternal();
        _externalReminderTimer.Start();
    }

    public void Save()
    {
        lock (SettingsLock) _store.Save(Settings);
    }

    public void Process(string hostName, HostMetrics metrics)
    {
        AlertRule[] rules;
        lock (SettingsLock)
        {
            rules = Settings.Rules.ToArray();
            _engine.ReminderInterval = TimeSpan.FromMinutes(Math.Max(0, Settings.ReminderMinutes));
        }

        IReadOnlyList<AlertEvent> events = _engine.Evaluate(hostName, metrics, rules);
        if (events.Count == 0) return;
        Dispatch(events);
    }

    /// <summary>Raises an alert from a non-metric source such as an uptime monitor. The event's HostId is the source id used for snoozing.</summary>
    public void Publish(AlertEvent e)
    {
        lock (_external)
        {
            if (e.Kind == AlertEventKind.Fired) _external[e.HostId] = e;
            else _external.Remove(e.HostId);
        }

        Dispatch(new[] { e });
    }

    /// <summary>Clears every active alert, snooze and maintenance entry belonging to a removed host.</summary>
    public void RemoveHost(Guid hostId)
    {
        _engine.RemoveHost(hostId);
        lock (_external) _external.Remove(hostId);
        lock (SettingsLock)
        {
            Settings.SnoozedUntil.Remove(hostId);
            Settings.MaintenanceUntil.Remove(hostId);
        }
        _dispatcher?.TryEnqueue(() =>
        {
            App.Notifications?.ForgetHost(hostId);
            for (int i = Recent.Count - 1; i >= 0; i--)
                if (Recent[i].Event.HostId == hostId) Recent.RemoveAt(i);
            RefreshActive();
        });
    }

    public void ClearExternal(Guid id)
    {
        lock (_external) _external.Remove(id);
        _dispatcher?.TryEnqueue(RefreshActive);
    }

    /// <summary>True when any active alert (metric rule or external source) is critical; drives the red sidebar badge.</summary>
    public bool HasActiveCritical()
    {
        lock (_external)
            if (_external.Values.Any(e => e.Severity == AlertSeverity.Critical)) return true;
        AlertRule[] rules;
        lock (SettingsLock) rules = Settings.Rules.Where(r => r.Severity == AlertSeverity.Critical).ToArray();
        return rules.Any(r => _engine.IsRuleActive(r.Id));
    }

    public IReadOnlyList<AlertEvent> ActiveExternalSnapshot()
    {
        lock (_external) return _external.Values.ToArray();
    }

    /// <summary>
    /// Re-announces still-active domain, DDNS and ACME alerts at the configured reminder interval.
    /// Snoozed/maintained sources and metric/monitor alerts are deliberately excluded.
    /// </summary>
    public void ReannounceExternal()
    {
        int minutes;
        lock (SettingsLock) minutes = Math.Max(0, Settings.ReminderMinutes);
        if (minutes == 0) return;
        TimeSpan interval = TimeSpan.FromMinutes(minutes);
        DateTimeOffset now = DateTimeOffset.UtcNow;
        AlertEvent[] reminders;
        lock (_external)
        {
            reminders = _external.Values
                .Where(e => e.RuleName is "Domain expiry" or "DDNS" or "ACME")
                .Where(e => now - e.TimeUtc >= interval)
                .Where(e => !IsSnoozed(e.HostId) && !IsUnderMaintenance(e.HostId))
                .Select(e => e with { TimeUtc = now })
                .ToArray();
            foreach (AlertEvent reminder in reminders) _external[reminder.HostId] = reminder;
        }
        if (reminders.Length > 0) Dispatch(reminders);
    }

    private void RefreshActive()
    {
        lock (_external) ActiveCount = _engine.ActiveCount() + _external.Count;
        App.Tray?.SetAlertCount(ActiveCount);
    }

    private void Dispatch(IReadOnlyList<AlertEvent> events)
    {
        foreach (AlertEvent e in events)
        {
            _activity.Append(new ActivityEntry(e.TimeUtc, e.HostName, $"Alert {e.Kind}: {e.RuleName}", e.Kind == AlertEventKind.Resolved, null, 0, e.Message));
            Notify(e);
        }

        _dispatcher?.TryEnqueue(() =>
        {
            foreach (AlertEvent e in events)
            {
                Recent.Insert(0, new AlertEventItem(e));
                while (Recent.Count > 100) Recent.RemoveAt(Recent.Count - 1);
            }

            RefreshActive();
        });
    }

    public bool IsActive(AlertRule rule, Guid hostId) => _engine.IsActive(rule.Id, hostId);

    private void Notify(AlertEvent e)
    {
        NotifyDecision d;
        lock (SettingsLock) d = _policy.Decide(e, Settings, DateTimeOffset.UtcNow);
        bool monitor = e.RuleName == "Monitor";
        string text = $"{e.HostName}: {e.Message}";
        if (e.Kind == AlertEventKind.Fired)
            AppLog.Warn(monitor ? "Monitor" : "Alert", monitor ? LogEvents.MonitorDown : LogEvents.AlertFired, text);
        else
            AppLog.Info(monitor ? "Monitor" : "Alert", monitor ? LogEvents.MonitorUp : LogEvents.AlertResolved, text);
        string prefix = e.Kind == AlertEventKind.Fired ? (e.Severity == AlertSeverity.Critical ? "🔴" : "🟠") : "✅";
        // Desktop toasts come only from NotificationHub (attention model); this path keeps webhook/channel delivery.
        if (d.Webhook) _ = DeliverAsync($"{prefix} {e.Message}", e.Severity, e.Message);
    }

    public bool IsSnoozed(Guid hostId)
    {
        lock (SettingsLock) return Settings.SnoozedUntil.TryGetValue(hostId, out DateTimeOffset t) && t > DateTimeOffset.UtcNow;
    }

    public void Snooze(Guid hostId, TimeSpan? duration)
    {
        lock (SettingsLock)
        {
            if (duration is null) Settings.SnoozedUntil.Remove(hostId);
            else Settings.SnoozedUntil[hostId] = DateTimeOffset.UtcNow + duration.Value;
        }

        Save();
    }

    public bool IsUnderMaintenance(Guid hostId)
    {
        lock (SettingsLock) return Settings.MaintenanceUntil.TryGetValue(hostId, out DateTimeOffset t) && t > DateTimeOffset.UtcNow;
    }

    /// <summary>One-click maintenance window (e.g. 30m/2h) muting monitor + metric alerts during planned work.</summary>
    public void StartMaintenance(Guid hostId, TimeSpan duration)
    {
        lock (SettingsLock) Settings.MaintenanceUntil[hostId] = DateTimeOffset.UtcNow + duration;
        Save();
    }

    public void EndMaintenance(Guid hostId)
    {
        lock (SettingsLock) Settings.MaintenanceUntil.Remove(hostId);
        Save();
    }

    public void AddRule(AlertRule rule)
    {
        lock (SettingsLock) Settings.Rules.Add(rule);
    }

    public void RemoveRule(AlertRule rule)
    {
        lock (SettingsLock) Settings.Rules.Remove(rule);
    }

    public void AddChannel(NotificationChannel channel)
    {
        lock (SettingsLock) Settings.Channels.Add(channel);
    }

    public void RemoveChannel(NotificationChannel channel)
    {
        lock (SettingsLock) Settings.Channels.Remove(channel);
    }

    public NotificationChannel[] SnapshotChannels()
    {
        lock (SettingsLock) return Settings.Channels.ToArray();
    }

    /// <summary>Sends a free-form message to the configured webhook channels (desktop toasts come from NotificationHub).</summary>
    public void NotifyText(string message)
    {
        _ = SendLocked($"⚠️ {message}", AlertSeverity.Critical);
    }

    public Task<bool> SendTestAsync()
    {
        _dispatcher?.TryEnqueue(() => App.Notifications?.SendTest());
        return SendLocked("✅ OpsDesk test notification", AlertSeverity.Critical);
    }
}
