using System.Text.Json.Serialization;
using OpsDesk.Core.Notifications;

namespace OpsDesk.Core.Alerts;

public enum AlertMetric
{
    Cpu,
    Memory,
    Disk,
    Load1,
    HostOffline
}

public enum AlertSeverity
{
    Info,
    Warning,
    Critical
}

public sealed class AlertRule
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = string.Empty;
    public AlertMetric Metric { get; set; }
    public double Threshold { get; set; }
    public int ForSeconds { get; set; }
    public Guid? HostId { get; set; }
    public bool Enabled { get; set; } = true;
    public AlertSeverity Severity { get; set; } = AlertSeverity.Warning;

    /// <summary>"Disk > 90% for 60s".</summary>
    public string Describe() =>
        NotificationCore.Call(null, "describeRule", new() { Rule = this }, NotificationCoreJson.Default.NoticeRequest, NotificationCoreJson.Default.String)!;
}

public sealed class AlertSettings
{
    /// <summary>Closing the window hides it to the tray so monitoring, alerts and schedules keep running.</summary>
    public bool RunInBackground { get; set; } = true;
    public string WebhookUrl { get; set; } = string.Empty;
    public AlertSeverity WebhookMinSeverity { get; set; } = AlertSeverity.Warning;

    /// <summary>Extra typed destinations (Pushover, Matrix, authenticated ntfy, ...). Each has its own minimum severity.</summary>
    public List<NotificationChannel> Channels { get; set; } = [];

    /// <summary>The legacy single webhook plus every usable channel, as send targets.</summary>
    public IEnumerable<NotificationChannel> Targets()
    {
        if (!string.IsNullOrWhiteSpace(WebhookUrl))
            yield return new NotificationChannel { Name = "Webhook", Url = WebhookUrl, MinSeverity = WebhookMinSeverity };
        foreach (NotificationChannel c in Channels)
            if (c.IsUsable) yield return c;
    }

    /// <summary>A rule that re-fires within this window of its last notification is logged but not notified again.</summary>
    public int CooldownMinutes { get; set; } = 10;

    /// <summary>Critical alerts that stay active are re-announced this often (minutes). 0 turns reminders off.</summary>
    public int ReminderMinutes { get; set; } = 120;
    public bool QuietHoursEnabled { get; set; }
    public int QuietStartHour { get; set; } = 23;
    public int QuietEndHour { get; set; } = 7;

    /// <summary>Hosts (and monitors) whose notifications are muted until the given time.</summary>
    public Dictionary<Guid, DateTimeOffset> SnoozedUntil { get; set; } = [];

    /// <summary>Planned maintenance windows (reboots/upgrades). Mutes monitor + metric alerts until the given time.</summary>
    public Dictionary<Guid, DateTimeOffset> MaintenanceUntil { get; set; } = [];
    public List<AlertRule> Rules { get; set; } = DefaultRules();

    public static List<AlertRule> DefaultRules() =>
    [
        new() { Name = "Host unreachable", Metric = AlertMetric.HostOffline, ForSeconds = 60, Severity = AlertSeverity.Critical },
        new() { Name = "High CPU", Metric = AlertMetric.Cpu, Threshold = 90, ForSeconds = 300 },
        new() { Name = "High memory", Metric = AlertMetric.Memory, Threshold = 90, ForSeconds = 300 },
        new() { Name = "Disk nearly full", Metric = AlertMetric.Disk, Threshold = 90, ForSeconds = 60, Severity = AlertSeverity.Critical }
    ];
}

public enum AlertEventKind
{
    Fired,
    Resolved
}

public sealed record AlertEvent(
    Guid RuleId,
    string RuleName,
    Guid HostId,
    string HostName,
    AlertEventKind Kind,
    double Value,
    string Message,
    DateTimeOffset TimeUtc,
    AlertSeverity Severity = AlertSeverity.Warning);

[JsonSourceGenerationOptions(WriteIndented = true, PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase, UseStringEnumConverter = true)]
[JsonSerializable(typeof(AlertSettings))]
internal sealed partial class AlertsJsonContext : JsonSerializerContext;
