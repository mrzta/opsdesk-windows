using OpsDesk.Core.Alerts;
using OpsDesk.Core.History;
using OpsDesk.Core.Models;
using Xunit;

namespace OpsDesk.Core.Tests;

public sealed class AlertAndHistoryTests
{
    private static HostMetrics Frame(Guid host, DateTimeOffset t, double cpu = 10, bool online = true) => new()
    {
        HostId = host,
        TimestampUtc = t,
        IsOnline = online,
        CpuUsagePercent = cpu
    };

    [Fact]
    public void Alert_FiresOnlyAfterBreachLastsForSeconds_ThenResolves()
    {
        AlertEngine engine = new();
        Guid host = Guid.NewGuid();
        AlertRule rule = new() { Name = "High CPU", Metric = AlertMetric.Cpu, Threshold = 90, ForSeconds = 30 };
        DateTimeOffset t0 = DateTimeOffset.UtcNow;

        Assert.Empty(engine.Evaluate("h", Frame(host, t0, 95), [rule]));
        Assert.Empty(engine.Evaluate("h", Frame(host, t0.AddSeconds(20), 95), [rule]));

        IReadOnlyList<AlertEvent> fired = engine.Evaluate("h", Frame(host, t0.AddSeconds(31), 96), [rule]);
        Assert.Equal(AlertEventKind.Fired, Assert.Single(fired).Kind);
        Assert.Empty(engine.Evaluate("h", Frame(host, t0.AddSeconds(40), 97), [rule]));

        // A brief dip is not a resolve; a re-breach resets the clear timer.
        Assert.Empty(engine.Evaluate("h", Frame(host, t0.AddSeconds(50), 20), [rule]));
        Assert.Empty(engine.Evaluate("h", Frame(host, t0.AddSeconds(60), 96), [rule]));
        Assert.Empty(engine.Evaluate("h", Frame(host, t0.AddSeconds(70), 20), [rule]));
        Assert.Empty(engine.Evaluate("h", Frame(host, t0.AddSeconds(100), 20), [rule]));
        Assert.Equal(1, engine.ActiveCount());

        IReadOnlyList<AlertEvent> resolved = engine.Evaluate("h", Frame(host, t0.AddSeconds(131), 20), [rule]);
        Assert.Equal(AlertEventKind.Resolved, Assert.Single(resolved).Kind);
        Assert.Equal(0, engine.ActiveCount());
    }

    [Fact]
    public void Alert_BriefSpike_DoesNotFire()
    {
        AlertEngine engine = new();
        Guid host = Guid.NewGuid();
        AlertRule rule = new() { Metric = AlertMetric.Cpu, Threshold = 90, ForSeconds = 30 };
        DateTimeOffset t0 = DateTimeOffset.UtcNow;

        engine.Evaluate("h", Frame(host, t0, 95), [rule]);
        engine.Evaluate("h", Frame(host, t0.AddSeconds(10), 10), [rule]);
        Assert.Empty(engine.Evaluate("h", Frame(host, t0.AddSeconds(45), 95), [rule]));
    }

    [Fact]
    public void Alert_OfflineRuleFires_AndUsageRulesIgnoreOfflineHosts()
    {
        AlertEngine engine = new();
        Guid host = Guid.NewGuid();
        AlertRule offline = new() { Name = "Down", Metric = AlertMetric.HostOffline, ForSeconds = 0 };
        AlertRule cpu = new() { Name = "CPU", Metric = AlertMetric.Cpu, Threshold = 1, ForSeconds = 0 };

        IReadOnlyList<AlertEvent> events = engine.Evaluate("h", Frame(host, DateTimeOffset.UtcNow, 99, online: false), [offline, cpu]);
        Assert.Equal("Down", Assert.Single(events).RuleName);
    }

    [Fact]
    public void Alert_CriticalOffline_RemindsWhileStillDown()
    {
        AlertEngine engine = new() { ReminderInterval = TimeSpan.FromMinutes(120) };
        Guid host = Guid.NewGuid();
        AlertRule offline = new() { Name = "Down", Metric = AlertMetric.HostOffline, ForSeconds = 0, Severity = AlertSeverity.Critical };
        DateTimeOffset t0 = DateTimeOffset.UtcNow;

        Assert.Single(engine.Evaluate("h", Frame(host, t0, online: false), [offline]));
        Assert.Empty(engine.Evaluate("h", Frame(host, t0.AddMinutes(60), online: false), [offline]));

        AlertEvent reminder = Assert.Single(engine.Evaluate("h", Frame(host, t0.AddMinutes(121), online: false), [offline]));
        Assert.Equal(AlertEventKind.Fired, reminder.Kind);
        Assert.Contains("still active after 2h", reminder.Message);
        Assert.Empty(engine.Evaluate("h", Frame(host, t0.AddMinutes(180), online: false), [offline]));
    }

    [Fact]
    public void Alert_NoReminderWhenDisabledOrNotCritical()
    {
        Guid host = Guid.NewGuid();
        DateTimeOffset t0 = DateTimeOffset.UtcNow;
        AlertRule critical = new() { Metric = AlertMetric.HostOffline, ForSeconds = 0, Severity = AlertSeverity.Critical };
        AlertEngine off = new();
        off.Evaluate("h", Frame(host, t0, online: false), [critical]);
        Assert.Empty(off.Evaluate("h", Frame(host, t0.AddHours(5), online: false), [critical]));

        AlertRule warn = new() { Metric = AlertMetric.HostOffline, ForSeconds = 0, Severity = AlertSeverity.Warning };
        AlertEngine on = new() { ReminderInterval = TimeSpan.FromMinutes(30) };
        on.Evaluate("h", Frame(host, t0, online: false), [warn]);
        Assert.Empty(on.Evaluate("h", Frame(host, t0.AddHours(5), online: false), [warn]));
    }

    [Fact]
    public void History_DownsamplesPersistsAndReloads()
    {
        string dir = Path.Combine(Path.GetTempPath(), "opsdesk-hist-" + Guid.NewGuid().ToString("N"));
        try
        {
            Guid host = Guid.NewGuid();
            DateTimeOffset now = DateTimeOffset.UtcNow;
            MetricHistoryStore store = new(dir, TimeSpan.FromSeconds(60));
            store.Record(Frame(host, now.AddMinutes(-3), 10));
            store.Record(Frame(host, now.AddMinutes(-3).AddSeconds(5), 11));
            store.Record(Frame(host, now.AddMinutes(-1), 30));

            Assert.Equal(2, store.Query(host, TimeSpan.FromHours(1)).Count);
            Assert.Equal(2, new MetricHistoryStore(dir, TimeSpan.FromSeconds(60)).Query(host, TimeSpan.FromHours(1)).Count);
            Assert.Single(store.Query(host, TimeSpan.FromMinutes(2)));
        }
        finally
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, true);
        }
    }

    [Fact]
    public void History_KeepsAMonthByDefault_AndPrunesWhenRetentionShrinks()
    {
        string dir = Path.Combine(Path.GetTempPath(), "opsdesk-hist-" + Guid.NewGuid().ToString("N"));
        try
        {
            Guid host = Guid.NewGuid();
            DateTimeOffset now = DateTimeOffset.UtcNow;
            TimeSpan retention = TimeSpan.FromDays(60);
            MetricHistoryStore store = new(dir, TimeSpan.FromSeconds(60), () => retention);
            store.Record(Frame(host, now.AddDays(-45), 10));
            store.Record(Frame(host, now.AddDays(-20), 20));
            store.Record(Frame(host, now.AddMinutes(-5), 30));
            Assert.Equal(3, store.Query(host, TimeSpan.FromDays(90)).Count);

            retention = TimeSpan.FromDays(30);
            Assert.Equal(1, store.Prune());
            Assert.Equal(2, new MetricHistoryStore(dir, TimeSpan.FromSeconds(60)).Query(host, TimeSpan.FromDays(90)).Count);
        }
        finally
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, true);
        }
    }

    [Fact]
    public void Retention_DefaultsToAMonth_ClampsAndPersists()
    {
        string path = Path.Combine(Path.GetTempPath(), "opsdesk-ret-" + Guid.NewGuid().ToString("N") + ".json");
        try
        {
            OpsDesk.Core.Storage.RetentionStore store = new(path);
            Assert.Equal(TimeSpan.FromDays(30), store.Settings.Metrics);
            Assert.Equal(TimeSpan.FromDays(30), store.Settings.Monitors);
            Assert.Equal(TimeSpan.FromDays(30), store.Settings.Activity);

            store.Settings.MetricsDays = 90;
            store.Settings.ActivityDays = 1;
            store.Save();
            OpsDesk.Core.Storage.RetentionStore reloaded = new(path);
            Assert.Equal(90, reloaded.Settings.MetricsDays);
            Assert.Equal(OpsDesk.Core.Storage.RetentionSettings.MinDays, reloaded.Settings.ActivityDays);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void ActivityLog_DropsEntriesOlderThanRetention()
    {
        string path = Path.Combine(Path.GetTempPath(), "opsdesk-act-" + Guid.NewGuid().ToString("N") + ".jsonl");
        try
        {
            OpsDesk.Core.Activity.ActivityLog log = new(path, retention: () => TimeSpan.FromDays(30));
            log.Append(new(DateTimeOffset.UtcNow.AddDays(-40), "h", "old", true, 0, 1, ""));
            log.Append(new(DateTimeOffset.UtcNow.AddDays(-5), "h", "recent", true, 0, 1, ""));
            Assert.Equal(1, log.Prune());
            Assert.Equal("recent", Assert.Single(new OpsDesk.Core.Activity.ActivityLog(path).Recent()).Action);
        }
        finally
        {
            File.Delete(path);
        }
    }
}
