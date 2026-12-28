using System.Text.Json;
using OpsDesk.Core.Models;

namespace OpsDesk.Core.Alerts;

/// <summary>Evaluates rules against each metrics frame. A rule fires once its breach has lasted ForSeconds and resolves when it clears.</summary>
public sealed class AlertEngine
{
    internal const double MinResolveSeconds = 60;

    /// <summary>When positive, a critical alert that is still active is re-announced this often. Zero disables reminders.</summary>
    private TimeSpan _reminderInterval;
    public TimeSpan ReminderInterval
    {
        get => _reminderInterval;
        set
        {
            // Host streams evaluate concurrently, and the Rust engine allows one caller at a time.
            lock (_gate)
            {
                _reminderInterval=value;
                NativeInterop.RustCore.AlertEngineSetReminder(_native,value.Ticks);
            }
        }
    }
    private readonly NativeInterop.RustCore.AlertEngineHandle _native=NativeInterop.RustCore.AlertEngineNew();
    private readonly Lock _gate = new();

    public IReadOnlyList<AlertEvent> Evaluate(string hostName, HostMetrics m, IEnumerable<AlertRule> rules)
    {
        List<AlertEvent> events = [];
        AlertRule[] ruleList = [.. rules];
        lock (_gate)
        {
            var rulesJson=ruleList.Select(rule=>new{id=rule.Id.ToString("D"),name=rule.Name,metric=(int)rule.Metric,threshold=rule.Threshold,for_seconds=rule.ForSeconds,host_id=rule.HostId?.ToString("D"),enabled=rule.Enabled,severity=(int)rule.Severity});
            double disk=m.Disks.Count>0?m.Disks.Max(d=>d.UsagePercent):0;
            string native=NativeInterop.RustCore.AlertEngineEvaluate(_native,hostName,m.HostId,m.TimestampUtc.UtcTicks,m.IsOnline,m.CpuUsagePercent,m.MemoryUsagePercent,disk,m.LoadAverage1,JsonSerializer.Serialize(rulesJson));
            using JsonDocument doc=JsonDocument.Parse(native);
            foreach(JsonElement e in doc.RootElement.EnumerateArray())events.Add(new AlertEvent(Guid.Parse(e.GetProperty("rule_id").GetString()!),e.GetProperty("rule_name").GetString()??"",Guid.Parse(e.GetProperty("host_id").GetString()!),e.GetProperty("host_name").GetString()??"",(AlertEventKind)e.GetProperty("kind").GetInt32(),e.GetProperty("value").GetDouble(),e.GetProperty("message").GetString()??"",new DateTimeOffset(e.GetProperty("time_ticks").GetInt64(),TimeSpan.Zero),(AlertSeverity)e.GetProperty("severity").GetInt32()));
        }

        return events;
    }

    /// <summary>Drops all rule state for a host that was removed, so its alerts no longer count as active.</summary>
    public void RemoveHost(Guid hostId)
    {
        lock (_gate) NativeInterop.RustCore.AlertEngineRemoveHost(_native,hostId);
    }

    public bool IsActive(Guid ruleId, Guid hostId)
    {
        lock (_gate) return NativeInterop.RustCore.AlertEngineIsActive(_native,ruleId,hostId);
    }

    /// <summary>True when the rule is currently firing for any host.</summary>
    public bool IsRuleActive(Guid ruleId)
    {
        lock (_gate) return NativeInterop.RustCore.AlertEngineIsRuleActive(_native,ruleId);
    }

    public int ActiveCount()
    {
        lock (_gate) return NativeInterop.RustCore.AlertEngineActiveCount(_native);
    }
}
