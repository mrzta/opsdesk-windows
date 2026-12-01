using OpsDesk.Core.Models;

namespace OpsDesk.Core.Alerts;

/// <summary>Evaluates rules against each metrics frame. A rule fires once its breach has lasted ForSeconds and resolves when it clears.</summary>
public sealed class AlertEngine
{
    private sealed class State
    {
        public DateTimeOffset? BreachSince;
        public DateTimeOffset? ClearSince;
        public bool Active;
        public DateTimeOffset? FiredAt;
        public DateTimeOffset? LastRemind;
    }

    internal const double MinResolveSeconds = 60;

    /// <summary>When positive, a critical alert that is still active is re-announced this often. Zero disables reminders.</summary>
    public TimeSpan ReminderInterval { get; set; }

    private static string Elapsed(TimeSpan t) => t.TotalHours >= 1 ? $"{(int)t.TotalHours}h {t.Minutes}m" : $"{Math.Max(1, (int)t.TotalMinutes)}m";

    private readonly Dictionary<(Guid Rule, Guid Host), State> _states = [];
    private readonly Lock _gate = new();

    public IReadOnlyList<AlertEvent> Evaluate(string hostName, HostMetrics m, IEnumerable<AlertRule> rules)
    {
        List<AlertEvent> events = [];
        AlertRule[] ruleList = [.. rules];
        lock (_gate)
        {
            // Drop state for rules that were deleted or disabled so it can't leak or resurrect a stale "active" flag.
            HashSet<Guid> live = [.. ruleList.Where(r => r.Enabled && (r.HostId is null || r.HostId == m.HostId)).Select(r => r.Id)];
            foreach ((Guid Rule, Guid Host) key in _states.Keys.Where(k => k.Host == m.HostId && !live.Contains(k.Rule)).ToList())
                _states.Remove(key);

            foreach (AlertRule rule in ruleList)
            {
                if (!rule.Enabled || (rule.HostId is { } id && id != m.HostId)) continue;

                // Usage metrics are meaningless for an unreachable host; only the offline rule applies.
                bool offlineRule = rule.Metric == AlertMetric.HostOffline;
                if (!m.IsOnline && !offlineRule) continue;

                double value = ValueOf(rule.Metric, m);
                bool breaching = offlineRule ? !m.IsOnline : value > rule.Threshold;

                if (!_states.TryGetValue((rule.Id, m.HostId), out State? s))
                    _states[(rule.Id, m.HostId)] = s = new State();

                if (breaching)
                {
                    s.ClearSince = null;
                    s.BreachSince ??= m.TimestampUtc;
                    if (!s.Active && (m.TimestampUtc - s.BreachSince.Value).TotalSeconds >= rule.ForSeconds)
                    {
                        s.Active = true;
                        s.FiredAt = s.LastRemind = m.TimestampUtc;
                        events.Add(new AlertEvent(rule.Id, rule.Name, m.HostId, hostName, AlertEventKind.Fired, value,
                            $"{hostName}: {rule.Name} ({Describe(rule, value)})", m.TimestampUtc, rule.Severity));
                    }
                    else if (s.Active && rule.Severity == AlertSeverity.Critical && ReminderInterval > TimeSpan.Zero
                             && s.LastRemind is { } lastRemind && m.TimestampUtc - lastRemind >= ReminderInterval)
                    {
                        s.LastRemind = m.TimestampUtc;
                        events.Add(new AlertEvent(rule.Id, rule.Name, m.HostId, hostName, AlertEventKind.Fired, value,
                            $"{hostName}: {rule.Name} still active after {Elapsed(m.TimestampUtc - (s.FiredAt ?? lastRemind))}", m.TimestampUtc, rule.Severity));
                    }
                }
                else
                {
                    s.BreachSince = null;
                    if (s.Active)
                    {
                        // A single dip below the threshold is noise (the dashboard shows a smoothed value); resolve only once it stays clear.
                        s.ClearSince ??= m.TimestampUtc;
                        if ((m.TimestampUtc - s.ClearSince.Value).TotalSeconds >= Math.Max(MinResolveSeconds, rule.ForSeconds))
                        {
                            s.Active = false;
                            s.ClearSince = null;
                            events.Add(new AlertEvent(rule.Id, rule.Name, m.HostId, hostName, AlertEventKind.Resolved, value,
                                $"{hostName}: {rule.Name} resolved", m.TimestampUtc, rule.Severity));
                        }
                    }
                }
            }
        }

        return events;
    }

    /// <summary>Drops all rule state for a host that was removed, so its alerts no longer count as active.</summary>
    public void RemoveHost(Guid hostId)
    {
        lock (_gate)
        {
            foreach ((Guid Rule, Guid Host) key in _states.Keys.Where(k => k.Host == hostId).ToList())
                _states.Remove(key);
        }
    }

    public bool IsActive(Guid ruleId, Guid hostId)
    {
        lock (_gate) return _states.TryGetValue((ruleId, hostId), out State? s) && s.Active;
    }

    /// <summary>True when the rule is currently firing for any host.</summary>
    public bool IsRuleActive(Guid ruleId)
    {
        lock (_gate) return _states.Any(kv => kv.Key.Rule == ruleId && kv.Value.Active);
    }

    public int ActiveCount()
    {
        lock (_gate) return _states.Values.Count(s => s.Active);
    }

    private static double ValueOf(AlertMetric metric, HostMetrics m) => metric switch
    {
        AlertMetric.Cpu => m.CpuUsagePercent,
        AlertMetric.Memory => m.MemoryUsagePercent,
        AlertMetric.Disk => m.Disks.Count > 0 ? m.Disks.Max(d => d.UsagePercent) : 0,
        AlertMetric.Load1 => m.LoadAverage1,
        _ => 0
    };

    private static string Describe(AlertRule rule, double value) => rule.Metric == AlertMetric.HostOffline
        ? "unreachable"
        : $"{rule.Metric} {value:0.#}{(rule.Metric == AlertMetric.Load1 ? "" : "%")} > {rule.Threshold:0.#}";
}
