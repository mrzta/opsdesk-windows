using System.Collections.ObjectModel;
using System.Globalization;
using System.Text;
using CommunityToolkit.Mvvm.ComponentModel;
using Microsoft.UI.Xaml;
using OpsDesk.Core.Activity;
using OpsDesk.Core.Alerts;
using OpsDesk.Core.Certificates;
using OpsDesk.Core.Logging;
using OpsDesk.Core.Monitoring;
using OpsDesk.Core.Notifications;

namespace OpsDesk.App.ViewModels;

public enum BeatKind
{
    Up,
    Degraded,
    Down,
    NoData,
    Maintenance
}

public sealed record BeatItem(BeatKind Kind, string Tooltip);

/// <summary>One monitor: definition, raw history (7 days, both vantages), incident state and the figures the list shows.</summary>
public sealed partial class MonitorItem : ObservableObject
{
    public MonitorItem(MonitorDefinition definition) => Definition = definition;

    public MonitorDefinition Definition { get; }
    public MonitorRuntime Runtime { get; } = new();

    /// <summary>Raw results, oldest first, PC and host vantages interleaved.</summary>
    public List<CheckResult> History { get; } = [];
    public List<MonitorBucket> Buckets { get; set; } = [];
    public IncidentTracker Tracker { get; set; } = new();
    public bool Checking { get; set; }
    public bool HostChecking { get; set; }
    public bool IsDemo { get; init; }

    public MonitorHealth Health { get; private set; } = MonitorHealth.Pending;
    public Diagnosis Diagnosis { get; private set; } = Diagnosis.Normal;
    public bool InMaintenance { get; private set; }
    public DateTimeOffset? MaintenanceUntil { get; private set; }
    public bool IsSlow { get; private set; }
    public double? Uptime24 { get; private set; }
    public double? Uptime7 { get; private set; }
    public double? Uptime30 { get; private set; }
    public int? P50 { get; private set; }
    public int? P95 { get; private set; }
    public double BudgetAllowedMin { get; private set; }
    public double BudgetRemainingMin { get; private set; }
    public int? CertDays { get; private set; }
    public CheckResult? LastPc { get; private set; }
    public CheckResult? LastHost { get; private set; }
    public IReadOnlyList<BeatItem> Beats { get; private set; } = [];
    public IReadOnlyList<int> Sparkline { get; private set; } = [];

    public Incident? OpenIncident => Tracker.Open;

    public int SortRank => Health switch
    {
        MonitorHealth.Down => 0,
        MonitorHealth.Degraded => 1,
        MonitorHealth.Pending => 3,
        MonitorHealth.Up => 4,
        MonitorHealth.Maintenance => 5,
        _ => 6
    };

    public string StatusWord => Health switch
    {
        MonitorHealth.Down => "Down",
        MonitorHealth.Degraded => IsSlow && OpenIncident is null ? "Slow" : "Degraded",
        MonitorHealth.Up => "Up",
        MonitorHealth.Paused => "Paused",
        MonitorHealth.Maintenance => "Maintenance",
        _ => "Pending"
    };

    /// <summary>Segoe Fluent glyph so status never relies on colour alone.</summary>
    public string StatusGlyph => Health switch
    {
        MonitorHealth.Down => "",
        MonitorHealth.Degraded => "",
        MonitorHealth.Up => "",
        MonitorHealth.Paused => "",
        MonitorHealth.Maintenance => "",
        _ => ""
    };

    public string TypeGlyph => Definition.Kind switch
    {
        MonitorKind.Http => "",
        MonitorKind.Keyword => "",
        MonitorKind.Tcp => "",
        MonitorKind.Ping => "",
        MonitorKind.Dns => "",
        _ => ""
    };

    public string TypeName => Definition.Kind switch
    {
        MonitorKind.Http => "HTTP",
        MonitorKind.Keyword => "Keyword",
        MonitorKind.Tcp => "TCP",
        MonitorKind.Ping => "Ping",
        MonitorKind.Dns => "DNS",
        _ => "Legacy"
    };

    public string TargetText => Definition.Describe();

    public static string Pct(double? v) => v is null ? "—" : v >= 99.995 ? "100%" : v.Value.ToString(v >= 99 ? "0.00" : "0.0", CultureInfo.InvariantCulture) + "%";

    public string UptimeText => $"{Pct(Uptime24)} · {Pct(Uptime7)} · {Pct(Uptime30)}";

    public bool Uptime30BelowSla => Uptime30 is { } u && u < Definition.SlaTarget;

    public string P95Text => P95 is { } p ? MonitorFormat.Ms(p) : "—";

    public string BudgetText => BudgetAllowedMin <= 0 ? "—" : $"{MonitorFormat.Minutes(BudgetRemainingMin)} left this month";

    public string TlsBadge => CertDays is { } d ? (d < 0 ? "TLS expired" : $"TLS {d}d") : string.Empty;

    public string LastCheckText => Runtime.LastCheckUtc is { } t ? MonitorFormat.Relative(DateTimeOffset.UtcNow - t) : "never";

    public string LastCheckTooltip => Runtime.LastCheckUtc is { } t ? t.LocalDateTime.ToString("G", CultureInfo.CurrentCulture) : "Not checked yet";

    public string IntervalText => MonitorFormat.Interval(Definition.IntervalSeconds);

    public string DiagnosisText => OpenIncident is { } i ? MonitorDiagnosis.Label(i.Diagnosis) : IsSlow ? $"p95 {P95Text} over {MonitorFormat.Ms(Definition.DegradedP95Ms)}" : string.Empty;

    /// <summary>Recomputes every derived figure, then refreshes all bindings once.</summary>
    public void Refresh(IReadOnlyCollection<MonitorGap> gaps, IReadOnlyList<Incident> incidents, DateTimeOffset now, (bool On, DateTimeOffset? Until) maintenance)
    {
        LastPc = History.LastOrDefault(r => r.Vantage == CheckVantage.Pc);
        LastHost = History.LastOrDefault(r => r.Vantage == CheckVantage.Host);
        InMaintenance = maintenance.On;
        MaintenanceUntil = maintenance.Until;
        Uptime24 = MonitorStats.Uptime(History, Buckets, gaps, now.AddHours(-24));
        Uptime7 = MonitorStats.Uptime(History, Buckets, gaps, now.AddDays(-7));
        Uptime30 = MonitorStats.Uptime(History, Buckets, gaps, now.AddDays(-30));
        P50 = MonitorStats.LatencyPercentile(History, now.AddHours(-24), 50);
        P95 = MonitorStats.LatencyPercentile(History, now.AddHours(-24), 95);
        IsSlow = MonitorStats.IsSlow(History, Definition.DegradedP95Ms, now);
        var budget = MonitorStats.ErrorBudget(Definition.SlaTarget, incidents.Where(i => i.MonitorId == Definition.Id), gaps, now);
        BudgetAllowedMin = budget.AllowedMin;
        BudgetRemainingMin = budget.RemainingMin;
        CertDays = History.LastOrDefault(r => r.CertDaysLeft is not null)?.CertDaysLeft;

        Health = !Definition.Enabled ? MonitorHealth.Paused
            : InMaintenance ? MonitorHealth.Maintenance
            : OpenIncident is { } inc ? (inc.IsOutage ? MonitorHealth.Down : MonitorHealth.Degraded)
            : IsSlow ? MonitorHealth.Degraded
            : LastPc is null ? MonitorHealth.Pending
            : MonitorHealth.Up;
        Diagnosis = OpenIncident?.Diagnosis ?? Diagnosis.Normal;

        Beats = BuildBeats(gaps);
        Sparkline = History.Where(r => r.Vantage == CheckVantage.Pc && r.TimeUtc >= now.AddHours(-24) && r.Success && !r.Skipped)
            .GroupBy(r => r.TimeUtc.UtcTicks / TimeSpan.FromMinutes(30).Ticks)
            .OrderBy(g => g.Key).Select(g => (int)g.Average(r => r.LatencyMs)).ToList();
        OnPropertyChanged(string.Empty);
    }

    private List<BeatItem> BuildBeats(IReadOnlyCollection<MonitorGap> gaps)
    {
        List<CheckResult> pc = History.Where(r => r.Vantage == CheckVantage.Pc).TakeLast(90).ToList();
        var beats = new List<BeatItem>(pc.Count);
        foreach (CheckResult r in pc)
        {
            CheckResult? host = History.LastOrDefault(h => h.Vantage == CheckVantage.Host && h.TimeUtc <= r.TimeUtc.AddSeconds(30) && h.TimeUtc >= r.TimeUtc.AddSeconds(-30));
            BeatKind kind = r.Maintenance ? BeatKind.Maintenance
                : gaps.Any(g => g.Covers(r.TimeUtc)) ? BeatKind.NoData
                : !r.Success ? (host is { Success: true, Skipped: false } ? BeatKind.Degraded : BeatKind.Down)
                : host is { Success: false, Skipped: false } || r.LatencyMs > Definition.DegradedP95Ms ? BeatKind.Degraded
                : BeatKind.Up;
            string word = kind switch { BeatKind.Up => "Up", BeatKind.Degraded => "Degraded", BeatKind.Down => "Down", BeatKind.Maintenance => "Maintenance", _ => "No data" };
            var tip = new StringBuilder($"{r.TimeUtc.LocalDateTime:g} · {word}\nThis PC: {(r.Success ? "OK" : "Failed")} · {MonitorFormat.Ms(r.LatencyMs)} · {r.Message}");
            if (host is not null) tip.Append(host.Skipped ? "\nHost: skipped (host unreachable)" : $"\nHost: {(host.Success ? "OK" : "Failed")} · {MonitorFormat.Ms(host.LatencyMs)} · {host.Message}");
            beats.Add(new BeatItem(kind, tip.ToString()));
        }
        return beats;
    }
}

public static class MonitorFormat
{
    public static string Ms(int ms) => ms >= 1000 ? (ms / 1000.0).ToString("0.0#", CultureInfo.InvariantCulture) + " s" : $"{ms} ms";

    public static string Minutes(double m) => m >= 120 ? $"{m / 60:0.#} h" : m >= 1 ? $"{m:0} min" : $"{m * 60:0} s";

    public static string Relative(TimeSpan t) =>
        t < TimeSpan.FromSeconds(10) ? "just now"
        : t < TimeSpan.FromMinutes(1) ? $"{(int)t.TotalSeconds}s ago"
        : t < TimeSpan.FromHours(1) ? $"{(int)t.TotalMinutes}m ago"
        : t < TimeSpan.FromDays(1) ? $"{(int)t.TotalHours}h ago"
        : $"{(int)t.TotalDays}d ago";

    public static string Duration(TimeSpan t) =>
        t.TotalDays >= 1 ? $"{(int)t.TotalDays}d {t.Hours}h" : t.TotalHours >= 1 ? $"{(int)t.TotalHours}h {t.Minutes}m" : t.TotalMinutes >= 1 ? $"{(int)t.TotalMinutes}m" : $"{Math.Max(1, (int)t.TotalSeconds)}s";

    public static string Interval(int seconds) => seconds % 3600 == 0 ? $"every {seconds / 3600}h" : seconds % 60 == 0 ? $"every {seconds / 60}m" : $"every {seconds}s";
}

/// <summary>
/// Uptime monitors: schedules PC checks and (15 s later) host-side checks, tracks incidents, gaps, maintenance and SLA, persists
/// history, and feeds Alerts, notifications and the attention model.
/// </summary>
public sealed class MonitorService
{
    private static readonly TimeSpan HostStagger = TimeSpan.FromSeconds(15);
    private static readonly TimeSpan GapThreshold = TimeSpan.FromMinutes(2);
    private readonly MonitorStore _store;
    private readonly MonitorHistoryStore _history = new();
    private readonly MonitorSettings _settings;
    private readonly SemaphoreSlim _gate = new(8);
    private readonly SemaphoreSlim _hostGate = new(3);
    private DispatcherTimer? _timer;
    private DateTimeOffset _lastCompact = DateTimeOffset.MinValue;
    private DateTimeOffset _lastTick = DateTimeOffset.UtcNow;
    private DateTimeOffset _lastBeat = DateTimeOffset.MinValue;
    private DateTimeOffset? _networkDownSince;
    private bool _demo;

    public ObservableCollection<MonitorItem> Items { get; } = [];
    public List<Incident> Incidents { get; private set; } = [];
    public List<MonitorGap> Gaps { get; private set; } = [];
    public MonitorSettings Settings => _settings;

    /// <summary>Raised on the UI thread after any state change (list, incidents, health).</summary>
    public event Action? Changed;

    /// <summary>Banner text of the last tidy-up while it can still be undone.</summary>
    public string? MigrationSummary => _settings.MigrationBackupPath is null ? null : _settings.MigrationSummary;

    private static TimeSpan BucketKeep => App.Retention.Settings.Monitors;

    public MonitorService(MonitorStore store)
    {
        _store = store;
        _settings = store.Load();
    }

    public void Start()
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        Incidents = _history.LoadIncidents();
        Gaps = _history.LoadGaps(now - BucketKeep);
        if (_history.LastBeat() is { } last && now - last > GapThreshold)
            RecordGap(last, now, "OpsDesk was closed or the PC was asleep", catchUp: true);
        foreach (MonitorDefinition def in _settings.Monitors) Items.Add(CreateItem(def));

        _timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(5) };
        _timer.Tick += (_, _) => Tick();
        _timer.Start();
        Tick();
    }

    private MonitorItem CreateItem(MonitorDefinition def)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        MonitorItem item = new(def);
        item.History.AddRange(_store.LoadRetained(def.Id, MonitorHistoryStore.RawKeep));
        item.Buckets = _history.LoadBuckets(def.Id, now - BucketKeep);
        item.Tracker = new IncidentTracker(Incidents.FirstOrDefault(i => i.MonitorId == def.Id && i.IsOpen));
        if (item.History.LastOrDefault(r => r.Vantage == CheckVantage.Pc) is { } lastPc) item.Runtime.LastCheckUtc = lastPc.TimeUtc;
        Refresh(item, now);
        return item;
    }

    private void Refresh(MonitorItem item, DateTimeOffset now) => item.Refresh(Gaps, Incidents, now, MaintenanceFor(item, now));

    public (bool On, DateTimeOffset? Until) MaintenanceFor(MonitorItem item, DateTimeOffset now)
    {
        DateTimeOffset? until = null;
        foreach (MaintenanceWindow w in _settings.Maintenance)
            if (w.AppliesTo(item.Definition.Id, item.Definition.HostId) && w.ActiveAt(now) is { } occ)
                until = until is null || occ.End > until ? occ.End : until;
        // Host-level maintenance started from Host detail also covers its linked monitors.
        if (until is null && item.Definition.HostId is { } h && App.Alerts.IsUnderMaintenance(h)) until = now.AddMinutes(1);
        if (until is null && App.Alerts.IsUnderMaintenance(item.Definition.Id)) until = now.AddMinutes(1);
        return (until is not null, until);
    }

    // ---------------- CRUD (all logged to Activity) ----------------

    public void Add(MonitorDefinition def)
    {
        // Certificate expiry lives in Certs & DNS now: callers asking for a certificate monitor get a watched domain instead.
        if (def.Kind == MonitorKind.Certificate)
        {
            WatchCertificate(MonitorMigration.HostOf(def), def.Port == 0 ? 443 : def.Port);
            return;
        }
        if (def.HostId is null) def.HostId = MonitorMigration.MatchHost(def, HostRefs());
        _settings.Monitors.Add(def);
        Save();
        Items.Add(CreateItem(def));
        Log(def, "Monitor created", def.Describe());
        RaiseChanged();
        Tick();
    }

    public static void WatchCertificate(string host, int port)
    {
        if (string.IsNullOrWhiteSpace(host)) return;
        var store = new CertSettingsStore();
        CertSettings certs = store.Load();
        if (certs.Targets.Any(t => t.Host.Equals(host, StringComparison.OrdinalIgnoreCase) && t.Port == port)) return;
        certs.Targets.Add(new CertTarget { Host = host, Port = port });
        store.Save(certs);
        App.Activity.Append(new ActivityEntry(DateTimeOffset.UtcNow, host, "Certificate watched in Certs & DNS", true, null, 0, $"{host}:{port}"));
    }

    public void Update(MonitorItem item)
    {
        Save();
        item.Runtime.LastCheckUtc = null;
        Refresh(item, DateTimeOffset.UtcNow);
        Log(item.Definition, "Monitor edited", item.Definition.Describe());
        RaiseChanged();
        Tick();
    }

    public void Remove(MonitorItem item)
    {
        _settings.Monitors.Remove(item.Definition);
        _settings.Maintenance.RemoveAll(w => w.MonitorId == item.Definition.Id);
        Items.Remove(item);
        _store.DeleteHistory(item.Definition.Id);
        Incidents.RemoveAll(i => i.MonitorId == item.Definition.Id);
        SaveIncidents();
        App.Alerts.ClearExternal(item.Definition.Id);
        Save();
        Log(item.Definition, "Monitor deleted", "History deleted");
        RaiseChanged();
    }

    public MonitorDefinition Duplicate(MonitorItem item)
    {
        MonitorDefinition copy = item.Definition.Clone();
        copy.Id = Guid.NewGuid();
        copy.Name = item.Definition.Name + " (copy)";
        Add(copy);
        return copy;
    }

    public void SetEnabled(MonitorItem item, bool enabled)
    {
        item.Definition.Enabled = enabled;
        if (!enabled) App.Alerts.ClearExternal(item.Definition.Id);
        Save();
        Refresh(item, DateTimeOffset.UtcNow);
        Log(item.Definition, enabled ? "Monitor resumed" : "Monitor paused", "");
        RaiseChanged();
        if (enabled) Tick();
    }

    public void SetNotify(MonitorItem item, MonitorNotifyMode mode)
    {
        item.Definition.Notify = mode;
        Save();
        Log(item.Definition, "Monitor notifications changed", mode switch { MonitorNotifyMode.CriticalOnly => "Critical only", MonitorNotifyMode.Off => "Off", _ => "Default" });
        RaiseChanged();
    }

    public void AddMaintenance(MaintenanceWindow window)
    {
        _settings.Maintenance.Add(window);
        Save();
        string scope = window.MonitorId is { } m ? Items.FirstOrDefault(i => i.Definition.Id == m)?.Definition.Name ?? "monitor" : "host monitors";
        App.Activity.Append(new ActivityEntry(DateTimeOffset.UtcNow, scope, "Maintenance window added",
            true, null, 0, $"{window.StartUtc.LocalDateTime:g} for {window.DurationMinutes} min{(window.Recurrence == MaintenanceRecurrence.None ? "" : ", " + window.Recurrence.ToString().ToLowerInvariant())}"));
        foreach (MonitorItem i in Items) Refresh(i, DateTimeOffset.UtcNow);
        RaiseChanged();
    }

    public void CheckNow(MonitorItem item)
    {
        item.Runtime.LastCheckUtc = null;
        Tick();
    }

    public void Acknowledge(Incident incident, string source)
    {
        incident.AcknowledgedUtc = DateTimeOffset.UtcNow;
        SaveIncidents();
        App.Notifications?.AcknowledgeIncident(incident.Id);
        string name = Items.FirstOrDefault(i => i.Definition.Id == incident.MonitorId)?.Definition.Name ?? "monitor";
        App.Activity.Append(new ActivityEntry(DateTimeOffset.UtcNow, name, "Incident acknowledged", true, null, 0, source));
        RaiseChanged();
    }

    public void Snooze(Incident incident, TimeSpan duration, string source)
    {
        incident.SnoozedUntilUtc = DateTimeOffset.UtcNow + duration;
        SaveIncidents();
        App.Notifications?.SnoozeIncident(incident.Id, incident.SnoozedUntilUtc.Value);
        string name = Items.FirstOrDefault(i => i.Definition.Id == incident.MonitorId)?.Definition.Name ?? "monitor";
        App.Activity.Append(new ActivityEntry(DateTimeOffset.UtcNow, name, $"Incident snoozed for {MonitorFormat.Duration(duration)}", true, null, 0, source));
        RaiseChanged();
    }

    public void SetNote(Incident incident, string note)
    {
        incident.Note = note.Length > 500 ? note[..500] : note;
        SaveIncidents();
        RaiseChanged();
    }

    /// <summary>Writes raw results of one monitor as CSV (no response bodies).</summary>
    public static string ExportCsv(MonitorItem item)
    {
        var sb = new StringBuilder("time_utc,vantage,status,latency_ms,http_status,maintenance,cause\n");
        foreach (CheckResult r in item.History)
        {
            string status = r.Skipped ? "skipped" : r.Success ? "up" : "down";
            string cause = r.Message.Replace("\"", "\"\"");
            sb.Append(CultureInfo.InvariantCulture, $"{r.TimeUtc:O},{r.Vantage.ToString().ToLowerInvariant()},{status},{r.LatencyMs},{r.HttpStatus},{(r.Maintenance ? 1 : 0)},\"{cause}\"\n");
        }
        return sb.ToString();
    }

    public void PruneHistory()
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        _lastCompact = now;
        foreach (MonitorItem item in Items.ToList())
        {
            if (item.IsDemo) continue;
            _history.Compact(item.Definition.Id, item.Definition.DegradedP95Ms, BucketKeep, now, Gaps);
            item.Buckets = _history.LoadBuckets(item.Definition.Id, now - BucketKeep);
            int stale = item.History.FindIndex(r => r.TimeUtc >= now - MonitorHistoryStore.RawKeep);
            if (stale > 0) item.History.RemoveRange(0, stale);
        }
        Gaps = _history.LoadGaps(now - BucketKeep);
        SaveIncidents();
    }

    public long HistoryDiskBytes() => _store.DiskBytes();

    private void Save()
    {
        if (!_demo) _store.Save(_settings);
    }

    private void SaveIncidents()
    {
        if (!_demo) _history.SaveIncidents(Incidents, DateTimeOffset.UtcNow - BucketKeep);
    }

    private static void Log(MonitorDefinition d, string action, string detail) =>
        App.Activity.Append(new ActivityEntry(DateTimeOffset.UtcNow, d.Name, action, true, null, 0, MonitorDefinition.SafeTarget(detail)));

    private void RaiseChanged() => Changed?.Invoke();

    // ---------------- Migration ----------------

    public static List<MonitorHostRef> HostRefs() =>
        App.ViewModel.AllHosts.Select(h => new MonitorHostRef(h.Id, h.Name, h.Config.Hostname, h.Config.Port)).ToList();

    /// <summary>Runs the one-time tidy-up after hosts are loaded. Backs up first and logs the backup path in Activity.</summary>
    public void RunMigrationIfNeeded()
    {
        if (_demo || _settings.MigrationVersion >= MonitorMigration.CurrentVersion) return;
        try
        {
            MigrationPlan plan = MonitorMigration.Plan(_settings, HostRefs());
            if (plan.IsEmpty)
            {
                _settings.MigrationVersion = MonitorMigration.CurrentVersion;
                Save();
                return;
            }
            string backup = MonitorMigration.Backup(OpsDesk.Core.AppDataPaths.Root, DateTimeOffset.UtcNow);
            var certStore = new CertSettingsStore();
            CertSettings certs = certStore.Load();
            MonitorMigration.Apply(_settings, certs, plan);
            certStore.Save(certs);
            _settings.MigrationBackupPath = backup;
            _settings.MigrationSummary = plan.Summary();
            Save();
            foreach (MonitorDefinition gone in plan.CertificateMoves.Concat(plan.SshRemovals))
            {
                if (Items.FirstOrDefault(i => i.Definition.Id == gone.Id) is { } it) Items.Remove(it);
                App.Alerts.ClearExternal(gone.Id);
            }
            foreach (MonitorItem it in Items) Refresh(it, DateTimeOffset.UtcNow);
            App.Activity.Append(new ActivityEntry(DateTimeOffset.UtcNow, "Monitors", "Monitors tidied up", true, null, 0,
                $"{plan.Summary()} Backup: {backup}"));
            AppLog.Info("Monitor", LogEvents.ActionOk, $"Monitor migration applied: {plan.Summary()}");
            RaiseChanged();
        }
        catch (Exception ex)
        {
            AppLog.Warn("Monitor", LogEvents.ActionFailed, "Monitor migration failed, nothing was changed: " + ex.Message);
        }
    }

    /// <summary>Restores monitors.json and certs.json from the tidy-up backup; the tidy-up does not run again.</summary>
    public string? UndoMigration()
    {
        if (_settings.MigrationBackupPath is not { } backup) return "There is nothing to undo.";
        try
        {
            MonitorMigration.Undo(OpsDesk.Core.AppDataPaths.Root, backup);
            MonitorSettings restored = _store.Load();
            _settings.Monitors.Clear();
            _settings.Monitors.AddRange(restored.Monitors);
            _settings.Maintenance.Clear();
            _settings.Maintenance.AddRange(restored.Maintenance);
            _settings.MigrationVersion = MonitorMigration.CurrentVersion;
            _settings.MigrationBackupPath = null;
            _settings.MigrationSummary = null;
            Save();
            Items.Clear();
            foreach (MonitorDefinition def in _settings.Monitors) Items.Add(CreateItem(def));
            App.Activity.Append(new ActivityEntry(DateTimeOffset.UtcNow, "Monitors", "Monitor tidy-up undone", true, null, 0, $"Restored from {backup}"));
            RaiseChanged();
            return null;
        }
        catch (Exception ex)
        {
            AppLog.Warn("Monitor", LogEvents.ActionFailed, "Undoing the monitor tidy-up failed: " + ex.Message);
            return ex.Message;
        }
    }

    public void DismissMigrationBanner()
    {
        _settings.MigrationBackupPath = null;
        _settings.MigrationSummary = null;
        Save();
        RaiseChanged();
    }

    // ---------------- Scheduling ----------------

    private void RecordGap(DateTimeOffset start, DateTimeOffset end, string reason, bool catchUp)
    {
        var gap = new MonitorGap(start, end, reason);
        Gaps.Add(gap);
        if (!_demo) _history.AppendGap(gap);
        if (catchUp) App.Notifications?.BeginCatchUp();
        AppLog.Info("Monitor", LogEvents.ActionOk, $"Monitoring gap {start.LocalDateTime:t}–{end.LocalDateTime:t}: {reason}");
    }

    public MonitorGap? LastGap => Gaps.Where(g => g.MonitorId is null).OrderByDescending(g => g.EndUtc).FirstOrDefault();

    private void Tick()
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        // A long silence between 5 s ticks means the PC slept (or the process was suspended).
        if (now - _lastTick > GapThreshold) RecordGap(_lastTick, now, "PC was asleep", catchUp: true);
        _lastTick = now;
        if (!_demo && now - _lastBeat > TimeSpan.FromSeconds(60)) { _history.Beat(now); _lastBeat = now; }
        if (now - _lastCompact > TimeSpan.FromHours(6)) PruneHistory();

        bool offline = App.Notifications?.IsNetworkDown == true;
        if (offline) { _networkDownSince ??= now; return; }
        if (_networkDownSince is { } since)
        {
            if (now - since > TimeSpan.FromSeconds(30)) RecordGap(since, now, "Network lost on this PC", catchUp: true);
            _networkDownSince = null;
        }

        foreach (MonitorItem item in Items.ToList())
        {
            if (item.IsDemo || item.Checking || !MonitorLogic.IsDue(item.Definition, item.Runtime, now)) continue;
            item.Checking = true;
            _ = RunAsync(item);
        }
    }

    private async Task RunAsync(MonitorItem item)
    {
        try { await RunCoreAsync(item); }
        catch (Exception ex)
        {
            AppLog.Warn("Monitor", LogEvents.ActionFailed, $"Check of '{item.Definition.Name}' failed: {ex.Message}");
        }
        finally { item.Checking = false; }
    }

    private async Task RunCoreAsync(MonitorItem item)
    {
        CheckResult result;
        await _gate.WaitAsync();
        try { result = await MonitorChecker.RunAsync(item.Definition); }
        finally { _gate.Release(); }

        item.Checking = false;
        if (!Items.Contains(item) || !item.Definition.Enabled) return;
        item.Runtime.LastCheckUtc = result.TimeUtc;
        Record(item, result);

        if (item.Definition.DualVantage && !item.HostChecking)
        {
            item.HostChecking = true;
            _ = RunHostCheckAsync(item);
        }
    }

    private async Task RunHostCheckAsync(MonitorItem item)
    {
        try
        {
            await Task.Delay(HostStagger);
            if (!Items.Contains(item) || !item.Definition.Enabled) return;
            HostCardViewModel? host = App.ViewModel.AllHosts.FirstOrDefault(h => h.Id == item.Definition.HostId);
            DateTimeOffset at = DateTimeOffset.UtcNow;
            CheckResult result;
            string? cmd = HostSideCheck.Command(item.Definition);
            if (cmd is null) return;
            if (host is null || !host.Config.Enabled || (host.HasMetrics && !host.IsOnline))
            {
                result = HostSideCheck.Parse(item.Definition, null, at, sshFailed: true);
            }
            else
            {
                await _hostGate.WaitAsync();
                try
                {
                    var r = await App.ConnectorRegistry.ExecuteCommandAsync(host.Config.Clone(), cmd, TimeSpan.FromSeconds(Math.Clamp(item.Definition.TimeoutSeconds, 1, 60) + 15));
                    result = HostSideCheck.Parse(item.Definition, r.StdOut, at, sshFailed: !r.Success && !r.StdOut.Contains(HostSideCheck.Tag, StringComparison.Ordinal));
                }
                finally { _hostGate.Release(); }
            }
            if (Items.Contains(item)) Record(item, result);
        }
        catch (Exception ex)
        {
            AppLog.Info("Monitor", LogEvents.ActionFailed, $"Host-side check of '{item.Definition.Name}' failed: {ex.Message}");
        }
        finally { item.HostChecking = false; }
    }

    private void Record(MonitorItem item, CheckResult result)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        bool maint = MaintenanceFor(item, now).On;
        if (maint) result = result with { Maintenance = true };
        item.History.Add(result);
        int stale = item.History.FindIndex(r => r.TimeUtc >= now - MonitorHistoryStore.RawKeep);
        if (stale > 0) item.History.RemoveRange(0, stale);
        if (!item.IsDemo) _store.Append(item.Definition.Id, result);

        Incident? before = item.Tracker.Open;
        IncidentChange change = item.Tracker.Apply(item.Definition.Id, result);
        switch (change)
        {
            case IncidentChange.Opened:
                Incidents.Add(item.Tracker.Open!);
                SaveIncidents();
                Publish(item, item.Tracker.Open!, AlertEventKind.Fired);
                break;
            case IncidentChange.Updated:
                SaveIncidents();
                Publish(item, item.Tracker.Open!, AlertEventKind.Fired);
                break;
            case IncidentChange.Closed:
                SaveIncidents();
                if (before is not null) Publish(item, before, AlertEventKind.Resolved);
                break;
        }
        Refresh(item, now);
        RaiseChanged();
    }

    // In-app Alerts centre + webhook channels. Desktop toasts come from NotificationHub (same incident id as the tag).
    private static void Publish(MonitorItem item, Incident incident, AlertEventKind kind)
    {
        string message = kind == AlertEventKind.Fired
            ? $"{(incident.IsOutage ? "Down" : "Degraded")}: {item.Definition.Name} · {MonitorDiagnosis.Label(incident.Diagnosis)} · {incident.FirstCause}"
            : $"Recovered: {item.Definition.Name} · back up after {MonitorFormat.Duration(incident.Duration(DateTimeOffset.UtcNow))}";
        App.Alerts.Publish(new AlertEvent(item.Definition.Id, "Monitor", item.Definition.Id, item.Definition.Name, kind,
            incident.PeakLatencyMs, message, DateTimeOffset.UtcNow, incident.IsOutage ? AlertSeverity.Critical : AlertSeverity.Warning));
    }

    // ---------------- Attention / notifications ----------------

    private static bool Muted(MonitorItem i) => !i.Definition.Enabled || i.InMaintenance;

    /// <summary>Linked-monitor facts for Fleet triage of one host.</summary>
    public (int Down, string? DownReason, int Degraded, string? DegradedReason) FactsFor(Guid hostId)
    {
        var linked = Items.Where(i => i.Definition.HostId == hostId && !Muted(i)).ToList();
        var down = linked.Where(i => i.Health == MonitorHealth.Down).ToList();
        var degraded = linked.Where(i => i.Health == MonitorHealth.Degraded).ToList();
        return (down.Count, down.FirstOrDefault() is { } d ? $"{d.Definition.Name} down · {MonitorDiagnosis.Label(d.Diagnosis)}" : null,
            degraded.Count, degraded.FirstOrDefault() is { } g ? $"{g.Definition.Name} {g.StatusWord.ToLowerInvariant()}" : null);
    }

    public string? HostSummary(Guid hostId)
    {
        var linked = Items.Where(i => i.Definition.HostId == hostId).ToList();
        if (linked.Count == 0) return null;
        int down = linked.Count(i => i.Health == MonitorHealth.Down), deg = linked.Count(i => i.Health == MonitorHealth.Degraded);
        int up = linked.Count(i => i.Health == MonitorHealth.Up);
        var parts = new List<string> { $"{up} up" };
        if (down > 0) parts.Add($"{down} down");
        if (deg > 0) parts.Add($"{deg} degraded");
        return $"Monitors: {string.Join(" · ", parts)}";
    }

    /// <summary>The monitor part of the unified attention model, as notification issues.</summary>
    public List<NoticeIssue> NoticeIssues(DateTimeOffset now, Func<Guid, (string Group, string? Env, bool Prod)> hostInfo)
    {
        var issues = new List<NoticeIssue>();
        NotificationSettings ns = App.Notifications.Store.Settings;
        foreach (MonitorItem i in Items.ToList())
        {
            if (Muted(i)) continue;
            MonitorDefinition d = i.Definition;
            (string group, string? env, bool prod) = d.HostId is { } h ? hostInfo(h) : ("monitor-" + d.Id.ToString("N")[..12], null, false);
            var target = new NoticeTarget("monitor", d.Id.ToString("D"));
            bool allow(NoticeSeverity s) => d.Notify switch { MonitorNotifyMode.Off => false, MonitorNotifyMode.CriticalOnly => s == NoticeSeverity.Critical, _ => true };

            if (i.OpenIncident is { } inc)
            {
                string diag = MonitorDiagnosis.Label(inc.Diagnosis);
                string since = MonitorFormat.Relative(now - inc.StartUtc).Replace(" ago", "");
                if (inc.IsOutage)
                    issues.Add(new($"incident:{inc.Id:N}", NoticeKind.MonitorDown, NoticeSeverity.Critical, group, d.Name,
                        $"{diag} · {inc.FirstCause} · since {since}", target, inc.StartUtc, env, prod, d.HostId ?? d.Id,
                        Title: $"Down: {d.Name}", RecoveredBody: $"Back up after {MonitorFormat.Duration(inc.Duration(now))}", Diagnosis: diag,
                        NotifyAllowed: allow(NoticeSeverity.Critical) && !(inc.SnoozedUntilUtc > now)));
                else
                {
                    string from = inc.Diagnosis == Diagnosis.LocalBinding ? "the host" : "this PC";
                    issues.Add(new($"incident:{inc.Id:N}", NoticeKind.MonitorDegraded, NoticeSeverity.Warning, group, d.Name,
                        $"Fails from {from} only · {diag}", target, inc.StartUtc, env, prod, d.HostId ?? d.Id,
                        Title: $"Degraded: {d.Name}", RecoveredBody: $"Back to normal after {MonitorFormat.Duration(inc.Duration(now))}", Diagnosis: diag,
                        NotifyAllowed: allow(NoticeSeverity.Warning) && !(inc.SnoozedUntilUtc > now)));
                }
            }
            else if (i.IsSlow)
            {
                issues.Add(new($"slow:{d.Id:N}", NoticeKind.MonitorSlow, NoticeSeverity.Warning, group, d.Name,
                    $"p95 {i.P95Text} over {MonitorFormat.Ms(d.DegradedP95Ms)} for 15 min", target, now, env, prod, d.HostId ?? d.Id,
                    Title: $"Slow: {d.Name}", RecoveredBody: "Response time is back to normal", NotifyAllowed: allow(NoticeSeverity.Warning)));
            }

            if (i.BudgetAllowedMin > 0 && i.BudgetRemainingMin < i.BudgetAllowedMin * ns.SlaRiskPercent / 100.0)
                issues.Add(new($"sla:{d.Id:N}:{now:yyyyMM}", NoticeKind.MonitorSlaRisk, NoticeSeverity.Warning, group, d.Name,
                    $"{MonitorFormat.Minutes(i.BudgetRemainingMin)} of error budget left this month", target, now, env, prod, d.HostId ?? d.Id,
                    Title: $"SLA at risk: {d.Name}", NotifyAllowed: allow(NoticeSeverity.Warning)));
        }
        return issues;
    }

    // ---------------- DEBUG state override ----------------

    /// <summary>Replaces the list with synthetic monitors in a given state (not saved, not checked). Debug builds only.</summary>
    public void LoadDemo(string state)
    {
        _demo = true;
        _timer?.Stop();
        Items.Clear();
        Incidents = [];
        Gaps = [];
        if (state == "empty") { RaiseChanged(); return; }
        DateTimeOffset now = DateTimeOffset.UtcNow;
        Guid? h1 = App.ViewModel.AllHosts.FirstOrDefault()?.Id;
        Guid? h2 = App.ViewModel.AllHosts.Skip(1).FirstOrDefault()?.Id ?? h1;
        var rnd = new Random(7);

        MonitorItem Make(string name, MonitorKind kind, string target, Guid? host, Func<int, (bool Ok, int Ms, bool? HostOk)> shape, int port = 0)
        {
            var def = new MonitorDefinition { Name = name, Kind = kind, Target = target, Port = port, HostId = host };
            var item = new MonitorItem(def) { IsDemo = true };
            for (int n = 120; n >= 0; n--)
            {
                DateTimeOffset at = now.AddMinutes(-n);
                (bool ok, int ms, bool? hostOk) = shape(n);
                CheckResult pc = new(at, ok, ms, ok ? (kind == MonitorKind.Tcp ? "Port open" : "HTTP 200") : "HTTP 502 Bad Gateway", CertDaysLeft: kind == MonitorKind.Http ? 79 : null, HttpStatus: ok ? 200 : 502);
                item.History.Add(pc);
                item.Tracker.Apply(def.Id, pc);
                if (hostOk is { } ho && def.DualVantage)
                {
                    CheckResult hr = new(at.AddSeconds(15), ho, ms / 3, ho ? "HTTP 200 from host" : "HTTP 502 from host", Vantage: CheckVantage.Host, HttpStatus: ho ? 200 : 502);
                    item.History.Add(hr);
                    item.Tracker.Apply(def.Id, hr);
                }
            }
            if (item.Tracker.Open is { } o) Incidents.Add(o);
            item.Runtime.LastCheckUtc = now.AddSeconds(-rnd.Next(5, 50));
            return item;
        }

        bool asleep(int n) => n is > 40 and < 55;
        var list = new List<MonitorItem>
        {
            Make("Shop", MonitorKind.Http, "https://shop.example.com", h1, n => (state != "down" || n > 3, 120 + rnd.Next(60), state != "down" || n > 3)),
            Make("API gateway", MonitorKind.Http, "https://api.example.com/health", h1, n => (true, state == "slow" ? 1400 + rnd.Next(400) : 180 + rnd.Next(80), state != "onevantage" || n > 3)),
            Make("Status page", MonitorKind.Keyword, "https://status.example.com", h1, n => (state != "degraded" || n > 3, 90 + rnd.Next(40), true)),
            Make("Postgres", MonitorKind.Tcp, "db.example.com", h2, n => (true, 4 + rnd.Next(4), true), 5432),
            Make("Docs", MonitorKind.Http, "https://docs.example.com", null, n => (n % 37 != 0, 200 + rnd.Next(100), null)),
            Make("Resolver", MonitorKind.Dns, "example.com", h2, n => (true, 20 + rnd.Next(10), true))
        };
        if (state == "storm")
            foreach (MonitorItem it in list.Take(5)) { it.History.Clear(); it.Tracker = new IncidentTracker(); for (int n = 4; n >= 0; n--) { var r = new CheckResult(now.AddMinutes(-n), false, 0, "Timed out after 10s"); it.History.Add(r); it.Tracker.Apply(it.Definition.Id, r); } if (it.Tracker.Open is { } o) Incidents.Add(o); }
        if (state == "gap") Gaps.Add(new MonitorGap(now.AddMinutes(-55), now.AddMinutes(-40), "PC was asleep"));
        if (state == "maintenance") _settings.Maintenance.Add(new MaintenanceWindow { MonitorId = list[0].Definition.Id, StartUtc = now.AddMinutes(-20), DurationMinutes = 90, Note = "Demo" });
        if (state == "sla")
        {
            Incident past = new() { MonitorId = list[0].Definition.Id, StartUtc = now.AddDays(-3), EndUtc = now.AddDays(-3).AddMinutes(38), Diagnosis = Diagnosis.ServiceDown, FirstCause = "HTTP 502" };
            Incidents.Add(past);
        }
        if (state == "gap") foreach (MonitorItem it in list) for (int n = it.History.Count - 1; n >= 0; n--) if (asleep((int)(now - it.History[n].TimeUtc).TotalMinutes)) it.History.RemoveAt(n);
        foreach (MonitorItem it in list) { Refresh(it, now); Items.Add(it); }
        RaiseChanged();
    }
}
