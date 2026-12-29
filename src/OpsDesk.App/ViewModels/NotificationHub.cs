using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using OpsDesk.Core.Activity;
using OpsDesk.Core.Alerts;
using OpsDesk.Core.Certificates;
using OpsDesk.Core.Logging;
using OpsDesk.Core.Monitoring;
using OpsDesk.Core.Notifications;
using OpsDesk.Core.Security;

namespace OpsDesk.App.ViewModels;

/// <summary>
/// The only source of desktop notifications. Every few seconds it gathers the state of hosts, monitors, certificates, jobs and host keys,
/// lets <see cref="NotificationPlanner"/> decide, and carries out the result. It also handles clicks and keeps the taskbar badge current.
/// </summary>
public sealed class NotificationHub
{
    private readonly WindowsNotificationService _service;
    private readonly NotificationPlanner _planner;
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromSeconds(3) };
    private readonly Dictionary<string, NoticeHostKey> _hostKeyChanges = [];
    private DispatcherQueue? _dispatcher;
    private bool _locked;
    private bool _networkDown;
    private int _badge = -1;
    private ToastCommand? _pending;

    public NotificationSettingsStore Store { get; } = new();

    public NotificationHub(WindowsNotificationService service)
    {
        _service = service;
        _planner = new NotificationPlanner(() => Store.Settings, Store.LoadRemembered());
        _service.Invoked += cmd => Dispatch(() => Handle(cmd));
    }

    public INotificationService Service => _service;

    public bool IsNetworkDown => _networkDown;

    /// <summary>Monitoring was paused (app closed, PC asleep, network lost): summarise what is down once, never replay.</summary>
    public void BeginCatchUp() => _planner.BeginCatchUp(DateTimeOffset.UtcNow);

    public void AcknowledgeIncident(Guid incidentId) => _planner.Acknowledge($"incident:{incidentId:N}");

    public void SnoozeIncident(Guid incidentId, DateTimeOffset until) => _planner.Snooze($"incident:{incidentId:N}", until);

    /// <summary>A toast click that arrived before the window existed (cold start); handled once the shell is ready.</summary>
    public void QueueLaunchCommand(ToastCommand? cmd)
    {
        if (cmd is not null) _pending = cmd;
    }

    public void Start(DispatcherQueue dispatcher)
    {
        _dispatcher = dispatcher;
        try
        {
            Windows.Networking.Connectivity.NetworkInformation.NetworkStatusChanged += _ => RefreshNetwork();
        }
        catch (Exception ex) { AppLog.Warn("Toast", LogEvents.ActionFailed, "Lock/network watch unavailable: " + ex.Message); }
        RefreshNetwork();
        _timer.Tick += (_, _) => Tick();
        _timer.Start();
        if (_pending is { } p)
        {
            _pending = null;
            Handle(p);
        }
    }

    public void Stop()
    {
        _timer.Stop();
    }

    // The lock screen runs as LogonUI.exe; checking for it each tick avoids an extra package for session events.
    private static bool IsSessionLocked()
    {
        try
        {
            System.Diagnostics.Process[] p = System.Diagnostics.Process.GetProcessesByName("LogonUI");
            foreach (var x in p) x.Dispose();
            return p.Length > 0;
        }
        catch (Exception) { return false; }
    }

    private void RefreshNetwork()
    {
        try
        {
            var profile = Windows.Networking.Connectivity.NetworkInformation.GetInternetConnectionProfile();
            var level = profile?.GetNetworkConnectivityLevel() ?? Windows.Networking.Connectivity.NetworkConnectivityLevel.None;
            _networkDown = level == Windows.Networking.Connectivity.NetworkConnectivityLevel.None;
        }
        catch (Exception) { _networkDown = false; }
    }

    private void Dispatch(Action a)
    {
        if (_dispatcher is null) { a(); return; }
        _dispatcher.TryEnqueue(() => a());
    }

    private PlannerContext Context()
    {
        AlertSettings a = App.Alerts.Settings;
        bool quiet;
        lock (App.Alerts.SettingsLock)
            quiet = a.QuietHoursEnabled && NotificationPolicy.InQuietHours(DateTime.Now.Hour, a.QuietStartHour, a.QuietEndHour);
        return new PlannerContext(_locked, _networkDown, quiet, App.Alerts.MutedIds(DateTimeOffset.UtcNow));
    }

    private void Tick()
    {
        try
        {
            DateTimeOffset now = DateTimeOffset.UtcNow;
            _locked = IsSessionLocked();
            NotificationRound round = _planner.Evaluate(Collect(now), Context(), now);
            Execute(round.Commands);
            if (round.Badge != _badge)
            {
                _badge = round.Badge;
                _service.SetBadge(round.Badge);
            }
            if (round.Remembered is { } ids) Store.SaveRemembered(ids);
        }
        catch (Exception ex)
        {
            AppLog.Warn("Toast", LogEvents.ActionFailed, "Notification evaluation failed: " + ex.Message);
        }
    }

    private void Execute(IEnumerable<NotificationCommand> commands)
    {
        foreach (NotificationCommand command in commands) _service.Execute(command);
    }

    // ---- What the core needs to know ----

    private NoticeFacts Collect(DateTimeOffset now)
    {
        AlertRule[] rules;
        lock (App.Alerts.SettingsLock) rules = App.Alerts.Settings.Rules.Where(r => r.Enabled && r.Metric != AlertMetric.HostOffline).ToArray();

        var certificates = new List<NoticeCertificate>();
        foreach (MonitorItem monitor in App.Monitors.Items.ToList())
            if (monitor.Definition.Enabled && !monitor.IsDemo && monitor.CertDays is { } days)
                certificates.Add(new(monitor.Definition.Id, CertHost(monitor.Definition), days, monitor.Definition.CertWarnDays));
        certificates.AddRange(App.CertWatch.Snapshot().Select(check => new NoticeCertificate(check.TargetId, check.Host, check.DaysLeft, App.CertWatch.WarnDays)));

        // The sets of a removed server are on no page any more, so nobody could end their warnings.
        HashSet<Guid> known = App.ViewModel.AllHosts.Select(host => host.Id).ToHashSet();
        List<OpsDesk.Core.Backups.BackupSet> sets = App.BackupSets.List().Where(set => !App.ViewModel.HostsLoaded || known.Contains(set.HostId)).ToList();

        NoticeHostKey[] hostKeys;
        lock (_hostKeyChanges) hostKeys = [.. _hostKeyChanges.Values];

        return new NoticeFacts
        {
            Hosts = App.ViewModel.AllHosts.Select(host => Describe(host, rules, now)).ToList(),
            Monitors = App.Monitors.NoticeFacts(),
            Certificates = certificates,
            FailedJobs = App.Attention.AllFailed(),
            HostKeys = hostKeys,
            Issues = OpsDesk.Core.Backups.BackupAttention.Collect(sets, id => App.BackupSets.LatestRun(id), now)
                .Concat(OpsDesk.Core.Dns.DnsZoneAttention.Notices(App.DnsHealth.All(), now,
                    health => App.Attention.AcceptedIds(OpsDesk.Core.Dns.DnsZoneAttention.RuleId(health.Provider, health.ZoneId)))).ToList(),
            Sources = sets.Select(set => set.Id.ToString("D"))
                .Concat(App.DnsHealth.All().Select(health => OpsDesk.Core.Dns.DnsZoneAttention.RuleId(health.Provider, health.ZoneId).ToString("D"))).ToList()
        };
    }

    private static NoticeHost Describe(HostCardViewModel host, AlertRule[] rules, DateTimeOffset now)
    {
        var facts = new NoticeHost(host.Id, host.Name, host.Config.Group ?? "", host.Config.Tags, host.Config.Enabled);
        if (!facts.Enabled) return facts;
        return facts with
        {
            Online = host.HasMetrics ? host.IsOnline : null,
            Unverified = host.IsUnverified,
            Alerts = rules.Where(rule => App.Alerts.IsActive(rule, host.Id)).ToList(),
            Containers = App.Containers.IssuesFor(host.Id),
            Security = App.Security.IssuesFor(host, now),
            Findings = App.SecurityPosture.GetReport(host.Id)?.Findings.Select(finding => new NoticeFinding(finding.Id, finding.Title, finding.Severity, finding.Penalty)).ToList(),
            Accepted = App.Attention.AcceptedIds(host.Id)
        };
    }

    private static string CertHost(MonitorDefinition d) =>
        Uri.TryCreate(d.Target, UriKind.Absolute, out Uri? u) ? u.Host : d.Target;

    // ---- Host-key prompt and jobs (fed by their owners) ----

    public void HostKeyChangePending(string host, int port, bool pending)
    {
        string key = $"{host.ToLowerInvariant()}:{port}";
        lock (_hostKeyChanges)
        {
            if (pending) _hostKeyChanges[key] = new(host, port, DateTimeOffset.UtcNow);
            else _hostKeyChanges.Remove(key);
        }
        // A host-key prompt blocks a connection: evaluate now rather than on the next tick.
        Dispatch(Tick);
    }

    public void JobProgress(string jobId, string title, int done, int total, string status) =>
        Dispatch(() => Execute(_planner.JobProgress(jobId, title, done, total, status, Context())));

    public void JobFinished(string jobId, string title, int failed, int total) =>
        Dispatch(() => Execute(_planner.JobFinished(jobId, title, failed, total, Context())));

    // ---- Clicks ----

    private void Handle(ToastCommand cmd)
    {
        MainWindow? window = App.MainWindowInstance;
        if (window is null)
        {
            _pending = cmd;
            return;
        }

        switch (cmd.Action)
        {
            case NoticeAction.Acknowledge:
                Acknowledge(cmd);
                return; // acknowledging does not need to open the window
            case NoticeAction.Snooze:
                Snooze(cmd, cmd.SnoozeFor ?? TimeSpan.FromHours(1));
                return;
        }

        object? parameter = cmd.Page == "monitors" ? Guid.TryParse(cmd.Parameter, out Guid monitor) ? monitor : null : cmd.Parameter;
        window.ShowAndNavigate(cmd.Page, parameter);
    }

    private static MonitorItem? Monitor(ToastCommand cmd) =>
        cmd.Kind == "monitor" && Guid.TryParse(cmd.Id, out Guid id) ? App.Monitors.Items.FirstOrDefault(m => m.Definition.Id == id) : null;

    private static void Acknowledge(ToastCommand cmd)
    {
        if (Monitor(cmd) is { OpenIncident: { } incident }) App.Monitors.Acknowledge(incident, "From a Windows notification");
    }

    private void Snooze(ToastCommand cmd, TimeSpan duration)
    {
        string span = duration.TotalHours >= 24 ? "1 day" : "1 hour";
        DateTimeOffset until = DateTimeOffset.UtcNow + duration;
        if (Monitor(cmd) is { OpenIncident: { } incident })
        {
            App.Monitors.Snooze(incident, duration, "From a Windows notification");
            return;
        }

        IReadOnlyList<string> about = cmd.Notice is { } notice ? _planner.SnoozeNotice(notice, until) : [];
        // Snoozing a host also keeps its alerts away from the message channels.
        foreach (HostCardViewModel host in App.ViewModel.AllHosts.Where(host => cmd.Kind == "fleet" ? host.HasMetrics && !host.IsOnline : cmd.Kind == "host" && cmd.Id == host.Id.ToString("D")).ToList())
            App.Alerts.Snooze(host.Id, duration);
        Log(about.Count == 1 ? about[0] : "Fleet", $"Notifications snoozed for {span}", "From a Windows notification");
    }

    private static void Log(string host, string action, string detail) =>
        App.Activity.Append(new ActivityEntry(DateTimeOffset.UtcNow, host, action, true, null, 0, detail));

    // ---- Settings page ----

    /// <summary>Sends one notification of each severity, bypassing timing rules.</summary>
    public void SendTest()
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        NoticeIssue Sample(NoticeKind kind, NoticeSeverity severity) => new($"test:{severity}", kind, severity, "opsdesk-test", "test-host",
            $"This is a test of {(severity == NoticeSeverity.Info ? "an" : "a")} {severity.ToString().ToLowerInvariant()} notification", "alerts", now, "Test");
        Preview(new[] { Sample(NoticeKind.HostUnreachable, NoticeSeverity.Critical), Sample(NoticeKind.MetricThreshold, NoticeSeverity.Warning), Sample(NoticeKind.Recovered, NoticeSeverity.Info) }, now);
        AppLog.Info("Toast", LogEvents.ActionOk, "Test notifications sent");
    }

    /// <summary>Shows these at once, also during quiet hours.</summary>
    private void Preview(IReadOnlyCollection<NoticeIssue> issues, DateTimeOffset now, bool summary = false) =>
        Execute(_planner.Preview(issues, Context() with { QuietHours = false }, now, summary).Select(toast => new ShowToast(toast)));

    /// <summary>Debug demo for the Data &amp; Backups toast (used by the screenshot check).</summary>
    public void FireBackupDemo()
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        var issue = new NoticeIssue("demo:backup-failed", NoticeKind.BackupFailed, NoticeSeverity.Critical, "demo-backup", "nightly · demo-backup-01",
            "Last backup failed: pg_dump exited 1 on umami-db", "backups", now.AddMinutes(-2));
        Preview(new[] { issue }, now);
    }

    /// <summary>Debug demo: one toast of every catalogue type plus a storm summary and a live progress toast, with demo names.</summary>
    public async Task FireDemoAsync()
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        var ctx = Context() with { QuietHours = false };
        Guid g = Guid.Parse("00000000-0000-0000-0000-0000000000d1");
        string host = $"host:{g:D}";
        NoticeIssue I(string id, NoticeKind k, NoticeSeverity s, string subj, string reason, string t, string? env = "Production") =>
            new("demo:" + id, k, s, "demo-" + id, subj, reason, t, now.AddMinutes(-2), env);
        NoticeIssue[] demo =
        [
            I("host", NoticeKind.HostUnreachable, NoticeSeverity.Critical, "web-01", "Not reachable over SSH", host),
            I("auth", NoticeKind.HostAuthFailed, NoticeSeverity.Critical, "db-01", "Can't connect or sign in. Check the address, port and credentials", host),
            I("hostkey", NoticeKind.HostKeyChanged, NoticeSeverity.Critical, "edge-01", "SSH host key changed. Review before connecting", "hostkey", null),
            I("monitor", NoticeKind.MonitorDown, NoticeSeverity.Critical, "shop (Http)", "Service down: HTTP 502 from this PC and from web-01", $"monitor:{g:D}", null),
            I("finding", NoticeKind.SecurityFinding, NoticeSeverity.Critical, "web-01", "Root password login enabled", $"finding:{g:D}/ssh-root-password"),
            I("cert7", NoticeKind.CertificateUrgent, NoticeSeverity.Critical, "example.com", "Certificate expires in 5 days", $"cert:{g:D}", null),
            I("cert21", NoticeKind.CertificateSoon, NoticeSeverity.Warning, "api.example.com", "Certificate expires in 18 days", $"cert:{g:D}", null),
            I("metric", NoticeKind.MetricThreshold, NoticeSeverity.Warning, "db-01", "Disk > 90% for 60s", host),
            I("containers", NoticeKind.ContainersUnhealthy, NoticeSeverity.Warning, "web-01", "2 containers stopped: shop-app, worker", "containers"),
            I("backup", NoticeKind.BackupFailed, NoticeSeverity.Critical, "nightly · demo-backup-01", "Last backup failed: pg_dump exited 1 on umami-db", "backups", null),
            I("backupstale", NoticeKind.BackupStale, NoticeSeverity.Warning, "nightly · demo-backup-02", "No successful snapshot in 3 d", "backups", null),
            I("restore", NoticeKind.BackupRestoreFailed, NoticeSeverity.Critical, "nightly · demo-backup-01", "The last test restore failed: pg_restore reported 3 errors", "backups", null),
        ];
        foreach (NoticeIssue i in demo)
        {
            Preview(new[] { i }, now);
            await Task.Delay(400);
        }
        NoticeIssue[] storm = [.. Enumerable.Range(1, 5).Select(n => I($"storm{n}", NoticeKind.HostUnreachable, NoticeSeverity.Critical, $"node-0{n}", "Not reachable over SSH", host, n % 2 == 0 ? "Lab" : "Production"))];
        Preview(storm, now, summary: true);

        using var demoPlanner = new NotificationPlanner(() => Store.Settings);
        string[] hosts = ["web-01", "web-02", "db-01", "edge-01", "backup-01"];
        for (int i = 0; i < hosts.Length; i++)
        {
            Execute(demoPlanner.JobProgress("demo", "Updating containers: shop stack", i, hosts.Length, $"Pulling images on {hosts[i]}", ctx));
            await Task.Delay(1500);
        }
        Execute(demoPlanner.JobFinished("demo", "Updating containers: shop stack", 1, hosts.Length, ctx));
    }
}
