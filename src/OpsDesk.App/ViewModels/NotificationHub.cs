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
/// The only source of desktop notifications. Every few seconds it turns the attention state (hosts, monitors, security,
/// certificates, failed jobs, host-key changes) into <see cref="NoticeIssue"/>s, lets <see cref="NotificationPlanner"/> decide,
/// and executes the result through the platform service. It also routes toast clicks and keeps the taskbar badge current.
/// </summary>
public sealed class NotificationHub
{
    private readonly WindowsNotificationService _service;
    private readonly NotificationPlanner _planner;
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromSeconds(3) };
    private readonly Dictionary<string, DateTimeOffset> _firstSeen = [];
    private readonly Dictionary<string, (string Host, int Port, DateTimeOffset At)> _hostKeyChanges = [];
    private DispatcherQueue? _dispatcher;
    private bool _locked;
    private bool _networkDown;
    private int _badge = -1;
    private int _rememberedCount;
    private ToastCommand? _pending;

    public NotificationSettingsStore Store { get; } = new();

    public NotificationHub(WindowsNotificationService service)
    {
        _service = service;
        _planner = new NotificationPlanner(() => Store.Settings);
        _planner.Seed(Store.LoadRemembered());
        _rememberedCount = _planner.RememberedIds.Count;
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
        return new PlannerContext(_locked, _networkDown, quiet,
            i => i.HostId is { } id && (App.Alerts.IsSnoozed(id) || App.Alerts.IsUnderMaintenance(id)));
    }

    private void Tick()
    {
        try
        {
            DateTimeOffset now = DateTimeOffset.UtcNow;
            _locked = IsSessionLocked();
            List<NoticeIssue> issues = Collect(now);
            PlannerContext ctx = Context();
            foreach (NotificationCommand c in _planner.Evaluate(issues, ctx, now)) _service.Execute(c);

            int badge = NotificationPlanner.BadgeCount(issues, ctx);
            if (badge != _badge)
            {
                _badge = badge;
                _service.SetBadge(badge);
            }

            if (_planner.RememberedIds.Count != _rememberedCount)
            {
                _rememberedCount = _planner.RememberedIds.Count;
                Store.SaveRemembered(_planner.RememberedIds);
            }
        }
        catch (Exception ex)
        {
            AppLog.Warn("Toast", LogEvents.ActionFailed, "Notification evaluation failed: " + ex.Message);
        }
    }

    // ---- Attention → issues ----

    private DateTimeOffset Since(string id, DateTimeOffset now)
    {
        if (!_firstSeen.TryGetValue(id, out DateTimeOffset at)) _firstSeen[id] = at = now;
        return at;
    }

    private static bool IsProduction(OpsDesk.Core.Models.HostConfig c) =>
        string.Equals(c.Group, "Production", StringComparison.OrdinalIgnoreCase) ||
        c.Tags.Any(t => t.Equals("prod", StringComparison.OrdinalIgnoreCase) || t.Equals("production", StringComparison.OrdinalIgnoreCase));

    private static string? Env(OpsDesk.Core.Models.HostConfig c) =>
        string.IsNullOrWhiteSpace(c.Group) || c.Group.Equals("Default", StringComparison.OrdinalIgnoreCase) ? null : c.Group;

    private List<NoticeIssue> Collect(DateTimeOffset now)
    {
        var issues = new List<NoticeIssue>();
        var hosts = App.ViewModel.AllHosts.Where(h => h.Config.Enabled).ToList();

        AlertRule[] metricRules;
        lock (App.Alerts.SettingsLock) metricRules = App.Alerts.Settings.Rules.Where(r => r.Enabled && r.Metric != AlertMetric.HostOffline).ToArray();

        foreach (HostCardViewModel h in hosts)
        {
            var target = new NoticeTarget("host", h.Id.ToString("D"));
            bool prod = IsProduction(h.Config);
            string? env = Env(h.Config);
            string group = "host-" + h.Id.ToString("N")[..12];

            if (h.HasMetrics && !h.IsOnline)
            {
                if (h.IsUnverified)
                {
                    string id = $"host-auth:{h.Id:N}";
                    issues.Add(new(id, NoticeKind.HostAuthFailed, NoticeSeverity.Critical, group, h.Name,
                        "Can't connect or sign in. Check the address, port and credentials", target, Since(id, now), env, prod, h.Id));
                }
                else
                {
                    string id = $"host-down:{h.Id:N}";
                    issues.Add(new(id, NoticeKind.HostUnreachable, NoticeSeverity.Critical, group, h.Name,
                        "Not reachable over SSH", target, Since(id, now), env, prod, h.Id));
                }
            }

            foreach (AlertRule r in metricRules)
            {
                if (!App.Alerts.IsActive(r, h.Id)) continue;
                string id = $"metric:{r.Id:N}:{h.Id:N}";
                issues.Add(new(id, NoticeKind.MetricThreshold, NoticeSeverity.Warning, group, h.Name, r.Describe(), target, Since(id, now), env, prod, h.Id));
            }

            if (App.Containers.IssuesFor(h.Id) is { Count: > 0 } containerIssues)
            {
                foreach (OpsDesk.Core.Containers.ContainerIssue ci in containerIssues)
                {
                    string id = $"container:{h.Id:N}:{ci.ContainerName}:{ci.Kind}";
                    issues.Add(new(id, NoticeKind.ContainersUnhealthy,
                        ci.Severity == OpsDesk.Core.Containers.ContainerSeverity.Critical ? NoticeSeverity.Critical : NoticeSeverity.Warning,
                        group, h.Name, ci.Detail, NoticeTarget.Page("containers"), Since(id, now), env, prod, h.Id));
                }
            }

            if (App.Security.IssuesFor(h, now) is { Count: > 0 } secIssues)
            {
                foreach (OpsDesk.Core.Security.SecurityIntel.SecurityIssue si in secIssues)
                {
                    string id = $"secposture:{h.Id:N}:{si.Tag}";
                    issues.Add(new(id, NoticeKind.SecurityPosture,
                        si.Severity == OpsDesk.Core.Security.SecSeverity.Critical ? NoticeSeverity.Critical : si.Severity == OpsDesk.Core.Security.SecSeverity.Warning ? NoticeSeverity.Warning : NoticeSeverity.Info,
                        group, h.Name, si.Title, NoticeTarget.Page("security"), Since(id, now), env, prod, h.Id));
                }
            }

            if (App.SecurityPosture.GetReport(h.Id) is { } report)
            {
                IReadOnlySet<string> accepted = App.Attention.AcceptedIds(h.Id);
                foreach (SecurityFinding f in report.Findings.Where(f => f.Severity == FindingSeverity.Critical && f.Penalty > 0 && !accepted.Contains(f.Id)))
                {
                    string id = $"finding:{h.Id:N}:{f.Id}";
                    bool safeId = f.Id.Length <= 64 && f.Id.All(ch => char.IsAsciiLetterOrDigit(ch) || ch is '.' or '_' or '-');
                    var ft = safeId ? new NoticeTarget("finding", $"{h.Id:D}/{f.Id}") : target;
                    issues.Add(new(id, NoticeKind.SecurityFinding, NoticeSeverity.Critical, group, h.Name, f.Title, ft, Since(id, now), env, prod, h.Id));
                }
            }
        }

        issues.AddRange(OpsDesk.Core.Backups.BackupAttention.Collect(App.BackupSets.List(), id => App.BackupSets.LatestRun(id), now));
        issues.AddRange(OpsDesk.Core.Dns.DnsZoneAttention.Notices(App.DnsHealth.All(), now,
            health => App.Attention.AcceptedIds(OpsDesk.Core.Dns.DnsZoneAttention.RuleId(health.Provider, health.ZoneId))));

        foreach (var job in App.Attention.AllFailed())
        {
            string id = $"jobfail:{job.Id:N}:{job.At.ToUnixTimeSeconds()}";
            HostCardViewModel? host = hosts.FirstOrDefault(h => h.Id == job.HostId);
            issues.Add(new(id, NoticeKind.JobFailed, NoticeSeverity.Warning, "host-" + job.HostId.ToString("N")[..12], job.HostName,
                $"{job.Job} failed", new NoticeTarget("host", job.HostId.ToString("D")), job.At,
                host is null ? null : Env(host.Config), host is not null && IsProduction(host.Config), job.HostId));
        }

        var certDomains = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        issues.AddRange(App.Monitors.NoticeIssues(now, HostInfo));
        foreach (MonitorItem m in App.Monitors.Items.ToList())
        {
            if (!m.Definition.Enabled || m.IsDemo) continue;
            if (m.CertDays is { } days)
                AddCert(issues, certDomains, CertHost(m.Definition), days, m.Definition.CertWarnDays, m.Definition.Id, now);
        }
        foreach (CertWatchService.CertCheck r in App.CertWatch.Snapshot())
            if (r.DaysLeft is { } d) AddCert(issues, certDomains, r.Host, d, App.CertWatch.WarnDays, r.TargetId, now);

        lock (_hostKeyChanges)
            foreach (var (key, change) in _hostKeyChanges)
                issues.Add(new($"hostkey:{key}", NoticeKind.HostKeyChanged, NoticeSeverity.Critical, "hostkey", change.Host,
                    "SSH host key changed. Review before connecting", NoticeTarget.Page("hostkey"), change.At));

        foreach (string stale in _firstSeen.Keys.Where(k => issues.All(i => i.Id != k)).ToList()) _firstSeen.Remove(stale);
        return issues;
    }

    private static (string Group, string? Env, bool Prod) HostInfo(Guid hostId)
    {
        HostCardViewModel? h = App.ViewModel.AllHosts.FirstOrDefault(x => x.Id == hostId);
        return ("host-" + hostId.ToString("N")[..12], h is null ? null : Env(h.Config), h is not null && IsProduction(h.Config));
    }

    private static string CertHost(MonitorDefinition d) =>
        Uri.TryCreate(d.Target, UriKind.Absolute, out Uri? u) ? u.Host : d.Target;

    private void AddCert(List<NoticeIssue> issues, HashSet<string> seen, string domain, int days, int warnDays, Guid sourceId, DateTimeOffset now)
    {
        if (string.IsNullOrWhiteSpace(domain) || !seen.Add(domain)) return;
        int soon = Math.Max(warnDays, 7);
        if (days >= soon) return;
        bool urgent = days < 7;
        string id = $"cert:{domain.ToLowerInvariant()}:{(urgent ? "urgent" : "soon")}";
        string reason = days < 0 ? "Certificate has expired" : days == 0 ? "Certificate expires today" : $"Certificate expires in {days} day{(days == 1 ? "" : "s")}";
        issues.Add(new(id, urgent ? NoticeKind.CertificateUrgent : NoticeKind.CertificateSoon, urgent ? NoticeSeverity.Critical : NoticeSeverity.Warning,
            "cert-" + domain.ToLowerInvariant(), domain, reason, new NoticeTarget("cert", sourceId.ToString("D")), Since(id, now)));
    }

    // ---- Host-key prompt and jobs (fed by their owners) ----

    public void HostKeyChangePending(string host, int port, bool pending)
    {
        string key = $"{host.ToLowerInvariant()}:{port}";
        lock (_hostKeyChanges)
        {
            if (pending) _hostKeyChanges[key] = (host, port, DateTimeOffset.UtcNow);
            else _hostKeyChanges.Remove(key);
        }
        // A host-key prompt blocks a connection: evaluate now rather than on the next tick.
        Dispatch(Tick);
    }

    public void JobProgress(string jobId, string title, int done, int total, string status) =>
        Dispatch(() => { foreach (var c in _planner.JobProgress(jobId, title, done, total, status, Context())) _service.Execute(c); });

    public void JobFinished(string jobId, string title, int failed, int total) =>
        Dispatch(() => { foreach (var c in _planner.JobFinished(jobId, title, failed, total, Context())) _service.Execute(c); });

    /// <summary>A host was removed: its notifications disappear without a "Recovered" notice.</summary>
    public void ForgetHost(Guid hostId) =>
        Dispatch(() => { foreach (var c in _planner.Forget(i => i.HostId == hostId)) _service.Execute(c); });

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
                Acknowledge(cmd.Target);
                return; // acknowledging from a toast does not need to open the window
            case NoticeAction.Snooze:
                Snooze(cmd.Target, cmd.SnoozeFor ?? TimeSpan.FromHours(1));
                return;
        }

        (string tag, object? param) = Route(cmd.Target);
        window.ShowAndNavigate(tag, param);
    }

    private static (string Tag, object? Param) Route(NoticeTarget t) => t.Kind switch
    {
        "host" => ("hostdetail", $"overview:{t.Id}"),
        "monitor" => ("monitors", Guid.TryParse(t.Id, out Guid mid) ? mid : null),
        "monitors" => ("monitors", null),
        "cert" or "network" => ("certs", null),
        "finding" => ("security", null),
        "security" => ("security", null),
        "containers" => ("containers", null),
        "backups" => ("backups", null),
        "jobs" => ("fleet", null),
        "fleet" => ("dashboard", null),
        "hostkey" => ("dashboard", null), // the trust prompt is its own window and comes forward with the app
        _ => ("alerts", null)
    };

    private void Acknowledge(NoticeTarget t)
    {
        if (t.Kind == "monitor" && Guid.TryParse(t.Id, out Guid mid) && App.Monitors.Items.FirstOrDefault(m => m.Definition.Id == mid) is { OpenIncident: { } inc })
            App.Monitors.Acknowledge(inc, "From a Windows notification");
    }

    private void Snooze(NoticeTarget t, TimeSpan duration)
    {
        string span = duration.TotalHours >= 24 ? "1 day" : "1 hour";
        if (t.Kind == "monitor" && Guid.TryParse(t.Id, out Guid mid) && App.Monitors.Items.FirstOrDefault(m => m.Definition.Id == mid) is { } item)
        {
            if (item.OpenIncident is { } inc) App.Monitors.Snooze(inc, duration, "From a Windows notification");
            else
            {
                _planner.Snooze($"slow:{mid:N}", DateTimeOffset.UtcNow + duration);
                Log(item.Definition.Name, $"Notifications snoozed for {span}", "From a Windows notification");
            }
        }
        else if (t.Kind == "host" && Guid.TryParse(t.Id, out Guid hid))
        {
            App.Alerts.Snooze(hid, duration);
            string name = App.ViewModel.AllHosts.FirstOrDefault(h => h.Id == hid)?.Name ?? "host";
            Log(name, $"Notifications snoozed for {span}", "From a Windows notification");
        }
        else if (t.Kind == "cert" && Guid.TryParse(t.Id, out _))
        {
            DateTimeOffset until = DateTimeOffset.UtcNow + duration;
            foreach (string id in _firstSeen.Keys.Where(k => k.StartsWith("cert:", StringComparison.Ordinal)).ToList()) _planner.Snooze(id, until);
            Log("Certificates", $"Certificate notifications snoozed for {span}", "From a Windows notification");
        }
        else if (t.Kind == "fleet")
        {
            foreach (HostCardViewModel h in App.ViewModel.AllHosts.Where(h => h.HasMetrics && !h.IsOnline)) App.Alerts.Snooze(h.Id, duration);
            Log("Fleet", $"Notifications for unreachable hosts snoozed for {span}", "From a Windows notification");
        }
    }

    private static void Log(string host, string action, string detail) =>
        App.Activity.Append(new ActivityEntry(DateTimeOffset.UtcNow, host, action, true, null, 0, detail));

    // ---- Settings page ----

    /// <summary>Sends one notification of each severity, bypassing timing rules.</summary>
    public void SendTest()
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        var ctx = Context() with { QuietHours = false };
        var target = NoticeTarget.Page("alerts");
        NoticeIssue[] samples =
        [
            new("test:critical", NoticeKind.HostUnreachable, NoticeSeverity.Critical, "opsdesk-test", "test-host", "This is a test of a critical notification", target, now, "Test"),
            new("test:warning", NoticeKind.MetricThreshold, NoticeSeverity.Warning, "opsdesk-test", "test-host", "This is a test of a warning notification", target, now, "Test"),
        ];
        foreach (NoticeIssue i in samples) _service.Execute(new ShowToast(_planner.Preview(i, ctx, now)));
        _service.Execute(new ShowToast(new ToastSpec(NotificationCatalogue.TagFor("test:info"), "opsdesk-test", NoticeKind.Recovered, NoticeSeverity.Info,
            "Info: test-host", "This is a test of an info notification · just now", "Test", [], ToastArgs.Build(NoticeAction.Open, target),
            Silent: !Store.Settings.SoundInfo, ExpiresAfter: TimeSpan.FromHours(1))));
        AppLog.Info("Toast", LogEvents.ActionOk, "Test notifications sent");
    }

    /// <summary>Debug demo for the Data &amp; Backups toast (used by the screenshot check).</summary>
    public void FireBackupDemo()
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        var issue = new NoticeIssue("demo:backup-failed", NoticeKind.BackupFailed, NoticeSeverity.Critical, "demo-backup", "nightly · demo-backup-01",
            "Last backup failed: pg_dump exited 1 on umami-db", NoticeTarget.Page("backups"), now.AddMinutes(-2));
        _service.Execute(new ShowToast(_planner.Preview(issue, Context() with { QuietHours = false }, now)));
    }

    /// <summary>Debug demo: one toast of every catalogue type plus a storm summary and a live progress toast, with demo names.</summary>
    public async Task FireDemoAsync()
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        var ctx = Context() with { QuietHours = false };
        Guid g = Guid.Parse("00000000-0000-0000-0000-0000000000d1");
        var host = new NoticeTarget("host", g.ToString("D"));
        NoticeIssue I(string id, NoticeKind k, NoticeSeverity s, string subj, string reason, NoticeTarget t, string? env = "Production") =>
            new("demo:" + id, k, s, "demo-" + id, subj, reason, t, now.AddMinutes(-2), env);
        NoticeIssue[] demo =
        [
            I("host", NoticeKind.HostUnreachable, NoticeSeverity.Critical, "web-01", "Not reachable over SSH", host),
            I("auth", NoticeKind.HostAuthFailed, NoticeSeverity.Critical, "db-01", "Can't connect or sign in. Check the address, port and credentials", host),
            I("hostkey", NoticeKind.HostKeyChanged, NoticeSeverity.Critical, "edge-01", "SSH host key changed. Review before connecting", NoticeTarget.Page("hostkey"), null),
            I("monitor", NoticeKind.MonitorDown, NoticeSeverity.Critical, "shop (Http)", "Service down: HTTP 502 from this PC and from web-01", new NoticeTarget("monitor", g.ToString("D")), null),
            I("finding", NoticeKind.SecurityFinding, NoticeSeverity.Critical, "web-01", "Root password login enabled", new NoticeTarget("finding", $"{g:D}/ssh-root-password")),
            I("cert7", NoticeKind.CertificateUrgent, NoticeSeverity.Critical, "example.com", "Certificate expires in 5 days", new NoticeTarget("cert", g.ToString("D")), null),
            I("cert21", NoticeKind.CertificateSoon, NoticeSeverity.Warning, "api.example.com", "Certificate expires in 18 days", new NoticeTarget("cert", g.ToString("D")), null),
            I("metric", NoticeKind.MetricThreshold, NoticeSeverity.Warning, "db-01", "Disk > 90% for 60s", host),
            I("containers", NoticeKind.ContainersUnhealthy, NoticeSeverity.Warning, "web-01", "2 containers stopped: shop-app, worker", NoticeTarget.Page("containers")),
            I("backup", NoticeKind.BackupFailed, NoticeSeverity.Critical, "nightly · demo-backup-01", "Last backup failed: pg_dump exited 1 on umami-db", NoticeTarget.Page("backups"), null),
            I("backupstale", NoticeKind.BackupStale, NoticeSeverity.Warning, "nightly · demo-backup-02", "No successful snapshot in 3 d", NoticeTarget.Page("backups"), null),
            I("restore", NoticeKind.BackupRestoreFailed, NoticeSeverity.Critical, "nightly · demo-backup-01", "The last test restore failed: pg_restore reported 3 errors", NoticeTarget.Page("backups"), null),
        ];
        foreach (NoticeIssue i in demo)
        {
            _service.Execute(new ShowToast(_planner.Preview(i, ctx, now)));
            await Task.Delay(400);
        }
        NoticeIssue[] storm = [.. Enumerable.Range(1, 5).Select(n => I($"storm{n}", NoticeKind.HostUnreachable, NoticeSeverity.Critical, $"node-0{n}", "Not reachable over SSH", host, n % 2 == 0 ? "Lab" : "Production"))];
        _service.Execute(new ShowToast(NotificationPlanner.PreviewStorm(Store.Settings, storm, ctx, now)));

        var demoPlanner = new NotificationPlanner(() => Store.Settings);
        string[] hosts = ["web-01", "web-02", "db-01", "edge-01", "backup-01"];
        for (int i = 0; i < hosts.Length; i++)
        {
            foreach (var c in demoPlanner.JobProgress("demo", "Updating containers: shop stack", i, hosts.Length, $"Pulling images on {hosts[i]}", ctx)) _service.Execute(c);
            await Task.Delay(1500);
        }
        foreach (var c in demoPlanner.JobFinished("demo", "Updating containers: shop stack", 1, hosts.Length, ctx)) _service.Execute(c);
    }
}
