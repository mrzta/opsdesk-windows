using OpsDesk.Core.Certificates;
using OpsDesk.Core.Monitoring;
using OpsDesk.Core.Notifications;
using Xunit;

namespace OpsDesk.Core.Tests;

public class UptimeStatsTests
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 1, 0, 0, 0, TimeSpan.Zero);
    private static CheckResult R(int min, bool ok, int ms = 100, CheckVantage v = CheckVantage.Pc, bool maint = false, bool skipped = false) =>
        new(T0.AddMinutes(min), ok, ms, ok ? "OK" : "HTTP 502", Vantage: v, Maintenance: maint, Skipped: skipped);

    [Fact]
    public void Uptime_ExcludesGapsMaintenanceAndSkipped()
    {
        CheckResult[] raw =
        [
            R(0, true), R(1, false), R(2, true), R(3, true),
            R(4, false, maint: true),            // maintenance: excluded
            R(5, false),                         // inside gap: excluded
            R(6, false, v: CheckVantage.Host, skipped: true)
        ];
        MonitorGap[] gaps = [new(T0.AddMinutes(4.5), T0.AddMinutes(5.5), "PC asleep")];
        double? up = MonitorStats.Uptime(raw, [], gaps, T0);
        Assert.Equal(75.0, up); // 3 up of 4 counted
    }

    [Fact]
    public void Uptime_NoDataIsNull_NotZero() =>
        Assert.Null(MonitorStats.Uptime([], [], [], T0));

    [Fact]
    public void Uptime_BucketsCountOnlyBeforeRaw()
    {
        MonitorBucket[] buckets =
        [
            new(T0, CheckVantage.Pc, 5, 5, 0, 0, 0, 0, 0, 0, 0),
            new(T0.AddMinutes(10), CheckVantage.Pc, 9, 9, 0, 0, 0, 0, 0, 0, 0) // overlaps raw: ignored
        ];
        CheckResult[] raw = [R(10, true), R(11, true)];
        Assert.Equal(7 * 100.0 / 12, MonitorStats.Uptime(raw, buckets, [], T0)!.Value, 6);
    }

    [Fact]
    public void Downsample_FiveMinuteBuckets_WithCountsAndPercentiles()
    {
        CheckResult[] raw = [R(0, true, 100), R(1, true, 1500), R(2, false), R(3, true, 200, maint: true), R(6, true, 50)];
        var buckets = MonitorStats.Downsample(raw, slowMs: 1000);
        Assert.Equal(2, buckets.Count);
        MonitorBucket b = buckets[0];
        Assert.Equal((1, 1, 1, 1), (b.Up, b.Down, b.Degraded, b.Maintenance));
        Assert.Equal((100, 1500), (b.MinMs, b.MaxMs));
        Assert.Equal(T0.AddMinutes(5), buckets[1].StartUtc);
    }

    [Fact]
    public void Percentile_P95()
    {
        Assert.Equal(95, MonitorStats.Percentile(Enumerable.Range(1, 100), 95));
        Assert.Null(MonitorStats.Percentile([], 50));
    }

    [Fact]
    public void IsSlow_P95OverThresholdFor15Minutes()
    {
        DateTimeOffset now = T0.AddMinutes(15);
        var slow = Enumerable.Range(1, 14).Select(i => R(i, true, 1500)).ToList();
        Assert.True(MonitorStats.IsSlow(slow, 1000, now));
        Assert.False(MonitorStats.IsSlow(slow.Take(2), 1000, now)); // too few samples
        Assert.False(MonitorStats.IsSlow(Enumerable.Range(1, 14).Select(i => R(i, true, 300)), 1000, now));
    }

    [Fact]
    public void ErrorBudget_999Over30Days_Is43Minutes_AndConsumedByOutagesOnly()
    {
        DateTimeOffset now = T0.AddDays(30);
        Incident outage = new() { StartUtc = now.AddHours(-2), EndUtc = now.AddHours(-2).AddMinutes(10), Diagnosis = Diagnosis.ServiceDown };
        Incident path = new() { StartUtc = now.AddHours(-1), EndUtc = now.AddMinutes(-30), Diagnosis = Diagnosis.NetworkPath };
        var (allowed, consumed, remaining) = MonitorStats.ErrorBudget(99.9, [outage, path], [], now);
        Assert.Equal(43.2, allowed, 1);
        Assert.Equal(10, consumed, 1);
        Assert.Equal(33.2, remaining, 1);
    }

    [Fact]
    public void ErrorBudget_GapsShrinkBothSides()
    {
        DateTimeOffset now = T0.AddDays(30);
        Incident outage = new() { StartUtc = now.AddHours(-2), EndUtc = now.AddHours(-1), Diagnosis = Diagnosis.DownFromPc };
        MonitorGap sleep = new(now.AddHours(-2), now.AddHours(-1).AddMinutes(-30), "PC asleep");
        var (_, consumed, _) = MonitorStats.ErrorBudget(99.9, [outage], [sleep], now);
        Assert.Equal(30, consumed, 1);
    }
}

public class IncidentTrackerTests
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 1, 0, 0, 0, TimeSpan.Zero);
    private static readonly Guid M = Guid.NewGuid();
    private static CheckResult Pc(int s, bool ok) => new(T0.AddSeconds(s), ok, 100, ok ? "HTTP 200" : "HTTP 502");
    private static CheckResult Host(int s, bool ok) => new(T0.AddSeconds(s), ok, 50, ok ? "HTTP 200 from host" : "HTTP 502 from host", Vantage: CheckVantage.Host);

    [Fact]
    public void OpensAfterTwoFailures_ClosesAfterTwoSuccesses()
    {
        var t = new IncidentTracker();
        Assert.Equal(IncidentChange.None, t.Apply(M, Pc(0, false)));
        Assert.Equal(IncidentChange.Opened, t.Apply(M, Pc(60, false)));
        Assert.Equal("HTTP 502", t.Open!.FirstCause);
        Assert.Equal(Diagnosis.DownFromPc, t.Open.Diagnosis);
        Incident inc = t.Open;
        Assert.Equal(IncidentChange.None, t.Apply(M, Pc(120, true)));
        Assert.Equal(IncidentChange.Closed, t.Apply(M, Pc(180, true)));
        Assert.Null(t.Open);
        Assert.Equal(T0.AddSeconds(180), inc.EndUtc);
    }

    [Fact]
    public void SingleBlip_NoIncident()
    {
        var t = new IncidentTracker();
        t.Apply(M, Pc(0, false));
        Assert.Equal(IncidentChange.None, t.Apply(M, Pc(60, true)));
        Assert.Null(t.Open);
    }

    [Theory]
    [InlineData(false, true, Diagnosis.NetworkPath)]
    [InlineData(false, false, Diagnosis.ServiceDown)]
    [InlineData(true, false, Diagnosis.LocalBinding)]
    public void DualVantage_Diagnosis(bool pcOk, bool hostOk, Diagnosis expected)
    {
        var t = new IncidentTracker();
        for (int i = 0; i < 2; i++)
        {
            t.Apply(M, Host(i * 60, hostOk));
            t.Apply(M, Pc(i * 60 + 15, pcOk));
        }
        Assert.NotNull(t.Open);
        Assert.Equal(expected, t.Open!.Diagnosis);
        Assert.Equal(expected == Diagnosis.ServiceDown, t.Open.IsOutage);
    }

    [Fact]
    public void HostUnreachable_IsSkipped_NeverServiceDown()
    {
        var t = new IncidentTracker();
        for (int i = 0; i < 3; i++)
        {
            t.Apply(M, new CheckResult(T0.AddSeconds(i * 60), false, 0, "Host unreachable", Vantage: CheckVantage.Host, Skipped: true));
            t.Apply(M, Pc(i * 60 + 15, true));
        }
        Assert.Null(t.Open);
    }

    [Fact]
    public void Diagnosis_Matrix() =>
        Assert.Equal(
            [Diagnosis.Normal, Diagnosis.LocalBinding, Diagnosis.NetworkPath, Diagnosis.ServiceDown, Diagnosis.DownFromPc],
            new[] { MonitorDiagnosis.Of(true, true), MonitorDiagnosis.Of(true, false), MonitorDiagnosis.Of(false, true), MonitorDiagnosis.Of(false, false), MonitorDiagnosis.Of(false, null) });

    [Fact]
    public void Maintenance_ResultsAreIgnored()
    {
        var t = new IncidentTracker();
        for (int i = 0; i < 4; i++) t.Apply(M, Pc(i * 60, false) with { Maintenance = true });
        Assert.Null(t.Open);
    }
}

public class HostSideCheckTests
{
    private static MonitorDefinition Http(string url = "https://example.com/health") => new() { Kind = MonitorKind.Http, Target = url, TimeoutSeconds = 10 };

    [Fact]
    public void Http_CurlThenWget_FallbackChain_Quoted()
    {
        string cmd = HostSideCheck.Command(Http("https://example.com/a'b"))!;
        Assert.Contains("command -v curl", cmd);
        Assert.Contains("elif command -v wget", cmd);
        Assert.Contains("--max-time 10", cmd);
        Assert.Contains("'https://example.com/a'\"'\"'b'", cmd);
        Assert.True(cmd.IndexOf("curl", StringComparison.Ordinal) < cmd.IndexOf("wget", StringComparison.Ordinal));
    }

    [Fact]
    public void Tcp_NcThenBashDevTcp_Dns_DigThenGetent()
    {
        string tcp = HostSideCheck.Command(new MonitorDefinition { Kind = MonitorKind.Tcp, Target = "x", Port = 5432, TimeoutSeconds = 5 })!;
        Assert.Contains("nc -z -w 5 127.0.0.1 5432", tcp);
        Assert.Contains("/dev/tcp/127.0.0.1/5432", tcp);
        string dns = HostSideCheck.Command(new MonitorDefinition { Kind = MonitorKind.Dns, Target = "example.com" })!;
        Assert.Contains("dig +short", dns);
        Assert.Contains("getent hosts", dns);
    }

    [Fact]
    public void UnsafeInputs_GiveNoCommand()
    {
        Assert.Null(HostSideCheck.Command(Http("file:///etc/passwd")));
        Assert.Null(HostSideCheck.Command(new MonitorDefinition { Kind = MonitorKind.Dns, Target = "a;rm -rf /" }));
        Assert.Null(HostSideCheck.Command(new MonitorDefinition { Kind = MonitorKind.Ping, Target = "x" }));
    }

    [Fact]
    public void Parse_CurlSuccess_And_Failure_And_Unreachable()
    {
        var at = DateTimeOffset.UtcNow;
        CheckResult ok = HostSideCheck.Parse(Http(), "noise\n@@HC tool=curl code=200 secs=0.042\n", at);
        Assert.True(ok.Success);
        Assert.Equal((CheckVantage.Host, 42, 200), (ok.Vantage, ok.LatencyMs, ok.HttpStatus!.Value));

        CheckResult bad = HostSideCheck.Parse(Http(), "@@HC tool=curl code=502 secs=0.010", at);
        Assert.False(bad.Success);
        Assert.Equal("HTTP 502 from host", bad.Message);

        CheckResult refused = HostSideCheck.Parse(Http(), "@@HC tool=curl fail=curl: (7) Failed to connect", at);
        Assert.False(refused.Success);
        Assert.False(refused.Skipped);

        CheckResult unreachable = HostSideCheck.Parse(Http(), null, at, sshFailed: true);
        Assert.True(unreachable.Skipped);
    }

    [Fact]
    public void A_host_without_curl_and_wget_says_nothing_about_the_site()
    {
        CheckResult none = HostSideCheck.Parse(Http(), "@@HC tool=none fail=neither curl nor wget is installed", DateTimeOffset.UtcNow);
        Assert.True(none.Skipped);
        Assert.Equal("Not checked from the host: neither curl nor wget is installed", none.Message);
        var tracker = new IncidentTracker();
        for (int i = 0; i < 4; i++) Assert.Equal(IncidentChange.None, tracker.Apply(Guid.NewGuid(), none));
    }

    [Fact]
    public void Parse_Dns_MatchesExpected()
    {
        var d = new MonitorDefinition { Kind = MonitorKind.Dns, Target = "example.com", DnsExpected = "203.0.113.5" };
        Assert.True(HostSideCheck.Parse(d, "@@HC tool=dig answers=203.0.113.5 203.0.113.6 ", DateTimeOffset.UtcNow).Success);
        Assert.False(HostSideCheck.Parse(d, "@@HC tool=getent answers=198.51.100.1 ", DateTimeOffset.UtcNow).Success);
    }
}

public class MonitorMigrationTests
{
    private static readonly MonitorHostRef Web = new(Guid.NewGuid(), "web-01", "web.example.com", 2222);

    private static MonitorSettings Sample() => new()
    {
        Monitors =
        [
            new() { Name = "Shop certificate", Kind = MonitorKind.Certificate, Target = "shop.example.com", Port = 0 },
            new() { Name = "web-01 SSH", Kind = MonitorKind.Tcp, Target = "web.example.com", Port = 2222 },
            new() { Name = "web-01 Postgres", Kind = MonitorKind.Tcp, Target = "web.example.com", Port = 5432 },
            new() { Name = "Shop", Kind = MonitorKind.Http, Target = "https://web.example.com/" },
            new() { Name = "Elsewhere", Kind = MonitorKind.Http, Target = "https://other.example.org/" }
        ]
    };

    [Fact]
    public void Plan_MovesCerts_RemovesSsh_LinksByHostname()
    {
        MonitorSettings s = Sample();
        MigrationPlan plan = MonitorMigration.Plan(s, [Web]);
        Assert.Single(plan.CertificateMoves);
        Assert.Equal("web-01 SSH", Assert.Single(plan.SshRemovals).Name);
        Assert.Equal(["web-01 Postgres", "Shop"], plan.Links.Select(l => l.Monitor.Name));
        Assert.Equal("Tidied up: 1 certificate monitor moved to Certs & DNS, 1 SSH monitor covered by Fleet, 2 monitors linked to a host.", plan.Summary());

        var certs = new CertSettings();
        MonitorMigration.Apply(s, certs, plan);
        Assert.Equal(3, s.Monitors.Count);
        Assert.Equal(("shop.example.com", 443), (certs.Targets.Single().Host, certs.Targets.Single().Port));
        Assert.Equal(Web.Id, s.Monitors.Single(m => m.Name == "Shop").HostId);
        Assert.Equal(MonitorMigration.CurrentVersion, s.MigrationVersion);
    }

    [Fact]
    public void Apply_DoesNotDuplicateExistingCertTarget()
    {
        MonitorSettings s = Sample();
        var certs = new CertSettings { Targets = [new CertTarget { Host = "SHOP.example.com", Port = 443 }] };
        MonitorMigration.Apply(s, certs, MonitorMigration.Plan(s, [Web]));
        Assert.Single(certs.Targets);
    }

    [Fact]
    public void Backup_ThenUndo_RestoresFiles()
    {
        string root = Path.Combine(Path.GetTempPath(), "opsdesk-mig-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(Path.Combine(root, "monitor-history"));
        try
        {
            File.WriteAllText(Path.Combine(root, "monitors.json"), "{\"original\":true}");
            File.WriteAllText(Path.Combine(root, "monitor-history", "a.jsonl"), "x");
            string backup = MonitorMigration.Backup(root, DateTimeOffset.UtcNow);

            File.WriteAllText(Path.Combine(root, "monitors.json"), "{\"migrated\":true}");
            File.Delete(Path.Combine(root, "monitor-history", "a.jsonl"));
            MonitorMigration.Undo(root, backup);

            Assert.Contains("original", File.ReadAllText(Path.Combine(root, "monitors.json")));
            Assert.True(File.Exists(Path.Combine(root, "monitor-history", "a.jsonl")));
        }
        finally { Directory.Delete(root, recursive: true); }
    }
}

public class ServiceImportTests
{
    private const string Output = """
        @@NGINX
        server {
            listen 443 ssl http2;
            server_name shop.example.com www.example.com;
        server {
            listen 80 default_server;
            server_name _;
        server {
            listen 8081;
            server_name grafana.example.com;
        @@APACHE
                 port 443 namevhost wiki.example.com (/etc/apache2/sites-enabled/wiki.conf:2)
        @@CADDY
        status.example.com, docs.example.com {
        :9000 {
        @@DOCKER
        gitea|0.0.0.0:3000->3000/tcp, :::3000->3000/tcp, 0.0.0.0:2222->22/tcp|traefik.http.routers.gitea.rule=Host(`git.example.com`),com.docker.compose.project=gitea
        postgres|0.0.0.0:5432->5432/tcp|
        admin|127.0.0.1:8080->80/tcp|
        @@END
        """;

    [Fact]
    public void Parse_FindsVhostsLabelsAndPorts_NeverSsh()
    {
        var c = ServiceImport.Parse(Output, "203.0.113.10");
        string[] targets = c.Select(x => x.Kind == MonitorKind.Tcp ? $"tcp {x.Target}:{x.Port}" : x.Target).ToArray();

        Assert.Contains("https://shop.example.com", targets);
        Assert.Contains("https://www.example.com", targets);
        Assert.Contains("http://grafana.example.com:8081", targets);
        Assert.Contains("https://wiki.example.com", targets);
        Assert.Contains("https://status.example.com", targets);
        Assert.Contains("https://docs.example.com", targets);
        Assert.Contains("https://git.example.com", targets);
        Assert.Contains("http://203.0.113.10:3000", targets);
        Assert.Contains("tcp 203.0.113.10:5432", targets);

        Assert.DoesNotContain(targets, t => t.Contains(":2222") || t.Contains(":22"));
        Assert.DoesNotContain(targets, t => t.Contains("8080")); // loopback-only port
        Assert.DoesNotContain(c, x => x.Name == "_");
        Assert.Equal("gitea", c.Single(x => x.Target == "https://git.example.com").ContainerName);
    }

    [Fact]
    public void Key_DedupesEquivalentUrls() =>
        Assert.Equal(ServiceImport.KeyFor(MonitorKind.Http, "https://Shop.example.com/", 0), ServiceImport.KeyFor(MonitorKind.Http, "https://shop.example.com", 0));
}

public class MonitorNotificationTests
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 1, 3, 0, 0, TimeSpan.Zero);
    private readonly NotificationSettings _s = new();

    private static NoticeIssue Down(int n, string diag = "Service down") => new(
        $"incident:{n}", NoticeKind.MonitorDown, NoticeSeverity.Critical, "host-web", $"shop-{n}",
        $"{diag} · HTTP 502 · since 2m", $"monitor:{Guid.Empty}", T0,
        Title: $"Down: shop-{n}", RecoveredBody: "Back up after 4m", Diagnosis: diag);

    private static List<NotificationCommand> Run(NotificationPlanner p, IReadOnlyCollection<NoticeIssue> issues, int seconds, DateTimeOffset? start = null)
    {
        var all = new List<NotificationCommand>();
        DateTimeOffset s = start ?? T0;
        for (int i = 0; i <= seconds; i += 3) all.AddRange(p.Evaluate(issues, new PlannerContext(), s.AddSeconds(i)));
        return all;
    }

    [Fact]
    public void MonitorDown_UsesIncidentTitle_NoExtraFlapWait_TagIsIncident()
    {
        var p = new NotificationPlanner(() => _s);
        Assert.Empty(p.Evaluate([Down(1)], new PlannerContext(), T0));         // only the storm hold applies
        var t = Run(p, [Down(1)], 12).OfType<ShowToast>().Single().Toast;
        Assert.Equal("Down: shop-1", t.Title);
        Assert.Equal("Service down · HTTP 502 · since 2m", t.Body);
        Assert.Equal(32, t.Tag.Length);
        Assert.Equal("host-web", t.Group);
        Assert.Equal(["Open monitor", "Acknowledge"], t.Buttons.Select(b => b.Label));
    }

    [Fact]
    public void Recovery_RemovesDownToast_PostsBackUpAfter()
    {
        var p = new NotificationPlanner(() => _s);
        string tag = Run(p, [Down(1)], 12).OfType<ShowToast>().Single().Toast.Tag;
        var cmds = p.Evaluate([], new PlannerContext(), T0.AddMinutes(4));
        Assert.Contains(cmds, c => c is RemoveToast r && r.Tag == tag);
        ToastSpec rec = cmds.OfType<ShowToast>().Single().Toast;
        Assert.Equal(("Recovered: shop-1", "Back up after 4m"), (rec.Title, rec.Body));
    }

    [Fact]
    public void MonitorRecovery_FollowsItsOwnToggle()
    {
        _s.Set(NoticeKind.MonitorRecovered, false);
        var p = new NotificationPlanner(() => _s);
        Run(p, [Down(1)], 12);
        Assert.Empty(p.Evaluate([], new PlannerContext(), T0.AddMinutes(4)).OfType<ShowToast>());
    }

    [Fact]
    public void StormOfNetworkPathFailures_SaysThisPcsConnection()
    {
        var p = new NotificationPlanner(() => _s);
        NoticeIssue[] four = [.. Enumerable.Range(1, 4).Select(n => Down(n, "Network, DNS or proxy issue") with { Kind = NoticeKind.MonitorDegraded, Severity = NoticeSeverity.Warning })];
        ToastSpec t = Run(p, four, 15).OfType<ShowToast>().Single().Toast;
        Assert.Equal("Warning: 4 monitors failing", t.Title);
        Assert.Contains("Likely this PC's connection", t.Body);
    }

    [Fact]
    public void NotifyAllowedFalse_NoToast_ButBadgeCounts()
    {
        var p = new NotificationPlanner(() => _s);
        NoticeIssue off = Down(1) with { NotifyAllowed = false };
        Assert.Empty(Run(p, [off], 20).OfType<ShowToast>());
        Assert.Equal(1, p.Evaluate(new NoticeFacts { Issues = [off] }, new PlannerContext(), T0.AddMinutes(1)).Badge);
    }

    [Fact]
    public void CatchUp_OneSummary_NeverReplay()
    {
        var p = new NotificationPlanner(() => _s);
        p.BeginCatchUp(T0);
        var cmds = Run(p, [Down(1), Down(2)], 20);
        ToastSpec t = cmds.OfType<ShowToast>().Single().Toast;
        Assert.Equal(NoticeKind.CatchUp, t.Kind);
        Assert.Equal("Critical: 2 monitors are not healthy", t.Title);

        // Later evaluations do not replay the individual alerts.
        Assert.Empty(Run(p, [Down(1), Down(2)], 30, T0.AddMinutes(2)).OfType<ShowToast>());
    }

    [Fact]
    public void Snooze_And_Acknowledge_Silence_UntilRecovery()
    {
        var p = new NotificationPlanner(() => _s);
        p.Snooze("incident:1", T0.AddHours(1));
        Assert.Empty(Run(p, [Down(1)], 20).OfType<ShowToast>());

        var p2 = new NotificationPlanner(() => _s);
        p2.Evaluate([Down(2)], new PlannerContext(), T0);
        p2.Acknowledge("incident:2");
        Assert.Empty(Run(p2, [Down(2)], 20, T0.AddSeconds(3)).OfType<ShowToast>());
    }

    [Fact]
    public void Offline_SuppressesMonitorToasts()
    {
        var p = new NotificationPlanner(() => _s);
        var offline = new PlannerContext(NetworkDown: true);
        var all = new List<NotificationCommand>();
        for (int i = 0; i <= 20; i += 3) all.AddRange(p.Evaluate([Down(1)], offline, T0.AddSeconds(i)));
        Assert.All(all.OfType<ShowToast>(), s => Assert.Equal(NoticeKind.NetworkLost, s.Toast.Kind));
    }

    [Fact]
    public void MonitorGroup_ListsMonitorKinds()
    {
        Assert.Contains(NotificationCatalogue.MonitorToggleable, e => e.Kind == NoticeKind.MonitorSlaRisk);
        Assert.DoesNotContain(NotificationCatalogue.UserToggleable, e => e.Kind == NoticeKind.MonitorDown);
    }
}

public class MaintenanceWindowTests
{
    [Fact]
    public void OneOff_And_Weekly()
    {
        var start = new DateTimeOffset(2026, 12, 1, 2, 0, 0, TimeSpan.Zero);
        var once = new MaintenanceWindow { StartUtc = start, DurationMinutes = 60 };
        Assert.NotNull(once.ActiveAt(start.AddMinutes(30)));
        Assert.Null(once.ActiveAt(start.AddMinutes(61)));
        Assert.True(once.IsExpired(start.AddHours(2)));

        var weekly = once.Recurrence == MaintenanceRecurrence.None ? new MaintenanceWindow { StartUtc = start, DurationMinutes = 60, Recurrence = MaintenanceRecurrence.Weekly } : once;
        Assert.NotNull(weekly.ActiveAt(start.AddDays(14).AddMinutes(10)));
        Assert.Null(weekly.ActiveAt(start.AddDays(14).AddHours(3)));
        Assert.False(weekly.IsExpired(start.AddDays(30)));
    }

    [Fact]
    public void AppliesToMonitorOrHost()
    {
        Guid host = Guid.NewGuid(), mon = Guid.NewGuid();
        Assert.True(new MaintenanceWindow { HostId = host }.AppliesTo(mon, host));
        Assert.False(new MaintenanceWindow { HostId = host }.AppliesTo(mon, null));
        Assert.True(new MaintenanceWindow { MonitorId = mon }.AppliesTo(mon, null));
    }
}
