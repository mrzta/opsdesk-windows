using OpsDesk.Core.Notifications;
using Xunit;

namespace OpsDesk.Core.Tests;

/// <summary>Lets a test evaluate ready-made problems.</summary>
internal static class NoticeTestKit
{
    public static IReadOnlyList<NotificationCommand> Evaluate(this NotificationPlanner planner, IReadOnlyCollection<NoticeIssue> issues, PlannerContext context, DateTimeOffset now) =>
        planner.Evaluate(new NoticeFacts { Issues = [.. issues] }, context, now).Commands;
}

public class NotificationPlannerTests
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 1, 3, 0, 0, TimeSpan.Zero);
    private readonly NotificationSettings _settings = new();
    private NotificationPlanner NewPlanner() => new(() => _settings);
    private static readonly PlannerContext Ctx = new();

    private static NoticeIssue Host(int n, NoticeSeverity sev = NoticeSeverity.Critical, bool sensitive = false) =>
        new($"host-down:{n}", NoticeKind.HostUnreachable, sev, $"host-{n}", $"web-{n:00}", "Not reachable over SSH",
            $"host:{Guid.Empty}", T0, sensitive ? "Production" : "Lab", sensitive);

    private static NoticeIssue Cert(string domain, int days) =>
        new($"cert:{domain}", days < 7 ? NoticeKind.CertificateUrgent : NoticeKind.CertificateSoon,
            days < 7 ? NoticeSeverity.Critical : NoticeSeverity.Warning, domain, domain, $"Certificate expires in {days} days",
            "network", T0);

    // Runs the planner on a fixed issue set every 3 s for the given span and returns everything it emitted.
    private static List<NotificationCommand> Run(NotificationPlanner p, IReadOnlyCollection<NoticeIssue> issues, TimeSpan span, DateTimeOffset start, PlannerContext? ctx = null)
    {
        var all = new List<NotificationCommand>();
        for (var t = start; t <= start + span; t += TimeSpan.FromSeconds(3))
            all.AddRange(p.Evaluate(issues, ctx ?? Ctx, t));
        return all;
    }

    private static IEnumerable<ToastSpec> Shown(IEnumerable<NotificationCommand> cmds) => cmds.OfType<ShowToast>().Select(s => s.Toast);

    [Fact]
    public void SingleIssue_WaitsForFlapChecksAndHold_ThenToastsOnce()
    {
        var p = NewPlanner();
        Assert.Empty(p.Evaluate([Host(1)], Ctx, T0));               // seen once: flap protection
        Assert.Empty(p.Evaluate([Host(1)], Ctx, T0.AddSeconds(3))); // seen twice, but inside the storm hold
        var cmds = Run(p, [Host(1)], TimeSpan.FromMinutes(2), T0.AddSeconds(6));

        ToastSpec toast = Assert.Single(Shown(cmds));
        Assert.Equal("Critical: web-01", toast.Title);
        Assert.StartsWith("Not reachable over SSH · detected", toast.Body);
        Assert.Equal("Lab", toast.Attribution);
        Assert.False(toast.Urgent); // breakthrough is off by default
        Assert.Equal(["Open host", "Snooze 1h"], toast.Buttons.Select(b => b.Label));
    }

    [Fact]
    public void Flap_IssueGoneBeforeSecondCheck_NeverToasts()
    {
        var p = NewPlanner();
        p.Evaluate([Host(1)], Ctx, T0);
        var cmds = Run(p, [], TimeSpan.FromMinutes(1), T0.AddSeconds(3));
        Assert.Empty(cmds);
    }

    [Fact]
    public void Recovery_RemovesOriginalToast_AndPostsRecovered()
    {
        var p = NewPlanner();
        ToastSpec shown = Assert.Single(Shown(Run(p, [Host(1)], TimeSpan.FromSeconds(30), T0)));
        var cmds = p.Evaluate([], Ctx, T0.AddMinutes(1));

        Assert.Contains(cmds, c => c is RemoveToast r && r.Tag == shown.Tag);
        ToastSpec rec = Assert.Single(Shown(cmds));
        Assert.Equal(NoticeKind.Recovered, rec.Kind);
        Assert.Equal("Recovered: web-01", rec.Title);
    }

    [Fact]
    public void Cooldown_SameIssueReturningSoon_DoesNotToastAgain()
    {
        var p = NewPlanner();
        Run(p, [Host(1)], TimeSpan.FromSeconds(30), T0);
        p.Evaluate([], Ctx, T0.AddMinutes(1));
        var again = Run(p, [Host(1)], TimeSpan.FromMinutes(1), T0.AddMinutes(5));
        Assert.Empty(Shown(again));

        var later = Run(p, [], TimeSpan.Zero, T0.AddMinutes(10)).Concat(Run(p, [Host(1)], TimeSpan.FromMinutes(1), T0.AddMinutes(40)));
        Assert.Contains(Shown(later), t => t.Kind == NoticeKind.HostUnreachable);
    }

    [Fact]
    public void SeverityIncrease_ReplacesInPlace()
    {
        var p = NewPlanner();
        NoticeIssue warn = Host(1, NoticeSeverity.Warning);
        ToastSpec first = Assert.Single(Shown(Run(p, [warn], TimeSpan.FromSeconds(30), T0)));
        var cmds = p.Evaluate([Host(1, NoticeSeverity.Critical)], Ctx, T0.AddMinutes(1));
        ToastSpec t = Assert.Single(Shown(cmds));
        Assert.Equal(first.Tag, t.Tag);
        Assert.StartsWith("Critical:", t.Title);
    }

    [Fact]
    public void Storm_MoreThanThreeAtOnce_BecomesOneSummary()
    {
        var p = NewPlanner();
        NoticeIssue[] five = [Host(1), Host(2), Host(3), Host(4), Host(5)];
        var cmds = Run(p, five, TimeSpan.FromSeconds(30), T0);

        ToastSpec summary = Assert.Single(Shown(cmds));
        Assert.Equal(NoticeKind.StormSummary, summary.Kind);
        Assert.Equal("Critical: 5 hosts unreachable", summary.Title);
        Assert.Contains("and 2 more", summary.Body);
        Assert.Contains("network issue", summary.Body);
    }

    [Fact]
    public void Storm_AllResolved_RemovesSummary()
    {
        var p = NewPlanner();
        ToastSpec summary = Assert.Single(Shown(Run(p, [Host(1), Host(2), Host(3), Host(4)], TimeSpan.FromSeconds(30), T0)));
        var cmds = p.Evaluate([], Ctx, T0.AddMinutes(2));
        Assert.Contains(cmds, c => c is RemoveToast r && r.Tag == summary.Tag);
    }

    [Fact]
    public void ThreeAtOnce_StayIndividual()
    {
        var p = NewPlanner();
        var cmds = Run(p, [Host(1), Host(2), Host(3)], TimeSpan.FromSeconds(30), T0);
        Assert.Equal(3, Shown(cmds).Count(t => t.Kind == NoticeKind.HostUnreachable));
    }

    [Fact]
    public void NetworkDown_SuppressesHostToasts_AndSendsOneNotice()
    {
        var p = NewPlanner();
        var down = new PlannerContext(NetworkDown: true);
        var cmds = Run(p, [Host(1), Host(2)], TimeSpan.FromSeconds(40), T0, down);
        ToastSpec only = Assert.Single(Shown(cmds));
        Assert.Equal(NoticeKind.NetworkLost, only.Kind);

        var back = p.Evaluate([], Ctx, T0.AddMinutes(1));
        Assert.Contains(back, c => c is RemoveToast r && r.Tag == only.Tag);
    }

    [Fact]
    public void Locked_ProductionDetailsHidden_AndRestoredAfterUnlock()
    {
        var p = NewPlanner();
        var locked = new PlannerContext(Locked: true);
        ToastSpec red = Assert.Single(Shown(Run(p, [Host(1, sensitive: true)], TimeSpan.FromSeconds(30), T0, locked)));
        Assert.Equal("Critical: a Production host", red.Title);
        Assert.DoesNotContain("web-01", red.Body);

        ToastSpec full = Assert.Single(Shown(p.Evaluate([Host(1, sensitive: true)], Ctx, T0.AddMinutes(1))));
        Assert.Equal("Critical: web-01", full.Title);
        Assert.True(full.Silent);
        Assert.Equal(red.Tag, full.Tag);
    }

    [Fact]
    public void Muted_Snoozed_Acknowledged_NeverToast()
    {
        Guid host = Guid.NewGuid();
        var muted = new PlannerContext(Muted: [host]);
        var p = NewPlanner();
        Assert.Empty(Shown(Run(p, [Host(1) with { HostId = host }], TimeSpan.FromSeconds(30), T0, muted)));

        var p2 = NewPlanner();
        p2.Snooze("host-down:1", T0.AddHours(1));
        Assert.Empty(Shown(Run(p2, [Host(1)], TimeSpan.FromSeconds(30), T0)));

        var p3 = NewPlanner();
        p3.Evaluate([Host(1)], Ctx, T0);
        p3.Acknowledge("host-down:1");
        Assert.Empty(Shown(Run(p3, [Host(1)], TimeSpan.FromSeconds(30), T0.AddSeconds(3))));
    }

    [Fact]
    public void RememberedIds_DoNotRepeatAfterRestart()
    {
        var p = NewPlanner();
        IReadOnlyList<string>? remembered = null;
        for (int i = 0; i < 6; i++) remembered = p.Evaluate(new NoticeFacts { Issues = [Cert("example.com", 5)] }, Ctx, T0.AddSeconds(i * 3)).Remembered ?? remembered;
        Assert.Equal(["cert:example.com"], remembered);

        var restarted = new NotificationPlanner(() => _settings, remembered);
        Assert.Empty(Shown(Run(restarted, [Cert("example.com", 5)], TimeSpan.FromSeconds(20), T0)));
    }

    [Fact]
    public void DisabledKind_OrMaster_SendsNothing()
    {
        _settings.Set(NoticeKind.CertificateSoon, false);
        Assert.Empty(Shown(Run(NewPlanner(), [Cert("example.com", 15)], TimeSpan.FromSeconds(20), T0)));
        _settings.Enabled = false;
        Assert.Empty(Shown(Run(NewPlanner(), [Host(1)], TimeSpan.FromSeconds(20), T0)));
    }

    [Fact]
    public void Breakthrough_MakesCriticalUrgent_QuietHoursGoStraightToCentre()
    {
        _settings.CriticalBreakthrough = true;
        ToastSpec t = Assert.Single(Shown(Run(NewPlanner(), [Host(1)], TimeSpan.FromSeconds(20), T0)));
        Assert.True(t.Urgent);

        _settings.CriticalBreakthrough = false;
        ToastSpec q = Assert.Single(Shown(Run(NewPlanner(), [Host(1)], TimeSpan.FromSeconds(20), T0, new PlannerContext(QuietHours: true))));
        Assert.True(q.SuppressPopup);
        Assert.True(q.Silent);
    }

    [Fact]
    public void JobProgress_ShowsThenUpdatesInPlace_ThenFinishes()
    {
        var p = NewPlanner();
        var first = Assert.Single(p.JobProgress("j1", "Update containers", 1, 5, "Pulling images", Ctx));
        Assert.Equal(0.2, Assert.IsType<ShowToast>(first).Toast.Progress!.Value);
        var second = Assert.Single(p.JobProgress("j1", "Update containers", 3, 5, "db-01", Ctx));
        Assert.Equal("3 of 5", Assert.IsType<UpdateProgress>(second).Progress.ValueLabel);

        var done = p.JobFinished("j1", "Update containers", 1, 5, Ctx);
        Assert.Contains(done, c => c is RemoveToast);
        ToastSpec fin = Assert.Single(Shown(done));
        Assert.Equal("Job partly failed: Update containers", fin.Title);
        Assert.Equal(["View results", "Retry failed"], fin.Buttons.Select(b => b.Label));
        Assert.All(fin.Buttons, b => Assert.Equal("open", b.Arguments["action"])); // Retry never runs from the toast
    }

    [Fact]
    public void Badge_CountsCriticalAndWarningOnly()
    {
        NoticeIssue info = Host(9) with { Severity = NoticeSeverity.Info };
        Assert.Equal(2, NewPlanner().Evaluate(new NoticeFacts { Issues = [Host(1), Host(2, NoticeSeverity.Warning), info] }, Ctx, T0).Badge);
    }
}

public class NotificationCatalogueTests
{
    [Fact]
    public void EveryKind_HasOneEntry() => Assert.Equal(Enum.GetValues<NoticeKind>().Order(), NotificationCatalogue.Entries.Select(e => e.Kind).Order());

    [Theory]
    [InlineData("Disk full on 192.168.0.32:22", "Disk full on a private address")]
    [InlineData("key at C:\\Users\\alice\\.ssh\\id_ed25519", "key at a user folder\\.ssh\\id_ed25519")]
    [InlineData("login failed password=hunter2", "login failed password: hidden")]
    [InlineData("Authorization: Bearer abc.def", "Authorization: hidden")]
    [InlineData("GET https://bob:pw@example.com/x", "GET https://example.com/x")]
    [InlineData("fd12:3456::1 unreachable", "a private address unreachable")]
    [InlineData("203.0.113.5 down", "203.0.113.5 down")]
    public void PrivateValues_AreLeftOut(string reason, string expected)
    {
        using var planner = new NotificationPlanner(() => new NotificationSettings());
        var issue = new NoticeIssue("x", NoticeKind.MonitorDown, NoticeSeverity.Critical, "g", "shop", reason, "monitors", DateTimeOffset.UnixEpoch);
        Assert.Equal(expected, planner.Preview([issue], new(), DateTimeOffset.UnixEpoch).Single().Body);
    }
}

public class ToastCommandTests
{
    private static ToastCommand Click(string action, string target, string? time = null, string? notice = null)
    {
        var arguments = new Dictionary<string, string> { ["action"] = action, ["target"] = target };
        if (time is not null) arguments["for"] = time;
        if (notice is not null) arguments["notice"] = notice;
        return ToastCommand.Parse(arguments);
    }

    [Theory]
    [InlineData("run", "host:00000000-0000-0000-0000-000000000001")]
    [InlineData("open", "host:not-a-guid")]
    [InlineData("open", "script:rm -rf /")]
    [InlineData("open", "finding:00000000-0000-0000-0000-000000000001/../../etc")]
    [InlineData("open", "")]
    public void InvalidInput_OpensAlerts(string action, string target)
    {
        ToastCommand click = Click(action, target);
        Assert.Equal((NoticeAction.Open, "alerts", "alerts"), (click.Action, click.Kind, click.Page));
    }

    [Theory]
    [InlineData("security", "security", null)]
    [InlineData("backups", "backups", null)]
    [InlineData("certs", "certs", null)]
    [InlineData("jobs", "fleet", null)]
    [InlineData("host:00000000-0000-0000-0000-000000000001", "hostdetail", "overview:00000000-0000-0000-0000-000000000001")]
    [InlineData("finding:00000000-0000-0000-0000-000000000001/ssh-root-login", "security", "findings:00000000-0000-0000-0000-000000000001")]
    public void Click_OpensThePageThatShowsIt(string target, string page, string? parameter)
    {
        ToastCommand click = Click("open", target);
        Assert.Equal((page, parameter), (click.Page, click.Parameter));
    }

    [Fact]
    public void Snooze_NeedsAKnownTime_AndNamesTheNotification()
    {
        string notice = new('A', 32);
        ToastCommand click = Click("snooze", "backups", "1h", notice);
        Assert.Equal((NoticeAction.Snooze, TimeSpan.FromHours(1), notice), (click.Action, click.SnoozeFor, click.Notice));
        Assert.Equal(NoticeAction.Open, Click("snooze", "fleet", "forever").Action);
        Assert.Null(Click("snooze", "backups", "1h", "../x").Notice);
    }
}

/// <summary>From the state of the fleet to notifications.</summary>
public class NoticeFactsTests
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 1, 3, 0, 0, TimeSpan.Zero);
    private static readonly Guid Id = Guid.Parse("00000000-0000-0000-0000-0000000000a1");
    private readonly NotificationPlanner _planner = new(() => new NotificationSettings());
    private DateTimeOffset _now = T0;

    private static NoticeHost Host(bool? online) => new(Id, "web-01", "Production", [], Online: online);

    private static NoticeMonitor Monitor(NoticeIncident? incident) => new(Id, "shop", null, OpsDesk.Core.Monitoring.MonitorNotifyMode.Default, incident, false, null, 800, 0, 0);

    private static readonly NoticeIncident Outage = new(Id, "Service down", true, false, "HTTP 502", T0, null);

    /// <summary>The same state for this long; returns every notification shown and removed.</summary>
    private List<NotificationCommand> Run(NoticeFacts facts, int seconds = 30, PlannerContext? context = null)
    {
        var all = new List<NotificationCommand>();
        for (DateTimeOffset end = _now.AddSeconds(seconds); _now <= end; _now = _now.AddSeconds(3)) all.AddRange(_planner.Evaluate(facts, context ?? new(), _now).Commands);
        return all;
    }

    private static List<ToastSpec> Shown(IEnumerable<NotificationCommand> commands) => [.. commands.OfType<ShowToast>().Select(command => command.Toast)];

    [Fact]
    public void AHostThatGoesDownAndComesBack()
    {
        ToastSpec down = Assert.Single(Shown(Run(new() { Hosts = [Host(false)] })));
        Assert.Equal(("Critical: web-01", "Production"), (down.Title, down.Attribution));
        Assert.Equal("Recovered: web-01", Assert.Single(Shown(Run(new() { Hosts = [Host(true)] }))).Title);
    }

    [Fact]
    public void NobodyLooksAnyMore_IsNotARecovery()
    {
        Run(new() { Hosts = [Host(false)] });
        var disabled = Run(new() { Hosts = [Host(null) with { Enabled = false }] });
        Assert.Single(disabled.OfType<RemoveToast>());
        Assert.Empty(Shown(disabled));

        // A monitor in maintenance or a paused one is not in the list.
        Assert.Equal("Down: shop", Assert.Single(Shown(Run(new() { Monitors = [Monitor(Outage)] }))).Title);
        Assert.Empty(Shown(Run(new())));
    }

    [Fact]
    public void ACertificateThatCannotBeReadKeepsItsWarning_AndUrgentReplacesSoon()
    {
        NoticeFacts Days(int? days) => new() { Certificates = [new(Id, "example.com", days, 21)] };
        Assert.Equal(NoticeKind.CertificateSoon, Assert.Single(Shown(Run(Days(10)))).Kind);
        Assert.Empty(Run(Days(null)));
        var urgent = Run(Days(6));
        Assert.Equal(NoticeKind.CertificateUrgent, Assert.Single(Shown(urgent)).Kind);
        Assert.Equal(NoticeKind.Recovered, Assert.Single(Shown(Run(Days(90)))).Kind);
    }

    [Fact]
    public void AnAcceptedRiskAndAReadJobFailureAreNotRecoveries()
    {
        NoticeFinding finding = new("ssh-root", "Root password login", OpsDesk.Core.Security.FindingSeverity.Critical, 30);
        Assert.Single(Shown(Run(new() { Hosts = [Host(true) with { Findings = [finding] }] })));
        Assert.Empty(Shown(Run(new() { Hosts = [Host(true) with { Findings = [finding], Accepted = ["ssh-root"] }] })));

        Assert.Single(Shown(Run(new() { Hosts = [Host(true)], FailedJobs = [new(Id, Id, "web-01", "Update", "", T0)] })));
        Assert.Empty(Shown(Run(new() { Hosts = [Host(true)] })));
    }

    [Fact]
    public void ASnoozedNotificationComesBackWhenTheProblemIsStillThere()
    {
        var issue = new NoticeIssue("backup-failed:1", NoticeKind.BackupFailed, NoticeSeverity.Critical, "b", "nightly", "Failed", "backups", T0, Source: "set");
        NoticeFacts facts = new() { Issues = [issue], Sources = ["set"] };
        ToastSpec toast = Assert.Single(Shown(Run(facts)));
        ToastCommand click = ToastCommand.Parse(toast.Buttons.Single(button => button.Label == "Snooze 1h").Arguments);
        Assert.Equal(["nightly"], _planner.SnoozeNotice(click.Notice!, _now.AddHours(1)));
        Assert.Empty(Run(facts, 3500));
        Assert.Equal(toast.Tag, Assert.Single(Shown(Run(facts, 200))).Tag);
        Assert.Empty(Run(facts, 300));
    }

    [Fact]
    public void SnoozingASummarySnoozesEverythingInIt()
    {
        NoticeFacts facts = new() { Hosts = [.. Enumerable.Range(1, 5).Select(n => Host(false) with { Id = new Guid(n, 0, 0, new byte[8]), Name = "web-" + n })] };
        ToastSpec summary = Assert.Single(Shown(Run(facts)));
        ToastCommand click = ToastCommand.Parse(summary.Buttons[1].Arguments);
        Assert.Equal(5, _planner.SnoozeNotice(click.Notice!, _now.AddHours(1)).Count);
        Assert.Empty(Shown(Run(facts, 3500)));
        Assert.Equal(NoticeKind.StormSummary, Assert.Single(Shown(Run(facts, 200))).Kind);
    }

    [Fact]
    public void AMutedHostNotifiesAgainWhenTheMuteEnds()
    {
        NoticeFacts facts = new() { Hosts = [Host(false)] };
        Assert.Single(Shown(Run(facts)));
        Assert.Empty(Run(facts, 600, new PlannerContext(Muted: [Id])));
        Assert.Single(Shown(Run(facts, 60)));

        // Solved right after the mute: the first notification still has to go.
        Assert.Empty(Run(facts, 60, new PlannerContext(Muted: [Id])));
        Assert.Empty(Run(facts, 3));
        var solved = Run(new() { Hosts = [Host(true)] });
        Assert.Single(solved.OfType<RemoveToast>());
        Assert.Equal(NoticeKind.Recovered, Assert.Single(Shown(solved)).Kind);
    }

    [Fact]
    public void EveryButtonAndClickLeadsSomewhere()
    {
        // Every kind with the target the core gives it; "alerts" would mean that a click could not be understood.
        NoticeFacts facts = new()
        {
            Hosts =
            [
                Host(false) with
                {
                    Alerts = [new() { Metric = OpsDesk.Core.Alerts.AlertMetric.Disk, Threshold = 90, ForSeconds = 60 }],
                    Containers = [new("app", "Stopped", OpsDesk.Core.Containers.ContainerSeverity.Warning, "app stopped")],
                    Security = [new("paused", OpsDesk.Core.Security.SecSeverity.Warning, "Protection is paused")],
                    Findings = [new("ssh-root", "Root password login", OpsDesk.Core.Security.FindingSeverity.Critical, 30)]
                }
            ],
            Monitors = [Monitor(Outage)],
            Certificates = [new(Id, "example.com", 3, 21)],
            FailedJobs = [new(Id, Id, "web-01", "Update", "", T0)],
            HostKeys = [new("web-01", 22, T0)]
        };
        var kinds = new HashSet<NoticeKind>();
        // One at a time, so that they do not become a summary.
        foreach (NoticeFacts one in new NoticeFacts[]
        {
            new() { Hosts = [Host(false)] }, new() { Hosts = [facts.Hosts[0] with { Online = true, Security = [], Findings = [], Containers = [] }] },
            new() { Hosts = [facts.Hosts[0] with { Online = true, Alerts = [], Findings = [], Containers = [] }] }, new() { Hosts = [facts.Hosts[0] with { Online = true, Alerts = [], Security = [], Containers = [] }] },
            new() { Hosts = [facts.Hosts[0] with { Online = true, Alerts = [], Security = [], Findings = [] }] }, facts with { Hosts = [], Certificates = [], FailedJobs = [], HostKeys = [] },
            facts with { Hosts = [], Monitors = [], FailedJobs = [], HostKeys = [] }, facts with { Hosts = [], Monitors = [], Certificates = [], HostKeys = [] }, facts with { Hosts = [], Monitors = [], Certificates = [], FailedJobs = [] }
        })
        {
            using var planner = new NotificationPlanner(() => new NotificationSettings());
            for (int i = 0; i < 8; i++)
                foreach (ToastSpec toast in Shown(planner.Evaluate(one, new(), T0.AddSeconds(i * 3)).Commands))
                {
                    kinds.Add(toast.Kind);
                    foreach (var arguments in toast.Buttons.Select(button => button.Arguments).Append(toast.ClickArguments)) Assert.NotEqual("alerts", ToastCommand.Parse(arguments).Page);
                }
        }
        Assert.Equal(9, kinds.Count);
    }
}
