using OpsDesk.Core.Notifications;
using Xunit;

namespace OpsDesk.Core.Tests;

public class NotificationPlannerTests
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 1, 3, 0, 0, TimeSpan.Zero);
    private readonly NotificationSettings _settings = new();
    private NotificationPlanner NewPlanner() => new(() => _settings);
    private static readonly PlannerContext Ctx = new();

    private static NoticeIssue Host(int n, NoticeSeverity sev = NoticeSeverity.Critical, bool sensitive = false) =>
        new($"host-down:{n}", NoticeKind.HostUnreachable, sev, $"host-{n}", $"web-{n:00}", "Not reachable over SSH",
            new NoticeTarget("host", Guid.Empty.ToString("D")), T0, sensitive ? "Production" : "Lab", sensitive);

    private static NoticeIssue Cert(string domain, int days) =>
        new($"cert:{domain}", days < 7 ? NoticeKind.CertificateUrgent : NoticeKind.CertificateSoon,
            days < 7 ? NoticeSeverity.Critical : NoticeSeverity.Warning, domain, domain, $"Certificate expires in {days} days",
            NoticeTarget.Page("network"), T0);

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
        Run(p, [Host(1)], TimeSpan.FromSeconds(30), T0);
        var cmds = p.Evaluate([], Ctx, T0.AddMinutes(1));

        string tag = NotificationCatalogue.TagFor("host-down:1");
        Assert.Contains(cmds, c => c is RemoveToast r && r.Tag == tag);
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
        Run(p, [warn], TimeSpan.FromSeconds(30), T0);
        var cmds = p.Evaluate([Host(1, NoticeSeverity.Critical)], Ctx, T0.AddMinutes(1));
        ToastSpec t = Assert.Single(Shown(cmds));
        Assert.Equal(NotificationCatalogue.TagFor("host-down:1"), t.Tag);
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
        Run(p, [Host(1), Host(2), Host(3), Host(4)], TimeSpan.FromSeconds(30), T0);
        var cmds = p.Evaluate([], Ctx, T0.AddMinutes(2));
        Assert.Contains(cmds, c => c is RemoveToast r && r.Tag == NotificationCatalogue.TagFor(NotificationPlanner.StormIssueId));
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
        Assert.Contains(back, c => c is RemoveToast r && r.Tag == NotificationCatalogue.TagFor(NotificationPlanner.NetworkIssueId));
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
        var muted = new PlannerContext(Muted: i => i.Id == "host-down:1");
        var p = NewPlanner();
        Assert.Empty(Shown(Run(p, [Host(1)], TimeSpan.FromSeconds(30), T0, muted)));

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
        Assert.Single(Shown(Run(p, [Cert("example.com", 5)], TimeSpan.FromSeconds(20), T0)));

        var restarted = NewPlanner();
        restarted.Seed(p.RememberedIds);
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
        Assert.Equal(2, NotificationPlanner.BadgeCount([Host(1), Host(2, NoticeSeverity.Warning), info], Ctx));
    }
}

public class NotificationCatalogueTests
{
    [Fact]
    public void ToastButtons_OnlyNavigateAcknowledgeOrSnooze()
    {
        foreach (CatalogueEntry e in NotificationCatalogue.Entries)
            foreach (NoticeButton b in e.Buttons)
                Assert.True(Enum.IsDefined(b.Action));
        Assert.Equal(NoticeAction.Open, NotificationCatalogue.For(NoticeKind.SecurityFinding).Buttons.Single(b => b.Label.StartsWith("Accept")).Action);
    }

    [Fact]
    public void EveryKind_HasOneEntry() =>
        Assert.Equal(Enum.GetValues<NoticeKind>().Length, NotificationCatalogue.Entries.Select(e => e.Kind).Distinct().Count());

    [Fact]
    public void Tags_FitWindowsLimit() =>
        Assert.True(NotificationCatalogue.TagFor(new string('x', 500)).Length <= 64);

    [Theory]
    [InlineData("Disk full on 192.168.0.32:22", "Disk full on a private address")]
    [InlineData("key at C:\\Users\\alice\\.ssh\\id_ed25519", "key at a user folder\\.ssh\\id_ed25519")]
    [InlineData("login failed password=hunter2", "login failed password: hidden")]
    [InlineData("GET https://bob:pw@example.com/x", "GET https://example.com/x")]
    [InlineData("fd12:3456::1 unreachable", "a private address unreachable")]
    public void ToastText_StripsSensitiveValues(string input, string expected) =>
        Assert.Equal(expected, ToastText.Clean(input, 200));

    [Fact]
    public void ToastText_PublicAddressesStay() =>
        Assert.Equal("203.0.113.5 down", ToastText.Clean("203.0.113.5 down", 200));
}

public class ToastArgsTests
{
    private static Dictionary<string, string> A(params (string K, string V)[] kv) => kv.ToDictionary(x => x.K, x => x.V);

    [Fact]
    public void RoundTrip()
    {
        var g = Guid.NewGuid();
        var built = ToastArgs.Build(NoticeAction.Snooze, new NoticeTarget("host", g.ToString("D")), "1h");
        ToastCommand cmd = ToastArgs.Parse(built);
        Assert.Equal(NoticeAction.Snooze, cmd.Action);
        Assert.Equal($"host:{g:D}", cmd.Target.ToString());
        Assert.Equal(TimeSpan.FromHours(1), cmd.SnoozeFor);
    }

    [Theory]
    [InlineData("run", "host:00000000-0000-0000-0000-000000000001")]
    [InlineData("open", "host:not-a-guid")]
    [InlineData("open", "script:rm -rf /")]
    [InlineData("open", "finding:00000000-0000-0000-0000-000000000001/../../etc")]
    [InlineData("open", "")]
    public void InvalidInput_FallsBackToAlerts(string action, string target) =>
        Assert.Equal(ToastArgs.Fallback, ToastArgs.Parse(A(("action", action), ("target", target))));

    [Fact]
    public void Finding_And_PageTargets_Parse()
    {
        Assert.Equal("finding", ToastArgs.Parse(A(("action", "open"), ("target", "finding:00000000-0000-0000-0000-000000000001/ssh-root-login"))).Target.Kind);
        Assert.Equal("fleet", ToastArgs.Parse(A(("action", "open"), ("target", "fleet"))).Target.Kind);
    }

    [Fact]
    public void Snooze_WithUnknownDuration_DegradesToOpen()
    {
        ToastCommand cmd = ToastArgs.Parse(A(("action", "snooze"), ("target", "fleet"), ("for", "forever")));
        Assert.Equal(NoticeAction.Open, cmd.Action);
    }
}

public class NotificationPlannerForgetTests
{
    [Fact]
    public void Forget_RemovesToast_WithoutRecovered()
    {
        var settings = new NotificationSettings();
        var p = new NotificationPlanner(() => settings);
        var t0 = new DateTimeOffset(2026, 12, 1, 3, 0, 0, TimeSpan.Zero);
        Guid host = Guid.NewGuid();
        var issue = new NoticeIssue("host-down:x", NoticeKind.HostUnreachable, NoticeSeverity.Critical, "g", "web-01", "Not reachable",
            new NoticeTarget("host", host.ToString("D")), t0, HostId: host);
        for (int i = 0; i < 8; i++) p.Evaluate([issue], new PlannerContext(), t0.AddSeconds(i * 3));

        var forgot = p.Forget(i => i.HostId == host);
        Assert.Single(forgot.OfType<RemoveToast>());
        Assert.Empty(p.Evaluate([], new PlannerContext(), t0.AddMinutes(1)).OfType<ShowToast>());
    }
}
