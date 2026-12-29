using OpsDesk.Core.Fleet;
using OpsDesk.Core.Security;
using Xunit;

namespace OpsDesk.Core.Tests;

public class AttentionTests : IDisposable
{
    private static readonly DateTimeOffset Now = new(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
    private static readonly IReadOnlySet<string> None = new HashSet<string>();
    private static readonly IReadOnlyList<FailedJob> NoJobs = [];
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "opsdesk-att-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        if (Directory.Exists(_dir)) Directory.Delete(_dir, true);
        GC.SuppressFinalize(this);
    }

    private static SecuritySummary Scan(DateTimeOffset at, params (string Id, FindingSeverity Sev)[] findings) =>
        new(Guid.NewGuid(), 50, "C", findings.Length, findings.Count(f => f.Sev >= FindingSeverity.High), at,
            [], findings.Select(f => new SummaryFinding(f.Id, f.Sev, "T-" + f.Id)).ToList());

    private static TriageResult Classify(AttentionFacts x, double disk = 30) =>
        FleetTriage.Classify(new(true, true, false, 10, 20, disk, x));

    [Fact]
    public void Critical_finding_makes_host_critical()
    {
        var facts = FleetTriage.BuildFacts(Scan(Now, ("ssh-root", FindingSeverity.Critical)), None, NoJobs, Now);
        TriageResult r = Classify(facts);
        Assert.Equal(TriageLevel.Critical, r.Level);
        Assert.Equal("T-ssh-root", r.Reason);
    }

    [Fact]
    public void High_finding_is_warning_and_medium_low_are_not_attention()
    {
        Assert.Equal(TriageLevel.Warning, Classify(FleetTriage.BuildFacts(Scan(Now, ("a", FindingSeverity.High)), None, NoJobs, Now)).Level);
        TriageResult quiet = Classify(FleetTriage.BuildFacts(Scan(Now, ("m", FindingSeverity.Medium), ("l", FindingSeverity.Low)), None, NoJobs, Now));
        Assert.Equal(TriageLevel.Healthy, quiet.Level);
    }

    [Fact]
    public void Accepted_risk_is_ignored()
    {
        var accepted = new HashSet<string> { "ssh-root" };
        var facts = FleetTriage.BuildFacts(Scan(Now, ("ssh-root", FindingSeverity.Critical)), accepted, NoJobs, Now);
        Assert.Equal(TriageLevel.Healthy, Classify(facts).Level);
    }

    [Fact]
    public void A_scan_gets_old_but_a_new_host_without_one_is_no_problem()
    {
        TriageResult never = Classify(FleetTriage.BuildFacts(null, None, NoJobs, Now));
        Assert.Equal(TriageLevel.Healthy, never.Level);
        TriageResult old = Classify(FleetTriage.BuildFacts(Scan(Now.AddDays(-8)), None, NoJobs, Now));
        Assert.Equal(TriageLevel.Warning, old.Level);
        Assert.Equal("Security scan is 8 days old", old.Reason);
        Assert.Equal(TriageLevel.Healthy, Classify(FleetTriage.BuildFacts(Scan(Now.AddDays(-6)), None, NoJobs, Now)).Level);
    }

    [Fact]
    public void Failed_job_is_warning_and_metric_critical_still_wins()
    {
        var job = new FailedJob(Guid.NewGuid(), Guid.NewGuid(), "h", "Update all stacks", "exit 1", Now);
        var facts = FleetTriage.BuildFacts(Scan(Now), None, [job], Now);
        TriageResult r = Classify(facts);
        Assert.Equal(TriageLevel.Warning, r.Level);
        Assert.Equal("Update all stacks failed", r.Reason);
        Assert.Equal(TriageLevel.Critical, Classify(facts, disk: 99).Level);
    }

    [Fact]
    public void Failed_job_persists_until_acknowledged_or_rerun_succeeds()
    {
        string path = Path.Combine(_dir, "attention.json");
        Guid host = Guid.NewGuid();
        var store = new AttentionStore(path);
        store.RecordFailure(host, "h", "Update all stacks", "exit 1");
        store.RecordFailure(host, "h", "Prune images", "exit 2");

        var reloaded = new AttentionStore(path);
        Assert.Equal(2, reloaded.FailedFor(host).Count);

        Assert.NotNull(reloaded.RecordSuccess(host, "Update all stacks"));
        Assert.Null(reloaded.RecordSuccess(host, "Update all stacks"));
        Assert.Single(reloaded.FailedFor(host));
        Assert.Single(reloaded.Acknowledge(host));
        Assert.Empty(new AttentionStore(path).FailedFor(host));
    }

    [Fact]
    public void Repeated_failure_replaces_rather_than_duplicates_and_accepting_is_reversible()
    {
        var store = new AttentionStore(Path.Combine(_dir, "a.json"));
        Guid host = Guid.NewGuid();
        store.RecordFailure(host, "h", "Job", "one");
        store.RecordFailure(host, "h", "job", "two");
        Assert.Equal("two", Assert.Single(store.FailedFor(host)).Detail);

        Assert.True(store.AcceptRisk(host, "ssh-root", "Root"));
        Assert.False(store.AcceptRisk(host, "ssh-root", "Root"));
        Assert.Contains("ssh-root", store.AcceptedIds(host));
        Assert.True(store.RevokeRisk(host, "ssh-root"));
        Assert.Empty(store.AcceptedIds(host));
    }
}
