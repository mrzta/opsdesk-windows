using OpsDesk.Core.Alerts;
using OpsDesk.Core.Backups;
using Xunit;

namespace OpsDesk.Core.Tests;

public class BackupAlertMetricsTests
{
    private static readonly DateTimeOffset Now = new(2026, 11, 29, 12, 0, 0, TimeSpan.Zero);
    private const string Host = "192.0.2.10";
    private const string OtherHost = "192.0.2.20";

    private static BackupTimerInfo Timer(
        string name = "opsdesk-backup-nightly.timer",
        bool active = true,
        DateTimeOffset? lastRun = null,
        string result = "success",
        int exitStatus = 0,
        bool running = false,
        string description = "nightly backup") =>
        new(name, name.Replace(".timer", ".service", StringComparison.Ordinal), description,
            active, Now.AddDays(1), lastRun, result, exitStatus, running);

    private static BackupTargetKind[] Targets(string value) =>
        value.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(v => Enum.Parse<BackupTargetKind>(v, ignoreCase: true))
            .ToArray();

    [Theory]
    [InlineData(129599, BackupHealth.Healthy)]
    [InlineData(129600, BackupHealth.Healthy)]
    [InlineData(129601, BackupHealth.Stale)]
    public void StaleThresholdIsStrictlyOlderThan36Hours(int ageSeconds, BackupHealth expected)
    {
        BackupHealthAssessment health = BackupAlertLogic.Classify(
            Host, Timer(lastRun: Now.AddSeconds(-ageSeconds)), Now);

        Assert.Equal(expected, health.Health);
        Assert.Equal(TimeSpan.FromSeconds(ageSeconds), health.EvidenceAge);
        Assert.Equal(expected == BackupHealth.Stale, health.IsAlerting);
    }

    [Fact]
    public void DisabledNeverRunRunningAndFutureEvidenceAreDistinct()
    {
        BackupHealthAssessment disabled = BackupAlertLogic.Classify(Host, Timer(active: false), Now);
        BackupHealthAssessment never = BackupAlertLogic.Classify(Host, Timer(), Now);
        BackupHealthAssessment running = BackupAlertLogic.Classify(
            Host, Timer(result: "exit-code", exitStatus: 1, running: true), Now);
        BackupHealthAssessment future = BackupAlertLogic.Classify(
            Host, Timer(lastRun: Now.AddDays(2)), Now);

        Assert.Equal(BackupHealth.Disabled, disabled.Health);
        Assert.Equal(BackupHealth.NeverRun, never.Health);
        Assert.Equal(BackupHealth.Running, running.Health);
        Assert.Equal(BackupHealth.Healthy, future.Health);
        Assert.Equal(TimeSpan.Zero, future.EvidenceAge);
        Assert.Equal(Now.AddDays(2), future.EvidenceAt);
        Assert.Equal(disabled.RuleId, never.RuleId);
    }

    [Theory]
    [InlineData("exit-code", 1, BackupHealth.Failed)]
    [InlineData("failed", 0, BackupHealth.Failed)]
    [InlineData(" SUCCESS ", 0, BackupHealth.Healthy)]
    [InlineData("", 0, BackupHealth.Healthy)]
    public void FailureEvidenceIsClassifiedWithoutTrustingRawMessages(string result, int exitStatus, BackupHealth expected)
    {
        BackupHealthAssessment health = BackupAlertLogic.Classify(
            Host, Timer(lastRun: Now.AddMinutes(-5), result: result, exitStatus: exitStatus), Now);
        Assert.Equal(expected, health.Health);
    }

    [Theory]
    [InlineData(null)]
    [InlineData(1)]
    [InlineData(5000)]
    public void PollFailureIsAlwaysUnknown(int? lastRunMinutes)
    {
        DateTimeOffset? lastRun = lastRunMinutes is null ? null : Now.AddMinutes(-lastRunMinutes.Value);
        BackupHealthAssessment health = BackupAlertLogic.Classify(
            Host, Timer(lastRun: lastRun, result: "exit-code", exitStatus: 1), Now, pollSucceeded: false);

        Assert.Equal(BackupHealth.Unknown, health.Health);
        Assert.False(health.IsAlerting);
        Assert.Equal(AlertSeverity.Info, health.Severity);
        Assert.Equal(BackupAlertTransition.None, BackupAlertLogic.Transition(BackupHealth.Failed, health.Health));
        Assert.Equal(BackupAlertTransition.None, BackupAlertLogic.Transition(true, health.Health));
        Assert.Equal(BackupHealth.Unknown,
            BackupAlertLogic.Classify(Host, null, Now, pollSucceeded: false).Health);
    }

    [Theory]
    [InlineData(BackupHealth.Healthy, BackupHealth.Healthy, BackupAlertTransition.None)]
    [InlineData(BackupHealth.Healthy, BackupHealth.Failed, BackupAlertTransition.Fired)]
    [InlineData(BackupHealth.Failed, BackupHealth.Stale, BackupAlertTransition.None)]
    [InlineData(BackupHealth.Stale, BackupHealth.Healthy, BackupAlertTransition.Resolved)]
    [InlineData(BackupHealth.Failed, BackupHealth.Unknown, BackupAlertTransition.None)]
    [InlineData(BackupHealth.Unknown, BackupHealth.Healthy, BackupAlertTransition.None)]
    [InlineData(BackupHealth.Unknown, BackupHealth.Failed, BackupAlertTransition.Fired)]
    [InlineData(BackupHealth.Failed, BackupHealth.Running, BackupAlertTransition.None)]
    [InlineData(BackupHealth.Failed, BackupHealth.NeverRun, BackupAlertTransition.None)]
    [InlineData(BackupHealth.Running, BackupHealth.Healthy, BackupAlertTransition.None)]
    [InlineData(BackupHealth.Healthy, BackupHealth.Disabled, BackupAlertTransition.None)]
    [InlineData(BackupHealth.Failed, BackupHealth.Disabled, BackupAlertTransition.Resolved)]
    [InlineData(BackupHealth.NeverRun, BackupHealth.Healthy, BackupAlertTransition.None)]
    public void TransitionsEmitOnlyAlertApplicabilityChanges(
        BackupHealth previous, BackupHealth current, BackupAlertTransition expected) =>
        Assert.Equal(expected, BackupAlertLogic.Transition(previous, current));

    [Fact]
    public void BooleanTransitionPreservesStateAcrossUnknownAndRunning()
    {
        Assert.Equal(BackupAlertTransition.Fired, BackupAlertLogic.Transition(false, BackupHealth.Stale));
        Assert.Equal(BackupAlertTransition.None, BackupAlertLogic.Transition(true, BackupHealth.Unknown));
        Assert.Equal(BackupAlertTransition.None, BackupAlertLogic.Transition(true, BackupHealth.Running));
        Assert.Equal(BackupAlertTransition.None, BackupAlertLogic.Transition(true, BackupHealth.NeverRun));
        Assert.Equal(BackupAlertTransition.Resolved, BackupAlertLogic.Transition(true, BackupHealth.Healthy));
        Assert.Equal(BackupAlertTransition.None, BackupAlertLogic.Transition(null, BackupHealth.Healthy));
    }

    [Fact]
    public void MultipleTimersHaveIndependentStableIdentitiesAndHealth()
    {
        BackupTimerInfo[] timers =
        [
            Timer("a.timer", lastRun: Now.AddHours(-37)),
            Timer("b.timer", lastRun: Now.AddMinutes(-1), result: "exit-code", exitStatus: 1),
            Timer("c.timer", lastRun: Now),
            Timer("d.timer", active: false),
            Timer("e.timer", running: true),
            Timer("f.timer")
        ];
        BackupHealthAssessment[] health = timers
            .Select(t => BackupAlertLogic.Classify(Host, t, Now))
            .ToArray();

        Assert.Equal(
            [BackupHealth.Stale, BackupHealth.Failed, BackupHealth.Healthy,
                BackupHealth.Disabled, BackupHealth.Running, BackupHealth.NeverRun],
            health.Select(h => h.Health));
        Assert.Equal(health.Length, health.Select(h => h.RuleId).Distinct().Count());
        foreach (BackupHealthAssessment item in health)
            Assert.Equal(item.RuleId, BackupAlertLogic.RuleId(Host, item.Timer));
    }

    [Fact]
    public void RuleIdsAreStableNormalizedAndSupportAHostAggregate()
    {
        Guid id = Guid.Parse("00112233-4455-6677-8899-aabbccddeeff");
        string timer = "opsdesk-backup-nightly.timer";

        Assert.Equal(BackupAlertLogic.RuleId(Host, timer), BackupAlertLogic.RuleId(" " + Host + " ", " " + timer + " "));
        Assert.Equal(BackupAlertLogic.RuleId(id, timer), BackupAlertLogic.RuleId(id.ToString("D").ToUpperInvariant(), timer));
        Assert.NotEqual(BackupAlertLogic.RuleId(Host, timer), BackupAlertLogic.RuleId(OtherHost, timer));
        Assert.NotEqual(BackupAlertLogic.RuleId(Host, timer), BackupAlertLogic.RuleId(Host, "other.timer"));
        Assert.Equal(BackupAlertLogic.RuleId(Host), BackupAlertLogic.RuleId(Host, " "));
        Assert.NotEqual(BackupAlertLogic.RuleId(Host), BackupAlertLogic.RuleId(Host, timer));
    }

    [Fact]
    public void MessagesDoNotExposeHostTimerOrServiceDetails()
    {
        const string secret = "example-secret-value";
        BackupTimerInfo timer = Timer(
            "opsdesk-backup-" + secret + ".timer",
            lastRun: Now.AddHours(-40),
            result: "failed-" + secret,
            exitStatus: 1,
            description: "repository https://" + secret + "@example.com/backup");
        BackupHealthAssessment health = BackupAlertLogic.Classify(Host, timer, Now);

        Assert.DoesNotContain(secret, health.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(Host, health.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("example.com", health.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(timer.Timer, health.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(secret, health.RuleId.ToString(), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("", 1, "At Risk", 0)]
    [InlineData("Local", 1, "Partial", 60)]
    [InlineData("Offsite", 1, "Partial", 70)]
    [InlineData("Local,Offsite", 1, "3-2-1 Ready", 100)]
    [InlineData("Local,Offsite", 36, "3-2-1 Ready", 100)]
    [InlineData("Local,Offsite", 37, "Partial", 60)]
    [InlineData("Local,Offsite", 200, "At Risk", 20)]
    [InlineData("Local", 200, "At Risk", 10)]
    [InlineData("Local,Offsite", -2, "3-2-1 Ready", 100)]
    [InlineData("Local,Local,Offsite", 1, "3-2-1 Ready", 100)]
    public void PostureUsesDeclaredTargetClassesAndSuccessAge(
        string targets, int ageHours, string label, int score)
    {
        BackupPostureEstimate posture = BackupAlertLogic.EstimatePosture(
            Targets(targets), TimeSpan.FromHours(ageHours));

        Assert.Equal(label, posture.Label);
        Assert.Equal(score, posture.Score);
        Assert.True(posture.IsEstimate);
        Assert.Equal(targets.Contains("Local", StringComparison.Ordinal), posture.HasLocalTarget);
        Assert.Equal(targets.Contains("Offsite", StringComparison.Ordinal), posture.HasOffsiteTarget);
        Assert.Contains("not verified", posture.Explanation, StringComparison.Ordinal);
    }

    [Fact]
    public void PostureNeverSucceededIsAtRiskAndFutureAgeClamps()
    {
        BackupPostureEstimate never = BackupAlertLogic.EstimatePosture(
            [BackupTargetKind.Local, BackupTargetKind.Offsite], null);
        BackupPostureEstimate future = BackupAlertLogic.EstimatePosture(
            [BackupTargetKind.Local, BackupTargetKind.Offsite], TimeSpan.FromHours(-5));

        Assert.Equal("At Risk", never.Label);
        Assert.Equal(10, never.Score);
        Assert.Null(never.LastSuccessfulAge);
        Assert.Equal(TimeSpan.Zero, future.LastSuccessfulAge);
        Assert.Throws<ArgumentOutOfRangeException>(() => BackupAlertLogic.EstimatePosture(
            [(BackupTargetKind)999], TimeSpan.FromHours(1)));
    }

    private sealed class TempDirectory : IDisposable
    {
        public string DirectoryPath { get; } = Path.Combine(
            Path.GetTempPath(), "opsdesk-backup-metrics-tests", Guid.NewGuid().ToString("N"));
        public string FilePath => Path.Combine(DirectoryPath, "backup-metrics.json");

        public TempDirectory() => Directory.CreateDirectory(DirectoryPath);

        public void Dispose()
        {
            try { Directory.Delete(DirectoryPath, recursive: true); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }
}
