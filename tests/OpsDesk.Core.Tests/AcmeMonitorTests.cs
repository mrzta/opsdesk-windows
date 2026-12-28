using OpsDesk.Core.Certificates;
using Xunit;

namespace OpsDesk.Core.Tests;

public sealed class AcmeMonitorTests
{
    private static readonly Guid HostId = Guid.Parse("c0a8020a-0000-0000-0000-000000000000");
    private static readonly DateTimeOffset Now = new(2026, 11, 29, 12, 0, 0, TimeSpan.Zero);

    [Fact]
    public void Store_round_trips_latest_safe_state_per_stable_identity()
    {
        using TempDirectory temp = new();
        string output = """
            @@ACME_AGENT|certbot|present
            @@ACME_TIMER|certbot.timer|certbot.service|active|enabled|2026-11-29T13:00:00Z|2026-11-29T11:00:00Z|exit-code|1|inactive
            @@ACME_SERVICE|caddy|active|enabled
            @@CERTBOT|Certificate Name: example.com
            @@CERTBOT|Private Key Path: /tmp/raw-secret-marker/privkey.pem
            """;
        AcmeInventory inventory = AcmeInventoryParser.ParseInventory(output);
        List<AcmeMonitorState> states = AcmeMonitorLogic.Evaluate(
            HostId.ToString("D"), inventory, [], Now).Select(evaluation => evaluation.State).ToList();
        AcmeMonitorState certbot = states.Single(state => state.Agent == AcmeAgentKind.Certbot);
        states.Add(certbot with
        {
            Health = AcmeHealth.Healthy,
            Message = "older snapshot",
            Alerting = false,
            LastCheckedAt = Now.AddMinutes(-1)
        });

        var store = new AcmeMonitorStateStore(temp.FilePath);
        store.Save(new AcmeMonitorSettings { States = states });
        AcmeMonitorSettings loaded = new AcmeMonitorStateStore(temp.FilePath).Load();

        Assert.Equal(2, loaded.States.Count);
        AcmeMonitorState restored = loaded.States.Single(state => state.Agent == AcmeAgentKind.Certbot);
        Assert.Equal(HostId.ToString("D"), restored.HostId);
        Assert.Equal("certbot.timer", restored.Unit);
        Assert.Equal(AcmeHealth.Failed, restored.Health);
        Assert.Equal(new DateTimeOffset(2026, 11, 29, 11, 0, 0, TimeSpan.Zero), restored.EvidenceAt);
        Assert.Equal(Now, restored.LastCheckedAt);
        Assert.Equal("The last ACME renewal attempt failed.", restored.Message);
        Assert.True(restored.Alerting);
        Assert.Null(restored.Error);
        Assert.Equal(AcmeHealthLogic.RuleId(HostId, AcmeAgentKind.Certbot, "certbot.timer"), restored.RuleId);

        string json = File.ReadAllText(temp.FilePath);
        Assert.Contains("Failed", json, StringComparison.Ordinal);
        Assert.Contains("alerting", json, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("raw-secret-marker", json, StringComparison.Ordinal);
        Assert.DoesNotContain("privkey", json, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("stdout", json, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("password", json, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("token", json, StringComparison.OrdinalIgnoreCase);
        Assert.Empty(Directory.GetFiles(temp.DirectoryPath, "*.tmp", SearchOption.AllDirectories));
    }

    [Fact]
    public void Store_quarantines_corrupt_json_and_can_save_again()
    {
        using TempDirectory temp = new();
        File.WriteAllText(temp.FilePath, "{not valid json");
        var store = new AcmeMonitorStateStore(temp.FilePath);

        Assert.Empty(store.Load().States);
        Assert.False(File.Exists(temp.FilePath));
        Assert.True(File.Exists(temp.FilePath + ".corrupt"));

        store.Save(new AcmeMonitorSettings
        {
            States = [State(AcmeHealth.Healthy, alerting: false, Now)]
        });
        AcmeMonitorState restored = Assert.Single(new AcmeMonitorStateStore(temp.FilePath).Load().States);
        Assert.Equal(AcmeHealth.Healthy, restored.Health);
        Assert.Empty(Directory.GetFiles(temp.DirectoryPath, "*.tmp", SearchOption.AllDirectories));
    }

    [Fact]
    public void Stable_identity_normalizes_guid_hosts_and_unit_whitespace()
    {
        AcmeInventory inventory = new()
        {
            Agents = [AcmeAgentKind.Certbot],
            Timers = [Timer(AcmeAgentKind.Certbot, " certbot.timer ", AcmeHealth.Failed)]
        };
        AcmeMonitorState state = Assert.Single(AcmeMonitorLogic.Evaluate(
            HostId.ToString("D").ToUpperInvariant(), inventory, [], Now)).State;

        Assert.Equal(HostId.ToString("D"), state.HostId);
        Assert.Equal("certbot.timer", state.Unit);
        Assert.Equal(AcmeHealthLogic.RuleId(HostId, AcmeAgentKind.Certbot, "certbot.timer"), state.RuleId);
        Assert.Equal(state.RuleId, AcmeHealthLogic.RuleId(HostId, AcmeAgentKind.Certbot, " certbot.timer "));
        Assert.NotEqual(state.RuleId, AcmeHealthLogic.RuleId(HostId, AcmeAgentKind.AcmeSh, "certbot.timer"));
        Assert.NotEqual(state.RuleId, AcmeHealthLogic.RuleId(HostId, AcmeAgentKind.Certbot, "certbot-extra.timer"));
        Assert.NotEqual(state.RuleId, AcmeHealthLogic.RuleId(Guid.NewGuid(), AcmeAgentKind.Certbot, "certbot.timer"));
    }

    [Fact]
    public void Failed_poll_retains_every_identity_alert_and_evidence_timestamp()
    {
        AcmeInventory healthyEvidence = new()
        {
            Agents = [AcmeAgentKind.Certbot, AcmeAgentKind.AcmeSh],
            Timers =
            [
                Timer(AcmeAgentKind.Certbot, "certbot.timer", AcmeHealth.Failed),
                Timer(AcmeAgentKind.AcmeSh, "acme.sh.timer", AcmeHealth.Stale)
            ]
        };
        List<AcmeMonitorState> previous = AcmeMonitorLogic.Evaluate(
            HostId.ToString("D"), healthyEvidence, [], Now).Select(evaluation => evaluation.State).ToList();
        AcmeInventory failed = new() { PollSucceeded = false, Error = "Inventory poll failed." };

        IReadOnlyList<AcmeMonitorEvaluation> evaluations = AcmeMonitorLogic.Evaluate(
            HostId.ToString("D"), failed, previous, Now.AddMinutes(15), pollSucceeded: false);

        Assert.Equal(2, evaluations.Count);
        Assert.All(evaluations, evaluation =>
        {
            Assert.Equal(AcmeAlertTransition.None, evaluation.Transition);
            Assert.Equal(AcmeHealth.Unknown, evaluation.State.Health);
            Assert.True(evaluation.State.Alerting);
            Assert.NotNull(evaluation.State.EvidenceAt);
            Assert.Equal(Now.AddMinutes(15), evaluation.State.LastCheckedAt);
            Assert.Equal("Inventory poll failed.", evaluation.State.Error);
        });
        foreach (AcmeMonitorEvaluation evaluation in evaluations)
        {
            AcmeMonitorState old = previous.Single(state => state.RuleId == evaluation.State.RuleId);
            Assert.Equal(old.EvidenceAt, evaluation.State.EvidenceAt);
        }
    }

    [Fact]
    public void Unknown_service_observation_does_not_recover_existing_alert()
    {
        AcmeInventory failed = ServiceInventory("failed");
        AcmeMonitorState previous = Assert.Single(AcmeMonitorLogic.Evaluate(
            HostId.ToString("D"), failed, [], Now)).State;
        Assert.True(previous.Alerting);

        AcmeMonitorEvaluation evaluation = Assert.Single(AcmeMonitorLogic.Evaluate(
            HostId.ToString("D"), ServiceInventory("unknown"), [previous], Now.AddMinutes(15)));

        Assert.Equal(AcmeAlertTransition.None, evaluation.Transition);
        Assert.Equal(AcmeHealth.Unknown, evaluation.State.Health);
        Assert.True(evaluation.State.Alerting);
        Assert.Contains("unknown", evaluation.State.Error, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData(AcmeHealth.Healthy, false, AcmeHealth.Failed, AcmeAlertTransition.Fired)]
    [InlineData(AcmeHealth.Failed, true, AcmeHealth.Stale, AcmeAlertTransition.None)]
    [InlineData(AcmeHealth.Stale, true, AcmeHealth.Healthy, AcmeAlertTransition.Resolved)]
    [InlineData(AcmeHealth.Unknown, true, AcmeHealth.Healthy, AcmeAlertTransition.Resolved)]
    [InlineData(AcmeHealth.Failed, true, AcmeHealth.Unknown, AcmeAlertTransition.None)]
    [InlineData(AcmeHealth.Failed, true, AcmeHealth.Running, AcmeAlertTransition.None)]
    [InlineData(AcmeHealth.Failed, true, AcmeHealth.NeverRun, AcmeAlertTransition.None)]
    [InlineData(AcmeHealth.Failed, true, AcmeHealth.Disabled, AcmeAlertTransition.Resolved)]
    [InlineData(AcmeHealth.Healthy, false, AcmeHealth.Healthy, AcmeAlertTransition.None)]
    public void Transition_selection_uses_persisted_alerting_and_never_resolves_unknown(
        AcmeHealth previousHealth,
        bool wasAlerting,
        AcmeHealth currentHealth,
        AcmeAlertTransition expected)
    {
        AcmeMonitorState previous = State(previousHealth, wasAlerting, Now.AddMinutes(-15));
        bool pollSucceeded = currentHealth != AcmeHealth.Unknown;
        AcmeInventory inventory = pollSucceeded
            ? InventoryFor(currentHealth)
            : new AcmeInventory { PollSucceeded = false, Error = "Inventory poll failed." };

        AcmeMonitorEvaluation evaluation = Assert.Single(AcmeMonitorLogic.Evaluate(
            HostId.ToString("D"), inventory, [previous], Now, pollSucceeded));

        Assert.Equal(expected, evaluation.Transition);
        Assert.Equal(currentHealth, evaluation.State.Health);
        Assert.Equal(expected switch
        {
            AcmeAlertTransition.Fired => true,
            AcmeAlertTransition.Resolved => false,
            _ => wasAlerting
        }, evaluation.State.Alerting);
    }

    [Fact]
    public void Selection_classifies_each_unit_and_aggregates_only_unscheduled_agents()
    {
        AcmeInventory inventory = new()
        {
            Agents = [AcmeAgentKind.Certbot, AcmeAgentKind.AcmeSh, AcmeAgentKind.Caddy, AcmeAgentKind.Traefik],
            Timers =
            [
                Timer(AcmeAgentKind.Certbot, "certbot.timer", AcmeHealth.Healthy),
                Timer(AcmeAgentKind.AcmeSh, "acme.sh.timer", AcmeHealth.Failed)
            ],
            Cron = [new AcmeCronEntry(AcmeAgentKind.Certbot, "0 3 * * *", "certbot renew --quiet", Now.AddHours(-37))],
            Services = [new AcmeServiceInfo(AcmeAgentKind.Caddy, "caddy.service", false, "failed")]
        };

        IReadOnlyList<AcmeMonitorEvaluation> evaluations = AcmeMonitorLogic.Evaluate(
            HostId.ToString("D"), inventory, [], Now);

        Assert.Equal(5, evaluations.Count);
        Assert.Equal(AcmeHealth.Healthy, Find(evaluations, AcmeAgentKind.Certbot, "certbot.timer").State.Health);
        Assert.Equal(AcmeHealth.Stale, Find(evaluations, AcmeAgentKind.Certbot, "cron:0 3 * * *").State.Health);
        Assert.Equal(AcmeHealth.Failed, Find(evaluations, AcmeAgentKind.AcmeSh, "acme.sh.timer").State.Health);
        Assert.Equal(AcmeHealth.Failed, Find(evaluations, AcmeAgentKind.Caddy, "caddy.service").State.Health);
        Assert.Equal(AcmeHealth.NeverRun, Find(evaluations, AcmeAgentKind.Traefik, "").State.Health);
        Assert.Equal(3, evaluations.Count(evaluation => evaluation.Transition == AcmeAlertTransition.Fired));
    }

    [Fact]
    public void Duplicate_evidence_for_one_identity_selects_the_alerting_failure()
    {
        AcmeInventory inventory = new()
        {
            Agents = [AcmeAgentKind.Certbot],
            Timers =
            [
                Timer(AcmeAgentKind.Certbot, "certbot.timer", AcmeHealth.Healthy),
                Timer(AcmeAgentKind.Certbot, "certbot.timer", AcmeHealth.Failed)
            ]
        };

        AcmeMonitorEvaluation evaluation = Assert.Single(AcmeMonitorLogic.Evaluate(
            HostId.ToString("D"), inventory, [], Now));

        Assert.Equal(AcmeHealth.Failed, evaluation.State.Health);
        Assert.Equal(AcmeAlertTransition.Fired, evaluation.Transition);
        Assert.True(evaluation.State.Alerting);
    }

    private static AcmeMonitorState State(AcmeHealth health, bool alerting, DateTimeOffset checkedAt) => new()
    {
        HostId = HostId.ToString("D"),
        Agent = AcmeAgentKind.Certbot,
        Unit = "certbot.timer",
        Health = health,
        EvidenceAt = Now.AddHours(-1),
        Message = "previous state",
        Alerting = alerting,
        LastCheckedAt = checkedAt
    };

    private static AcmeInventory InventoryFor(AcmeHealth health) => new()
    {
        Agents = [AcmeAgentKind.Certbot],
        Timers = [Timer(AcmeAgentKind.Certbot, "certbot.timer", health)]
    };

    private static AcmeInventory ServiceInventory(string state) => new()
    {
        Agents = [AcmeAgentKind.Caddy],
        Services = [new AcmeServiceInfo(AcmeAgentKind.Caddy, "caddy.service", state == "active", state)]
    };

    private static AcmeTimerInfo Timer(AcmeAgentKind agent, string unit, AcmeHealth health)
    {
        bool enabled = health != AcmeHealth.Disabled;
        bool failed = health == AcmeHealth.Failed;
        return new AcmeTimerInfo(
            unit,
            unit.EndsWith(".timer", StringComparison.Ordinal) ? unit[..^".timer".Length] + ".service" : unit,
            agent,
            enabled,
            enabled,
            Now.AddHours(1),
            health switch
            {
                AcmeHealth.NeverRun => null,
                AcmeHealth.Stale => Now.AddHours(-37),
                _ => Now.AddHours(-1)
            },
            failed ? "exit-code" : "success",
            failed ? 1 : 0,
            health == AcmeHealth.Running);
    }

    private static AcmeMonitorEvaluation Find(
        IEnumerable<AcmeMonitorEvaluation> evaluations,
        AcmeAgentKind agent,
        string unit) =>
        evaluations.Single(evaluation => evaluation.State.Agent == agent && evaluation.State.Unit == unit);

    private sealed class TempDirectory : IDisposable
    {
        public string DirectoryPath { get; } = Path.Combine(
            Path.GetTempPath(), "opsdesk-acme-monitor-tests", Guid.NewGuid().ToString("N"));
        public string FilePath => Path.Combine(DirectoryPath, "acme-health.json");

        public TempDirectory() => Directory.CreateDirectory(DirectoryPath);

        public void Dispose()
        {
            try { Directory.Delete(DirectoryPath, recursive: true); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }
}
