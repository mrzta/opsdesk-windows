using System.Net;
using System.Text;
using OpsDesk.Core.Alerts;
using OpsDesk.Core.Certificates;
using OpsDesk.Core.Dns;
using Xunit;

namespace OpsDesk.Core.Tests;

public class AcmeDdnsTests
{
    private static readonly DateTimeOffset Now = new(2026, 11, 29, 12, 0, 0, TimeSpan.Zero);
    private const string Host = "192.0.2.10";

    private static AcmeRenewalEvidence Evidence(
        AcmeAgentKind agent = AcmeAgentKind.Certbot,
        AcmeRenewalMode mode = AcmeRenewalMode.SystemdTimer,
        string unit = "certbot.timer",
        bool enabled = true,
        DateTimeOffset? lastRun = null,
        string result = "success",
        int exitStatus = 0,
        bool running = false) =>
        new(agent, mode, unit, enabled, lastRun, result, exitStatus, running);

    [Fact]
    public void AcmeRuleIdsAreStableAndScopedByHostAgentAndUnit()
    {
        Guid certbot = AcmeHealthLogic.RuleId(Host, AcmeAgentKind.Certbot, "certbot.timer");
        Guid guidHost = Guid.Parse("c0a8010a-0000-0000-0000-000000000000");
        Assert.Equal(certbot, AcmeHealthLogic.RuleId(Host, AcmeAgentKind.Certbot, " certbot.timer "));
        Assert.Equal(AcmeHealthLogic.RuleId(guidHost, AcmeAgentKind.Certbot, "certbot.timer"),
            AcmeHealthLogic.RuleId(guidHost.ToString("D"), AcmeAgentKind.Certbot, "certbot.timer"));
        Assert.NotEqual(certbot, AcmeHealthLogic.RuleId(Host, AcmeAgentKind.AcmeSh, "certbot.timer"));
        Assert.NotEqual(certbot, AcmeHealthLogic.RuleId(Host, AcmeAgentKind.Certbot, "certbot-extra.timer"));
        Assert.NotEqual(certbot, AcmeHealthLogic.RuleId("192.0.2.11", AcmeAgentKind.Certbot, "certbot.timer"));
    }

    [Theory]
    [InlineData(129599, AcmeHealth.Healthy)]
    [InlineData(129600, AcmeHealth.Healthy)]
    [InlineData(129601, AcmeHealth.Stale)]
    public void AcmeStaleThresholdIsStrictlyOlderThan36Hours(int ageSeconds, AcmeHealth expected)
    {
        AcmeHealthAssessment health = AcmeHealthLogic.Classify(
            Host, Evidence(lastRun: Now.AddSeconds(-ageSeconds)), Now);

        Assert.Equal(expected, health.Health);
        Assert.Equal(TimeSpan.FromSeconds(ageSeconds), health.EvidenceAge);
        Assert.Equal(expected == AcmeHealth.Stale, health.IsAlerting);
    }

    [Fact]
    public void AcmeDisabledFailedRunningAndNeverRunAreDistinct()
    {
        AcmeHealthAssessment disabled = AcmeHealthLogic.Classify(
            Host, Evidence(enabled: false, result: "exit-code", exitStatus: 1), Now);
        AcmeHealthAssessment failed = AcmeHealthLogic.Classify(
            Host, Evidence(lastRun: Now.AddHours(-1), result: "exit-code", exitStatus: 1), Now);
        AcmeHealthAssessment running = AcmeHealthLogic.Classify(
            Host, Evidence(result: "exit-code", exitStatus: 1, running: true), Now);
        AcmeHealthAssessment never = AcmeHealthLogic.Classify(Host, Evidence(), Now);

        Assert.Equal(AcmeHealth.Disabled, disabled.Health);
        Assert.Equal(AcmeHealth.Failed, failed.Health);
        Assert.Equal(AcmeHealth.Running, running.Health);
        Assert.Equal(AcmeHealth.NeverRun, never.Health);
        Assert.False(running.IsAlerting);
        Assert.Equal(AlertSeverity.Warning, failed.Severity);
    }

    [Fact]
    public void AcmePollFailureIsUnknownAndNeverRecovers()
    {
        AcmeHealthAssessment health = AcmeHealthLogic.Classify(
            Host, Evidence(lastRun: Now.AddHours(-1), result: "exit-code", exitStatus: 1), Now, pollSucceeded: false);

        Assert.Equal(AcmeHealth.Unknown, health.Health);
        Assert.False(health.IsAlerting);
        Assert.Equal(AlertSeverity.Info, health.Severity);
        Assert.Equal(AcmeAlertTransition.None, AcmeHealthLogic.Transition(AcmeHealth.Failed, health.Health));
        Assert.Equal(AcmeAlertTransition.None, AcmeHealthLogic.Transition(true, health.Health));
    }

    [Theory]
    [InlineData(AcmeHealth.Healthy, AcmeHealth.Healthy, AcmeAlertTransition.None)]
    [InlineData(AcmeHealth.Healthy, AcmeHealth.Failed, AcmeAlertTransition.Fired)]
    [InlineData(AcmeHealth.Failed, AcmeHealth.Stale, AcmeAlertTransition.None)]
    [InlineData(AcmeHealth.Stale, AcmeHealth.Healthy, AcmeAlertTransition.Resolved)]
    [InlineData(AcmeHealth.Failed, AcmeHealth.Unknown, AcmeAlertTransition.None)]
    [InlineData(AcmeHealth.Unknown, AcmeHealth.Healthy, AcmeAlertTransition.None)]
    [InlineData(AcmeHealth.Unknown, AcmeHealth.Failed, AcmeAlertTransition.Fired)]
    [InlineData(AcmeHealth.Healthy, AcmeHealth.NeverRun, AcmeAlertTransition.None)]
    [InlineData(AcmeHealth.Failed, AcmeHealth.Disabled, AcmeAlertTransition.Resolved)]
    public void AcmeTransitionsFollowBackupAlertRules(AcmeHealth previous, AcmeHealth current, AcmeAlertTransition expected) =>
        Assert.Equal(expected, AcmeHealthLogic.Transition(previous, current));

    [Fact]
    public void ParseInventoryExtractsSafeFieldsForAllAgents()
    {
        string output = """
            @@ACME_AGENT|certbot|present
            @@ACME_AGENT|acme.sh|present
            @@ACME_AGENT|caddy|present
            @@ACME_TIMER|certbot.timer|certbot.service|active|enabled|@1796000000|@1795900000|success|0|inactive
            @@CERTBOT|    Certificate Name: example.com
            @@CERTBOT|    Domains: example.com www.example.com
            @@CERTBOT|    Expiry Date: 2027-01-01 00:00:00+00:00 (VALID: 32 days)
            @@ACMESH|example.net  ec-256  www.example.net  LetsEncrypt.org  2026-01-01T00:00:00Z  2026-02-01T00:00:00Z
            @@CRON|0 3 * * * /usr/bin/certbot renew --quiet
            @@ACME_SERVICE|caddy|active|enabled
            """;

        AcmeInventory inventory = AcmeInventoryParser.ParseInventory(output);

        Assert.Contains(AcmeAgentKind.Certbot, inventory.Agents);
        Assert.Contains(AcmeAgentKind.AcmeSh, inventory.Agents);
        Assert.Contains(AcmeAgentKind.Caddy, inventory.Agents);
        AcmeTimerInfo timer = Assert.Single(inventory.Timers);
        Assert.Equal("certbot.timer", timer.Timer);
        Assert.True(timer.Enabled);
        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(1795900000), timer.LastRun);
        AcmeCertificate certbot = Assert.Single(inventory.Certificates, c => c.Agent == AcmeAgentKind.Certbot);
        Assert.Equal("example.com", certbot.Name);
        Assert.Equal(["example.com", "www.example.com"], certbot.Domains);
        Assert.Equal(2027, certbot.ExpiresAt!.Value.Year);
        AcmeCertificate acme = Assert.Single(inventory.Certificates, c => c.Agent == AcmeAgentKind.AcmeSh);
        Assert.Equal("example.net", acme.Name);
        Assert.Contains("www.example.net", acme.Domains);
        Assert.Equal(2026, acme.RenewAfter!.Value.Year);
        AcmeCronEntry cron = Assert.Single(inventory.Cron);
        Assert.Equal(AcmeAgentKind.Certbot, cron.Agent);
        Assert.Equal("0 3 * * *", cron.Schedule);
        AcmeServiceInfo service = Assert.Single(inventory.Services);
        Assert.True(service.Active);
    }

    [Fact]
    public void ParseCertbotCertificatesIgnoresPrivateKeyAndLivePaths()
    {
        string output = """
            Saving debug log to /var/log/letsencrypt/letsencrypt.log
            Found the following certs:
              Certificate Name: example.com
                Domains: example.com www.example.com
                Expiry Date: 2027-01-01 00:00:00+00:00 (VALID: 32 days)
                Certificate Path: /etc/letsencrypt/live/example.com/fullchain.pem
                Private Key Path: /etc/letsencrypt/live/example.com/privkey.pem
            """;

        AcmeCertificate cert = Assert.Single(AcmeInventoryParser.ParseCertbotCertificates(output));

        Assert.Equal("example.com", cert.Name);
        Assert.Equal(["example.com", "www.example.com"], cert.Domains);
        Assert.NotNull(cert.ExpiresAt);
        string serialized = string.Join("|", cert.Name, string.Join(",", cert.Domains), cert.ExpiresAt);
        Assert.DoesNotContain("privkey", serialized);
        Assert.DoesNotContain("/etc/", serialized);
    }

    [Fact]
    public void ParseAcmeShListSkipsHeaderAndWrappedContinuation()
    {
        string output = """
            Main_Domain  KeyLength  SAN_Domains  CA  Created  Renew
            example.net  ec-256  www.example.net,mail.example.net  LetsEncrypt.org  2026-01-01T00:00:00Z  2026-02-01T00:00:00Z
              mail.example.net  ec-256  mail.example.net  LetsEncrypt.org  2026-01-01T00:00:00Z  2026-02-01T00:00:00Z
            """;

        AcmeCertificate cert = Assert.Single(AcmeInventoryParser.ParseAcmeShCertificates(output));

        Assert.Equal("example.net", cert.Name);
        Assert.Equal(["example.net", "www.example.net", "mail.example.net"], cert.Domains);
        Assert.Equal(AcmeAgentKind.AcmeSh, cert.Agent);
    }

    [Fact]
    public void ParseCrontabKeepsRenewalLinesOnly()
    {
        string output = """
            # 0 1 * * * /usr/bin/certbot renew --quiet
            SHELL=/bin/sh
            0 3 * * * /usr/bin/certbot renew --quiet
            @daily /root/.acme.sh/acme.sh --cron --home /root/.acme.sh >/dev/null
            15 4 * * * /usr/bin/apt-get update
            """;

        IReadOnlyList<AcmeCronEntry> entries = AcmeInventoryParser.ParseCrontab(output);

        Assert.Equal(2, entries.Count);
        Assert.Equal(AcmeAgentKind.Certbot, entries[0].Agent);
        Assert.Equal("0 3 * * *", entries[0].Schedule);
        Assert.Equal(AcmeAgentKind.AcmeSh, entries[1].Agent);
        Assert.Equal("@daily", entries[1].Schedule);
    }

    [Fact]
    public void ParseServiceStatusReadsCaddyAndTraefikStates()
    {
        string output = """
            @@ACME_SERVICE|caddy|active|enabled
            @@ACME_SERVICE|traefik|failed|enabled
            """;

        IReadOnlyList<AcmeServiceInfo> services = AcmeInventoryParser.ParseServiceStatus(output);

        Assert.Equal(2, services.Count);
        Assert.True(services[0].Active);
        Assert.False(services[1].Active);
        Assert.Equal("failed", services[1].State);
        Assert.True(AcmeInventoryParser.ParseServiceStatus(AcmeAgentKind.Caddy, "active").Active);
    }

    [Fact]
    public void ParseServiceStatusUnderstandsSystemctlStatusOutput()
    {
        string output = """
            caddy.service - Caddy
                 Loaded: loaded (/usr/lib/systemd/system/caddy.service; enabled; preset: enabled)
                 Active: active (running) since Sun 2026-11-29 10:00:00 UTC; 2h ago
            """;

        AcmeServiceInfo service = Assert.Single(AcmeInventoryParser.ParseServiceStatus(output));

        Assert.Equal(AcmeAgentKind.Caddy, service.Agent);
        Assert.True(service.Active);
        Assert.Equal("active", service.State);
    }

    [Fact]
    public void ActiveCaddyServiceIsHealthyButFailedServiceAlerts()
    {
        AcmeInventory active = new()
        {
            Agents = [AcmeAgentKind.Caddy],
            Services = [new AcmeServiceInfo(AcmeAgentKind.Caddy, "caddy.service", true, "active")]
        };
        AcmeInventory failed = new()
        {
            Agents = [AcmeAgentKind.Caddy],
            Services = [new AcmeServiceInfo(AcmeAgentKind.Caddy, "caddy.service", false, "failed")]
        };

        Assert.Equal(AcmeHealth.Healthy, AcmeHealthLogic.Classify(Host, AcmeAgentKind.Caddy, active, Now).Health);
        Assert.Equal(AcmeHealth.Failed, AcmeHealthLogic.Classify(Host, AcmeAgentKind.Caddy, failed, Now).Health);
    }

    [Fact]
    public void InventoryPollFailureAndMissingAgentStayUnknown()
    {
        AcmeInventory inventory = new()
        {
            PollSucceeded = false,
            Timers = [new AcmeTimerInfo("certbot.timer", "certbot.service", AcmeAgentKind.Certbot,
                true, true, null, Now.AddHours(-1), "success", 0, false)]
        };

        Assert.Equal(AcmeHealth.Unknown,
            AcmeHealthLogic.Classify(Host, AcmeAgentKind.Certbot, inventory, Now).Health);
        Assert.Equal(AcmeHealth.Unknown,
            AcmeHealthLogic.Classify(Host, AcmeAgentKind.Traefik, new AcmeInventory(), Now).Health);
    }

    [Fact]
    public void CertbotDryRunCommandIsGuardedAndNeverProductionRenewal()
    {
        string command = AcmeRenewalCommands.BuildCertbotDryRunCommand("example.com");

        Assert.Contains("command -v certbot", command);
        Assert.Contains("certbot renew --dry-run", command);
        Assert.Contains("--cert-name 'example.com'", command);
        Assert.DoesNotContain("--force-renewal", command);
        Assert.Throws<ArgumentException>(() =>
            AcmeRenewalCommands.BuildCertbotDryRunCommand("example.com --force-renewal"));
    }

    [Fact]
    public void AcmeShAndTraefikDryRunAreExplicitlyUnsupported()
    {
        AcmeRenewalCheck acme = AcmeRenewalCommands.BuildRenewalCheck(AcmeAgentKind.AcmeSh);
        AcmeRenewalCheck traefik = AcmeRenewalCommands.BuildRenewalCheck(AcmeAgentKind.Traefik);
        AcmeRenewalCheck certbot = AcmeRenewalCommands.BuildRenewalCheck(AcmeAgentKind.Certbot);

        Assert.False(acme.Supported);
        Assert.Contains("no dry-run", acme.Explanation, StringComparison.OrdinalIgnoreCase);
        Assert.Empty(acme.Command);
        Assert.False(traefik.Supported);
        Assert.True(certbot.Supported);
        Assert.True(certbot.IsRenewalDryRun);
        Assert.True(certbot.UsesNetwork);
        Assert.False(certbot.Mutates);
    }

    [Fact]
    public void CaddyValidationIsConfigValidationNotRenewalDryRun()
    {
        AcmeRenewalCheck check = AcmeRenewalCommands.BuildCaddyValidation();

        Assert.True(check.Supported);
        Assert.Equal(AcmeCheckKind.ConfigValidation, check.Kind);
        Assert.False(check.IsRenewalDryRun);
        Assert.False(check.UsesNetwork);
        Assert.Contains("caddy validate", check.Command);
        Assert.False(AcmeRenewalCommands.BuildRenewalCheck(AcmeAgentKind.Caddy).IsRenewalDryRun);
    }

    [Fact]
    public void CertbotDryRunParserRequiresExplicitSuccessAndReportsFailure()
    {
        AcmeDryRunResult success = AcmeDryRunParser.ParseCertbot("""
            Simulating renewal of an existing certificate for example.com
            Congratulations, all simulated renewals succeeded:
              /etc/letsencrypt/live/example.com/fullchain.pem (success)
            """, 0);
        AcmeDryRunResult failed = AcmeDryRunParser.ParseCertbot("""
            Simulating renewal of an existing certificate for example.com
            Failed to renew certificate example.com with error: simulated renewal failed
            """, 1);
        AcmeDryRunResult empty = AcmeDryRunParser.ParseCertbot("", 0);
        AcmeDryRunResult quietSuccess = AcmeDryRunParser.ParseCertbot("Simulating renewal of an existing certificate for example.com", 0);

        Assert.True(success.Supported);
        Assert.True(success.Success);
        Assert.True(success.Attempted);
        Assert.True(quietSuccess.Success);
        Assert.False(failed.Success);
        Assert.True(failed.Attempted);
        Assert.False(empty.Success);
    }

    [Fact]
    public void AcmeShDryRunParserIsAlwaysUnsupported()
    {
        AcmeDryRunResult result = AcmeDryRunParser.Parse(AcmeAgentKind.AcmeSh, "renewed example.net", 0);

        Assert.False(result.Supported);
        Assert.False(result.Success);
        Assert.Contains("dry-run", result.Summary, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void InventoryScriptNeverReadsPrivateKeysOrTraefikAcmeJson()
    {
        string script = AcmeRenewalCommands.InventoryScript;

        Assert.DoesNotContain("acme.json", script, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("privkey", script, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("fullchain", script, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("--force-renewal", script, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("certbot certificates", script);
        Assert.Contains("acme.sh --list", script);
        Assert.Contains("@@ACME_SERVICE|", script);
    }

    // --- DDNS ---

    private static DdnsWatch Watch(
        DdnsRecordType type = DdnsRecordType.A,
        bool skipProxied = false,
        int threshold = 3,
        int graceMinutes = 0) =>
        new()
        {
            Host = Host,
            Hostname = "ddns.example.com",
            RecordType = type,
            SkipProxied = skipProxied,
            MismatchThreshold = threshold,
            GraceMinutes = graceMinutes
        };

    [Theory]
    [InlineData("192.0.2.10", "192.0.2.10")]
    [InlineData(" 192.0.2.10 ", "192.0.2.10")]
    [InlineData("[2001:db8::1]", "2001:db8::1")]
    [InlineData("2001:0db8:0000:0000:0000:0000:0000:0001", "2001:db8::1")]
    [InlineData("::ffff:192.0.2.10", "192.0.2.10")]
    public void NormalizeIpCanonicalizesIpv4Ipv6AndMappedAddresses(string input, string expected) =>
        Assert.Equal(expected, DdnsComparer.NormalizeIp(input));

    [Theory]
    [InlineData("")]
    [InlineData("not-an-ip")]
    [InlineData("192.0.2.10/24")]
    [InlineData("example.com")]
    public void NormalizeIpRejectsNonAddresses(string input) =>
        Assert.Null(DdnsComparer.NormalizeIp(input));

    [Fact]
    public void Ipv4MatchesAnyOfMultipleAnswers()
    {
        DdnsWatch watch = Watch();
        DdnsComparison comparison = DdnsComparer.Compare(watch, "192.0.2.10",
        [
            new DdnsRecordAnswer("198.51.100.20"),
            new DdnsRecordAnswer("192.0.2.10")
        ]);

        Assert.True(comparison.Match);
        Assert.True(comparison.PollSucceeded);
        Assert.Equal(2, comparison.DnsAddresses.Count);
        Assert.Single(comparison.MismatchedAddresses);
        Assert.False(comparison.Cgnat);
        Assert.False(comparison.Private);
    }

    [Fact]
    public void Ipv6AnswersMatchCompressedAndExpandedForms()
    {
        DdnsWatch watch = Watch(DdnsRecordType.AAAA);
        DdnsComparison comparison = DdnsComparer.Compare(watch, "2001:db8::10",
            new[] { "2001:0db8:0000:0000:0000:0000:0000:0010" });

        Assert.True(comparison.Match);
        Assert.Equal("2001:db8::10", comparison.WanIp);
    }

    [Fact]
    public void ProxiedAnswersAreSkippedOnlyWhenFlagged()
    {
        DdnsRecordAnswer[] answers = [new DdnsRecordAnswer("203.0.113.10", Proxied: true)];

        DdnsComparison skipped = DdnsComparer.Compare(Watch(skipProxied: true), "192.0.2.10", answers);
        DdnsComparison compared = DdnsComparer.Compare(Watch(skipProxied: false), "192.0.2.10", answers);

        Assert.False(skipped.Match);
        Assert.True(skipped.ProxiedSkipped);
        Assert.Empty(skipped.MismatchedAddresses);
        Assert.False(compared.Match);
        Assert.False(compared.ProxiedSkipped);
        Assert.Single(compared.MismatchedAddresses);
    }

    [Fact]
    public void AllProxiedAnswersProduceUnknownHealthWithoutMismatchAlert()
    {
        DdnsWatch watch = Watch(skipProxied: true);
        DdnsComparison comparison = DdnsComparer.Compare(watch, "192.0.2.10",
            new[] { new DdnsRecordAnswer("203.0.113.10", Proxied: true) });

        DdnsEvaluation evaluation = DdnsHealthLogic.Evaluate(watch, comparison, null, Now);

        Assert.Equal(DdnsHealth.Unknown, evaluation.Health);
        Assert.False(evaluation.IsAlerting);
        Assert.Equal(DdnsAlertTransition.None, evaluation.Transition);
    }

    [Theory]
    [InlineData("100.64.0.1", true)]
    [InlineData("100.127.255.254", true)]
    [InlineData("100.128.0.1", false)]
    [InlineData("192.0.2.10", false)]
    public void CgnatRangeIsDetectedSeparately(string ip, bool expected) =>
        Assert.Equal(expected, DdnsComparer.IsCgnat(ip));

    [Theory]
    [InlineData("10.0.0.5", true)]
    [InlineData("172.16.4.4", true)]
    [InlineData("192.168.1.2", true)]
    [InlineData("100.64.0.1", true)]
    [InlineData("fd00::1", true)]
    [InlineData("192.0.2.10", false)]
    [InlineData("2001:db8::1", false)]
    public void PrivateAddressesAreDetected(string ip, bool expected) =>
        Assert.Equal(expected, DdnsComparer.IsPrivate(ip));

    [Fact]
    public void CgnatAndPrivateWanAddressesReportTheirOwnHealth()
    {
        DdnsWatch watch = Watch();
        DdnsEvaluation cgnat = DdnsHealthLogic.Evaluate(watch,
            DdnsComparer.Compare(watch, "100.64.0.1", new[] { "192.0.2.10" }), null, Now);
        DdnsEvaluation privateIp = DdnsHealthLogic.Evaluate(watch,
            DdnsComparer.Compare(watch, "10.0.0.5", new[] { "10.0.0.5" }), null, Now);

        Assert.Equal(DdnsHealth.Cgnat, cgnat.Health);
        Assert.True(cgnat.Comparison.Cgnat);
        Assert.Equal(DdnsHealth.Private, privateIp.Health);
        Assert.True(privateIp.Comparison.Private);
    }

    [Fact]
    public void MismatchThresholdAndGraceMustBothBeReached()
    {
        DdnsWatch watch = Watch(threshold: 3);
        DdnsComparison mismatch = DdnsComparer.Compare(watch, "192.0.2.10", new[] { "198.51.100.20" });

        DdnsEvaluation first = DdnsHealthLogic.Evaluate(watch, mismatch, null, Now);
        DdnsEvaluation second = DdnsHealthLogic.Evaluate(watch, mismatch, first.State, Now.AddMinutes(5));
        DdnsEvaluation third = DdnsHealthLogic.Evaluate(watch, mismatch, second.State, Now.AddMinutes(10));

        Assert.Equal(DdnsHealth.Pending, first.Health);
        Assert.Equal(DdnsHealth.Pending, second.Health);
        Assert.Equal(DdnsHealth.Mismatch, third.Health);
        Assert.Equal(DdnsAlertTransition.Fired, third.Transition);
        Assert.Equal(3, third.State.ConsecutiveMismatches);
    }

    [Fact]
    public void GraceWindowDelaysAlertEvenWhenThresholdIsMet()
    {
        DdnsWatch watch = Watch(threshold: 1, graceMinutes: 10);
        DdnsComparison mismatch = DdnsComparer.Compare(watch, "192.0.2.10", new[] { "198.51.100.20" });

        DdnsEvaluation first = DdnsHealthLogic.Evaluate(watch, mismatch, null, Now);
        DdnsEvaluation early = DdnsHealthLogic.Evaluate(watch, mismatch, first.State, Now.AddMinutes(5));
        DdnsEvaluation afterGrace = DdnsHealthLogic.Evaluate(watch, mismatch, early.State, Now.AddMinutes(11));

        Assert.Equal(DdnsHealth.Pending, first.Health);
        Assert.Equal(DdnsHealth.Pending, early.Health);
        Assert.Equal(DdnsHealth.Mismatch, afterGrace.Health);
    }

    [Fact]
    public void MatchResolvesAnExistingMismatchAlert()
    {
        DdnsWatch watch = Watch(threshold: 1);
        DdnsComparison mismatch = DdnsComparer.Compare(watch, "192.0.2.10", new[] { "198.51.100.20" });
        DdnsEvaluation alerting = DdnsHealthLogic.Evaluate(watch, mismatch, null, Now);
        DdnsComparison match = DdnsComparer.Compare(watch, "192.0.2.10", new[] { "192.0.2.10" });
        DdnsEvaluation resolved = DdnsHealthLogic.Evaluate(watch, match, alerting.State, Now.AddMinutes(1));

        Assert.True(alerting.IsAlerting);
        Assert.Equal(DdnsHealth.Healthy, resolved.Health);
        Assert.False(resolved.IsAlerting);
        Assert.Equal(DdnsAlertTransition.Resolved, resolved.Transition);
        Assert.Equal(0, resolved.State.ConsecutiveMismatches);
    }

    [Fact]
    public void PollFailureIsUnknownAndPreservesAlertState()
    {
        DdnsWatch watch = Watch(threshold: 1);
        DdnsComparison mismatch = DdnsComparer.Compare(watch, "192.0.2.10", new[] { "198.51.100.20" });
        DdnsEvaluation alerting = DdnsHealthLogic.Evaluate(watch, mismatch, null, Now);
        DdnsEvaluation unknown = DdnsHealthLogic.Evaluate(watch,
            DdnsComparer.Unavailable("DNS timeout", "192.0.2.10"), alerting.State, Now.AddMinutes(1));

        Assert.Equal(DdnsHealth.Unknown, unknown.Health);
        Assert.True(unknown.IsAlerting);
        Assert.Equal(DdnsAlertTransition.None, unknown.Transition);
        Assert.Equal(alerting.State.ConsecutiveMismatches, unknown.State.ConsecutiveMismatches);
        Assert.NotNull(unknown.Observation.Error);
    }

    [Fact]
    public void DisabledWatchIsDisabledAndResolvesAnAlert()
    {
        DdnsWatch watch = Watch();
        watch.Enabled = false;
        DdnsWatchState prior = new() { Alerting = true, ConsecutiveMismatches = 4 };
        DdnsEvaluation evaluation = DdnsHealthLogic.Evaluate(watch, new DdnsComparison(
            false, null, [], [], false, false, false, true, null), prior, Now);

        Assert.Equal(DdnsHealth.Disabled, evaluation.Health);
        Assert.False(evaluation.IsAlerting);
        Assert.Equal(DdnsAlertTransition.Resolved, evaluation.Transition);
    }

    [Fact]
    public async Task WanProbeWithNoEndpointIsUnknownAndNeverUsesADefault()
    {
        using DdnsWanIpProbe probe = new();
        DdnsWanIpResult result = await probe.ProbeAsync("", TestContext.Current.CancellationToken);

        Assert.False(result.Configured);
        Assert.False(result.Success);
        Assert.True(result.IsUnknown);
        Assert.Contains("No WAN IP endpoint", result.Error, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task WanProbeRejectsNonIpAndAcceptsOneValidatedAddress()
    {
        using HttpClient badHttp = new(new StubHandler("<html>not an ip</html>"));
        using DdnsWanIpProbe badProbe = new(badHttp);
        DdnsWanIpResult bad = await badProbe.ProbeAsync("https://wan.example.com/ip", TestContext.Current.CancellationToken);

        using HttpClient goodHttp = new(new StubHandler("192.0.2.10\n"));
        using DdnsWanIpProbe goodProbe = new(goodHttp);
        DdnsWanIpResult good = await goodProbe.ProbeAsync("https://wan.example.com/ip", TestContext.Current.CancellationToken);

        Assert.True(bad.Configured);
        Assert.False(bad.Success);
        Assert.True(good.Success);
        Assert.Equal("192.0.2.10", good.Address);
    }

    [Fact]
    public async Task MonitorWithNoEndpointDoesNotQueryDns()
    {
        StubDns dns = new(DnsResult("A", "192.0.2.10"));
        StubHandler handler = new("192.0.2.10");
        using HttpClient http = new(handler);
        using DdnsWanIpProbe probe = new(http);
        using DdnsMonitor monitor = new(dns, probe);

        DdnsEvaluation evaluation = await monitor.PollAsync(
            Watch(), "", null, Now, TestContext.Current.CancellationToken);

        Assert.Equal(DdnsHealth.Unknown, evaluation.Health);
        Assert.Equal(0, dns.Calls);
        Assert.Equal(0, handler.Calls);
        Assert.NotNull(evaluation.Observation.Error);
    }

    [Fact]
    public async Task MonitorQueriesConfiguredTypeAndMatchesDnsClientAnswer()
    {
        StubDns dns = new(DnsResult("AAAA", "2001:db8::10"));
        using HttpClient http = new(new StubHandler("2001:db8::10\n"));
        using DdnsWanIpProbe probe = new(http);
        using DdnsMonitor monitor = new(dns, probe);
        DdnsWatch watch = Watch(DdnsRecordType.AAAA);

        DdnsEvaluation evaluation = await monitor.PollAsync(
            watch, "https://wan.example.com/ip", null, Now, TestContext.Current.CancellationToken);

        Assert.Equal(DdnsHealth.Healthy, evaluation.Health);
        Assert.True(evaluation.Observation.Match);
        Assert.Equal("AAAA", dns.LastType);
        Assert.Equal("ddns.example.com", dns.LastName);
    }

    [Fact]
    public async Task MonitorDnsFailureIsUnknownNotMismatch()
    {
        StubDns dns = new(new DnsQueryResult("ddns.example.com", "A", 2, false, false, [], [], "SERVFAIL"));
        using HttpClient http = new(new StubHandler("192.0.2.10"));
        using DdnsWanIpProbe probe = new(http);
        using DdnsMonitor monitor = new(dns, probe);

        DdnsEvaluation evaluation = await monitor.PollAsync(
            Watch(), "https://wan.example.com/ip", null, Now, TestContext.Current.CancellationToken);

        Assert.Equal(DdnsHealth.Unknown, evaluation.Health);
        Assert.False(evaluation.Observation.Match);
        Assert.Contains("SERVFAIL", evaluation.Observation.Error, StringComparison.Ordinal);
    }

    [Fact]
    public void SettingsStoreRoundTripsWatchesAndEndpoint()
    {
        using TempDirectory temp = new();
        DdnsSettingsStore store = new(temp.FilePath);
        Guid id = Guid.NewGuid();
        store.Save(new DdnsSettings
        {
            WanIpEndpoint = "https://wan.example.com/ip",
            Watches =
            [
                new DdnsWatch
                {
                    Id = id,
                    Host = Host,
                    Hostname = "ddns.example.com",
                    RecordType = DdnsRecordType.AAAA,
                    IntervalMinutes = 15,
                    Enabled = false,
                    SkipProxied = true,
                    MismatchThreshold = 4,
                    GraceMinutes = 12
                }
            ]
        });

        DdnsSettings loaded = new DdnsSettingsStore(temp.FilePath).Load();
        DdnsWatch watch = Assert.Single(loaded.Watches);
        Assert.Equal("https://wan.example.com/ip", loaded.WanIpEndpoint);
        Assert.Equal(id, watch.Id);
        Assert.Equal(DdnsRecordType.AAAA, watch.RecordType);
        Assert.Equal(15, watch.IntervalMinutes);
        Assert.False(watch.Enabled);
        Assert.True(watch.SkipProxied);
        Assert.Equal(4, watch.MismatchThreshold);
        Assert.Equal(12, watch.GraceMinutes);
    }

    [Fact]
    public void CorruptSettingsJsonIsQuarantinedAndReplacedAtomically()
    {
        using TempDirectory temp = new();
        File.WriteAllText(temp.FilePath, "{not valid json");
        DdnsSettingsStore store = new(temp.FilePath);

        Assert.Empty(store.Load().Watches);
        Assert.True(File.Exists(temp.FilePath + ".corrupt"));

        store.Save(new DdnsSettings { Watches = [new DdnsWatch { Hostname = "ddns.example.com" }] });
        Assert.Single(new DdnsSettingsStore(temp.FilePath).Load().Watches);
        Assert.Empty(Directory.GetFiles(temp.DirectoryPath, "*.tmp", SearchOption.AllDirectories));
    }

    private static DnsQueryResult DnsResult(string type, params string[] addresses) =>
        new("ddns.example.com", type, 0, true, true,
            addresses.Select(a => new DnsAnswer("ddns.example.com", type, 60, a)).ToList(), []);

    private sealed class StubDns(DnsQueryResult result) : IDnsQueryClient
    {
        public int Calls { get; private set; }
        public string? LastName { get; private set; }
        public string? LastType { get; private set; }

        public Task<DnsQueryResult> QueryAsync(string name, string type, string? resolver = null, CancellationToken ct = default)
        {
            Calls++;
            LastName = name;
            LastType = type;
            return Task.FromResult(result);
        }
    }

    private sealed class StubHandler(string body, HttpStatusCode status = HttpStatusCode.OK) : HttpMessageHandler
    {
        public int Calls { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Calls++;
            return Task.FromResult(new HttpResponseMessage(status)
            {
                Content = new StringContent(body, Encoding.UTF8, "text/plain")
            });
        }
    }

    private sealed class TempDirectory : IDisposable
    {
        public string DirectoryPath { get; } = Path.Combine(
            Path.GetTempPath(), "opsdesk-acme-ddns-tests", Guid.NewGuid().ToString("N"));
        public string FilePath => Path.Combine(DirectoryPath, "ddns-watches.json");

        public TempDirectory() => Directory.CreateDirectory(DirectoryPath);

        public void Dispose()
        {
            try { Directory.Delete(DirectoryPath, recursive: true); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }
}
