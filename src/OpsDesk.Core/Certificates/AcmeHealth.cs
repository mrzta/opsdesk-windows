using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Text.Json;
using OpsDesk.Core.NativeInterop;
using OpsDesk.Core.Alerts;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.Models;

namespace OpsDesk.Core.Certificates;

/// <summary>ACME client software that OpsDesk can observe without installing an agent.</summary>
public enum AcmeAgentKind
{
    Unknown,
    Certbot,
    AcmeSh,
    Caddy,
    Traefik
}

/// <summary>How the ACME client schedules renewal.</summary>
public enum AcmeRenewalMode
{
    Unknown,
    SystemdTimer,
    Cron,
    ServiceAutomatic
}

/// <summary>Renewal health derived only from read-only inventory evidence. Unknown is never a recovery.</summary>
public enum AcmeHealth
{
    Unknown,
    Healthy,
    Disabled,
    Running,
    Failed,
    Stale,
    NeverRun
}

public enum AcmeAlertTransition
{
    None,
    Fired,
    Resolved
}

/// <summary>A certificate identity and its safe metadata. Key and live-directory paths are deliberately absent.</summary>
public sealed record AcmeCertificate(
    string Name,
    IReadOnlyList<string> Domains,
    DateTimeOffset? ExpiresAt,
    DateTimeOffset? RenewAfter = null,
    AcmeAgentKind Agent = AcmeAgentKind.Certbot);

/// <summary>Renewal scheduling evidence for one agent. Unit is the timer, cron schedule key or service unit.</summary>
public sealed record AcmeRenewalEvidence(
    AcmeAgentKind Agent,
    AcmeRenewalMode Mode,
    string Unit,
    bool Enabled,
    DateTimeOffset? LastRun,
    string Result = "",
    int ExitStatus = 0,
    bool Running = false)
{
    /// <summary>A failed unit result, a non-zero exit or a non-success result string. Disabled units are classified first.</summary>
    public bool Failed => !Running && (ExitStatus != 0 ||
        (!string.IsNullOrWhiteSpace(Result) && !string.Equals(Result.Trim(), "success", StringComparison.OrdinalIgnoreCase)));
}

/// <summary>One certbot or acme.sh timer from systemd.</summary>
public sealed record AcmeTimerInfo(
    string Timer,
    string Service,
    AcmeAgentKind Agent,
    bool Active,
    bool Enabled,
    DateTimeOffset? Next,
    DateTimeOffset? LastRun,
    string Result,
    int ExitStatus,
    bool Running)
{
    public AcmeRenewalMode Mode => AcmeRenewalMode.SystemdTimer;

    public bool Failed => !Running && (ExitStatus != 0 ||
        (!string.IsNullOrWhiteSpace(Result) && !string.Equals(Result.Trim(), "success", StringComparison.OrdinalIgnoreCase)));

    public AcmeRenewalEvidence ToEvidence() =>
        new(Agent, Mode, Timer, Enabled, LastRun, Result, ExitStatus, Running);

    /// <summary>UI-safe alias; the raw property is named Result for domain precision.</summary>
    public string ResultText => Result;
}

/// <summary>One uncommented crontab line that renews certificates.</summary>
public sealed record AcmeCronEntry(
    AcmeAgentKind Agent,
    string Schedule,
    string Command,
    DateTimeOffset? LastRun = null)
{
    public AcmeRenewalMode Mode => AcmeRenewalMode.Cron;

    public string Unit => "cron:" + Schedule;

    public AcmeRenewalEvidence ToEvidence() =>
        new(Agent, Mode, Unit, true, LastRun);
}

/// <summary>Read-only service state for a client that renews certificates internally.</summary>
public sealed record AcmeServiceInfo(
    AcmeAgentKind Agent,
    string Unit,
    bool Active,
    string State = "")
{
    public AcmeRenewalMode Mode => AcmeRenewalMode.ServiceAutomatic;
}

/// <summary>Safe, read-only inventory. Raw certificate paths and private-key material never enter this model.</summary>
public sealed record AcmeInventory
{
    public IReadOnlyList<AcmeAgentKind> Agents { get; init; } = [];
    public IReadOnlyList<AcmeTimerInfo> Timers { get; init; } = [];
    public IReadOnlyList<AcmeCertificate> Certificates { get; init; } = [];
    public IReadOnlyList<AcmeCronEntry> Cron { get; init; } = [];
    public IReadOnlyList<AcmeServiceInfo> Services { get; init; } = [];
    public bool PollSucceeded { get; init; } = true;
    public string? Error { get; init; }
}

public sealed record AcmeHealthAssessment(
    string HostId,
    Guid RuleId,
    AcmeAgentKind Agent,
    AcmeRenewalMode Mode,
    string Unit,
    AcmeHealth Health,
    AlertSeverity Severity,
    bool IsAlerting,
    string Message,
    DateTimeOffset? EvidenceAt,
    TimeSpan? EvidenceAge);

/// <summary>Pure ACME renewal classification, stable rule identity and transition rules.</summary>
public static class AcmeHealthLogic
{
    /// <summary>Certbot normally runs twice daily; 36 hours leaves room for one missed timer without flapping.</summary>
    public static readonly TimeSpan StaleAfter = TimeSpan.FromHours(36);

    public static Guid RuleId(Guid hostId, AcmeAgentKind agent, string? unit = null) =>
        RuleId(hostId.ToString("D"), agent, unit);

    /// <summary>A deterministic id for one host, agent and renewal unit. A blank unit is the agent aggregate.</summary>
    public static Guid RuleId(string hostId, AcmeAgentKind agent, string? unit = null)
    {
        string host = RequiredHost(hostId);
        string scope = string.IsNullOrWhiteSpace(unit) ? "<aggregate>" : unit.Trim();
        string identity = FormattableString.Invariant(
            $"{host.Length}:{host}|{agent}|{scope.Length}:{scope}");
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(identity));
        byte[] id = hash[..16];
        id[6] = (byte)((id[6] & 0x0f) | 0x50);
        id[8] = (byte)((id[8] & 0x3f) | 0x80);
        return new Guid(id);
    }

    /// <summary>Classifies one agent's renewal evidence. A failed poll is always Unknown.</summary>
    public static AcmeHealthAssessment Classify(
        Guid hostId,
        AcmeRenewalEvidence? evidence,
        DateTimeOffset nowUtc,
        bool pollSucceeded = true,
        TimeSpan? staleAfter = null) =>
        Classify(hostId.ToString("D"), evidence, nowUtc, pollSucceeded, staleAfter);

    public static AcmeHealthAssessment Classify(
        string hostId,
        AcmeRenewalEvidence? evidence,
        DateTimeOffset nowUtc,
        bool pollSucceeded = true,
        TimeSpan? staleAfter = null)
    {
        string host = RequiredHost(hostId);
        AcmeAgentKind agent = evidence?.Agent ?? AcmeAgentKind.Unknown;
        string unit = evidence?.Unit?.Trim() ?? "";
        AcmeRenewalMode mode = evidence?.Mode ?? AcmeRenewalMode.Unknown;
        Guid ruleId = RuleId(host, agent, unit);

        if (!pollSucceeded)
            return Assessment(host, ruleId, agent, mode, unit, AcmeHealth.Unknown, null, null,
                "ACME renewal health is unknown because the latest inventory poll failed.");
        if (evidence is null)
            return Assessment(host, ruleId, agent, mode, unit, AcmeHealth.NeverRun, null, null,
                "No ACME renewal schedule was found and no renewal has been observed.");
        if (!evidence.Enabled)
            return Assessment(host, ruleId, agent, mode, unit, AcmeHealth.Disabled,
                evidence.LastRun, AgeOf(evidence.LastRun, nowUtc), "ACME renewal is disabled.");
        if (evidence.Failed)
            return Assessment(host, ruleId, agent, mode, unit, AcmeHealth.Failed,
                evidence.LastRun, AgeOf(evidence.LastRun, nowUtc), "The last ACME renewal attempt failed.");
        if (evidence.Running)
            return Assessment(host, ruleId, agent, mode, unit, AcmeHealth.Running,
                evidence.LastRun, AgeOf(evidence.LastRun, nowUtc), "ACME renewal is running.");
        if (mode == AcmeRenewalMode.ServiceAutomatic && evidence.LastRun is null)
            return Assessment(host, ruleId, agent, mode, unit, AcmeHealth.Healthy, null, null,
                "The ACME service is active and renews certificates automatically.");
        if (evidence.LastRun is null)
            return Assessment(host, ruleId, agent, mode, unit, AcmeHealth.NeverRun, null, null,
                "ACME renewal is enabled but has not run yet.");

        TimeSpan? age = AgeOf(evidence.LastRun, nowUtc);
        TimeSpan threshold = staleAfter ?? StaleAfter;
        if (threshold < TimeSpan.Zero) threshold = TimeSpan.Zero;
        return age > threshold
            ? Assessment(host, ruleId, agent, mode, unit, AcmeHealth.Stale, evidence.LastRun, age,
                $"ACME renewal evidence is older than {Describe(threshold)}.")
            : Assessment(host, ruleId, agent, mode, unit, AcmeHealth.Healthy, evidence.LastRun, age,
                "ACME renewal evidence is current.");
    }

    /// <summary>Selects the best available mechanism for an agent from a safe inventory and classifies it.</summary>
    public static AcmeHealthAssessment Classify(
        string hostId,
        AcmeAgentKind agent,
        AcmeInventory? inventory,
        DateTimeOffset nowUtc,
        bool pollSucceeded = true,
        TimeSpan? staleAfter = null)
    {
        string host = RequiredHost(hostId);
        if (!pollSucceeded || inventory is null || !inventory.PollSucceeded)
        {
            AcmeTimerInfo? knownTimer = inventory?.Timers.FirstOrDefault(t => t.Agent == agent);
            AcmeCronEntry? knownCron = inventory?.Cron.FirstOrDefault(c => c.Agent == agent);
            AcmeServiceInfo? knownService = inventory?.Services.FirstOrDefault(s => s.Agent == agent);
            string unit = knownTimer?.Timer ?? knownCron?.Unit ?? knownService?.Unit ?? "";
            AcmeRenewalMode mode = knownTimer is not null
                ? AcmeRenewalMode.SystemdTimer
                : knownCron is not null
                    ? AcmeRenewalMode.Cron
                    : knownService is not null ? AcmeRenewalMode.ServiceAutomatic : AcmeRenewalMode.Unknown;
            string reason = inventory?.Error is { Length: > 0 } error
                ? "ACME renewal health is unknown because the latest inventory poll failed: " + error
                : "ACME renewal health is unknown because the latest inventory poll failed.";
            return Assessment(host, RuleId(host, agent, unit), agent, mode, unit,
                AcmeHealth.Unknown, null, null, reason);
        }

        List<AcmeTimerInfo> timers = [.. inventory.Timers
            .Where(t => t.Agent == agent)
            .OrderByDescending(t => t.Enabled)
            .ThenBy(t => t.Timer, StringComparer.Ordinal)];
        AcmeTimerInfo? timer = timers.FirstOrDefault(t => t.Enabled);
        if (timer is not null)
            return Classify(host, timer.ToEvidence(), nowUtc, staleAfter: staleAfter);

        AcmeCronEntry? cron = inventory.Cron
            .Where(c => c.Agent == agent)
            .OrderBy(c => c.Schedule, StringComparer.Ordinal)
            .FirstOrDefault();
        if (cron is not null)
            return Classify(host, cron.ToEvidence(), nowUtc, staleAfter: staleAfter);

        AcmeServiceInfo? service = inventory.Services.FirstOrDefault(s => s.Agent == agent);
        if (service is not null)
        {
            string unit = service.Unit;
            Guid serviceRule = RuleId(host, agent, unit);
            if (string.Equals(service.State, "unknown", StringComparison.OrdinalIgnoreCase))
                return Assessment(host, serviceRule, agent, AcmeRenewalMode.ServiceAutomatic, unit,
                    AcmeHealth.Unknown, null, null, "The ACME service state is unknown.");
            bool failed = string.Equals(service.State, "failed", StringComparison.OrdinalIgnoreCase);
            AcmeRenewalEvidence evidence = new(
                agent, AcmeRenewalMode.ServiceAutomatic, unit,
                Enabled: service.Active || failed,
                LastRun: null,
                Result: failed ? "failure" : service.Active ? "success" : "",
                ExitStatus: failed ? 1 : 0);
            return Classify(host, evidence, nowUtc, staleAfter: staleAfter);
        }

        // A timer that exists but is stopped is reported as disabled only after every active mechanism
        // has been considered, so a live cron entry is never masked by a leftover disabled timer.
        AcmeTimerInfo? disabledTimer = timers.FirstOrDefault();
        if (disabledTimer is not null)
            return Classify(host, disabledTimer.ToEvidence(), nowUtc, staleAfter: staleAfter);

        // An installed client without a schedule is never-run. A client that is not even present
        // stays unknown instead of being reported as a failure or a success.
        bool installed = inventory.Agents.Contains(agent) ||
            inventory.Certificates.Any(c => c.Agent == agent);
        return installed
            ? Assessment(host, RuleId(host, agent), agent, AcmeRenewalMode.Unknown, "",
                AcmeHealth.NeverRun, null, null,
                "The ACME client is installed but no renewal schedule was found.")
            : Assessment(host, RuleId(host, agent), agent, AcmeRenewalMode.Unknown, "",
                AcmeHealth.Unknown, null, null,
                "No ACME renewal mechanism was found for this agent.");
    }

    /// <summary>Failed and stale renewals alert. Never-run stays distinct without firing this alert.</summary>
    public static bool IsAlerting(AcmeHealth health) => health is AcmeHealth.Failed or AcmeHealth.Stale;

    /// <summary>Unknown, running and never-run never resolve an existing alert.</summary>
    public static AcmeAlertTransition Transition(AcmeHealth? previous, AcmeHealth current)
    {
        if (current is AcmeHealth.Unknown or AcmeHealth.Running or AcmeHealth.NeverRun)
            return AcmeAlertTransition.None;
        return Transition(previous is not null && IsAlerting(previous.Value), current);
    }

    /// <summary>Keep the caller's alert boolean unchanged when this returns None.</summary>
    public static AcmeAlertTransition Transition(bool wasAlerting, AcmeHealth current)
    {
        if (current is AcmeHealth.Unknown or AcmeHealth.Running or AcmeHealth.NeverRun)
            return AcmeAlertTransition.None;
        bool alerting = IsAlerting(current);
        if (alerting == wasAlerting) return AcmeAlertTransition.None;
        return alerting ? AcmeAlertTransition.Fired : AcmeAlertTransition.Resolved;
    }

    private static AcmeHealthAssessment Assessment(
        string hostId,
        Guid ruleId,
        AcmeAgentKind agent,
        AcmeRenewalMode mode,
        string unit,
        AcmeHealth health,
        DateTimeOffset? evidenceAt,
        TimeSpan? evidenceAge,
        string message) =>
        new(hostId, ruleId, agent, mode, unit, health,
            health is AcmeHealth.Failed or AcmeHealth.Stale ? AlertSeverity.Warning : AlertSeverity.Info,
            IsAlerting(health), message, evidenceAt, evidenceAge);

    private static TimeSpan? AgeOf(DateTimeOffset? evidenceAt, DateTimeOffset nowUtc)
    {
        if (evidenceAt is null) return null;
        TimeSpan age = nowUtc - evidenceAt.Value;
        return age < TimeSpan.Zero ? TimeSpan.Zero : age;
    }

    private static string Describe(TimeSpan value) =>
        value.TotalHours >= 1
            ? FormattableString.Invariant($"{value.TotalHours:0.#} hours")
            : FormattableString.Invariant($"{value.TotalMinutes:0.#} minutes");

    private static string RequiredHost(string hostId)
    {
        string host = (hostId ?? "").Trim();
        if (host.Length == 0) throw new ArgumentException("Host id is required.", nameof(hostId));
        return Guid.TryParse(host, out Guid id) ? id.ToString("D") : host;
    }
}

/// <summary>Tolerant parsers for the read-only ACME inventory script and native client output.</summary>
public static class AcmeInventoryParser
{
    private static readonly Regex DateRx = new(
        @"(?<date>\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)",
        RegexOptions.Compiled | RegexOptions.CultureInvariant);

    private static readonly Regex CronRx = new(
        @"^(?<schedule>(?:@[A-Za-z]+|[^\s]+\s+[^\s]+\s+[^\s]+\s+[^\s]+\s+[^\s]+))\s+(?<command>.+)$",
        RegexOptions.Compiled | RegexOptions.CultureInvariant);

    public static AcmeInventory ParseInventory(string? output, bool pollSucceeded = true)
    {
        string? native=RustCore.ParseAcmeInventory(output??string.Empty,pollSucceeded);
        if (!string.IsNullOrWhiteSpace(native) && TryParseNativeInventory(native,pollSucceeded,out AcmeInventory? parsed))
            return parsed;

        if (string.IsNullOrWhiteSpace(output))
            return new AcmeInventory { PollSucceeded = pollSucceeded, Error = pollSucceeded ? null : "Empty ACME inventory output." };

        List<AcmeAgentKind> agents = [];
        List<AcmeTimerInfo> timers = [];
        List<AcmeCronEntry> cron = [];
        List<AcmeServiceInfo> services = [];
        StringBuilder certbot = new();
        StringBuilder acmeSh = new();
        bool tagged = false;

        foreach (string raw in output.Split('\n'))
        {
            string line = raw.TrimEnd('\r');
            if (TryTag(line, "@@ACME_AGENT|", out string agentLine))
            {
                tagged = true;
                string[] fields = agentLine.Split('|');
                if (fields.Length >= 2 && string.Equals(fields[1].Trim(), "present", StringComparison.OrdinalIgnoreCase))
                {
                    AcmeAgentKind agent = AgentFromText(fields[0]);
                    if (agent != AcmeAgentKind.Unknown && !agents.Contains(agent)) agents.Add(agent);
                }
            }
            else if (TryTag(line, "@@ACME_TIMER|", out string timerLine))
            {
                tagged = true;
                AcmeTimerInfo? timer = ParseTimerFields(timerLine);
                if (timer is not null) timers.Add(timer);
            }
            else if (TryTag(line, "@@CERTBOT|", out string certbotLine))
            {
                tagged = true;
                certbot.Append(certbotLine).Append('\n');
            }
            else if (TryTag(line, "@@ACMESH|", out string acmeLine))
            {
                tagged = true;
                acmeSh.Append(acmeLine).Append('\n');
            }
            else if (TryTag(line, "@@CRON|", out string cronLine))
            {
                tagged = true;
                AcmeCronEntry? entry = ParseCronLine(cronLine);
                if (entry is not null) cron.Add(entry);
            }
            else if (TryTag(line, "@@ACME_SERVICE|", out string serviceLine))
            {
                tagged = true;
                AcmeServiceInfo? service = ParseServiceFields(serviceLine);
                if (service is not null) services.Add(service);
            }
        }

        if (!tagged)
            return ParseNativeInventory(output, pollSucceeded);

        return new AcmeInventory
        {
            Agents = agents,
            Timers = timers,
            Certificates = [.. ParseCertbotCertificates(certbot.ToString()), .. ParseAcmeShCertificates(acmeSh.ToString())],
            Cron = cron,
            Services = services,
            PollSucceeded = pollSucceeded,
            Error = pollSucceeded ? null : "ACME inventory poll failed."
        };
    }

    /// <summary>Parses tagged systemd timer lines and a two-column list-unit-files fallback.</summary>
    public static IReadOnlyList<AcmeTimerInfo> ParseTimers(string? output)
    {
        string? native=RustCore.ParseAcmeTimers(output??string.Empty);
        if(TryParseNativeTimers(native,out IReadOnlyList<AcmeTimerInfo> nativeTimers))return nativeTimers;

        List<AcmeTimerInfo> timers = [];
        if (string.IsNullOrWhiteSpace(output)) return timers;
        foreach (string raw in output.Split('\n'))
        {
            string line = raw.TrimEnd('\r');
            if (TryTag(line, "@@ACME_TIMER|", out string tagged))
            {
                AcmeTimerInfo? timer = ParseTimerFields(tagged);
                if (timer is not null) timers.Add(timer);
                continue;
            }

            string[] parts = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 2 || parts[0].StartsWith("NEXT", StringComparison.OrdinalIgnoreCase)) continue;
            string? unit = parts.FirstOrDefault(p => p.EndsWith(".timer", StringComparison.OrdinalIgnoreCase) && IsAcmeUnit(p));
            if (unit is null) continue;
            string service = unit[..^".timer".Length] + ".service";
            bool enabled = !string.Equals(parts[1], "disabled", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(parts[1], "masked", StringComparison.OrdinalIgnoreCase);
            AcmeAgentKind agent = AgentFromText($"{unit} {service}");
            if (agent == AcmeAgentKind.Unknown) continue;
            timers.Add(new AcmeTimerInfo(unit, service, agent, enabled, enabled, null, null, "", 0, false));
        }

        return timers;
    }

    /// <summary>Parses only safe certbot fields: certificate name, domains and expiry. Paths are ignored even if present.</summary>
    public static IReadOnlyList<AcmeCertificate> ParseCertbotCertificates(string? output)
    {
        string? native=RustCore.ParseAcmeCertbot(output??string.Empty);
        if(TryParseNativeCertificates(native,AcmeAgentKind.Certbot,out IReadOnlyList<AcmeCertificate> nativeCertificates))
            return nativeCertificates;

        List<AcmeCertificate> certificates = [];
        if (string.IsNullOrWhiteSpace(output)) return certificates;
        string? name = null;
        List<string> domains = [];
        DateTimeOffset? expiry = null;

        void Flush()
        {
            if (string.IsNullOrWhiteSpace(name)) return;
            certificates.Add(new AcmeCertificate(
                name.Trim(), NormalizeDomains(domains), expiry, Agent: AcmeAgentKind.Certbot));
            name = null;
            domains = [];
            expiry = null;
        }

        foreach (string raw in output.Split('\n'))
        {
            string line = raw.TrimEnd('\r');
            if (TryTag(line, "@@CERTBOT|", out string tagged)) line = tagged;
            string trimmed = line.Trim();
            if (trimmed.Length == 0) continue;
            if (trimmed.StartsWith("Certificate Name:", StringComparison.OrdinalIgnoreCase))
            {
                Flush();
                name = trimmed["Certificate Name:".Length..].Trim();
            }
            else if (trimmed.StartsWith("Domains:", StringComparison.OrdinalIgnoreCase))
            {
                domains = NormalizeDomains([trimmed["Domains:".Length..]]);
            }
            else if (trimmed.StartsWith("Expiry Date:", StringComparison.OrdinalIgnoreCase))
            {
                Match match = DateRx.Match(trimmed);
                if (match.Success) expiry = ParseDate(match.Groups["date"].Value);
            }
        }

        Flush();
        return certificates;
    }

    /// <summary>Parses acme.sh --list. The Renew column is retained as RenewAfter, never as a key path.</summary>
    public static IReadOnlyList<AcmeCertificate> ParseAcmeShCertificates(string? output)
    {
        string? native=RustCore.ParseAcmeAcmeSh(output??string.Empty);
        if(TryParseNativeCertificates(native,AcmeAgentKind.AcmeSh,out IReadOnlyList<AcmeCertificate> nativeCertificates))
            return nativeCertificates;

        List<AcmeCertificate> certificates = [];
        if (string.IsNullOrWhiteSpace(output)) return certificates;
        foreach (string raw in output.Split('\n'))
        {
            string line = raw.TrimEnd('\r');
            bool tagged = TryTag(line, "@@ACMESH|", out string taggedLine);
            if (tagged) line = taggedLine;
            if (line.Length == 0) continue;
            if (!tagged && char.IsWhiteSpace(line[0])) continue; // wrapped SAN continuation from acme.sh
            string trimmed = line.Trim();
            if (trimmed.Length == 0 || trimmed.StartsWith("Main_Domain", StringComparison.OrdinalIgnoreCase)) continue;
            string[] fields = trimmed.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (fields.Length < 4 || !LooksLikeDomain(fields[0])) continue;
            List<string> domains = NormalizeDomains([fields[0], fields[2]]);
            DateTimeOffset? renewAfter = fields.Length > 5 ? ParseDate(fields[5]) : null;
            certificates.Add(new AcmeCertificate(
                fields[0], domains, ExpiresAt: null, RenewAfter: renewAfter, Agent: AcmeAgentKind.AcmeSh));
        }

        return certificates;
    }

    /// <summary>Parses uncommented crontab lines that actually renew with certbot or acme.sh.</summary>
    public static IReadOnlyList<AcmeCronEntry> ParseCrontab(string? output)
    {
        string? native=RustCore.ParseAcmeCron(output??string.Empty);
        if(TryParseNativeCron(native,out IReadOnlyList<AcmeCronEntry> nativeCron))return nativeCron;

        List<AcmeCronEntry> entries = [];
        if (string.IsNullOrWhiteSpace(output)) return entries;
        foreach (string raw in output.Split('\n'))
        {
            string line = raw.TrimEnd('\r');
            if (TryTag(line, "@@CRON|", out string tagged)) line = tagged;
            AcmeCronEntry? entry = ParseCronLine(line);
            if (entry is not null) entries.Add(entry);
        }

        return entries;
    }

    /// <summary>Parses tagged service lines, `systemctl is-active` output and `systemctl status` output.</summary>
    public static IReadOnlyList<AcmeServiceInfo> ParseServiceStatus(string? output)
    {
        string? native=RustCore.ParseAcmeServices(output??string.Empty);
        if(TryParseNativeServices(native,out IReadOnlyList<AcmeServiceInfo> nativeServices))return nativeServices;

        List<AcmeServiceInfo> services = [];
        if (string.IsNullOrWhiteSpace(output)) return services;

        void Upsert(AcmeServiceInfo service)
        {
            int existing = services.FindIndex(s => s.Agent == service.Agent);
            if (existing >= 0) services[existing] = service;
            else services.Add(service);
        }

        AcmeAgentKind current = AcmeAgentKind.Unknown;
        foreach (string raw in output.Split('\n'))
        {
            string line = raw.TrimEnd('\r');
            if (TryTag(line, "@@ACME_SERVICE|", out string tagged))
            {
                AcmeServiceInfo? service = ParseServiceFields(tagged);
                if (service is not null)
                {
                    Upsert(service);
                    current = service.Agent;
                }
                continue;
            }

            string trimmed = line.Trim();
            if (trimmed.Length == 0) continue;
            AcmeAgentKind named = AgentFromText(trimmed);
            if (named is AcmeAgentKind.Caddy or AcmeAgentKind.Traefik) current = named;
            string[] fields = trimmed.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            string? state = fields.FirstOrDefault(IsKnownServiceState);
            if (string.Equals(fields[0], "Active:", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(fields[0], "State:", StringComparison.OrdinalIgnoreCase))
                state = fields.Skip(1).FirstOrDefault(IsKnownServiceState);
            if (current is AcmeAgentKind.Caddy or AcmeAgentKind.Traefik && state is not null)
                Upsert(new AcmeServiceInfo(current, ServiceUnit(current), IsActiveState(state), state));
        }

        return services;
    }

    public static AcmeServiceInfo ParseServiceStatus(AcmeAgentKind agent, string? output)
    {
        if (agent is not (AcmeAgentKind.Caddy or AcmeAgentKind.Traefik))
            throw new ArgumentOutOfRangeException(nameof(agent), "Only Caddy and Traefik have service-automatic renewal.");
        string state = (output ?? "").Split('\n')
            .SelectMany(l => l.Trim().Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries))
            .FirstOrDefault(IsKnownServiceState) ?? "unknown";
        return new AcmeServiceInfo(agent, ServiceUnit(agent), IsActiveState(state), state);
    }

    private static bool IsKnownServiceState(string value) =>
        value.Trim().ToLowerInvariant() is "active" or "activating" or "reloading" or "inactive"
            or "failed" or "deactivating" or "enabled" or "disabled" or "unknown";

    public static string ServiceUnit(AcmeAgentKind agent) => agent switch
    {
        AcmeAgentKind.Caddy => "caddy.service",
        AcmeAgentKind.Traefik => "traefik.service",
        AcmeAgentKind.Certbot => "certbot.timer",
        AcmeAgentKind.AcmeSh => "acme.sh.timer",
        _ => ""
    };

    private static bool TryParseNativeTimers(string? json,out IReadOnlyList<AcmeTimerInfo> timers)
    {
        timers=[];
        if(string.IsNullOrWhiteSpace(json))return false;
        try
        {
            using JsonDocument document=JsonDocument.Parse(json);
            if(document.RootElement.ValueKind!=JsonValueKind.Array)return false;
            var parsed=new List<AcmeTimerInfo>();
            foreach(JsonElement item in document.RootElement.EnumerateArray())
            {
                string timer=NativeString(item,"timer");if(timer.Length==0)continue;
                parsed.Add(new AcmeTimerInfo(timer,NativeString(item,"service"),
                    AgentFromText(NativeString(item,"agent")),NativeBool(item,"active"),NativeBool(item,"enabled"),
                    NativeUnix(item,"next"),NativeUnix(item,"last_run"),NativeString(item,"result"),
                    NativeInt(item,"exit_status"),NativeBool(item,"running")));
            }
            timers=parsed;return true;
        }
        catch(JsonException){return false;}
    }

    private static bool TryParseNativeServices(string? json,out IReadOnlyList<AcmeServiceInfo> services)
    {
        services=[];
        if(string.IsNullOrWhiteSpace(json))return false;
        try
        {
            using JsonDocument document=JsonDocument.Parse(json);
            if(document.RootElement.ValueKind!=JsonValueKind.Array)return false;
            var parsed=new List<AcmeServiceInfo>();
            foreach(JsonElement item in document.RootElement.EnumerateArray())
            {
                AcmeAgentKind agent=AgentFromText(NativeString(item,"agent"));
                if(agent!=AcmeAgentKind.Unknown)
                    parsed.Add(new AcmeServiceInfo(agent,NativeString(item,"unit"),NativeBool(item,"active"),NativeString(item,"state")));
            }
            services=parsed;return true;
        }
        catch(JsonException){return false;}
    }

    private static bool TryParseNativeCron(string? json,out IReadOnlyList<AcmeCronEntry> cron)
    {
        cron=[];
        if(string.IsNullOrWhiteSpace(json))return false;
        try
        {
            using JsonDocument document=JsonDocument.Parse(json);
            if(document.RootElement.ValueKind!=JsonValueKind.Array)return false;
            var parsed=new List<AcmeCronEntry>();
            foreach(JsonElement item in document.RootElement.EnumerateArray())
            {
                string schedule=NativeString(item,"schedule");if(schedule.Length==0)continue;
                parsed.Add(new AcmeCronEntry(AgentFromText(NativeString(item,"agent")),schedule,NativeString(item,"command"),NativeUnix(item,"last_run")));
            }
            cron=parsed;return true;
        }
        catch(JsonException){return false;}
    }

    private static bool TryParseNativeCertificates(string? json, AcmeAgentKind fallback, out IReadOnlyList<AcmeCertificate> certificates)
    {
        certificates=[];
        if(string.IsNullOrWhiteSpace(json))return false;
        try
        {
            using JsonDocument document=JsonDocument.Parse(json);
            if(document.RootElement.ValueKind!=JsonValueKind.Array)return false;
            var parsed=new List<AcmeCertificate>();
            foreach(JsonElement item in document.RootElement.EnumerateArray())
            {
                string name=NativeString(item,"name");if(name.Length==0)continue;
                var domains=new List<string>();
                if(item.TryGetProperty("domains",out JsonElement domainArray)&&domainArray.ValueKind==JsonValueKind.Array)
                    foreach(JsonElement domain in domainArray.EnumerateArray())
                        if(domain.GetString() is {Length:>0} value&&!domains.Contains(value))domains.Add(value);
                AcmeAgentKind agent=AgentFromText(NativeString(item,"agent"));
                if(agent==AcmeAgentKind.Unknown)agent=fallback;
                parsed.Add(new AcmeCertificate(name,domains,NativeUnix(item,"expires_at"),NativeUnix(item,"renew_after"),agent));
            }
            certificates=parsed;
            return true;
        }
        catch(JsonException){return false;}
    }

    private static bool TryParseNativeInventory(string json, bool pollSucceeded, [System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out AcmeInventory? inventory)
    {
        inventory=null;
        try
        {
            using JsonDocument document=JsonDocument.Parse(json);
            JsonElement root=document.RootElement;
            if(root.ValueKind!=JsonValueKind.Object)return false;
            var agents=new List<AcmeAgentKind>();
            if(root.TryGetProperty("agents",out JsonElement agentArray)&&agentArray.ValueKind==JsonValueKind.Array)
                foreach(JsonElement item in agentArray.EnumerateArray())
                {
                    AcmeAgentKind agent=AgentFromText(item.GetString()??"");
                    if(agent!=AcmeAgentKind.Unknown&&!agents.Contains(agent))agents.Add(agent);
                }
            var timers=new List<AcmeTimerInfo>();
            if(root.TryGetProperty("timers",out JsonElement timerArray)&&timerArray.ValueKind==JsonValueKind.Array)
                foreach(JsonElement item in timerArray.EnumerateArray())
                {
                    string timer=NativeString(item,"timer");if(timer.Length==0)continue;
                    timers.Add(new AcmeTimerInfo(timer,NativeString(item,"service"),
                        AgentFromText(NativeString(item,"agent")),NativeBool(item,"active"),NativeBool(item,"enabled"),
                        NativeUnix(item,"next"),NativeUnix(item,"last_run"),NativeString(item,"result"),
                        NativeInt(item,"exit_status"),NativeBool(item,"running")));
                }
            var certificates=new List<AcmeCertificate>();
            if(root.TryGetProperty("certificates",out JsonElement certificateArray)&&certificateArray.ValueKind==JsonValueKind.Array)
                foreach(JsonElement item in certificateArray.EnumerateArray())
                {
                    string name=NativeString(item,"name");if(name.Length==0)continue;
                    var domains=new List<string>();
                    if(item.TryGetProperty("domains",out JsonElement domainArray)&&domainArray.ValueKind==JsonValueKind.Array)
                        foreach(JsonElement domain in domainArray.EnumerateArray())
                            if(domain.GetString() is {Length:>0} value&&!domains.Contains(value))domains.Add(value);
                    certificates.Add(new AcmeCertificate(name,domains,NativeUnix(item,"expires_at"),
                        NativeUnix(item,"renew_after"),AgentFromText(NativeString(item,"agent"))));
                }
            var cron=new List<AcmeCronEntry>();
            if(root.TryGetProperty("cron",out JsonElement cronArray)&&cronArray.ValueKind==JsonValueKind.Array)
                foreach(JsonElement item in cronArray.EnumerateArray())
                {
                    string schedule=NativeString(item,"schedule");if(schedule.Length==0)continue;
                    cron.Add(new AcmeCronEntry(AgentFromText(NativeString(item,"agent")),schedule,
                        NativeString(item,"command"),NativeUnix(item,"last_run")));
                }
            var services=new List<AcmeServiceInfo>();
            if(root.TryGetProperty("services",out JsonElement serviceArray)&&serviceArray.ValueKind==JsonValueKind.Array)
                foreach(JsonElement item in serviceArray.EnumerateArray())
                {
                    AcmeAgentKind agent=AgentFromText(NativeString(item,"agent"));
                    if(agent!=AcmeAgentKind.Unknown)
                        services.Add(new AcmeServiceInfo(agent,NativeString(item,"unit"),NativeBool(item,"active"),NativeString(item,"state")));
                }
            inventory=new AcmeInventory{Agents=agents,Timers=timers,Certificates=certificates,Cron=cron,
                Services=services,PollSucceeded=pollSucceeded,
                Error=NativeString(root,"error") is {Length:>0} error?error:null};
            return true;
        }
        catch(JsonException){return false;}
    }

    private static string NativeString(JsonElement item,string name)=>
        item.TryGetProperty(name,out JsonElement value)&&value.ValueKind==JsonValueKind.String?value.GetString()??"": "";
    private static bool NativeBool(JsonElement item,string name)=>
        item.TryGetProperty(name,out JsonElement value)&&value.ValueKind==JsonValueKind.True;
    private static int NativeInt(JsonElement item,string name)=>
        item.TryGetProperty(name,out JsonElement value)&&value.TryGetInt32(out int parsed)?parsed:0;
    private static DateTimeOffset? NativeUnix(JsonElement item,string name)=>
        item.TryGetProperty(name,out JsonElement value)&&value.ValueKind!=JsonValueKind.Null&&value.TryGetInt64(out long seconds)
            ?DateTimeOffset.FromUnixTimeSeconds(seconds):null;

    private static AcmeInventory ParseNativeInventory(string output, bool pollSucceeded)
    {
        IReadOnlyList<AcmeCertificate> certbot = ParseCertbotCertificates(output);
        IReadOnlyList<AcmeCertificate> acme = ParseAcmeShCertificates(output);
        List<AcmeAgentKind> agents = [];
        if (certbot.Count > 0) agents.Add(AcmeAgentKind.Certbot);
        if (acme.Count > 0) agents.Add(AcmeAgentKind.AcmeSh);
        return new AcmeInventory
        {
            Agents = agents,
            Timers = ParseTimers(output),
            Certificates = [.. certbot, .. acme],
            Cron = ParseCrontab(output),
            Services = ParseServiceStatus(output),
            PollSucceeded = pollSucceeded,
            Error = pollSucceeded ? null : "ACME inventory poll failed."
        };
    }

    private static AcmeTimerInfo? ParseTimerFields(string line)
    {
        string[] fields = line.Split('|');
        if (fields.Length < 8) return null;
        string timer = fields[0].Trim();
        if (!timer.EndsWith(".timer", StringComparison.OrdinalIgnoreCase)) return null;
        string service = fields[1].Trim();
        if (service.Length == 0) service = timer[..^".timer".Length] + ".service";
        AcmeAgentKind agent = AgentFromText($"{timer} {service}");
        if (agent == AcmeAgentKind.Unknown) return null;
        bool active = IsActiveState(fields[2]);
        bool enabled = active || IsEnabledState(fields[3]);
        bool running = fields.Length > 8 && IsActiveState(fields[8]);
        int exit = int.TryParse(fields[7], NumberStyles.Integer, CultureInfo.InvariantCulture, out int code) ? code : 0;
        return new AcmeTimerInfo(timer, service, agent, active, enabled,
            ParseDate(fields[4]), ParseDate(fields[5]), fields[6].Trim(), exit, running);
    }

    private static AcmeCronEntry? ParseCronLine(string line)
    {
        string trimmed = line.Trim();
        if (trimmed.Length == 0 || trimmed.StartsWith('#')) return null;
        Match match = CronRx.Match(trimmed);
        if (!match.Success) return null;
        string command = match.Groups["command"].Value.Trim();
        if (command.Length == 0) return null;
        AcmeAgentKind agent;
        if (command.Contains("certbot", StringComparison.OrdinalIgnoreCase) &&
            command.Contains("renew", StringComparison.OrdinalIgnoreCase))
            agent = AcmeAgentKind.Certbot;
        else if ((command.Contains("acme.sh", StringComparison.OrdinalIgnoreCase) ||
                  command.Contains("/.acme.sh/", StringComparison.OrdinalIgnoreCase)) &&
                 (command.Contains("--cron", StringComparison.OrdinalIgnoreCase) ||
                  command.Contains("renew", StringComparison.OrdinalIgnoreCase) ||
                  command.Contains("--renew", StringComparison.OrdinalIgnoreCase)))
            agent = AcmeAgentKind.AcmeSh;
        else
            return null;
        return new AcmeCronEntry(agent, match.Groups["schedule"].Value.Trim(), command);
    }

    private static AcmeServiceInfo? ParseServiceFields(string line)
    {
        string[] fields = line.Split('|');
        if (fields.Length < 2) return null;
        AcmeAgentKind agent = AgentFromText(fields[0]);
        if (agent == AcmeAgentKind.Unknown) return null;
        string state = fields[1].Trim();
        if (state.Length == 0) state = "unknown";
        return new AcmeServiceInfo(agent, ServiceUnit(agent), IsActiveState(state), state);
    }

    private static bool TryTag(string line, string tag, out string value)
    {
        if (line.StartsWith(tag, StringComparison.Ordinal))
        {
            value = line[tag.Length..];
            return true;
        }

        value = "";
        return false;
    }

    private static bool IsActiveState(string value) =>
        value.Trim() is "active" or "activating" or "reloading" or "enabled";

    private static bool IsEnabledState(string value) =>
        value.Trim() is "enabled" or "enabled-runtime" or "static" or "indirect" or "generated" or "alias";

    private static AcmeAgentKind AgentFromText(string? value)
    {
        string text = value ?? "";
        if (text.Contains("certbot", StringComparison.OrdinalIgnoreCase) ||
            text.Contains("letsencrypt", StringComparison.OrdinalIgnoreCase))
            return AcmeAgentKind.Certbot;
        if (text.Contains("acme.sh", StringComparison.OrdinalIgnoreCase) ||
            Regex.IsMatch(text, @"(^|[^a-z])acme([^a-z]|$)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant))
            return AcmeAgentKind.AcmeSh;
        if (text.Contains("caddy", StringComparison.OrdinalIgnoreCase)) return AcmeAgentKind.Caddy;
        if (text.Contains("traefik", StringComparison.OrdinalIgnoreCase)) return AcmeAgentKind.Traefik;
        return AcmeAgentKind.Unknown;
    }

    private static bool IsAcmeUnit(string unit) =>
        AgentFromText(unit) is AcmeAgentKind.Certbot or AcmeAgentKind.AcmeSh;

    private static bool LooksLikeDomain(string value) =>
        value.Contains('.') && !value.StartsWith('-');

    private static List<string> NormalizeDomains(IEnumerable<string> values) =>
        [.. values
            .SelectMany(v => v.Split([',', ' ', '\t'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            .Where(v => v.Length > 0 &&
                !string.Equals(v, "no", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(v, "none", StringComparison.OrdinalIgnoreCase) &&
                v != "-")
            .Distinct(StringComparer.OrdinalIgnoreCase)];

    private static DateTimeOffset? ParseDate(string? value)
    {
        string text = (value ?? "").Trim();
        if (text.Length == 0 || text is "-" or "n/a" or "unknown") return null;
        if (text[0] == '@' && long.TryParse(text[1..], NumberStyles.Integer, CultureInfo.InvariantCulture, out long unix) && unix > 0)
            return DateTimeOffset.FromUnixTimeSeconds(unix);
        if (DateTimeOffset.TryParse(text, CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out DateTimeOffset parsed))
            return parsed;
        return null;
    }
}

/// <summary>What a guarded ACME check actually does.</summary>
public enum AcmeCheckKind
{
    Unsupported,
    RenewalDryRun,
    ConfigValidation
}

/// <summary>
/// A command description that never hides whether it uses the network or mutates state. Certbot dry-run
/// talks to the ACME staging service; Caddy validate only parses configuration.
/// </summary>
public sealed record AcmeRenewalCheck(
    AcmeAgentKind Agent,
    AcmeCheckKind Kind,
    string Command,
    bool UsesNetwork,
    bool Mutates,
    string Explanation)
{
    public bool Supported => Kind is not AcmeCheckKind.Unsupported;
    public bool IsRenewalDryRun => Kind is AcmeCheckKind.RenewalDryRun;
}

public sealed record AcmeDryRunResult(
    bool Supported,
    bool Success,
    bool Attempted,
    string Summary,
    int ExitCode = 0);

/// <summary>Builder for read-only inventory and guarded ACME checks. There is deliberately no non-dry-run renew command.</summary>
public static class AcmeRenewalCommands
{
    private static readonly Regex CertificateNameRx = new(
        @"^[A-Za-z0-9*][A-Za-z0-9*._-]{0,127}$",
        RegexOptions.Compiled | RegexOptions.CultureInvariant);

    /// <summary>
    /// Read-only inventory. It prints timer metadata, three safe certbot fields, acme.sh --list and
    /// service states. It never reads acme.json, certificate paths or private keys.
    /// </summary>
    public const string InventoryScript = """
        set +e
        for a in certbot acme.sh caddy traefik; do
          if command -v "$a" >/dev/null 2>&1; then
            printf '@@ACME_AGENT|%s|present\n' "$a"
          else
            printf '@@ACME_AGENT|%s|missing\n' "$a"
          fi
        done
        ts(){ v=$(systemctl show "$1" -p "$2" --value 2>/dev/null); case "$v" in @*) printf '%s' "$v" ;; ""|n/a) printf '' ;; *) e=$(date -d "$v" +%s 2>/dev/null); if [ -n "$e" ] && [ "$e" -gt 0 ] 2>/dev/null; then printf '@%s' "$e"; fi ;; esac; }
        for u in $(systemctl list-unit-files --type=timer --no-legend 2>/dev/null | awk '{print $1}' | grep -Ei 'certbot|acme|letsencrypt'); do
          case "$u" in *.timer) ;; *) continue ;; esac
          s=${u%.timer}.service
          printf '@@ACME_TIMER|%s|%s|%s|%s|%s|%s|%s|%s|%s\n' "$u" "$s" \
            "$(systemctl is-active "$u" 2>/dev/null)" \
            "$(systemctl show "$u" -p UnitFileState --value 2>/dev/null)" \
            "$(ts "$u" NextElapseUSecRealtime)" \
            "$(ts "$s" ExecMainExitTimestamp)" \
            "$(systemctl show "$s" -p Result --value 2>/dev/null)" \
            "$(systemctl show "$s" -p ExecMainStatus --value 2>/dev/null)" \
            "$(systemctl is-active "$s" 2>/dev/null)"
        done
        if command -v certbot >/dev/null 2>&1; then
          certbot certificates 2>/dev/null | grep -E '^[[:space:]]*(Certificate Name:|Domains:|Expiry Date:)' | sed 's/^/@@CERTBOT|/'
        fi
        if command -v acme.sh >/dev/null 2>&1; then
          acme.sh --list 2>/dev/null | sed 's/^/@@ACMESH|/'
        elif [ -x "$HOME/.acme.sh/acme.sh" ]; then
          "$HOME/.acme.sh/acme.sh" --list 2>/dev/null | sed 's/^/@@ACMESH|/'
        fi
        crontab -l 2>/dev/null | grep -Ei '(certbot|acme\.sh)' | sed 's/^/@@CRON|/'
        for svc in caddy traefik; do
          if systemctl cat "$svc.service" >/dev/null 2>&1 || command -v "$svc" >/dev/null 2>&1; then
            state=$(systemctl is-active "$svc" 2>/dev/null)
            [ -n "$state" ] || state=unknown
            enabled=$(systemctl is-enabled "$svc" 2>/dev/null)
            [ -n "$enabled" ] || enabled=unknown
            printf '@@ACME_SERVICE|%s|%s|%s\n' "$svc" "$state" "$enabled"
          fi
        done
        exit 0
        """;

    public static string BuildInventoryCommand(PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        PrivilegeElevation.Wrap(InventoryScript, elevation);

    /// <summary>Only the safe certbot fields are fetched, so private-key paths never leave the host.</summary>
    public static string BuildCertbotCertificatesCommand(PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        PrivilegeElevation.Wrap(
            "command -v certbot >/dev/null 2>&1 || { printf '%s\\n' 'certbot is not installed' >&2; exit 127; }; " +
            "certbot certificates 2>/dev/null | grep -E '^[[:space:]]*(Certificate Name:|Domains:|Expiry Date:)'",
            elevation);

    public static string BuildAcmeShListCommand(PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        PrivilegeElevation.Wrap(
            "if command -v acme.sh >/dev/null 2>&1; then acme.sh --list 2>/dev/null; " +
            "elif [ -x \"$HOME/.acme.sh/acme.sh\" ]; then \"$HOME/.acme.sh/acme.sh\" --list 2>/dev/null; " +
            "else printf '%s\\n' 'acme.sh is not installed' >&2; exit 127; fi",
            elevation);

    public static string BuildCrontabCommand(PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        PrivilegeElevation.Wrap("crontab -l 2>/dev/null | grep -Ei '(certbot|acme\\.sh)'", elevation);

    public static string BuildServiceStatusCommand(AcmeAgentKind agent, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        if (agent is not (AcmeAgentKind.Caddy or AcmeAgentKind.Traefik))
            throw new ArgumentOutOfRangeException(nameof(agent), "Only Caddy and Traefik renew through a long-running service.");
        string unit = AcmeInventoryParser.ServiceUnit(agent);
        return PrivilegeElevation.Wrap(
            "printf '%s|%s|%s\\n' " + RemoteActionCommands.ShellQuote(agent.ToString().ToLowerInvariant()) +
            " \"$(systemctl is-active " + RemoteActionCommands.ShellQuote(unit) + " 2>/dev/null)\"" +
            " \"$(systemctl is-enabled " + RemoteActionCommands.ShellQuote(unit) + " 2>/dev/null)\"",
            elevation);
    }

    /// <summary>
    /// Certbot renewal dry-run against the ACME staging service. The command checks for certbot first and
    /// always includes --dry-run. No builder in this class can produce a production renewal.
    /// </summary>
    public static string BuildCertbotDryRunCommand(
        string? certificateName = null,
        PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        string certName = "";
        if (!string.IsNullOrWhiteSpace(certificateName))
        {
            string value = certificateName.Trim();
            if (!CertificateNameRx.IsMatch(value))
                throw new ArgumentException("Certificate name may contain only letters, digits, dot, underscore, dash and a leading wildcard.", nameof(certificateName));
            certName = " --cert-name " + RemoteActionCommands.ShellQuote(value);
        }

        string script =
            "command -v certbot >/dev/null 2>&1 || { printf '%s\\n' 'certbot is not installed' >&2; exit 127; }; " +
            "certbot renew --dry-run --non-interactive" + certName;
        return PrivilegeElevation.Wrap(script, elevation);
    }

    /// <summary>Builds the guarded check for an agent. acme.sh and Traefik dry-run are explicitly unsupported.</summary>
    public static AcmeRenewalCheck BuildRenewalCheck(
        AcmeAgentKind agent,
        string? certificateName = null,
        PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        if (agent == AcmeAgentKind.Certbot)
            return new AcmeRenewalCheck(agent, AcmeCheckKind.RenewalDryRun,
                BuildCertbotDryRunCommand(certificateName, elevation), UsesNetwork: true, Mutates: false,
                "Certbot renew --dry-run uses the ACME staging service and never renews production certificates.");
        if (agent == AcmeAgentKind.AcmeSh)
            return new AcmeRenewalCheck(agent, AcmeCheckKind.Unsupported, "", UsesNetwork: false, Mutates: false,
                "acme.sh has no dry-run mode. OpsDesk will not substitute a production renewal; run a manual --test workflow with a staging CA if needed.");
        if (agent == AcmeAgentKind.Caddy)
            return new AcmeRenewalCheck(agent, AcmeCheckKind.Unsupported, "", UsesNetwork: false, Mutates: false,
                "Caddy renews automatically. caddy validate checks configuration syntax only, not renewal; use BuildCaddyValidation for that check.");
        if (agent == AcmeAgentKind.Traefik)
            return new AcmeRenewalCheck(agent, AcmeCheckKind.Unsupported, "", UsesNetwork: false, Mutates: false,
                "Traefik has no renewal dry-run command. OpsDesk only observes its service state and never reads acme.json.");
        return new AcmeRenewalCheck(agent, AcmeCheckKind.Unsupported, "", UsesNetwork: false, Mutates: false,
            "Unknown ACME client; no safe renewal check is available.");
    }

    /// <summary>Caddy configuration validation is not a renewal dry-run and does not contact a CA.</summary>
    public static AcmeRenewalCheck BuildCaddyValidation(
        string? configPath = null,
        PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        string path = string.IsNullOrWhiteSpace(configPath) ? "/etc/caddy/Caddyfile" : configPath.Trim();
        if (path.Length > 1024 || path.Any(char.IsControl) || path.Contains('\'') || path.Contains('\n'))
            throw new ArgumentException("Caddy config path contains unsupported characters.", nameof(configPath));
        string script =
            "command -v caddy >/dev/null 2>&1 || { printf '%s\\n' 'caddy is not installed' >&2; exit 127; }; " +
            "caddy validate --config " + RemoteActionCommands.ShellQuote(path);
        return new AcmeRenewalCheck(AcmeAgentKind.Caddy, AcmeCheckKind.ConfigValidation,
            PrivilegeElevation.Wrap(script, elevation), UsesNetwork: false, Mutates: false,
            "Validates Caddy configuration syntax. This is not a certificate renewal dry-run.");
    }
}

/// <summary>Parses certbot dry-run output. acme.sh is always reported as unsupported, never guessed.</summary>
public static class AcmeDryRunParser
{
    public static AcmeDryRunResult ParseCertbot(string? output, int exitCode)
    {
        string? native=RustCore.ParseAcmeDryRun("certbot",output??string.Empty,exitCode);
        if(TryParseNativeDryRun(native,out AcmeDryRunResult? parsed))return parsed;

        if (string.IsNullOrWhiteSpace(output))
            return new AcmeDryRunResult(true, false, false, "Certbot returned no dry-run output.", exitCode);

        string text = output;
        bool failure = ContainsAny(text,
            "simulated renewal failed",
            "produced an unexpected error",
            "failed to renew",
            "an unexpected error occurred",
            "traceback (most recent call last)");
        bool attempted = ContainsAny(text, "simulating renewal", "simulated renewal", "dry run", "dry-run");
        bool noRenewals = ContainsAny(text, "no renewals were attempted", "no simulated renewals");
        bool success = ContainsAny(text,
            "congratulations, all simulated renewals succeeded",
            "the dry run was successful",
            "simulated renewals succeeded",
            "simulated renewal for ") && text.Contains("succeeded", StringComparison.OrdinalIgnoreCase);

        if (failure)
            return new AcmeDryRunResult(true, false, attempted,
                $"Certbot reported a failed simulated renewal. Exit code: {exitCode}.", exitCode);
        if (exitCode != 0)
            return new AcmeDryRunResult(true, false, attempted,
                $"Certbot dry-run exited with a non-zero status. Exit code: {exitCode}.", exitCode);

        return new AcmeDryRunResult(true, true, attempted,
            noRenewals
                ? "Certbot dry-run succeeded; no renewals were due."
                : success
                    ? "Certbot dry-run succeeded using the ACME staging service."
                    : "Certbot dry-run exited successfully using the ACME staging service.",
            exitCode);
    }

    /// <summary>acme.sh has no safe dry-run; this never returns a success.</summary>
    public static AcmeDryRunResult ParseAcmeSh(string? output, int exitCode) =>
        TryParseNativeDryRun(RustCore.ParseAcmeDryRun("acme.sh",output??string.Empty,exitCode),out AcmeDryRunResult? parsed)
            ? parsed
            : new(false, false, false,
                "acme.sh does not provide a dry-run; OpsDesk never treats its production renewal as a dry-run. Exit code: " + exitCode + ".");

    public static AcmeDryRunResult Parse(AcmeAgentKind agent, string? output, int exitCode) => agent switch
    {
        AcmeAgentKind.Certbot => ParseCertbot(output, exitCode),
        AcmeAgentKind.AcmeSh => ParseAcmeSh(output, exitCode),
        _ => new AcmeDryRunResult(false, false, false,
            "No renewal dry-run parser exists for this ACME client. Exit code: " + exitCode + ".")
    };

    private static bool TryParseNativeDryRun(string? json,[System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out AcmeDryRunResult? result)
    {
        result=null;
        if(string.IsNullOrWhiteSpace(json))return false;
        try
        {
            using JsonDocument document=JsonDocument.Parse(json);
            JsonElement root=document.RootElement;
            bool supported=root.TryGetProperty("supported",out JsonElement s)&&s.ValueKind==JsonValueKind.True;
            bool success=root.TryGetProperty("success",out JsonElement ok)&&ok.ValueKind==JsonValueKind.True;
            bool attempted=root.TryGetProperty("attempted",out JsonElement a)&&a.ValueKind==JsonValueKind.True;
            string message=root.TryGetProperty("message",out JsonElement messageJson)?messageJson.GetString()??string.Empty:string.Empty;
            int exitCode=root.TryGetProperty("exit_code",out JsonElement exitJson)&&exitJson.TryGetInt32(out int exitValue)?exitValue:0;
            result=new AcmeDryRunResult(supported,success,attempted,message,exitCode);
            return true;
        }
        catch(JsonException){return false;}
    }

    private static bool ContainsAny(string text, params string[] values) =>
        values.Any(v => text.Contains(v, StringComparison.OrdinalIgnoreCase));
}
