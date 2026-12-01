using System.Text.Json;
using System.Text.Json.Serialization;
using OpsDesk.Core.Monitoring;
using OpsDesk.Core.Storage;

namespace OpsDesk.Core.Certificates;

/// <summary>
/// Latest safe evidence and alert state for one host, agent and renewal unit. A blank unit is the
/// installed-agent aggregate. Raw command output, certificate paths and credentials are never stored.
/// </summary>
public sealed record AcmeMonitorState
{
    public string HostId { get; init; } = "";
    public AcmeAgentKind Agent { get; init; }
    public string Unit { get; init; } = "";
    public AcmeHealth Health { get; init; } = AcmeHealth.Unknown;
    public DateTimeOffset? EvidenceAt { get; init; }
    public string Message { get; init; } = "";
    public bool Alerting { get; init; }
    public DateTimeOffset? LastCheckedAt { get; init; }
    public string? Error { get; init; }

    [JsonIgnore]
    public Guid RuleId => AcmeHealthLogic.RuleId(HostId, Agent, Unit);
}

public sealed record AcmeMonitorEvaluation(
    AcmeMonitorState State,
    AcmeAlertTransition Transition);

/// <summary>Pure inventory selection and persisted alert transitions. Unknown observations never recover.</summary>
public static class AcmeMonitorLogic
{
    public static string NormalizeHostId(string? hostId)
    {
        string host = (hostId ?? "").Trim();
        if (host.Length == 0) throw new ArgumentException("Host id is required.", nameof(hostId));
        return Guid.TryParse(host, out Guid id) ? id.ToString("D") : host;
    }

    /// <summary>
    /// Classifies every detected timer, cron entry and service. Installed agents without a mechanism get
    /// one aggregate snapshot. A failed poll retains all previous identities as Unknown and adds any
    /// partially observed identities without treating them as recovery or removal.
    /// </summary>
    public static IReadOnlyList<AcmeMonitorEvaluation> Evaluate(
        string hostId,
        AcmeInventory? inventory,
        IReadOnlyList<AcmeMonitorState>? previous,
        DateTimeOffset nowUtc,
        bool pollSucceeded = true,
        string? error = null)
    {
        string host = NormalizeHostId(hostId);
        AcmeInventory observed = inventory ?? new AcmeInventory();
        bool succeeded = pollSucceeded && observed.PollSucceeded;
        Dictionary<Guid, AcmeMonitorState> prior = LatestStates(previous ?? [])
            .Where(state => string.Equals(state.HostId, host, StringComparison.Ordinal))
            .ToDictionary(state => state.RuleId);

        List<EvidenceItem> evidence = DetectEvidence(observed);
        HashSet<Guid> evidenceRules = evidence
            .Select(item => AcmeHealthLogic.RuleId(host, item.Evidence.Agent, item.Evidence.Unit))
            .ToHashSet();
        HashSet<AcmeAgentKind> evidenceAgents = evidence
            .Select(item => item.Evidence.Agent)
            .ToHashSet();
        List<AcmeHealthAssessment> assessments = [];

        if (!succeeded)
        {
            foreach (AcmeMonitorState state in prior.Values)
            {
                if (evidenceRules.Contains(state.RuleId)) continue;
                AcmeRenewalEvidence unknown = new(
                    state.Agent, AcmeRenewalMode.Unknown, state.Unit, false, state.EvidenceAt);
                assessments.Add(AcmeHealthLogic.Classify(host, unknown, nowUtc, pollSucceeded: false));
            }

            foreach (EvidenceItem item in evidence)
                assessments.Add(Classify(host, item, nowUtc, pollSucceeded: false));

            foreach (AcmeAgentKind agent in DetectedAgents(observed).Where(agent => !evidenceAgents.Contains(agent)))
                assessments.Add(AcmeHealthLogic.Classify(host, agent, observed, nowUtc, pollSucceeded: false));
        }
        else
        {
            foreach (EvidenceItem item in evidence)
                assessments.Add(Classify(host, item, nowUtc, pollSucceeded: true));

            foreach (AcmeAgentKind agent in DetectedAgents(observed).Where(agent => !evidenceAgents.Contains(agent)))
                assessments.Add(AcmeHealthLogic.Classify(host, agent, observed, nowUtc, pollSucceeded: true));
        }

        string? failure = string.IsNullOrWhiteSpace(error) ? observed.Error : error;
        if (string.IsNullOrWhiteSpace(failure)) failure = null;

        return assessments
            .GroupBy(assessment => assessment.RuleId)
            .Select(group => SelectAssessment(group))
            .OrderBy(assessment => assessment.Agent)
            .ThenBy(assessment => assessment.Unit, StringComparer.Ordinal)
            .Select(assessment => Apply(host, assessment, prior, nowUtc, failure))
            .ToList();
    }

    internal static List<AcmeMonitorState> LatestStates(IEnumerable<AcmeMonitorState?>? states)
    {
        Dictionary<Guid, AcmeMonitorState> latest = [];
        if (states is null) return [];

        foreach (AcmeMonitorState? candidate in states)
        {
            AcmeMonitorState? state = NormalizeState(candidate);
            if (state is null) continue;
            if (!latest.TryGetValue(state.RuleId, out AcmeMonitorState? existing) || IsNewer(state, existing))
                latest[state.RuleId] = state;
        }

        return latest.Values
            .OrderBy(state => state.HostId, StringComparer.Ordinal)
            .ThenBy(state => state.Agent)
            .ThenBy(state => state.Unit, StringComparer.Ordinal)
            .ToList();
    }

    private static List<EvidenceItem> DetectEvidence(AcmeInventory inventory)
    {
        List<EvidenceItem> items = [];
        foreach (AcmeTimerInfo timer in inventory.Timers)
        {
            if (timer.Agent == AcmeAgentKind.Unknown) continue;
            items.Add(new EvidenceItem(timer.ToEvidence()));
        }

        foreach (AcmeCronEntry cron in inventory.Cron)
        {
            if (cron.Agent == AcmeAgentKind.Unknown) continue;
            items.Add(new EvidenceItem(cron.ToEvidence()));
        }

        foreach (AcmeServiceInfo service in inventory.Services)
        {
            if (service.Agent == AcmeAgentKind.Unknown) continue;
            AcmeRenewalEvidence evidence = new(
                service.Agent, AcmeRenewalMode.ServiceAutomatic, service.Unit, true, null);
            items.Add(new EvidenceItem(evidence, service));
        }

        return items;
    }

    private static IEnumerable<AcmeAgentKind> DetectedAgents(AcmeInventory inventory) =>
        inventory.Agents
            .Concat(inventory.Timers.Select(timer => timer.Agent))
            .Concat(inventory.Cron.Select(cron => cron.Agent))
            .Concat(inventory.Services.Select(service => service.Agent))
            .Concat(inventory.Certificates.Select(certificate => certificate.Agent))
            .Where(agent => agent != AcmeAgentKind.Unknown)
            .Distinct()
            .OrderBy(agent => agent);

    private static AcmeHealthAssessment Classify(
        string hostId,
        EvidenceItem item,
        DateTimeOffset nowUtc,
        bool pollSucceeded)
    {
        if (item.Service is null)
            return AcmeHealthLogic.Classify(hostId, item.Evidence, nowUtc, pollSucceeded);

        AcmeInventory serviceInventory = new()
        {
            Agents = [item.Evidence.Agent],
            Services = [item.Service],
            PollSucceeded = pollSucceeded
        };
        return AcmeHealthLogic.Classify(hostId, item.Evidence.Agent, serviceInventory, nowUtc, pollSucceeded);
    }

    private static AcmeHealthAssessment SelectAssessment(IEnumerable<AcmeHealthAssessment> group) =>
        group
            .OrderByDescending(assessment => HealthRank(assessment.Health))
            .ThenBy(assessment => assessment.Message, StringComparer.Ordinal)
            .First();

    private static int HealthRank(AcmeHealth health) => health switch
    {
        AcmeHealth.Failed => 6,
        AcmeHealth.Stale => 5,
        AcmeHealth.Disabled => 4,
        AcmeHealth.Running => 3,
        AcmeHealth.Healthy => 2,
        AcmeHealth.NeverRun => 1,
        _ => 0
    };

    private static AcmeMonitorEvaluation Apply(
        string hostId,
        AcmeHealthAssessment assessment,
        IReadOnlyDictionary<Guid, AcmeMonitorState> prior,
        DateTimeOffset nowUtc,
        string? failure)
    {
        prior.TryGetValue(assessment.RuleId, out AcmeMonitorState? previous);
        bool wasAlerting = previous?.Alerting == true;
        AcmeAlertTransition transition = AcmeHealthLogic.Transition(wasAlerting, assessment.Health);
        bool alerting = transition switch
        {
            AcmeAlertTransition.Fired => true,
            AcmeAlertTransition.Resolved => false,
            _ => wasAlerting
        };
        AcmeMonitorState state = new()
        {
            HostId = hostId,
            Agent = assessment.Agent,
            Unit = assessment.Unit,
            Health = assessment.Health,
            EvidenceAt = assessment.Health == AcmeHealth.Unknown ? previous?.EvidenceAt : assessment.EvidenceAt,
            Message = assessment.Message,
            Alerting = alerting,
            LastCheckedAt = nowUtc.ToUniversalTime(),
            Error = assessment.Health == AcmeHealth.Unknown ? failure ?? assessment.Message : null
        };
        return new AcmeMonitorEvaluation(state, transition);
    }

    private static AcmeMonitorState? NormalizeState(AcmeMonitorState? candidate)
    {
        if (candidate is null || string.IsNullOrWhiteSpace(candidate.HostId)) return null;
        string host;
        try
        {
            host = NormalizeHostId(candidate.HostId);
        }
        catch (ArgumentException)
        {
            return null;
        }

        return candidate with
        {
            HostId = host,
            Unit = candidate.Unit?.Trim() ?? "",
            Message = candidate.Message ?? ""
        };
    }

    private static bool IsNewer(AcmeMonitorState state, AcmeMonitorState existing) =>
        state.LastCheckedAt.GetValueOrDefault(DateTimeOffset.MinValue) >=
        existing.LastCheckedAt.GetValueOrDefault(DateTimeOffset.MinValue);

    private sealed record EvidenceItem(AcmeRenewalEvidence Evidence, AcmeServiceInfo? Service = null);
}

/// <summary>Non-secret ACME snapshots. Only the latest state for each stable rule identity is retained.</summary>
public sealed class AcmeMonitorSettings
{
    public List<AcmeMonitorState> States { get; set; } = [];
}

[JsonSourceGenerationOptions(
    WriteIndented = true,
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    UseStringEnumConverter = true)]
[JsonSerializable(typeof(AcmeMonitorSettings))]
internal sealed partial class AcmeMonitorJsonContext : JsonSerializerContext;

/// <summary>Atomic, source-generated JSON persistence for ACME health in acme-health.json.</summary>
public sealed class AcmeMonitorStateStore
{
    private readonly string _path;

    public AcmeMonitorStateStore(string? path = null) =>
        _path = path ?? AppDataPaths.Combine("acme-health.json");

    public AcmeMonitorSettings Load()
    {
        try
        {
            if (File.Exists(_path))
            {
                AcmeMonitorSettings? settings = JsonSerializer.Deserialize(
                    AtomicFile.ReadAllText(_path), AcmeMonitorJsonContext.Default.AcmeMonitorSettings);
                if (settings is not null)
                    return new AcmeMonitorSettings { States = AcmeMonitorLogic.LatestStates(settings.States) };
            }
        }
        catch (Exception ex) when (ex is JsonException or InvalidDataException)
        {
            CorruptFile.Quarantine(_path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }

        return new AcmeMonitorSettings();
    }

    public void Save(AcmeMonitorSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        AcmeMonitorSettings normalized = new() { States = AcmeMonitorLogic.LatestStates(settings.States) };
        string? directory = Path.GetDirectoryName(_path);
        if (!string.IsNullOrEmpty(directory)) Directory.CreateDirectory(directory);
        AtomicFile.WriteAllText(
            _path,
            JsonSerializer.Serialize(normalized, AcmeMonitorJsonContext.Default.AcmeMonitorSettings),
            encrypt: false);
    }
}
