using System.Globalization;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.Models;

namespace OpsDesk.Core.Kubernetes;

/// <summary>Read-only Flux Kustomization status.</summary>
public sealed record FluxKustomization(
    string Namespace,
    string Name,
    bool? Ready,
    bool Suspended,
    long? ObservedGeneration,
    string Revision,
    string Message);

/// <summary>Read-only Flux HelmRelease status.</summary>
public sealed record FluxHelmRelease(
    string Namespace,
    string Name,
    bool? Ready,
    bool Suspended,
    long? ObservedGeneration,
    string Revision,
    string Message);

/// <summary>Read-only ArgoCD Application status, including sync, health and drift.</summary>
public sealed record ArgoApplication(
    string Namespace,
    string Name,
    bool? Ready,
    bool Suspended,
    string Sync,
    string Health,
    bool? Drifted,
    long? ObservedGeneration,
    string Revision,
    string Message)
{
    public string SyncStatus => Sync;
    public string HealthStatus => Health;
}

internal static class GitOpsProjection
{
    internal const string ConditionTag = "@@OPSDESK_CONDITION";
    internal const string KustomizationTag = "@@OPSDESK_KUSTOMIZATION";
    internal const string HelmReleaseTag = "@@OPSDESK_HELMRELEASE";
    internal const string ApplicationTag = "@@OPSDESK_ARGO_APPLICATION";
    internal const string MessageTag = "@@OPSDESK_ARGO_MESSAGE";

    internal const string KustomizationJsonPath =
        "{range .items[*]}" + KustomizationTag + "{\"\t\"}{.metadata.namespace}{\"\t\"}{.metadata.name}{\"\t\"}{.spec.suspend}{\"\t\"}{.status.observedGeneration}{\"\t\"}{.status.lastAppliedRevision}{\"\n\"}" +
        ConditionTag + "{\"\t\"}{.metadata.namespace}{\"\t\"}{.metadata.name}{\"\t\"}{.status.conditions[?(@.type==\"Ready\")].type}{\"\t\"}{.status.conditions[?(@.type==\"Ready\")].status}{\"\t\"}{.status.conditions[?(@.type==\"Ready\")].observedGeneration}{\"\t\"}{.status.conditions[?(@.type==\"Ready\")].message}{\"\n\"}{end}";

    internal const string HelmReleaseJsonPath =
        "{range .items[*]}" + HelmReleaseTag + "{\"\t\"}{.metadata.namespace}{\"\t\"}{.metadata.name}{\"\t\"}{.spec.suspend}{\"\t\"}{.status.observedGeneration}{\"\t\"}{.status.lastAppliedRevision}{\"\t\"}{.status.lastReleaseRevision}{\"\n\"}" +
        ConditionTag + "{\"\t\"}{.metadata.namespace}{\"\t\"}{.metadata.name}{\"\t\"}{.status.conditions[?(@.type==\"Ready\")].type}{\"\t\"}{.status.conditions[?(@.type==\"Ready\")].status}{\"\t\"}{.status.conditions[?(@.type==\"Ready\")].observedGeneration}{\"\t\"}{.status.conditions[?(@.type==\"Ready\")].message}{\"\n\"}{end}";

    internal const string ApplicationJsonPath =
        "{range .items[*]}" + ApplicationTag + "{\"\t\"}{.metadata.namespace}{\"\t\"}{.metadata.name}{\"\t\"}{.spec.suspend}{\"\t\"}{.spec.syncPolicy.suspended}{\"\t\"}{.status.observedGeneration}{\"\t\"}{.status.sync.status}{\"\t\"}{.status.health.status}{\"\t\"}{.status.sync.revision}{\"\t\"}{.status.sync.comparedTo.revision}{\"\t\"}{.status.operationState.syncResult.revision}{\"\t\"}{.status.operationState.operation.sync.revision}{\"\t\"}{.status.operationState.phase}{\"\n\"}" +
        MessageTag + "{\"\t\"}{.metadata.namespace}{\"\t\"}{.metadata.name}{\"\t\"}operation{\"\t\"}{.status.operationState.message}{\"\n\"}" +
        MessageTag + "{\"\t\"}{.metadata.namespace}{\"\t\"}{.metadata.name}{\"\t\"}health{\"\t\"}{.status.health.message}{\"\n\"}" +
        MessageTag + "{\"\t\"}{.metadata.namespace}{\"\t\"}{.metadata.name}{\"\t\"}sync{\"\t\"}{.status.sync.message}{\"\n\"}" +
        ConditionTag + "{\"\t\"}{.metadata.namespace}{\"\t\"}{.metadata.name}{\"\t\"}{.status.conditions[?(@.type==\"ComparisonError\")].type}{\"\t\"}{.status.conditions[?(@.type==\"ComparisonError\")].status}{\"\t\"}{.status.conditions[?(@.type==\"ComparisonError\")].observedGeneration}{\"\t\"}{.status.conditions[?(@.type==\"ComparisonError\")].message}{\"\n\"}" +
        ConditionTag + "{\"\t\"}{.metadata.namespace}{\"\t\"}{.metadata.name}{\"\t\"}{.status.conditions[?(@.type==\"DriftDetected\")].type}{\"\t\"}{.status.conditions[?(@.type==\"DriftDetected\")].status}{\"\t\"}{.status.conditions[?(@.type==\"DriftDetected\")].observedGeneration}{\"\t\"}{.status.conditions[?(@.type==\"DriftDetected\")].message}{\"\n\"}{end}";
}

/// <summary>Read-only, secret-minimizing JSONPath command builders for Flux and ArgoCD.</summary>
public static partial class Kubectl
{
    /// <summary>Flux Kustomizations without spec.values, postBuild, patches or other source payloads.</summary>
    public static string Kustomizations(string ns = "all", PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        GitOpsProjectedGet("kustomizations.kustomize.toolkit.fluxcd.io", ns, GitOpsProjection.KustomizationJsonPath, elevation);

    /// <summary>Alias making the Flux provider explicit.</summary>
    public static string FluxKustomizations(string ns = "all", PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        Kustomizations(ns, elevation);

    /// <summary>Flux HelmReleases without spec.values or other chart payloads.</summary>
    public static string HelmReleases(string ns = "all", PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        GitOpsProjectedGet("helmreleases.helm.toolkit.fluxcd.io", ns, GitOpsProjection.HelmReleaseJsonPath, elevation);

    /// <summary>Alias making the Flux provider explicit.</summary>
    public static string FluxHelmReleases(string ns = "all", PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        HelmReleases(ns, elevation);

    /// <summary>ArgoCD Applications without source parameters, Helm values or source payloads.</summary>
    public static string Applications(string ns = "all", PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        GitOpsProjectedGet("applications.argoproj.io", ns, GitOpsProjection.ApplicationJsonPath, elevation);

    /// <summary>Alias making the ArgoCD provider explicit.</summary>
    public static string ArgoCDApplications(string ns = "all", PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        Applications(ns, elevation);

    private static string GitOpsProjectedGet(string resource, string ns, string projection, PrivilegeEscalationMode elevation)
    {
        string scope = GitOpsNamespaceScope(ns);
        return Ktl(elevation) + $"K get {resource} {scope} -o jsonpath={RemoteActionCommands.ShellQuote(projection)} --request-timeout=15s 2>&1";
    }

    private static string GitOpsNamespaceScope(string value)
    {
        string ns = ValidateNamespace(value);
        return ns == "all" ? "-A" : "-n " + RemoteActionCommands.ShellQuote(ns);
    }
}

/// <summary>Tolerant parsers for the tagged GitOps projections. Full CR JSON is intentionally not consumed.</summary>
public static class GitOpsParser
{
    public static IReadOnlyList<FluxKustomization> ParseKustomizations(string? output) =>
        ParseFlux(output, GitOpsProjection.KustomizationTag, helmRelease: false)
            .Select(status => new FluxKustomization(status.Namespace, status.Name, status.Ready, status.Suspended,
                status.ObservedGeneration, status.Revision, status.Message))
            .ToList();

    public static IReadOnlyList<FluxHelmRelease> ParseHelmReleases(string? output) =>
        ParseFlux(output, GitOpsProjection.HelmReleaseTag, helmRelease: true)
            .Select(status => new FluxHelmRelease(status.Namespace, status.Name, status.Ready, status.Suspended,
                status.ObservedGeneration, status.Revision, status.Message))
            .ToList();

    private static IReadOnlyList<FluxStatus> ParseFlux(string? output, string itemTag, bool helmRelease)
    {
        var items = new Dictionary<(string Namespace, string Name), FluxProjectedItem>();
        var conditions = new Dictionary<(string Namespace, string Name), List<GitOpsCondition>>();
        foreach (string line in GitOpsOutputLines(output))
        {
            string[] fields = line.Split('\t', 7);
            if (fields.Length == 0) continue;
            if (fields[0] == itemTag && fields.Length >= 5 && fields[2].Length > 0)
            {
                var item = new FluxProjectedItem
                {
                    Namespace = fields[1],
                    Name = fields[2],
                    Suspended = GitOpsBool(fields[3]),
                    ObservedGeneration = GitOpsGeneration(fields[4]),
                    Revision = fields.Length > 5 ? fields[5] : "",
                    FallbackRevision = helmRelease && fields.Length > 6 ? fields[6] : ""
                };
                items[(item.Namespace, item.Name)] = item;
            }
            else if (fields[0] == GitOpsProjection.ConditionTag && fields.Length >= 5 && fields[3].Length > 0)
            {
                AddCondition(conditions, fields[1], fields[2], fields[3], fields[4],
                    fields.Length > 5 ? fields[5] : "", fields.Length > 6 ? fields[6] : "");
            }
        }

        var list = new List<FluxStatus>();
        foreach (FluxProjectedItem item in items.Values)
        {
            IReadOnlyList<GitOpsCondition> itemConditions = Conditions(conditions, item.Namespace, item.Name);
            string revision = item.Revision.Length > 0 ? item.Revision : item.FallbackRevision;
            var status = new FluxStatus(
                item.Namespace,
                item.Name,
                GitOpsConditionBool(itemConditions, "Ready"),
                item.Suspended,
                GitOpsObservedGeneration(item.ObservedGeneration, itemConditions),
                revision,
                GitOpsConditionMessage(itemConditions));
            list.Add(status);
        }
        return list.OrderBy(x => x.Namespace, StringComparer.Ordinal)
            .ThenBy(x => x.Name, StringComparer.Ordinal)
            .ToList();
    }

    public static IReadOnlyList<ArgoApplication> ParseApplications(string? output)
    {
        var items = new Dictionary<(string Namespace, string Name), ArgoProjectedItem>();
        var conditions = new Dictionary<(string Namespace, string Name), List<GitOpsCondition>>();
        var messages = new Dictionary<(string Namespace, string Name), Dictionary<string, string>>();
        foreach (string line in GitOpsOutputLines(output))
        {
            int maxFields = line.StartsWith(GitOpsProjection.MessageTag, StringComparison.Ordinal) ? 5
                : line.StartsWith(GitOpsProjection.ConditionTag, StringComparison.Ordinal) ? 7
                : 13;
            string[] fields = line.Split('\t', maxFields);
            if (fields.Length == 0) continue;
            if (fields[0] == GitOpsProjection.ApplicationTag && fields.Length >= 13 && fields[2].Length > 0)
            {
                var item = new ArgoProjectedItem
                {
                    Namespace = fields[1],
                    Name = fields[2],
                    Suspended = GitOpsBool(fields[3]) || GitOpsBool(fields[4]),
                    ObservedGeneration = GitOpsGeneration(fields[5]),
                    Sync = GitOpsUnknown(fields[6]),
                    Health = GitOpsUnknown(fields[7]),
                    Revision = fields[8],
                    ComparedRevision = fields[9],
                    SyncResultRevision = fields[10],
                    OperationRevision = fields[11],
                    OperationPhase = fields[12]
                };
                items[(item.Namespace, item.Name)] = item;
            }
            else if (fields[0] == GitOpsProjection.MessageTag && fields.Length >= 4 && fields[2].Length > 0)
            {
                var key = (fields[1], fields[2]);
                if (!messages.TryGetValue(key, out Dictionary<string, string>? itemMessages))
                {
                    itemMessages = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                    messages[key] = itemMessages;
                }
                itemMessages[fields[3]] = fields.Length > 4 ? fields[4] : "";
            }
            else if (fields[0] == GitOpsProjection.ConditionTag && fields.Length >= 5 && fields[3].Length > 0)
            {
                AddCondition(conditions, fields[1], fields[2], fields[3], fields[4],
                    fields.Length > 5 ? fields[5] : "", fields.Length > 6 ? fields[6] : "");
            }
        }

        var list = new List<ArgoApplication>();
        foreach (ArgoProjectedItem item in items.Values)
        {
            var key = (item.Namespace, item.Name);
            IReadOnlyList<GitOpsCondition> itemConditions = Conditions(conditions, key.Item1, key.Item2);
            string revision = item.Revision;
            if (revision.Length == 0) revision = item.SyncResultRevision;
            if (revision.Length == 0) revision = item.OperationRevision;

            bool? ready = item.Sync == "Synced" && item.Health == "Healthy"
                ? true
                : item.Sync == "OutOfSync" || item.Health is "Degraded" or "Missing" || item.OperationPhase is "Failed" or "Error"
                    ? false
                    : null;
            bool? drifted = item.Sync switch
            {
                "OutOfSync" => true,
                "Synced" => false,
                _ => GitOpsConditionBool(itemConditions, "DriftDetected")
            };
            if (drifted is null && revision.Length > 0 && item.ComparedRevision.Length > 0)
                drifted = !revision.Equals(item.ComparedRevision, StringComparison.Ordinal);

            messages.TryGetValue(key, out Dictionary<string, string>? itemMessages);
            string message = Message(itemMessages, "operation");
            if (message.Length == 0 && item.Health != "Healthy") message = Message(itemMessages, "health");
            if (message.Length == 0) message = Message(itemMessages, "sync");
            if (message.Length == 0) message = GitOpsConditionMessage(itemConditions);

            list.Add(new ArgoApplication(
                item.Namespace,
                item.Name,
                ready,
                item.Suspended,
                item.Sync,
                item.Health,
                drifted,
                GitOpsObservedGeneration(item.ObservedGeneration, itemConditions),
                revision,
                message));
        }
        return list.OrderBy(x => x.Namespace, StringComparer.Ordinal)
            .ThenBy(x => x.Name, StringComparer.Ordinal)
            .ToList();
    }

    private static void AddCondition(
        Dictionary<(string Namespace, string Name), List<GitOpsCondition>> conditions,
        string ns,
        string name,
        string type,
        string status,
        string generation,
        string message)
    {
        if (ns.Length == 0 || name.Length == 0) return;
        var key = (ns, name);
        if (!conditions.TryGetValue(key, out List<GitOpsCondition>? list))
        {
            list = [];
            conditions[key] = list;
        }
        list.Add(new GitOpsCondition(type, status, message, GitOpsGeneration(generation)));
    }

    private static IReadOnlyList<GitOpsCondition> Conditions(
        Dictionary<(string Namespace, string Name), List<GitOpsCondition>> conditions,
        string ns,
        string name) =>
        conditions.TryGetValue((ns, name), out List<GitOpsCondition>? list) ? list : [];

    private static string Message(Dictionary<string, string>? messages, string kind) =>
        messages is not null && messages.TryGetValue(kind, out string? message) ? message : "";

    private static bool? GitOpsConditionBool(IReadOnlyList<GitOpsCondition> conditions, string type)
    {
        GitOpsCondition? condition = conditions.FirstOrDefault(c => c.Type.Equals(type, StringComparison.OrdinalIgnoreCase));
        if (condition is null) return null;
        if (condition.Status.Equals("True", StringComparison.OrdinalIgnoreCase)) return true;
        if (condition.Status.Equals("False", StringComparison.OrdinalIgnoreCase)) return false;
        return null;
    }

    private static long? GitOpsObservedGeneration(long? reported, IReadOnlyList<GitOpsCondition> conditions)
    {
        if (reported.HasValue) return reported;
        GitOpsCondition? ready = conditions.FirstOrDefault(c => c.Type.Equals("Ready", StringComparison.OrdinalIgnoreCase));
        if (ready?.ObservedGeneration.HasValue == true) return ready.ObservedGeneration;
        return conditions.Select(c => c.ObservedGeneration).FirstOrDefault(g => g.HasValue);
    }

    private static long? GitOpsGeneration(string? value) =>
        !string.IsNullOrWhiteSpace(value)
        && long.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out long parsed)
            ? parsed
            : null;

    private static bool GitOpsBool(string value) =>
        bool.TryParse(value, out bool parsed) && parsed;

    private static string GitOpsConditionMessage(IReadOnlyList<GitOpsCondition> conditions)
    {
        GitOpsCondition? ready = conditions.FirstOrDefault(c => c.Type.Equals("Ready", StringComparison.OrdinalIgnoreCase));
        if (!string.IsNullOrWhiteSpace(ready?.Message)) return ready.Message;
        string? failed = conditions.FirstOrDefault(c =>
            !c.Status.Equals("True", StringComparison.OrdinalIgnoreCase) && c.Message.Length > 0)?.Message;
        return failed ?? conditions.FirstOrDefault(c => c.Message.Length > 0)?.Message ?? "";
    }

    private static string GitOpsUnknown(string value) => value.Length == 0 ? "Unknown" : value;

    private static IEnumerable<string> GitOpsOutputLines(string? output)
    {
        if (string.IsNullOrWhiteSpace(output)) return [];
        string text = output.Length > 4_000_000 ? output[..4_000_000] : output;
        return text.Replace("\r\n", "\n", StringComparison.Ordinal)
            .Replace('\r', '\n')
            .Split('\n')
            .Select(line => line.TrimStart())
            .Where(line => line.Length > 0)
            .Take(20_000);
    }

    private sealed class FluxProjectedItem
    {
        public string Namespace { get; init; } = "";
        public string Name { get; init; } = "";
        public bool Suspended { get; init; }
        public long? ObservedGeneration { get; init; }
        public string Revision { get; init; } = "";
        public string FallbackRevision { get; init; } = "";
    }

    private sealed class ArgoProjectedItem
    {
        public string Namespace { get; init; } = "";
        public string Name { get; init; } = "";
        public bool Suspended { get; init; }
        public long? ObservedGeneration { get; init; }
        public string Sync { get; init; } = "Unknown";
        public string Health { get; init; } = "Unknown";
        public string Revision { get; init; } = "";
        public string ComparedRevision { get; init; } = "";
        public string SyncResultRevision { get; init; } = "";
        public string OperationRevision { get; init; } = "";
        public string OperationPhase { get; init; } = "";
    }

    private sealed record FluxStatus(
        string Namespace,
        string Name,
        bool? Ready,
        bool Suspended,
        long? ObservedGeneration,
        string Revision,
        string Message);

    private sealed record GitOpsCondition(string Type, string Status, string Message, long? ObservedGeneration);
}

public static partial class K8sParser
{
    /// <summary>Parses the safe Flux Kustomization projection; missing CRDs yield an empty list.</summary>
    public static IReadOnlyList<FluxKustomization> ParseKustomizations(string? output) => GitOpsParser.ParseKustomizations(output);

    /// <summary>Alias making the Flux provider explicit.</summary>
    public static IReadOnlyList<FluxKustomization> ParseFluxKustomizations(string? output) => ParseKustomizations(output);

    /// <summary>Parses the safe Flux HelmRelease projection; missing CRDs yield an empty list.</summary>
    public static IReadOnlyList<FluxHelmRelease> ParseHelmReleases(string? output) => GitOpsParser.ParseHelmReleases(output);

    /// <summary>Alias making the Flux provider explicit.</summary>
    public static IReadOnlyList<FluxHelmRelease> ParseFluxHelmReleases(string? output) => ParseHelmReleases(output);

    /// <summary>Parses the safe ArgoCD Application projection; missing CRDs yield an empty list.</summary>
    public static IReadOnlyList<ArgoApplication> ParseApplications(string? output) => GitOpsParser.ParseApplications(output);

    /// <summary>Alias making the ArgoCD provider explicit.</summary>
    public static IReadOnlyList<ArgoApplication> ParseArgoCDApplications(string? output) => ParseApplications(output);
}
