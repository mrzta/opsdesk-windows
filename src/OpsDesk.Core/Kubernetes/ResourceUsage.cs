using System.Text.Json;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.Models;

namespace OpsDesk.Core.Kubernetes;

/// <summary>Live metrics for one pod. Null means unknown, never an implied zero.</summary>
public sealed record K8sPodUsage(string Namespace, string Name, double? CpuCores, double? MemoryBytes)
{
    public double? Cpu => CpuCores;
    public double? Memory => MemoryBytes;
    public bool CpuUnknown => !CpuCores.HasValue;
    public bool MemoryUnknown => !MemoryBytes.HasValue;
    public bool Unknown => CpuUnknown || MemoryUnknown;
}

/// <summary>Resource requests and limits for one regular pod container.</summary>
public sealed record K8sContainerResources(
    string Name,
    double? CpuRequest,
    double? CpuLimit,
    double? MemoryRequest,
    double? MemoryLimit);

/// <summary>One container from the safe pod resource-spec projection.</summary>
public sealed record K8sPodContainerSpec(
    string Namespace,
    string Pod,
    string Container,
    double? CpuRequest,
    double? CpuLimit,
    double? MemoryRequest,
    double? MemoryLimit);

/// <summary>Pod-level resource totals joined with live metrics. CPU is in cores and memory is in bytes.
/// Over-limit flags compare pod totals with the sum of regular-container limits.</summary>
public sealed record K8sPodResourceUsage(
    string Namespace,
    string Name,
    IReadOnlyList<K8sContainerResources> Containers,
    double? CpuRequest,
    double? CpuLimit,
    double? CpuUsage,
    double? MemoryRequest,
    double? MemoryLimit,
    double? MemoryUsage)
{
    public bool CpuUnknown => !CpuUsage.HasValue;
    public bool MemoryUnknown => !MemoryUsage.HasValue;
    public bool Unknown => CpuUnknown || MemoryUnknown;
    public bool CpuOverLimit => CpuLimit.HasValue && CpuUsage.HasValue && CpuUsage.Value > CpuLimit.Value;
    public bool MemoryOverLimit => MemoryLimit.HasValue && MemoryUsage.HasValue && MemoryUsage.Value > MemoryLimit.Value;
    public string CpuUsageText => CpuUsage.HasValue ? K8sQuantity.FormatCpu(CpuUsage.Value) : "unknown";
    public string MemoryUsageText => MemoryUsage.HasValue ? K8sQuantity.FormatBytes(MemoryUsage.Value) : "unknown";
}

/// <summary>Read-only resource-usage builders and tolerant, side-effect-free parsers.</summary>
public static partial class Kubectl
{
    private const string PodResourceProjection =
        "{range .items[*]}{\"namespace\":\"{.metadata.namespace}\",\"pod\":\"{.metadata.name}\"}{\"\\n\"}" +
        "{range .spec.containers[*]}{\"container\":\"{.name}\"," +
        "\"cpuRequest\":\"{.resources.requests.cpu}\",\"cpuLimit\":\"{.resources.limits.cpu}\"," +
        "\"memoryRequest\":\"{.resources.requests.memory}\",\"memoryLimit\":\"{.resources.limits.memory}\"}{\"\\n\"}{end}{end}";

    /// <summary>Live pod CPU/memory from the metrics API, optionally across every namespace.</summary>
    public static string TopPods(string ns = "all", PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        string scope = UsageNamespaceScope(ns);
        return Ktl(elevation) + $"K top pods {scope} --request-timeout=15s 2>&1";
    }

    /// <summary>
    /// Safe JSON-lines projection of pod identity and regular-container resources only.
    /// Pod status, env, image, volumes, init containers and other spec fields never cross SSH.
    /// </summary>
    public static string PodResourceSpecs(string ns = "all", PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        Ktl(elevation) + $"K get pods {UsageNamespaceScope(ns)} -o jsonpath={RemoteActionCommands.ShellQuote(PodResourceProjection)} --request-timeout=15s 2>&1";

    private static string UsageNamespaceScope(string value)
    {
        string ns = ValidateNamespace(value);
        return ns == "all" ? "-A" : "-n " + RemoteActionCommands.ShellQuote(ns);
    }
}

/// <summary>Finds a JSON list even when a warning prefix contains valid JSON.</summary>
internal static class K8sInventoryJson
{
    internal static string? TrimInventoryJson(string? text)
    {
        string? remaining = text;
        string? emptyInventory = null;
        while (!string.IsNullOrWhiteSpace(remaining))
        {
            string? candidate = K8sJson.TrimJson(remaining);
            if (candidate is null) return emptyInventory;
            try
            {
                using JsonDocument doc = JsonDocument.Parse(candidate);
                bool isInventory = doc.RootElement.ValueKind == JsonValueKind.Array
                    || (doc.RootElement.ValueKind == JsonValueKind.Object
                        && doc.RootElement.TryGetProperty("items", out JsonElement items)
                        && items.ValueKind == JsonValueKind.Array);
                if (isInventory)
                {
                    int count = doc.RootElement.ValueKind == JsonValueKind.Array
                        ? doc.RootElement.GetArrayLength()
                        : doc.RootElement.GetProperty("items").GetArrayLength();
                    if (count > 0) return candidate;
                    emptyInventory ??= candidate;
                }
            }
            catch (JsonException)
            {
                return emptyInventory;
            }

            int index = remaining.IndexOf(candidate, StringComparison.Ordinal);
            if (index < 0) return emptyInventory;
            remaining = remaining[(index + candidate.Length)..];
        }
        return emptyInventory;
    }
}

/// <summary>Pure helpers for pod metrics and their join with pod container specifications.</summary>
public static class ResourceUsageParser
{
    /// <summary>Parses both namespaced and all-namespace <c>kubectl top pods</c> tables.</summary>
    public static IReadOnlyList<K8sPodUsage> ParseTopPods(string? output, string? defaultNamespace = null)
    {
        var rows = new List<K8sPodUsage>();
        bool hasHeader = false;
        int namespaceIndex = -1;
        int nameIndex = 1;
        int cpuIndex = 2;
        int memoryIndex = 3;
        string fallbackNamespace = defaultNamespace?.Trim() ?? "";

        foreach (string raw in UsageOutputLines(output))
        {
            string line = raw.Trim();
            if (line.Length == 0) continue;
            string[] fields = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (TryTopHeader(fields, out int foundNamespaceIndex, out int foundNameIndex, out int foundCpuIndex, out int foundMemoryIndex))
            {
                namespaceIndex = foundNamespaceIndex;
                nameIndex = foundNameIndex;
                cpuIndex = foundCpuIndex;
                memoryIndex = foundMemoryIndex;
                hasHeader = true;
                continue;
            }

            string ns;
            string name;
            string? cpuText;
            string? memoryText;
            if (hasHeader)
            {
                if (fields.Length <= nameIndex || nameIndex < 0) continue;
                ns = namespaceIndex >= 0 && fields.Length > namespaceIndex ? fields[namespaceIndex] : fallbackNamespace;
                name = fields[nameIndex];
                cpuText = cpuIndex >= 0 && fields.Length > cpuIndex ? fields[cpuIndex] : null;
                memoryText = memoryIndex >= 0 && fields.Length > memoryIndex ? fields[memoryIndex] : null;
            }
            else if (fields.Length == 4)
            {
                ns = fields[0];
                name = fields[1];
                cpuText = fields[2];
                memoryText = fields[3];
            }
            else if (fields.Length == 3)
            {
                ns = fallbackNamespace;
                name = fields[0];
                cpuText = fields[1];
                memoryText = fields[2];
            }
            else
            {
                continue;
            }

            if (!IsUsageResourceToken(name) || (ns.Length > 0 && !IsUsageResourceToken(ns))) continue;
            if (!LooksLikeUsageValue(cpuText) && !LooksLikeUsageValue(memoryText)) continue;
            rows.Add(new K8sPodUsage(ns, name, UsageQuantity(cpuText), UsageQuantity(memoryText)));
        }

        return rows.OrderBy(r => r.Namespace, StringComparer.Ordinal)
            .ThenBy(r => r.Name, StringComparer.Ordinal)
            .ToList();
    }

    /// <summary>Parses the safe JSON-lines pod resource projection, tolerating warnings and diagnostics.</summary>
    public static IReadOnlyList<K8sPodContainerSpec> ParsePodResourceSpecs(string? output)
    {
        var specs = new List<K8sPodContainerSpec>();
        string ns = "";
        string pod = "";
        foreach (string raw in UsageOutputLines(output))
        {
            string line = raw.Trim();
            if (!line.StartsWith('{')) continue;
            try
            {
                using JsonDocument doc = JsonDocument.Parse(line);
                AddProjectedSpec(doc.RootElement, specs, ref ns, ref pod);
            }
            catch (JsonException)
            {
                // A warning or a pretty-printed array can leave an incomplete object on one line.
            }
        }
        if (specs.Count > 0) return specs;

        string? trimmed = K8sJson.TrimJson(output);
        if (trimmed is null) return specs;
        try
        {
            using JsonDocument doc = JsonDocument.Parse(trimmed);
            if (doc.RootElement.ValueKind == JsonValueKind.Array)
            {
                foreach (JsonElement item in doc.RootElement.EnumerateArray())
                    AddProjectedSpec(item, specs, ref ns, ref pod);
            }
        }
        catch (JsonException)
        {
        }
        return specs;
    }

    /// <summary>
    /// Joins projected pod specs or legacy full pod JSON with live metrics without I/O or a clock.
    /// Every valid pod is returned; unmatched or malformed metrics remain null.
    /// </summary>
    public static IReadOnlyList<K8sPodResourceUsage> Join(string? podsJson, IReadOnlyList<K8sPodUsage>? liveUsage)
    {
        IReadOnlyList<K8sPodContainerSpec> projected = ParsePodResourceSpecs(podsJson);
        if (projected.Count > 0) return JoinSpecs(projected, liveUsage);

        string? trimmed = K8sInventoryJson.TrimInventoryJson(podsJson);
        if (trimmed is null) return [];
        var pods = new List<(string Namespace, string Name, List<K8sContainerResources> Containers)>();
        try
        {
            using JsonDocument doc = JsonDocument.Parse(trimmed);
            foreach (JsonElement item in K8sJson.Items(doc.RootElement))
            {
                JsonElement meta = K8sJson.Obj(item, "metadata");
                string name = K8sJson.Str(meta, "name");
                if (name.Length == 0) continue;
                pods.Add((K8sJson.Str(meta, "namespace"), name, ParseContainerSpecs(K8sJson.Obj(item, "spec"))));
            }
        }
        catch (JsonException)
        {
            return [];
        }
        return JoinPodGroups(pods, liveUsage);
    }

    /// <summary>Joins already-parsed projected container specs with live pod metrics.</summary>
    public static IReadOnlyList<K8sPodResourceUsage> JoinSpecs(IReadOnlyList<K8sPodContainerSpec>? specs, IReadOnlyList<K8sPodUsage>? liveUsage)
    {
        var pods = (specs ?? [])
            .Where(s => s is not null && s.Pod.Length > 0 && s.Container.Length > 0)
            .GroupBy(s => (s.Namespace, s.Pod))
            .Select(g => (g.Key.Namespace, g.Key.Pod, Containers: g.Select(s => new K8sContainerResources(
                s.Container, s.CpuRequest, s.CpuLimit, s.MemoryRequest, s.MemoryLimit)).ToList()))
            .ToList();
        return JoinPodGroups(pods, liveUsage);
    }

    private static IReadOnlyList<K8sPodResourceUsage> JoinPodGroups(
        List<(string Namespace, string Name, List<K8sContainerResources> Containers)> pods,
        IReadOnlyList<K8sPodUsage>? liveUsage)
    {
        var metrics = new Dictionary<(string Namespace, string Name), K8sPodUsage>();
        foreach (K8sPodUsage? row in liveUsage ?? [])
        {
            if (row is null || row.Name.Length == 0) continue;
            metrics[(row.Namespace, row.Name)] = row;
        }

        var nameCounts = pods.GroupBy(p => p.Name, StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => g.Count(), StringComparer.Ordinal);
        var result = new List<K8sPodResourceUsage>();
        foreach ((string ns, string name, List<K8sContainerResources> containers) in pods)
        {
            K8sPodUsage? metric = metrics.GetValueOrDefault((ns, name));
            if (metric is null && ns.Length > 0 && nameCounts[name] == 1)
                metric = metrics.GetValueOrDefault(("", name));

            result.Add(new K8sPodResourceUsage(
                ns,
                name,
                containers,
                SumContainerQuantity(containers, c => c.CpuRequest),
                SumContainerQuantity(containers, c => c.CpuLimit),
                metric?.CpuCores,
                SumContainerQuantity(containers, c => c.MemoryRequest),
                SumContainerQuantity(containers, c => c.MemoryLimit),
                metric?.MemoryBytes));
        }

        return result.OrderBy(r => r.Namespace, StringComparer.Ordinal)
            .ThenBy(r => r.Name, StringComparer.Ordinal)
            .ToList();
    }

    private static void AddProjectedSpec(JsonElement item, List<K8sPodContainerSpec> specs, ref string ns, ref string pod)
    {
        if (item.ValueKind != JsonValueKind.Object) return;
        string projectedPod = K8sJson.Str(item, "pod");
        if (projectedPod.Length > 0)
        {
            ns = K8sJson.Str(item, "namespace");
            pod = projectedPod;
        }
        string container = K8sJson.Str(item, "container");
        if (pod.Length == 0 || container.Length == 0) return;
        specs.Add(new K8sPodContainerSpec(
            ns,
            pod,
            container,
            UsageQuantity(K8sJson.Str(item, "cpuRequest")),
            UsageQuantity(K8sJson.Str(item, "cpuLimit")),
            UsageQuantity(K8sJson.Str(item, "memoryRequest")),
            UsageQuantity(K8sJson.Str(item, "memoryLimit"))));
    }

    private static List<K8sContainerResources> ParseContainerSpecs(JsonElement spec)
    {
        var containers = new List<K8sContainerResources>();
        JsonElement list = K8sJson.Value(spec, "containers");
        if (list.ValueKind != JsonValueKind.Array) return containers;
        foreach (JsonElement container in list.EnumerateArray())
        {
            string name = K8sJson.Str(container, "name");
            if (name.Length == 0) continue;
            JsonElement resources = K8sJson.Obj(container, "resources");
            JsonElement requests = K8sJson.Obj(resources, "requests");
            JsonElement limits = K8sJson.Obj(resources, "limits");
            containers.Add(new K8sContainerResources(
                name,
                UsageQuantity(K8sJson.Str(requests, "cpu")),
                UsageQuantity(K8sJson.Str(limits, "cpu")),
                UsageQuantity(K8sJson.Str(requests, "memory")),
                UsageQuantity(K8sJson.Str(limits, "memory"))));
        }
        return containers;
    }

    private static double? SumContainerQuantity(IReadOnlyList<K8sContainerResources> containers, Func<K8sContainerResources, double?> select)
    {
        if (containers.Count == 0) return null;
        double total = 0;
        foreach (K8sContainerResources container in containers)
        {
            double? value = select(container);
            if (!value.HasValue) return null;
            total += value.Value;
        }
        return double.IsFinite(total) ? total : null;
    }

    private static double? UsageQuantity(string? value)
    {
        if (!K8sQuantity.TryParse(value, out double number) || number < 0) return null;
        return number;
    }

    private static bool TryTopHeader(string[] fields, out int namespaceIndex, out int nameIndex, out int cpuIndex, out int memoryIndex)
    {
        namespaceIndex = Array.FindIndex(fields, f => f.Equals("NAMESPACE", StringComparison.OrdinalIgnoreCase));
        nameIndex = Array.FindIndex(fields, f => f.Equals("NAME", StringComparison.OrdinalIgnoreCase));
        cpuIndex = Array.FindIndex(fields, f => f.Equals("CPU", StringComparison.OrdinalIgnoreCase) || f.StartsWith("CPU(", StringComparison.OrdinalIgnoreCase));
        memoryIndex = Array.FindIndex(fields, f => f.Equals("MEMORY", StringComparison.OrdinalIgnoreCase) || f.StartsWith("MEMORY(", StringComparison.OrdinalIgnoreCase));
        return nameIndex >= 0 && cpuIndex >= 0 && memoryIndex >= 0;
    }

    private static bool IsUsageResourceToken(string value)
    {
        if (value.Length == 0 || value.StartsWith('-')) return false;
        return value.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-');
    }

    private static bool LooksLikeUsageValue(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return false;
        return value.Equals("<unknown>", StringComparison.OrdinalIgnoreCase)
            || value.Equals("unknown", StringComparison.OrdinalIgnoreCase)
            || K8sQuantity.TryParse(value, out _);
    }

    private static IEnumerable<string> UsageOutputLines(string? output)
    {
        if (string.IsNullOrWhiteSpace(output)) return [];
        string text = output.Length > 4_000_000 ? output[..4_000_000] : output;
        return text.Replace("\r\n", "\n", StringComparison.Ordinal)
            .Replace('\r', '\n')
            .Split('\n')
            .Take(20_000);
    }
}

public static partial class K8sParser
{
    /// <summary>Parses <c>kubectl top pods</c>; missing or invalid quantities stay null.</summary>
    public static IReadOnlyList<K8sPodUsage> ParseTopPods(string? output, string? defaultNamespace = null) =>
        ResourceUsageParser.ParseTopPods(output, defaultNamespace);

    /// <summary>Parses the safe pod resource-spec JSON-lines projection.</summary>
    public static IReadOnlyList<K8sPodContainerSpec> ParsePodResourceSpecs(string? output) =>
        ResourceUsageParser.ParsePodResourceSpecs(output);

    /// <summary>Pure join of projected or legacy pod specifications and live pod metrics.</summary>
    public static IReadOnlyList<K8sPodResourceUsage> JoinPodResourceUsage(string? podsJson, IReadOnlyList<K8sPodUsage>? liveUsage) =>
        ResourceUsageParser.Join(podsJson, liveUsage);
}
