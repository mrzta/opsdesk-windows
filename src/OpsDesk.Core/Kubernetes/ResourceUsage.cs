using System.Text.Json;
using OpsDesk.Core.Models;
using OpsDesk.Core.NativeInterop;

namespace OpsDesk.Core.Kubernetes;

public sealed record K8sPodUsage(string Namespace, string Name, double? CpuCores, double? MemoryBytes)
{
    public double? Cpu => CpuCores;
    public double? Memory => MemoryBytes;
    public bool CpuUnknown => !CpuCores.HasValue;
    public bool MemoryUnknown => !MemoryBytes.HasValue;
    public bool Unknown => CpuUnknown || MemoryUnknown;
}
public sealed record K8sContainerResources(string Name, double? CpuRequest, double? CpuLimit, double? MemoryRequest, double? MemoryLimit);
public sealed record K8sPodContainerSpec(string Namespace, string Pod, string Container, double? CpuRequest, double? CpuLimit, double? MemoryRequest, double? MemoryLimit);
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

public static partial class Kubectl
{
    public static string TopPods(string ns = "all", PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        RustCore.K8sCommand("top_pods", new { ns, elevation = (int)elevation });
    public static string PodResourceSpecs(string ns = "all", PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        RustCore.K8sCommand("pod_resource_specs", new { ns, elevation = (int)elevation });
}

public static class ResourceUsageParser
{
    public static IReadOnlyList<K8sPodUsage> ParseTopPods(string? output, string? defaultNamespace = null) =>
        RustCore.K8sParseList<K8sPodUsage>("top_pods", output, new { defaultNamespace = defaultNamespace ?? "" });
    public static IReadOnlyList<K8sPodContainerSpec> ParsePodResourceSpecs(string? output) =>
        RustCore.K8sParseList<K8sPodContainerSpec>("resource_specs", output);
    public static IReadOnlyList<K8sPodResourceUsage> Join(string? podsJson, IReadOnlyList<K8sPodUsage>? liveUsage) =>
        RustCore.K8sParseList<K8sPodResourceUsage>("join_resource_usage", "", new
        {
            podsJson = podsJson ?? "",
            liveUsageJson = JsonSerializer.Serialize(liveUsage ?? [])
        });
    public static IReadOnlyList<K8sPodResourceUsage> JoinSpecs(IReadOnlyList<K8sPodContainerSpec>? specs, IReadOnlyList<K8sPodUsage>? liveUsage) =>
        RustCore.K8sParseList<K8sPodResourceUsage>("join_resource_usage", "", new
        {
            specsJson = JsonSerializer.Serialize(specs ?? []),
            liveUsageJson = JsonSerializer.Serialize(liveUsage ?? [])
        });
}

public static partial class K8sParser
{
    public static IReadOnlyList<K8sPodUsage> ParseTopPods(string? output, string? defaultNamespace = null) =>
        ResourceUsageParser.ParseTopPods(output, defaultNamespace);
    public static IReadOnlyList<K8sPodContainerSpec> ParsePodResourceSpecs(string? output) =>
        ResourceUsageParser.ParsePodResourceSpecs(output);
    public static IReadOnlyList<K8sPodResourceUsage> JoinPodResourceUsage(string? podsJson, IReadOnlyList<K8sPodUsage>? liveUsage) =>
        ResourceUsageParser.Join(podsJson, liveUsage);
}
