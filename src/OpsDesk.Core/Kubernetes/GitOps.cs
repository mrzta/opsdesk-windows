using OpsDesk.Core.Models;
using OpsDesk.Core.NativeInterop;

namespace OpsDesk.Core.Kubernetes;

public sealed record FluxKustomization(string Namespace, string Name, bool? Ready, bool Suspended, long? ObservedGeneration, string Revision, string Message);
public sealed record FluxHelmRelease(string Namespace, string Name, bool? Ready, bool Suspended, long? ObservedGeneration, string Revision, string Message);
public sealed record ArgoApplication(string Namespace, string Name, bool? Ready, bool Suspended, string Sync, string Health, bool? Drifted, long? ObservedGeneration, string Revision, string Message)
{
    public string SyncStatus => Sync;
    public string HealthStatus => Health;
}

public static partial class Kubectl
{
    public static string Kustomizations(string ns = "all", PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        RustCore.K8sCommand("kustomizations", new { ns, elevation = (int)elevation });
    public static string FluxKustomizations(string ns = "all", PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        Kustomizations(ns, elevation);
    public static string HelmReleases(string ns = "all", PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        RustCore.K8sCommand("flux_helm_releases", new { ns, elevation = (int)elevation });
    public static string FluxHelmReleases(string ns = "all", PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        HelmReleases(ns, elevation);
    public static string Applications(string ns = "all", PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        RustCore.K8sCommand("applications", new { ns, elevation = (int)elevation });
    public static string ArgoCDApplications(string ns = "all", PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        Applications(ns, elevation);
}

public static class GitOpsParser
{
    public static IReadOnlyList<FluxKustomization> ParseKustomizations(string? output) =>
        RustCore.K8sParseList<FluxKustomization>("flux", output);
    public static IReadOnlyList<FluxHelmRelease> ParseHelmReleases(string? output) =>
        RustCore.K8sParseList<FluxHelmRelease>("flux_helm", output);
    public static IReadOnlyList<ArgoApplication> ParseApplications(string? output) =>
        RustCore.K8sParseList<ArgoApplication>("argo", output);
}

public static partial class K8sParser
{
    public static IReadOnlyList<FluxKustomization> ParseKustomizations(string? output) => GitOpsParser.ParseKustomizations(output);
    public static IReadOnlyList<FluxKustomization> ParseFluxKustomizations(string? output) => ParseKustomizations(output);
    public static IReadOnlyList<FluxHelmRelease> ParseHelmReleases(string? output) => GitOpsParser.ParseHelmReleases(output);
    public static IReadOnlyList<FluxHelmRelease> ParseFluxHelmReleases(string? output) => ParseHelmReleases(output);
    public static IReadOnlyList<ArgoApplication> ParseApplications(string? output) => GitOpsParser.ParseApplications(output);
    public static IReadOnlyList<ArgoApplication> ParseArgoCDApplications(string? output) => ParseApplications(output);
}
