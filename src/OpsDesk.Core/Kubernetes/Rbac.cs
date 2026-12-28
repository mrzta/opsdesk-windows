using OpsDesk.Core.Models;
using OpsDesk.Core.NativeInterop;

namespace OpsDesk.Core.Kubernetes;

public sealed record K8sPolicyRule(IReadOnlyList<string> ApiGroups, IReadOnlyList<string> Resources, IReadOnlyList<string> ResourceNames, IReadOnlyList<string> Verbs, IReadOnlyList<string> NonResourceUrls);
public sealed record K8sRbacSubject(string Kind, string Name, string Namespace, string ApiGroup);
public sealed record K8sRoleRef(string Kind, string Name, string ApiGroup);
public sealed record K8sRole(string Namespace, string Name, DateTimeOffset? CreationTime) { public IReadOnlyList<K8sPolicyRule> Rules { get; init; } = []; }
public sealed record K8sClusterRole(string Name, DateTimeOffset? CreationTime) { public IReadOnlyList<K8sPolicyRule> Rules { get; init; } = []; }
public sealed record K8sRoleBinding(string Namespace, string Name, DateTimeOffset? CreationTime) { public IReadOnlyList<K8sRbacSubject> Subjects { get; init; } = []; public K8sRoleRef? RoleRef { get; init; } }
public sealed record K8sClusterRoleBinding(string Name, DateTimeOffset? CreationTime) { public IReadOnlyList<K8sRbacSubject> Subjects { get; init; } = []; public K8sRoleRef? RoleRef { get; init; } }

public static partial class Kubectl
{
    public static string Roles(string ns = "all", PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        RustCore.K8sCommand("roles", new { ns, elevation = (int)elevation });
    public static string ClusterRoles(PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        RustCore.K8sCommand("cluster_roles", new { elevation = (int)elevation });
    public static string RoleBindings(string ns = "all", PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        RustCore.K8sCommand("role_bindings", new { ns, elevation = (int)elevation });
    public static string ClusterRoleBindings(PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        RustCore.K8sCommand("cluster_role_bindings", new { elevation = (int)elevation });
}

public static partial class K8sParser
{
    public static IReadOnlyList<K8sRole> ParseRoles(string? json) => RustCore.K8sParseList<K8sRole>("roles", json);
    public static IReadOnlyList<K8sClusterRole> ParseClusterRoles(string? json) => RustCore.K8sParseList<K8sClusterRole>("cluster_roles", json);
    public static IReadOnlyList<K8sRoleBinding> ParseRoleBindings(string? json) => RustCore.K8sParseList<K8sRoleBinding>("role_bindings", json);
    public static IReadOnlyList<K8sClusterRoleBinding> ParseClusterRoleBindings(string? json) => RustCore.K8sParseList<K8sClusterRoleBinding>("cluster_role_bindings", json);
}
