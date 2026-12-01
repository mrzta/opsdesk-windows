using System.Text.Json;
using OpsDesk.Core.Models;

namespace OpsDesk.Core.Kubernetes;

/// <summary>One RBAC policy rule. An empty API group denotes the core API group.</summary>
public sealed record K8sPolicyRule(
    IReadOnlyList<string> ApiGroups,
    IReadOnlyList<string> Resources,
    IReadOnlyList<string> ResourceNames,
    IReadOnlyList<string> Verbs,
    IReadOnlyList<string> NonResourceUrls);

/// <summary>One Role or ClusterRole subject.</summary>
public sealed record K8sRbacSubject(string Kind, string Name, string Namespace, string ApiGroup);

/// <summary>The immutable role target of a RoleBinding or ClusterRoleBinding.</summary>
public sealed record K8sRoleRef(string Kind, string Name, string ApiGroup);

/// <summary>Namespaced RBAC role metadata and rules.</summary>
public sealed record K8sRole(string Namespace, string Name, DateTimeOffset? CreationTime)
{
    public IReadOnlyList<K8sPolicyRule> Rules { get; init; } = [];
}

/// <summary>Cluster-scoped RBAC role metadata and rules.</summary>
public sealed record K8sClusterRole(string Name, DateTimeOffset? CreationTime)
{
    public IReadOnlyList<K8sPolicyRule> Rules { get; init; } = [];
}

/// <summary>Namespaced RBAC binding metadata, subjects and roleRef.</summary>
public sealed record K8sRoleBinding(string Namespace, string Name, DateTimeOffset? CreationTime)
{
    public IReadOnlyList<K8sRbacSubject> Subjects { get; init; } = [];
    public K8sRoleRef? RoleRef { get; init; }
}

/// <summary>Cluster-scoped RBAC binding metadata, subjects and roleRef.</summary>
public sealed record K8sClusterRoleBinding(string Name, DateTimeOffset? CreationTime)
{
    public IReadOnlyList<K8sRbacSubject> Subjects { get; init; } = [];
    public K8sRoleRef? RoleRef { get; init; }
}

public static partial class Kubectl
{
    /// <summary>Namespaced Roles, or every Role when namespace is 'all'.</summary>
    public static string Roles(string ns = "all", PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        Ktl(elevation) + $"K get roles {InventoryNamespaceScope(ns)} --request-timeout=15s -o json 2>&1";

    /// <summary>ClusterRoles are cluster-scoped and never receive a namespace flag.</summary>
    public static string ClusterRoles(PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        Ktl(elevation) + "K get clusterroles --request-timeout=15s -o json 2>&1";

    /// <summary>Namespaced RoleBindings, or every RoleBinding when namespace is 'all'.</summary>
    public static string RoleBindings(string ns = "all", PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        Ktl(elevation) + $"K get rolebindings {InventoryNamespaceScope(ns)} --request-timeout=15s -o json 2>&1";

    /// <summary>ClusterRoleBindings are cluster-scoped and never receive a namespace flag.</summary>
    public static string ClusterRoleBindings(PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        Ktl(elevation) + "K get clusterrolebindings --request-timeout=15s -o json 2>&1";
}

public static partial class K8sParser
{
    /// <summary>Parses namespaced Roles from kubectl JSON, tolerating noisy or malformed output.</summary>
    public static IReadOnlyList<K8sRole> ParseRoles(string? json)
    {
        var roles = ParseJsonItems<K8sRole>(json, item =>
        {
            JsonElement meta = K8sJson.Obj(item, "metadata");
            string ns = K8sJson.Str(meta, "namespace");
            string name = K8sJson.Str(meta, "name");
            if (!TryRbacIdentity(ns, name)) return null;
            return new K8sRole(ns, name, K8sJson.TryTime(K8sJson.Str(meta, "creationTimestamp")))
            {
                Rules = ParseRules(item)
            };
        });
        return roles.OrderBy(r => r.Namespace, StringComparer.Ordinal)
            .ThenBy(r => r.Name, StringComparer.Ordinal)
            .ToList();
    }

    /// <summary>Parses cluster-scoped ClusterRoles from kubectl JSON.</summary>
    public static IReadOnlyList<K8sClusterRole> ParseClusterRoles(string? json)
    {
        var roles = ParseJsonItems<K8sClusterRole>(json, item =>
        {
            JsonElement meta = K8sJson.Obj(item, "metadata");
            string name = K8sJson.Str(meta, "name");
            if (!TryResourceIdentity(name)) return null;
            return new K8sClusterRole(name, K8sJson.TryTime(K8sJson.Str(meta, "creationTimestamp")))
            {
                Rules = ParseRules(item)
            };
        });
        return roles.OrderBy(r => r.Name, StringComparer.Ordinal).ToList();
    }

    /// <summary>Parses namespaced RoleBindings from kubectl JSON.</summary>
    public static IReadOnlyList<K8sRoleBinding> ParseRoleBindings(string? json)
    {
        var bindings = ParseJsonItems<K8sRoleBinding>(json, item =>
        {
            JsonElement meta = K8sJson.Obj(item, "metadata");
            string ns = K8sJson.Str(meta, "namespace");
            string name = K8sJson.Str(meta, "name");
            if (!TryRbacIdentity(ns, name)) return null;
            return new K8sRoleBinding(ns, name, K8sJson.TryTime(K8sJson.Str(meta, "creationTimestamp")))
            {
                Subjects = ParseSubjects(item),
                RoleRef = ParseRoleRef(item)
            };
        });
        return bindings.OrderBy(r => r.Namespace, StringComparer.Ordinal)
            .ThenBy(r => r.Name, StringComparer.Ordinal)
            .ToList();
    }

    /// <summary>Parses cluster-scoped ClusterRoleBindings from kubectl JSON.</summary>
    public static IReadOnlyList<K8sClusterRoleBinding> ParseClusterRoleBindings(string? json)
    {
        var bindings = ParseJsonItems<K8sClusterRoleBinding>(json, item =>
        {
            JsonElement meta = K8sJson.Obj(item, "metadata");
            string name = K8sJson.Str(meta, "name");
            if (!TryResourceIdentity(name)) return null;
            return new K8sClusterRoleBinding(name, K8sJson.TryTime(K8sJson.Str(meta, "creationTimestamp")))
            {
                Subjects = ParseSubjects(item),
                RoleRef = ParseRoleRef(item)
            };
        });
        return bindings.OrderBy(r => r.Name, StringComparer.Ordinal).ToList();
    }

    private static IReadOnlyList<T> ParseJsonItems<T>(string? json, Func<JsonElement, T?> parse) where T : class
    {
        string? trimmed = K8sJson.TrimJson(json);
        if (trimmed is null) return [];
        try
        {
            using JsonDocument doc = JsonDocument.Parse(trimmed);
            var parsed = new List<T>();
            foreach (JsonElement item in K8sJson.Items(doc.RootElement))
            {
                T? value = parse(item);
                if (value is not null) parsed.Add(value);
            }
            return parsed;
        }
        catch (JsonException)
        {
            return [];
        }
    }

    private static bool TryRbacIdentity(string ns, string name) =>
        ns.Length > 0 && ns != "all" && TryResourceIdentity(name) && IsNamespace(ns);

    private static bool TryResourceIdentity(string name)
    {
        if (name.Length == 0) return false;
        try
        {
            Kubectl.ValidateResourceName(name);
            return true;
        }
        catch (ArgumentException)
        {
            return false;
        }
    }

    private static bool IsNamespace(string ns)
    {
        try
        {
            Kubectl.ValidateNamespace(ns);
            return true;
        }
        catch (ArgumentException)
        {
            return false;
        }
    }

    private static IReadOnlyList<K8sPolicyRule> ParseRules(JsonElement item)
    {
        JsonElement rules = K8sJson.Value(item, "rules");
        if (rules.ValueKind != JsonValueKind.Array) return [];
        var parsed = new List<K8sPolicyRule>();
        foreach (JsonElement rule in rules.EnumerateArray())
        {
            if (rule.ValueKind != JsonValueKind.Object) continue;
            parsed.Add(new K8sPolicyRule(
                ParseStringArray(rule, "apiGroups", keepEmpty: true),
                ParseStringArray(rule, "resources"),
                ParseStringArray(rule, "resourceNames"),
                ParseStringArray(rule, "verbs"),
                ParseStringArray(rule, "nonResourceURLs")));
        }
        return parsed;
    }

    private static IReadOnlyList<string> ParseStringArray(JsonElement obj, string name, bool keepEmpty = false)
    {
        JsonElement values = K8sJson.Value(obj, name);
        if (values.ValueKind != JsonValueKind.Array) return [];
        return values.EnumerateArray()
            .Where(v => v.ValueKind == JsonValueKind.String)
            .Select(v => v.GetString() ?? "")
            .Where(v => keepEmpty || v.Length > 0)
            .ToList();
    }

    private static IReadOnlyList<K8sRbacSubject> ParseSubjects(JsonElement item)
    {
        JsonElement subjects = K8sJson.Value(item, "subjects");
        if (subjects.ValueKind != JsonValueKind.Array) return [];
        var parsed = new List<K8sRbacSubject>();
        foreach (JsonElement subject in subjects.EnumerateArray())
        {
            string name = K8sJson.Str(subject, "name");
            if (name.Length == 0) continue;
            parsed.Add(new K8sRbacSubject(
                K8sJson.Str(subject, "kind"),
                name,
                K8sJson.Str(subject, "namespace"),
                K8sJson.Str(subject, "apiGroup")));
        }
        return parsed;
    }

    private static K8sRoleRef? ParseRoleRef(JsonElement item)
    {
        JsonElement roleRef = K8sJson.Obj(item, "roleRef");
        string name = K8sJson.Str(roleRef, "name");
        string kind = K8sJson.Str(roleRef, "kind");
        if (!TryResourceIdentity(name) || kind.Length == 0) return null;
        return new K8sRoleRef(kind, name, K8sJson.Str(roleRef, "apiGroup"));
    }
}
