using System.Text.Json;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.Models;

namespace OpsDesk.Core.Kubernetes;

/// <summary>A cluster-scoped persistent volume and its current binding.</summary>
public sealed record K8sPersistentVolume(
    string Name,
    string Capacity,
    double CapacityBytes,
    IReadOnlyList<string> AccessModes,
    string Phase,
    string ClaimRef,
    string StorageClass,
    DateTimeOffset? Created)
{
    public string CapacityText => CapacityBytes > 0 ? K8sQuantity.FormatBytes(CapacityBytes) : Capacity;
}

/// <summary>A namespace-scoped persistent volume claim.</summary>
public sealed record K8sPersistentVolumeClaim(
    string Name,
    string Namespace,
    string Capacity,
    double CapacityBytes,
    IReadOnlyList<string> AccessModes,
    string Phase,
    string StorageClass,
    string VolumeName,
    DateTimeOffset? Created)
{
    public string CapacityText => CapacityBytes > 0 ? K8sQuantity.FormatBytes(CapacityBytes) : Capacity;
}

/// <summary>A cluster-scoped storage class and its provisioning policy.</summary>
public sealed record K8sStorageClass(
    string Name,
    string Provisioner,
    string ReclaimPolicy,
    string BindingMode,
    bool AllowVolumeExpansion,
    DateTimeOffset? Created)
{
    public bool IsDefault { get; init; }
}

public static partial class Kubectl
{
    /// <summary>Cluster-scoped persistent volumes; no namespace flag is emitted.</summary>
    public static string PersistentVolumes(PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        Ktl(elevation) + "K get persistentvolumes -o json --request-timeout=15s 2>&1";

    /// <summary>Persistent volume claims in one namespace or every namespace.</summary>
    public static string PersistentVolumeClaims(string ns = "all", PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        string n = ValidateNamespace(ns);
        string scope = n == "all" ? "-A" : "-n " + RemoteActionCommands.ShellQuote(n);
        return Ktl(elevation) + $"K get persistentvolumeclaims {scope} -o json --request-timeout=15s 2>&1";
    }

    /// <summary>Cluster-scoped storage classes; no namespace flag is emitted.</summary>
    public static string StorageClasses(PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        Ktl(elevation) + "K get storageclasses -o json --request-timeout=15s 2>&1";
}

public static partial class K8sParser
{
    /// <summary>Parses <c>get persistentvolumes -o json</c> without throwing on cluster output.</summary>
    public static IReadOnlyList<K8sPersistentVolume> ParsePersistentVolumes(string? json)
    {
        var volumes = new List<K8sPersistentVolume>();
        string? trimmed = K8sJson.TrimJson(json);
        if (trimmed is null) return volumes;
        try
        {
            using JsonDocument doc = JsonDocument.Parse(trimmed);
            foreach (JsonElement e in K8sJson.Items(doc.RootElement))
            {
                JsonElement meta = K8sJson.Obj(e, "metadata");
                JsonElement spec = K8sJson.Obj(e, "spec");
                string name = K8sJson.Str(meta, "name");
                if (name.Length == 0) continue;

                string capacity = K8sJson.Str(K8sJson.Obj(spec, "capacity"), "storage");
                JsonElement claim = K8sJson.Obj(spec, "claimRef");
                string claimName = K8sJson.Str(claim, "name");
                string claimNs = K8sJson.Str(claim, "namespace");
                string claimRef = claimName.Length == 0 ? "" : claimNs.Length == 0 ? claimName : claimNs + "/" + claimName;
                string phase = K8sJson.Str(K8sJson.Obj(e, "status"), "phase");
                volumes.Add(new K8sPersistentVolume(name, capacity, StorageCapacityBytes(capacity),
                    StorageAccessModes(spec), phase.Length == 0 ? "Unknown" : phase,
                    claimRef, K8sJson.Str(spec, "storageClassName"), K8sJson.TryTime(K8sJson.Str(meta, "creationTimestamp"))));
            }
        }
        catch (JsonException)
        {
            // Truncated or error output yields the entries that were safely parsed.
        }

        return volumes.OrderBy(v => v.Name, StringComparer.Ordinal).ToList();
    }

    /// <summary>Parses <c>get persistentvolumeclaims -o json</c>; status capacity wins over the request.</summary>
    public static IReadOnlyList<K8sPersistentVolumeClaim> ParsePersistentVolumeClaims(string? json)
    {
        var claims = new List<K8sPersistentVolumeClaim>();
        string? trimmed = K8sJson.TrimJson(json);
        if (trimmed is null) return claims;
        try
        {
            using JsonDocument doc = JsonDocument.Parse(trimmed);
            foreach (JsonElement e in K8sJson.Items(doc.RootElement))
            {
                JsonElement meta = K8sJson.Obj(e, "metadata");
                JsonElement spec = K8sJson.Obj(e, "spec");
                JsonElement status = K8sJson.Obj(e, "status");
                string name = K8sJson.Str(meta, "name");
                if (name.Length == 0) continue;

                string capacity = K8sJson.Str(K8sJson.Obj(status, "capacity"), "storage");
                if (capacity.Length == 0)
                    capacity = K8sJson.Str(K8sJson.Obj(K8sJson.Obj(spec, "resources"), "requests"), "storage");
                string phase = K8sJson.Str(status, "phase");
                claims.Add(new K8sPersistentVolumeClaim(name, K8sJson.Str(meta, "namespace"), capacity,
                    StorageCapacityBytes(capacity), StorageAccessModes(spec), phase.Length == 0 ? "Unknown" : phase,
                    K8sJson.Str(spec, "storageClassName"), K8sJson.Str(spec, "volumeName"),
                    K8sJson.TryTime(K8sJson.Str(meta, "creationTimestamp"))));
            }
        }
        catch (JsonException)
        {
            // Truncated or error output yields the entries that were safely parsed.
        }

        return claims.OrderBy(c => c.Namespace, StringComparer.Ordinal).ThenBy(c => c.Name, StringComparer.Ordinal).ToList();
    }

    /// <summary>Parses <c>get storageclasses -o json</c> without throwing on cluster output.</summary>
    public static IReadOnlyList<K8sStorageClass> ParseStorageClasses(string? json)
    {
        var classes = new List<K8sStorageClass>();
        string? trimmed = K8sJson.TrimJson(json);
        if (trimmed is null) return classes;
        try
        {
            using JsonDocument doc = JsonDocument.Parse(trimmed);
            foreach (JsonElement e in K8sJson.Items(doc.RootElement))
            {
                JsonElement meta = K8sJson.Obj(e, "metadata");
                string name = K8sJson.Str(meta, "name");
                if (name.Length == 0) continue;

                string binding = K8sJson.Str(e, "volumeBindingMode");
                string reclaim = K8sJson.Str(e, "reclaimPolicy");
                JsonElement annotations = K8sJson.Obj(meta, "annotations");
                bool isDefault = K8sJson.Bool(annotations, "storageclass.kubernetes.io/is-default-class")
                    || K8sJson.Bool(annotations, "storageclass.beta.kubernetes.io/is-default-class");
                classes.Add(new K8sStorageClass(name, K8sJson.Str(e, "provisioner"),
                    reclaim.Length == 0 ? "Delete" : reclaim, binding.Length == 0 ? "Immediate" : binding,
                    K8sJson.Bool(e, "allowVolumeExpansion"), K8sJson.TryTime(K8sJson.Str(meta, "creationTimestamp")))
                {
                    IsDefault = isDefault
                });
            }
        }
        catch (JsonException)
        {
            // Truncated or error output yields the entries that were safely parsed.
        }

        return classes.OrderBy(c => c.Name, StringComparer.Ordinal).ToList();
    }

    private static IReadOnlyList<string> StorageAccessModes(JsonElement spec) =>
        K8sJson.Strings(spec, "accessModes").Distinct(StringComparer.Ordinal).ToList();

    private static double StorageCapacityBytes(string capacity) =>
        K8sQuantity.TryParse(capacity, out double bytes) && bytes >= 0 ? bytes : 0;
}
