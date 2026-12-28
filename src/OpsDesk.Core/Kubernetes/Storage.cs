using OpsDesk.Core.Models;
using OpsDesk.Core.NativeInterop;

namespace OpsDesk.Core.Kubernetes;

public sealed record K8sPersistentVolume(string Name, string Capacity, double CapacityBytes, IReadOnlyList<string> AccessModes, string Phase, string ClaimRef, string StorageClass, DateTimeOffset? Created)
{
    public string CapacityText => CapacityBytes > 0 ? K8sQuantity.FormatBytes(CapacityBytes) : Capacity;
}
public sealed record K8sPersistentVolumeClaim(string Name, string Namespace, string Capacity, double CapacityBytes, IReadOnlyList<string> AccessModes, string Phase, string StorageClass, string VolumeName, DateTimeOffset? Created)
{
    public string CapacityText => CapacityBytes > 0 ? K8sQuantity.FormatBytes(CapacityBytes) : Capacity;
}
public sealed record K8sStorageClass(string Name, string Provisioner, string ReclaimPolicy, string BindingMode, bool AllowVolumeExpansion, DateTimeOffset? Created)
{
    public bool IsDefault { get; init; }
}

public static partial class Kubectl
{
    public static string PersistentVolumes(PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        RustCore.K8sCommand("persistent_volumes", new { elevation = (int)elevation });
    public static string PersistentVolumeClaims(string ns = "all", PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        RustCore.K8sCommand("persistent_volume_claims", new { ns, elevation = (int)elevation });
    public static string StorageClasses(PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        RustCore.K8sCommand("storage_classes", new { elevation = (int)elevation });
}

public static partial class K8sParser
{
    public static IReadOnlyList<K8sPersistentVolume> ParsePersistentVolumes(string? json) =>
        RustCore.K8sParseList<K8sPersistentVolume>("pv", json);
    public static IReadOnlyList<K8sPersistentVolumeClaim> ParsePersistentVolumeClaims(string? json) =>
        RustCore.K8sParseList<K8sPersistentVolumeClaim>("pvc", json);
    public static IReadOnlyList<K8sStorageClass> ParseStorageClasses(string? json) =>
        RustCore.K8sParseList<K8sStorageClass>("storage_class", json);
}
