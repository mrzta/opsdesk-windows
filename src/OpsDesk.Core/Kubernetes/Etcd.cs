using OpsDesk.Core.Models;
using OpsDesk.Core.NativeInterop;

namespace OpsDesk.Core.Kubernetes;

public sealed record EtcdSnapshot(string Name, string Location, long Size, DateTimeOffset? Created, string Status)
{
    public string SizeText => Size > 0 ? K8sQuantity.FormatBytes(Size) : "0 B";
    public bool IsReady => string.Equals(Status, "ready", StringComparison.OrdinalIgnoreCase);
    internal static bool IsSafeName(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return false;
        try { RustCore.K8sCommand("validate_snapshot_name", new { value }); return true; }
        catch (ArgumentException) { return false; }
    }
    public static string ValidateName(string? value) =>
        RustCore.K8sCommand("validate_snapshot_name", new { value = value ?? "" });
}

public static partial class Kubectl
{
    public static string EtcdSnapshots(PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        RustCore.K8sCommand("etcd_snapshots", new { elevation = (int)elevation });
    public static string ValidateSnapshotName(string? value) => EtcdSnapshot.ValidateName(value);
    public static string SaveEtcdSnapshot(string name, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        RustCore.K8sCommand("etcd_save", new { name, elevation = (int)elevation });
    public static string PruneEtcdSnapshots(int retention, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        RustCore.K8sCommand("etcd_prune", new { retention, elevation = (int)elevation });
}

public static partial class K8sParser
{
    public static IReadOnlyList<EtcdSnapshot> ParseEtcdSnapshots(string? output) =>
        RustCore.K8sParseList<EtcdSnapshot>("etcd", output);
}
