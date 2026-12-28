using OpsDesk.Core.Models;
using OpsDesk.Core.NativeInterop;

namespace OpsDesk.Core.Kubernetes;

public sealed record HelmRevision(int Revision, string Updated, string Status, string Chart, string Description, string AppVersion);

public static partial class Kubectl
{
    public static string HelmHistory(string ns, string release, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        RustCore.K8sCommand("helm_history", new { ns, release, elevation = (int)elevation });
    public static string HelmValues(string ns, string release, int? revision = null, bool all = false, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        RustCore.K8sCommand("helm_values", new { ns, release, revision, all, elevation = (int)elevation });
    public static string HelmRollback(string ns, string release, int revision, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        RustCore.K8sCommand("helm_rollback", new { ns, release, revision, elevation = (int)elevation });
}

public static partial class K8sParser
{
    public static IReadOnlyList<HelmRelease> ParseHelmList(string? json) =>
        RustCore.K8sParseList<HelmRelease>("helm_list", json);
    public static IReadOnlyList<HelmRevision> ParseHelmHistory(string? json) =>
        RustCore.K8sParseList<HelmRevision>("helm_history", json);
}
