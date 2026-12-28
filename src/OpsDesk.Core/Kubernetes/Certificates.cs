using System.Globalization;
using OpsDesk.Core.Models;
using OpsDesk.Core.NativeInterop;

namespace OpsDesk.Core.Kubernetes;

public enum CertificateUrgency { Unknown, Healthy, Warning, Critical, Expired }
public sealed record K8sCertificateExpiration(
    string Name,
    DateTimeOffset? Expires,
    TimeSpan? Remaining,
    string ResidualText,
    CertificateUrgency Urgency,
    bool ExternallyManaged = false,
    bool Missing = false,
    string CaName = "",
    long? ResidualTimeSeconds = null);
public sealed record K8sCertificateProbe(string Tool, bool? Available, string? Message, IReadOnlyList<K8sCertificateExpiration> Certificates);

public static partial class Kubectl
{
    public static string KubeadmCertificateExpirations(PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        RustCore.K8sCommand("kubeadm_certificates", new { elevation = (int)elevation });
    public static string ControlPlaneCertificates(PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        KubeadmCertificateExpirations(elevation);
    public static string K3sCertificateExpirations(PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        RustCore.K8sCommand("k3s_certificates", new { elevation = (int)elevation });
}

public static class CertificateExpirationParser
{
    public static readonly TimeSpan WarningThreshold = TimeSpan.FromDays(90);
    public static readonly TimeSpan CriticalThreshold = TimeSpan.FromDays(30);

    public static IReadOnlyList<K8sCertificateExpiration> ParseKubeadm(string? output, DateTimeOffset? now = null) =>
        ParseProbe(output, "kubeadm", now).Certificates;
    public static IReadOnlyList<K8sCertificateExpiration> ParseOpenSsl(string? output, DateTimeOffset? now = null) =>
        ParseProbe(output, "openssl", now).Certificates;
    public static K8sCertificateProbe ParseProbe(string? output, string tool = "kubeadm", DateTimeOffset? now = null)
    {
        string clock = (now ?? DateTimeOffset.UtcNow).ToString("O", CultureInfo.InvariantCulture);
        return RustCore.K8sParse<K8sCertificateProbe>("certificate_probe", output, new { tool, now = clock })
            ?? new K8sCertificateProbe(tool, null, null, []);
    }
}

public static partial class K8sParser
{
    public static IReadOnlyList<K8sCertificateExpiration> ParseCertificateExpirations(string? output, DateTimeOffset? now = null) =>
        CertificateExpirationParser.ParseKubeadm(output, now);
    public static K8sCertificateProbe ParseCertificateProbe(string? output, string tool = "kubeadm", DateTimeOffset? now = null) =>
        CertificateExpirationParser.ParseProbe(output, tool, now);
}
