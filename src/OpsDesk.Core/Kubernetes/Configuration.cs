using OpsDesk.Core.Models;
using OpsDesk.Core.NativeInterop;

namespace OpsDesk.Core.Kubernetes;

public sealed record K8sConfigMap(string Namespace, string Name, DateTimeOffset? CreationTime)
{
    public IReadOnlyList<string> Keys { get; init; } = [];
}
public sealed record K8sSecretMetadata(string Namespace, string Name, string Type, DateTimeOffset? CreationTime)
{
    public IReadOnlyList<string> Keys { get; init; } = [];
}

public static partial class Kubectl
{
    public static string ConfigMaps(string ns = "all", PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        RustCore.K8sCommand("config_maps", new { ns, elevation = (int)elevation });
    public static string SecretsMetadata(string ns = "all", PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        RustCore.K8sCommand("secrets", new { ns, elevation = (int)elevation });
    public static string Secrets(string ns = "all", PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        SecretsMetadata(ns, elevation);
    public static string ConfigMapDataQuiet(string ns, string name, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        RustCore.K8sCommand("config_map_data", new { ns, name, elevation = (int)elevation });
    public static string SecretPayloadInspectQuiet(string ns, string name, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        RustCore.K8sCommand("secret_payload", new { ns, name, elevation = (int)elevation });
}

public static partial class K8sParser
{
    public static IReadOnlyList<K8sConfigMap> ParseConfigMaps(string? output) =>
        RustCore.K8sParseList<K8sConfigMap>("config_maps", output);
    public static IReadOnlyList<K8sSecretMetadata> ParseSecrets(string? output) =>
        RustCore.K8sParseList<K8sSecretMetadata>("secrets", output);
    public static IReadOnlyList<K8sSecretMetadata> ParseSecretMetadata(string? output) => ParseSecrets(output);
}
