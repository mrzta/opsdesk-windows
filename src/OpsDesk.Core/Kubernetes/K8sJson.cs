using OpsDesk.Core.NativeInterop;

namespace OpsDesk.Core.Kubernetes;

internal static class K8sJson
{
    internal static string? TrimJson(string? text) => RustCore.K8sTrimJson(text);
}
