using OpsDesk.Core.NativeInterop;

namespace OpsDesk.Core.Kubernetes;

public static class K8sQuantity
{
    public static bool TryParse(string? value, out double result) =>
        RustCore.TryParseK8sQuantity(value, out result);
    public static string FormatCpu(double cores) =>
        RustCore.FormatK8sQuantity(cores, bytes: false);
    public static string FormatBytes(double bytes) =>
        RustCore.FormatK8sQuantity(bytes, bytes: true);
}
