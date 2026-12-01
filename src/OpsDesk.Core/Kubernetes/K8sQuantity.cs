using System.Globalization;
using System.Text.RegularExpressions;

namespace OpsDesk.Core.Kubernetes;

/// <summary>Kubernetes quantity parsing for CPU, memory and storage values (100m, 1Gi, 1e3, ...).</summary>
public static class K8sQuantity
{
    private static readonly Regex Quantity = new(
        "^([+-]?(?:[0-9]+(?:\\.[0-9]*)?|\\.[0-9]+)(?:[eE][+-]?[0-9]+)?)([A-Za-z]*)$",
        RegexOptions.CultureInvariant | RegexOptions.Compiled);

    public static bool TryParse(string? value, out double result)
    {
        result = 0;
        if (string.IsNullOrWhiteSpace(value)) return false;
        Match m = Quantity.Match(value.Trim());
        if (!m.Success || !double.TryParse(m.Groups[1].Value, NumberStyles.Float, CultureInfo.InvariantCulture, out double number))
            return false;

        double factor = m.Groups[2].Value switch
        {
            "" => 1,
            "n" => 1e-9,
            "u" => 1e-6,
            "m" => 1e-3,
            "k" => 1e3,
            "M" => 1e6,
            "G" => 1e9,
            "T" => 1e12,
            "P" => 1e15,
            "E" => 1e18,
            "Ki" => 1024,
            "Mi" => 1024d * 1024,
            "Gi" => 1024d * 1024 * 1024,
            "Ti" => 1024d * 1024 * 1024 * 1024,
            "Pi" => 1024d * 1024 * 1024 * 1024 * 1024,
            "Ei" => 1024d * 1024 * 1024 * 1024 * 1024 * 1024,
            _ => 0
        };
        if (factor == 0) return false;
        result = number * factor;
        return double.IsFinite(result);
    }

    public static string FormatCpu(double cores)
    {
        if (cores <= 0) return "0";
        if (cores < 1) return $"{(cores * 1000):0.###}m";
        return cores < 10 ? $"{cores:0.###}" : $"{cores:0.##}";
    }

    public static string FormatBytes(double bytes)
    {
        if (bytes <= 0) return "0 B";
        string[] units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
        int unit = 0;
        while (bytes >= 1024 && unit < units.Length - 1) { bytes /= 1024; unit++; }
        return unit == 0 ? $"{bytes:0} B" : $"{bytes:0.##} {units[unit]}";
    }
}
