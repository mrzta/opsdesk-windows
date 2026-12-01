using OpsDesk.Core.Kubernetes;
using Xunit;

namespace OpsDesk.Core.Tests;

public sealed class KubernetesWeek7HelperTests
{
    [Fact]
    public void TrimJson_skips_valid_json_in_warning_and_trailing_diagnostics()
    {
        const string noisy = "warning {\"retry\":true}\n{\"items\":[{\"metadata\":{\"name\":\"web\"}}]}\ntrailing diagnostic";
        string? trimmed = K8sJson.TrimJson(noisy);
        Assert.NotNull(trimmed);
        Assert.Contains("\"items\"", trimmed);
        Assert.DoesNotContain("retry", trimmed);
        Assert.DoesNotContain("trailing", trimmed);
    }

    [Fact]
    public void TrimJson_rejects_unbalanced_or_non_json_text()
    {
        Assert.Null(K8sJson.TrimJson("warning [retry] only"));
        Assert.Null(K8sJson.TrimJson("{\"items\":["));
        Assert.Null(K8sJson.TrimJson(null));
    }

    [Theory]
    [InlineData("100m", 0.1)]
    [InlineData("1", 1)]
    [InlineData("1e3", 1000)]
    [InlineData("1Ki", 1024)]
    [InlineData("1Gi", 1073741824)]
    public void Quantity_parses_cpu_memory_and_exponents(string value, double expected)
    {
        Assert.True(K8sQuantity.TryParse(value, out double actual));
        Assert.Equal(expected, actual, 6);
    }

    [Theory]
    [InlineData("")]
    [InlineData("abc")]
    [InlineData("1XB")]
    [InlineData("1.2.3")]
    public void Quantity_rejects_junk(string value) =>
        Assert.False(K8sQuantity.TryParse(value, out _));

    [Fact]
    public void Quantity_formats_cpu_and_bytes()
    {
        Assert.Equal("250m", K8sQuantity.FormatCpu(0.25));
        Assert.Equal("1.5", K8sQuantity.FormatCpu(1.5));
        Assert.Equal("1 GiB", K8sQuantity.FormatBytes(1024d * 1024 * 1024));
    }
}
