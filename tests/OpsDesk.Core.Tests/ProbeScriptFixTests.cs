using OpsDesk.Core.Connectors;
using OpsDesk.Core.Security;
using OpsDesk.Core.Storage;
using Xunit;

namespace OpsDesk.Core.Tests;

public class ProbeScriptFixTests
{
    [Theory]
    [InlineData("vmbr0")]
    [InlineData("br0")]
    [InlineData("bond0")]
    [InlineData("tap100i0")]
    [InlineData("fwbr100i0")]
    [InlineData("eno1.100")]
    [InlineData("cni0")]
    [InlineData("tailscale0")]
    public void Bridges_bonds_and_tunnels_are_virtual(string iface) => Assert.True(LinuxMetricsParser.IsVirtualInterface(iface));

    [Theory]
    [InlineData("eno1")]
    [InlineData("eth0")]
    [InlineData("enp3s0")]
    [InlineData("wlan0")]
    public void Physical_nics_are_not_virtual(string iface) => Assert.False(LinuxMetricsParser.IsVirtualInterface(iface));

    [Fact]
    public void Proxmox_bridge_traffic_is_not_double_counted()
    {
        List<string> lines =
        [
            "  eno1: 1000 1 0 0 0 0 0 0 2000 1 0 0 0 0 0 0",
            " vmbr0: 1000 1 0 0 0 0 0 0 2000 1 0 0 0 0 0 0",
            "tap100i0: 500 1 0 0 0 0 0 0 600 1 0 0 0 0 0 0"
        ];
        Assert.True(LinuxMetricsParser.TryParseNetworkBytes(lines, out ulong rx, out ulong tx));
        Assert.Equal(1000UL, rx);
        Assert.Equal(2000UL, tx);
    }

    [Fact]
    public void Cpu_total_ignores_guest_columns()
    {
        string sample = """
            ===CPU1===
            cpu  1000 0 500 8000 500 0 0 0 0 0
            ===CPU2===
            cpu  1200 0 600 8650 550 0 0 0 100 0
            ===MEM===
            MemTotal: 1000 kB
            MemAvailable: 500 kB
            """;
        var m = LinuxMetricsParser.Parse(Guid.NewGuid(), sample, 1);
        Assert.Equal(30.0, m.CpuUsagePercent);
    }

}
