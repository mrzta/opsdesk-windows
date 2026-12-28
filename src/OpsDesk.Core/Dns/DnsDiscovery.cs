using OpsDesk.Core.Models;

namespace OpsDesk.Core.Dns;

/// <summary>Bounded, read-only discovery of local DNS resolvers and related services.</summary>
public static class DnsDiscovery
{
    public static string Command(PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        DnsCore.Text("discoveryCommand", new() { ["elevation"] = (int)elevation });

    public static DnsDiscoveryResult Parse(string? output) =>
        DnsCore.Call("discoveryParse", new() { ["output"] = output }, DnsCoreJson.Default.DnsDiscoveryResult)
            ?? DnsDiscoveryResult.Empty;
}
