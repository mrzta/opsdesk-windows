using OpsDesk.Core.Models;

namespace OpsDesk.Core.Dns;

/// <summary>Read-only health probes, one per resolver. Command and parser of all of them live in the Rust core.</summary>
internal static class DnsResolverProbe
{
    internal static string Command(DnsResolverKind kind, DnsResolverTarget target, PrivilegeEscalationMode elevation)
    {
        ArgumentNullException.ThrowIfNull(target);
        return DnsCore.Text("resolverCommand", new()
        {
            ["kind"] = kind.ToString(),
            ["target"] = DnsResolverTargets.Node(target),
            ["elevation"] = (int)elevation
        });
    }

    internal static DnsResolverProbeResult Parse(DnsResolverKind kind, string? output, DnsResolverTarget? target)
    {
        DnsResolverProbeData data = DnsCore.Call("resolverParse", new() { ["kind"] = kind.ToString(), ["output"] = output },
            DnsCoreJson.Default.DnsResolverProbeData)!;
        target ??= new("unknown", kind, "unknown", DnsResolverSourceKind.Host, DnsResolverRuntime.Native, Endpoint: "local:53");
        return new(target, data.Status, data.ProbedAt) { Health = data.Health };
    }
}

public static class AdGuardHomeProbe
{
    public static string Command(DnsResolverTarget target, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        DnsResolverProbe.Command(DnsResolverKind.AdGuardHome, target, elevation);

    public static DnsResolverProbeResult Parse(string? output, DnsResolverTarget target) =>
        DnsResolverProbe.Parse(DnsResolverKind.AdGuardHome, output, target);
}

public static class CoreDnsProbe
{
    public static string Command(DnsResolverTarget target, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        DnsResolverProbe.Command(DnsResolverKind.CoreDns, target, elevation);

    public static DnsResolverProbeResult Parse(string? output, DnsResolverTarget target) =>
        DnsResolverProbe.Parse(DnsResolverKind.CoreDns, output, target);
}

public static class DnsmasqProbe
{
    public static string Command(DnsResolverTarget target, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        DnsResolverProbe.Command(DnsResolverKind.Dnsmasq, target, elevation);

    public static DnsResolverProbeResult Parse(string? output, DnsResolverTarget target) =>
        DnsResolverProbe.Parse(DnsResolverKind.Dnsmasq, output, target);
}

public static class PiHoleProbe
{
    public static string Command(DnsResolverTarget target, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        DnsResolverProbe.Command(DnsResolverKind.PiHole, target, elevation);

    public static DnsResolverProbeResult Parse(string? output, DnsResolverTarget target) =>
        DnsResolverProbe.Parse(DnsResolverKind.PiHole, output, target);
}

public static class TechnitiumProbe
{
    public static string Command(DnsResolverTarget target, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        DnsResolverProbe.Command(DnsResolverKind.Technitium, target, elevation);

    public static DnsResolverProbeResult Parse(string? output, DnsResolverTarget target) =>
        DnsResolverProbe.Parse(DnsResolverKind.Technitium, output, target);
}

public static class UnboundProbe
{
    public static string Command(DnsResolverTarget target, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        DnsResolverProbe.Command(DnsResolverKind.Unbound, target, elevation);

    public static DnsResolverProbeResult Parse(string? output, DnsResolverTarget target) =>
        DnsResolverProbe.Parse(DnsResolverKind.Unbound, output, target);
}
