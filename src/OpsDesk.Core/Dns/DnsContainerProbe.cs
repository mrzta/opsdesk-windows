using System.Text.Json.Nodes;

namespace OpsDesk.Core.Dns;

public enum DnsContainerTool
{
    ResolvConf,
    Getent,
    Resolvectl
}

public enum DnsContainerToolState
{
    Unknown,
    Ok,
    Missing,
    PermissionDenied,
    Failed,
    TimedOut
}

/// <summary>One address returned by a container-local resolver tool.</summary>
public sealed record DnsContainerAddress(string Address, string Type);

/// <summary>Availability of one read-only input. Missing and denied never become empty success.</summary>
public sealed record DnsContainerToolProbe(DnsContainerTool Tool, DnsContainerToolState State, string? Error = null);

/// <summary>The DNS viewpoint inside one Docker or Podman container.</summary>
public sealed record DnsContainerProbeResult(
    DnsResolverRuntime Runtime,
    string Container,
    string Name,
    string Type,
    IReadOnlyList<string> Nameservers,
    IReadOnlyList<string> SearchDomains,
    IReadOnlyList<string> Options,
    IReadOnlyList<DnsContainerAddress> GetentAnswers,
    IReadOnlyList<DnsContainerAddress> ResolvectlAnswers,
    DnsContainerToolProbe ResolvConf,
    DnsContainerToolProbe Getent,
    DnsContainerToolProbe Resolvectl,
    DnsResolverStatus Status,
    string? Error = null)
{
    public IReadOnlyList<DnsContainerAddress> Answers => GetentAnswers.Concat(ResolvectlAnswers).ToArray();
}

/// <summary>
/// Bounded, read-only DNS inspection inside a selected container. No elevation or mutating
/// container operation is exposed.
/// </summary>
public static class DnsContainerProbe
{
    public static string ValidateType(string? type) => DnsCore.Text("containerType", new() { ["type"] = type });

    public static string Command(DnsResolverTarget target, string name, string type) =>
        DnsCore.Text("containerCommand", Args(target, name, type));

    public static string Command(DnsResolverRuntime runtime, string container, string name, string type) =>
        DnsCore.Text("containerCommand", Args(runtime, container, name, type));

    public static string DockerCommand(string container, string name, string type) =>
        Command(DnsResolverRuntime.Docker, container, name, type);

    public static string PodmanCommand(string container, string name, string type) =>
        Command(DnsResolverRuntime.Podman, container, name, type);

    public static DnsContainerProbeResult Parse(string? output, DnsResolverTarget target, string name, string type) =>
        Parse(output, Args(target, name, type));

    public static DnsContainerProbeResult Parse(string? output, DnsResolverRuntime runtime, string container, string name, string type) =>
        Parse(output, Args(runtime, container, name, type));

    private static DnsContainerProbeResult Parse(string? output, JsonObject args)
    {
        args["output"] = output;
        return DnsCore.Call("containerParse", args, DnsCoreJson.Default.DnsContainerProbeResult)!;
    }

    private static JsonObject Args(DnsResolverTarget target, string name, string type)
    {
        ArgumentNullException.ThrowIfNull(target);
        return new() { ["target"] = DnsResolverTargets.Node(target), ["name"] = name, ["type"] = type };
    }

    private static JsonObject Args(DnsResolverRuntime runtime, string container, string name, string type) =>
        new() { ["runtime"] = runtime.ToString(), ["container"] = container, ["name"] = name, ["type"] = type };
}
