namespace OpsDesk.Core.Dns;

public enum DnsResolverKind
{
    Unbound,
    Dnsmasq,
    CoreDns,
    Technitium,
    AdGuardHome,
    PiHole
}

public enum DnsResolverSourceKind
{
    Host,
    Container
}

public enum DnsResolverRuntime
{
    Native,
    Docker,
    Podman
}

public enum DnsResolverStatus
{
    Healthy,
    Degraded,
    Unreachable,
    PermissionDenied,
    Unsupported,
    Unknown
}

public enum DnsRelatedServiceKind
{
    Haproxy,
    AcmeSh,
    Caddy,
    Nginx
}

/// <summary>Stable, secret-free identity for one local DNS daemon or container.</summary>
public sealed record DnsResolverTarget(
    string Id,
    DnsResolverKind Kind,
    string Name,
    DnsResolverSourceKind Source,
    DnsResolverRuntime Runtime,
    string? ContainerId = null,
    string? ServiceUnit = null,
    string? Endpoint = null,
    string? ConfigPath = null);

/// <summary>One configured forwarder. No credentials belong in this model.</summary>
public sealed record DnsUpstream(string Address, string? Zone = null, string? Protocol = null);

/// <summary>A split-DNS or local rewrite. Only A, AAAA and CNAME are retained.</summary>
public sealed record DnsRewrite(string Name, string Type, string Value, string Source = "");

/// <summary>Cheap related-service evidence (reverse proxy, ACME client) found next to a resolver.</summary>
public sealed record DnsRelatedService(
    string Id,
    DnsRelatedServiceKind Kind,
    string Name,
    string? ServiceUnit = null,
    string Evidence = "");

public sealed record DnsDiscoveryResult(
    IReadOnlyList<DnsResolverTarget> Targets,
    IReadOnlyList<DnsRelatedService> Related)
{
    public static DnsDiscoveryResult Empty { get; } = new([], []);
}

/// <summary>
/// Typed health for one resolver. Counters that a provider does not expose stay null
/// instead of becoming zero, so the UI can render "unknown" honestly.
/// </summary>
public sealed record DnsResolverHealth
{
    public string? Version { get; init; }
    public TimeSpan? Uptime { get; init; }
    public long? Queries { get; init; }
    public double? QueriesPerMinute { get; init; }
    public long? CacheHits { get; init; }
    public long? CacheMisses { get; init; }
    public double? CacheHitPercent { get; init; }
    public double? BlockedPercent { get; init; }
    public string QueryWindow { get; init; } = "unknown";
    public IReadOnlyList<DnsUpstream> Upstreams { get; init; } = [];
    public IReadOnlyList<DnsRewrite> Rewrites { get; init; } = [];
    public string? Error { get; init; }
}

public sealed record DnsResolverProbeResult(
    DnsResolverTarget Target,
    DnsResolverStatus Status,
    DateTimeOffset ProbedAt)
{
    public DnsResolverHealth Health { get; init; } = new();
    public string? Error => Health.Error;
}

public static class DnsResolverTargets
{
    public static DnsResolverTarget Validate(DnsResolverTarget target)
    {
        ArgumentNullException.ThrowIfNull(target);
        DnsCore.Call("validateTarget", new() { ["target"] = Node(target) }, DnsCoreJson.Default.String);
        return target;
    }

    public static string ValidateContainer(string? value) => DnsCore.Text("validateContainer", new() { ["value"] = value });

    public static string ValidateServiceUnit(string? value) => DnsCore.Text("validateUnit", new() { ["value"] = value });

    public static string ValidateConfigPath(string? value) => DnsCore.Text("validateConfigPath", new() { ["value"] = value });

    public static string ValidateEndpoint(string? value) => DnsCore.Text("validateEndpoint", new() { ["value"] = value });

    internal static System.Text.Json.Nodes.JsonNode? Node(DnsResolverTarget target) =>
        DnsCore.Node(target, DnsCoreJson.Default.DnsResolverTarget);
}
