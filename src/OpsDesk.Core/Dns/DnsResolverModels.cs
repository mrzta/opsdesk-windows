using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.Models;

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
        if (!Enum.IsDefined(target.Kind))
            throw new ArgumentException("Unknown DNS resolver kind.", nameof(target));
        if (!Enum.IsDefined(target.Source))
            throw new ArgumentException("Unknown DNS resolver source.", nameof(target));
        if (!Enum.IsDefined(target.Runtime))
            throw new ArgumentException("Unknown DNS resolver runtime.", nameof(target));
        if (string.IsNullOrWhiteSpace(target.Id) || target.Id.Length > 160 || target.Id.Any(char.IsControl))
            throw new ArgumentException("Invalid DNS resolver target id.", nameof(target));
        if (string.IsNullOrWhiteSpace(target.Name) || target.Name.Length > 160 || target.Name.Any(char.IsControl))
            throw new ArgumentException("Invalid DNS resolver target name.", nameof(target));

        if (target.Source == DnsResolverSourceKind.Container)
        {
            if (target.Runtime is not (DnsResolverRuntime.Docker or DnsResolverRuntime.Podman))
                throw new ArgumentException("Container targets require Docker or Podman.", nameof(target));
            ValidateContainer(target.ContainerId ?? target.Name);
        }
        else
        {
            if (target.Runtime != DnsResolverRuntime.Native)
                throw new ArgumentException("Host targets require the native runtime.", nameof(target));
            if (!string.IsNullOrEmpty(target.ContainerId))
                throw new ArgumentException("Host targets cannot name a container.", nameof(target));
        }

        if (!string.IsNullOrEmpty(target.ServiceUnit)) ValidateServiceUnit(target.ServiceUnit);
        if (!string.IsNullOrEmpty(target.Endpoint)) ValidateEndpoint(target.Endpoint);
        if (!string.IsNullOrEmpty(target.ConfigPath)) ValidateConfigPath(target.ConfigPath);
        return target;
    }

    public static string ValidateContainer(string? value)
    {
        string container = (value ?? "").Trim();
        if (container.Length is < 1 or > 128 || !char.IsAsciiLetterOrDigit(container[0]))
            throw new ArgumentException("Container name or id is invalid.", nameof(value));
        foreach (char c in container)
        {
            if (!char.IsAsciiLetterOrDigit(c) && c is not ('_' or '.' or '-'))
                throw new ArgumentException("Container name or id contains invalid characters.", nameof(value));
        }
        return container;
    }

    public static string ValidateServiceUnit(string? value)
    {
        string unit = (value ?? "").Trim();
        if (unit.Length is < 3 or > 128 || unit[0] == '-'
            || (!unit.EndsWith(".service", StringComparison.Ordinal) && !unit.EndsWith(".timer", StringComparison.Ordinal)))
            throw new ArgumentException("Service unit is invalid.", nameof(value));
        foreach (char c in unit)
        {
            if (!char.IsAsciiLetterOrDigit(c) && c is not ('.' or '_' or '@' or '-'))
                throw new ArgumentException("Service unit contains invalid characters.", nameof(value));
        }
        return unit;
    }

    public static string ValidateConfigPath(string? value)
    {
        string path = (value ?? "").Trim();
        if (path.Length is < 5 or > 255 || !path.StartsWith('/', StringComparison.Ordinal)
            || path.Contains("..", StringComparison.Ordinal) || path.Any(char.IsControl)
            || !path.All(c => char.IsAsciiLetterOrDigit(c) || c is '/' or '-' or '_' or '.' or '+' or '~' or ' '))
            throw new ArgumentException("Configuration path is invalid.", nameof(value));
        bool allowed = path.StartsWith("/etc/", StringComparison.Ordinal)
            || path.StartsWith("/opt/", StringComparison.Ordinal)
            || path.StartsWith("/var/", StringComparison.Ordinal)
            || path.StartsWith("/run/", StringComparison.Ordinal)
            || path.StartsWith("/usr/local/etc/", StringComparison.Ordinal);
        if (!allowed || IsNetworkManagerPath(path))
            throw new ArgumentException("Configuration path is outside the allowed read-only roots.", nameof(value));
        return path;
    }

    public static string ValidateEndpoint(string? value)
    {
        string endpoint = (value ?? "").Trim();
        if (endpoint.Length is < 3 or > 255 || endpoint.Contains('@', StringComparison.Ordinal)
            || endpoint.Contains('/', StringComparison.Ordinal) || endpoint.Any(char.IsControl))
            throw new ArgumentException("Endpoint is invalid.", nameof(value));
        int colon = endpoint.LastIndexOf(':');
        if (colon <= 0 || !int.TryParse(endpoint[(colon + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out int port)
            || port is < 1 or > 65535)
            throw new ArgumentException("Endpoint must include a valid port.", nameof(value));
        string host = endpoint[..colon].Trim('[', ']');
        bool validHost = host.Equals("local", StringComparison.OrdinalIgnoreCase)
            || IPAddress.TryParse(host, out _)
            || (host.Length > 0 && host.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-'));
        if (!validHost)
            throw new ArgumentException("Endpoint host is invalid.", nameof(value));
        return endpoint;
    }

    internal static bool IsNetworkManagerPath(string path) =>
        path.Contains("NetworkManager", StringComparison.OrdinalIgnoreCase)
        || path.Contains("systemd-resolved", StringComparison.OrdinalIgnoreCase);

    internal static string Command(DnsResolverTarget target, string script, PrivilegeEscalationMode elevation)
    {
        Validate(target);
        string body = DnsResolverText.Lf(script);
        string wrapped = target.Source == DnsResolverSourceKind.Container
            ? $"{RuntimeName(target.Runtime)} exec {DnsResolverText.Q(target.ContainerId ?? target.Name)} sh -c {DnsResolverText.Q(body)} </dev/null"
            : body;
        return PrivilegeElevation.Wrap(wrapped, elevation);
    }

    internal static string RuntimeName(DnsResolverRuntime runtime) =>
        runtime == DnsResolverRuntime.Podman ? "podman" : "docker";
}

internal static class DnsResolverIds
{
    internal static string TargetId(DnsResolverKind kind, DnsResolverSourceKind source, string discriminator)
    {
        string hash = Hash($"{kind}|{source}|{discriminator}".ToLowerInvariant());
        return $"{KindSlug(kind)}-{(source == DnsResolverSourceKind.Container ? "container" : "host")}-{hash}";
    }

    internal static string RelatedId(DnsRelatedServiceKind kind, string discriminator)
    {
        string hash = Hash($"{kind}|{discriminator}".ToLowerInvariant());
        return $"{RelatedSlug(kind)}-related-{hash}";
    }

    internal static string KindSlug(DnsResolverKind kind) => kind switch
    {
        DnsResolverKind.Unbound => "unbound",
        DnsResolverKind.Dnsmasq => "dnsmasq",
        DnsResolverKind.CoreDns => "coredns",
        DnsResolverKind.Technitium => "technitium",
        DnsResolverKind.AdGuardHome => "adguardhome",
        DnsResolverKind.PiHole => "pihole",
        _ => "dns"
    };

    internal static string RelatedSlug(DnsRelatedServiceKind kind) => kind switch
    {
        DnsRelatedServiceKind.Haproxy => "haproxy",
        DnsRelatedServiceKind.AcmeSh => "acmesh",
        DnsRelatedServiceKind.Caddy => "caddy",
        DnsRelatedServiceKind.Nginx => "nginx",
        _ => "related"
    };

    private static string Hash(string value) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value)))[..16].ToLowerInvariant();
}

internal static class DnsResolverText
{
    internal const int MaxOutputChars = 512 * 1024;

    internal static string Lf(string value) => (value ?? "").Replace("\r\n", "\n").Replace('\r', '\n');

    internal static string Q(string value) => RemoteActionCommands.ShellQuote(value ?? "");

    internal static string Field(string value) =>
        (value ?? "").Replace('\r', ' ').Replace('\n', ' ').Replace('|', '/').Trim();

    internal static string Truncate(string? value, int maximum)
    {
        string text = Field(value ?? "");
        return text.Length <= maximum ? text : text[..maximum];
    }

    internal static long? NonNegativeLong(string? value) =>
        long.TryParse((value ?? "").Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out long number) && number >= 0
            ? number : null;

    internal static double? NonNegativeDouble(string? value) =>
        double.TryParse((value ?? "").Trim(), NumberStyles.Float, CultureInfo.InvariantCulture, out double number)
            && double.IsFinite(number) && number >= 0 ? number : null;

    internal static TimeSpan? Seconds(string? value)
    {
        double? seconds = NonNegativeDouble(value);
        if (seconds is null) return null;
        double bounded = Math.Min(seconds.Value, TimeSpan.MaxValue.TotalSeconds / 2);
        return TimeSpan.FromSeconds(bounded);
    }

    internal static string? SafeDomain(string? value)
    {
        try
        {
            return DnsNames.ValidateDomain(value);
        }
        catch (ArgumentException)
        {
            return null;
        }
    }

    internal static DnsRewrite? Rewrite(string? name, string? type, string? value, string source)
    {
        string? domain = SafeDomain(name);
        string recordType = (type ?? "").Trim().ToUpperInvariant();
        string data = (value ?? "").Trim();
        if (domain is null || data.Length == 0 || data.Length > 255) return null;
        if (recordType == "CNAME")
        {
            string? target = SafeDomain(data);
            return target is null ? null : new DnsRewrite(domain, "CNAME", target, source);
        }
        if (recordType is not ("A" or "AAAA") || !IPAddress.TryParse(data.Trim('[', ']'), out IPAddress? address))
            return null;
        if (recordType == "A" && address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork) return null;
        if (recordType == "AAAA" && address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetworkV6) return null;
        return new DnsRewrite(domain, recordType, address.ToString(), source);
    }

    internal static DnsUpstream? Upstream(string? address, string? zone = null, string? protocol = null)
    {
        string text = (address ?? "").Trim().Trim('"');
        if (text.Length is < 1 or > 255 || text.Any(char.IsControl) || text.Any(char.IsWhiteSpace)
            || text.Contains('|', StringComparison.Ordinal) || LooksCredentialBearing(text)) return null;
        string? safeZone = null;
        if (!string.IsNullOrWhiteSpace(zone))
        {
            string cleaned = zone.Trim().Trim('"').TrimEnd('.');
            if (cleaned is not ("." or "#") && SafeDomain(cleaned) is string valid) safeZone = valid;
        }
        string? proto = (protocol ?? "").Trim().ToLowerInvariant();
        if (proto is not ("udp" or "tcp" or "tls" or "https"))
        {
            proto = text.StartsWith("tls://", StringComparison.OrdinalIgnoreCase) ? "tls"
                : text.StartsWith("https://", StringComparison.OrdinalIgnoreCase) ? "https"
                : text.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ? "tcp"
                : null;
        }
        return new DnsUpstream(text, safeZone, proto);
    }

    internal static string? Tagged(string line, string prefix) =>
        line.StartsWith(prefix, StringComparison.Ordinal) ? line[prefix.Length..] : null;

    internal static IEnumerable<string> Lines(string? output)
    {
        string text = string.IsNullOrEmpty(output) ? "" : output.Length <= MaxOutputChars ? output : output[..MaxOutputChars];
        foreach (string raw in text.Split('\n'))
            yield return raw.TrimEnd('\r');
    }

    internal static string Limit(string? value, int maximum)
    {
        string text = Field(value ?? "");
        return text.Length <= maximum ? text : text[..maximum];
    }

    private static readonly Regex CredentialRx = new(
        @"(?i)\b(password|passwd|token|secret|api[_-]?key|authorization)\b\s*[=:]\s*\S+",
        RegexOptions.Compiled | RegexOptions.CultureInvariant);

    internal static string Redact(string value) =>
        string.IsNullOrEmpty(value) ? "" : CredentialRx.Replace(value, "$1=[redacted]");

    private static bool LooksCredentialBearing(string value)
    {
        string lower = value.ToLowerInvariant();
        if (lower.Contains("password=", StringComparison.Ordinal) || lower.Contains("passwd=", StringComparison.Ordinal)
            || lower.Contains("token=", StringComparison.Ordinal) || lower.Contains("secret=", StringComparison.Ordinal)
            || lower.Contains("api_key=", StringComparison.Ordinal) || lower.Contains("apikey=", StringComparison.Ordinal)
            || lower.Contains("authorization=", StringComparison.Ordinal)) return true;
        bool httpUrl = value.StartsWith("http://", StringComparison.OrdinalIgnoreCase)
            || value.StartsWith("https://", StringComparison.OrdinalIgnoreCase);
        int scheme = value.IndexOf("://", StringComparison.Ordinal);
        return httpUrl && scheme >= 0 && value.IndexOf('@', scheme + 3) >= 0;
    }
}

internal static class DnsProbeFields
{
    internal static string? FirstError(IEnumerable<string> errors) =>
        errors.Select(error => DnsResolverText.Limit(DnsResolverText.Redact(error), 500))
            .FirstOrDefault(error => error.Length > 0);
}
