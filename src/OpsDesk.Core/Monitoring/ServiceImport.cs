using System.Globalization;
using System.Text.RegularExpressions;

namespace OpsDesk.Core.Monitoring;

public sealed record ImportCandidate(MonitorKind Kind, string Name, string Target, int Port, string Source, string? ContainerName = null)
{
    /// <summary>Normalised key used to skip candidates that an existing monitor already covers.</summary>
    public string Key => ServiceImport.KeyFor(Kind, Target, Port);
}

/// <summary>
/// "Import from hosts": a read-only discovery script (web server vhosts, Traefik router rules, published container ports) and the
/// parser that turns its output into HTTP/TCP monitor candidates. SSH is never proposed: Fleet already covers reachability.
/// </summary>
public static partial class ServiceImport
{
    private static readonly int[] WebPorts = [80, 443, 3000, 5000, 5601, 8000, 8008, 8080, 8081, 8088, 8096, 8123, 8443, 8888, 9000, 9090, 9443];

    /// <summary>Read-only discovery script; every section is optional and tagged so the parser can tell them apart.</summary>
    public const string Script =
        "echo '@@NGINX'; (nginx -T 2>/dev/null) | grep -E '^[[:space:]]*(server[[:space:]]*\\{|server_name[[:space:]]|listen[[:space:]])' | head -400; " +
        "echo '@@APACHE'; (apachectl -S 2>/dev/null || apache2ctl -S 2>/dev/null) | grep -E 'namevhost|^[[:space:]]*\\*:[0-9]+' | head -200; " +
        "echo '@@CADDY'; [ -r /etc/caddy/Caddyfile ] && grep -E '^[^[:space:]#].*\\{[[:space:]]*$' /etc/caddy/Caddyfile | head -100; " +
        "echo '@@DOCKER'; (docker ps --format '{{.Names}}|{{.Ports}}|{{.Labels}}' </dev/null 2>/dev/null || podman ps --format '{{.Names}}|{{.Ports}}|{{.Labels}}' </dev/null 2>/dev/null) | head -200; " +
        "echo '@@END'";

    public static string KeyFor(MonitorKind kind, string target, int port)
    {
        if ((kind is MonitorKind.Http or MonitorKind.Keyword) && Uri.TryCreate(target, UriKind.Absolute, out Uri? u))
            return $"http|{u.Scheme}://{u.Host.ToLowerInvariant()}:{u.Port}{u.AbsolutePath.TrimEnd('/')}";
        return $"{kind.ToString().ToLowerInvariant()}|{target.Trim().ToLowerInvariant()}:{port}";
    }

    [GeneratedRegex(@"Host\(([^)]*)\)")]
    private static partial Regex TraefikHost();

    [GeneratedRegex("`([^`]+)`")]
    private static partial Regex Backticked();

    [GeneratedRegex(@"^(?:(?<ip>[0-9.]+|\[?[0-9a-f:]*\]?):)?(?<host>\d+)->(?<ctr>\d+)/(?<proto>tcp|udp)$", RegexOptions.IgnoreCase)]
    private static partial Regex PortMapping();

    [GeneratedRegex(@"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$", RegexOptions.IgnoreCase)]
    private static partial Regex DomainName();

    /// <summary>Parses discovery output for one host. <paramref name="hostAddress"/> is how this PC reaches the host (for container ports).</summary>
    public static List<ImportCandidate> Parse(string output, string hostAddress)
    {
        string json=NativeInterop.RustCore.ServiceImportParse(output??"",hostAddress);
        using System.Text.Json.JsonDocument doc=System.Text.Json.JsonDocument.Parse(json);
        var result=new List<ImportCandidate>();
        foreach(System.Text.Json.JsonElement c in doc.RootElement.EnumerateArray()){result.Add(new ImportCandidate((MonitorKind)c.GetProperty("kind").GetInt32(),c.GetProperty("name").GetString()??"",c.GetProperty("target").GetString()??"",c.GetProperty("port").GetInt32(),c.GetProperty("source").GetString()??"",c.TryGetProperty("container",out System.Text.Json.JsonElement container)&&container.ValueKind!=System.Text.Json.JsonValueKind.Null?container.GetString():null));}
        return result;
    }

    private static int PortOf(string listenSpec, int fallback)
    {
        Match m = Regex.Match(listenSpec, @"(?:^|:)(\d{2,5})(?:\s|$)");
        return m.Success ? int.Parse(m.Groups[1].Value, CultureInfo.InvariantCulture) : fallback;
    }

    private static bool IsRealName(string name)
    {
        string n = name.Trim().TrimEnd('.');
        return n.Length > 0 && n != "_" && !n.StartsWith('~') && !n.Contains('*') && !n.Equals("localhost", StringComparison.OrdinalIgnoreCase)
            && !n.EndsWith(".local", StringComparison.OrdinalIgnoreCase) && DomainName().IsMatch(n) && !Regex.IsMatch(n, @"^\d+(\.\d+){3}$");
    }
}
