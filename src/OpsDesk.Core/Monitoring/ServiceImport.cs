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
        var found = new Dictionary<string, ImportCandidate>();
        void Add(ImportCandidate c) => found.TryAdd(c.Key, c);

        string section = "";
        var nginxNames = new List<string>();
        bool nginxSsl = false;
        int nginxPort = 0;
        void FlushNginx()
        {
            foreach (string n in nginxNames.Where(IsRealName))
            {
                string scheme = nginxSsl ? "https" : "http";
                int defPort = nginxSsl ? 443 : 80;
                string url = nginxPort == 0 || nginxPort == defPort ? $"{scheme}://{n}" : $"{scheme}://{n}:{nginxPort}";
                Add(new ImportCandidate(MonitorKind.Http, n, url, 0, "nginx site"));
            }
            nginxNames.Clear();
            nginxSsl = false;
            nginxPort = 0;
        }

        foreach (string raw in (output ?? "").Replace("\r", "").Split('\n'))
        {
            string line = raw.Trim();
            if (line.StartsWith("@@", StringComparison.Ordinal))
            {
                if (section == "NGINX") FlushNginx();
                section = line[2..];
                continue;
            }
            if (line.Length == 0) continue;

            switch (section)
            {
                case "NGINX":
                    if (Regex.IsMatch(line, @"^server\s*\{")) { FlushNginx(); break; }
                    if (line.StartsWith("server_name", StringComparison.Ordinal))
                        nginxNames.AddRange(line["server_name".Length..].TrimEnd(';').Split(' ', StringSplitOptions.RemoveEmptyEntries));
                    else if (line.StartsWith("listen", StringComparison.Ordinal))
                    {
                        string spec = line["listen".Length..].TrimEnd(';').Trim();
                        if (spec.Contains("ssl", StringComparison.Ordinal) || spec.Contains("443", StringComparison.Ordinal)) { nginxSsl = true; nginxPort = PortOf(spec, 443); }
                        else if (!nginxSsl) nginxPort = PortOf(spec, 80);
                    }
                    break;

                case "APACHE":
                {
                    // "port 443 namevhost example.com (/etc/apache2/sites-enabled/x.conf:2)" or "*:80 example.com (...)"
                    Match m = Regex.Match(line, @"port\s+(\d+)\s+namevhost\s+(\S+)");
                    Match s = m.Success ? m : Regex.Match(line, @"^\*:(\d+)\s+(\S+)");
                    if (!s.Success) break;
                    int port = int.Parse(s.Groups[1].Value, CultureInfo.InvariantCulture);
                    string name = s.Groups[2].Value;
                    if (!IsRealName(name)) break;
                    string scheme = port == 443 ? "https" : "http";
                    Add(new ImportCandidate(MonitorKind.Http, name, port is 80 or 443 ? $"{scheme}://{name}" : $"{scheme}://{name}:{port}", 0, "Apache site"));
                    break;
                }

                case "CADDY":
                    foreach (string addr in line.TrimEnd('{').Split([',', ' '], StringSplitOptions.RemoveEmptyEntries))
                    {
                        string a = addr.Trim();
                        if (a.StartsWith(':') || a.StartsWith('(')) continue; // bare port or snippet
                        string url = a.Contains("://", StringComparison.Ordinal) ? a : "https://" + a;
                        if (Uri.TryCreate(url, UriKind.Absolute, out Uri? u) && IsRealName(u.Host))
                            Add(new ImportCandidate(MonitorKind.Http, u.Host, u.GetLeftPart(UriPartial.Authority), 0, "Caddy site"));
                    }
                    break;

                case "DOCKER":
                {
                    string[] parts = line.Split('|', 3);
                    if (parts.Length < 2) break;
                    string container = parts[0].Trim();
                    string labels = parts.Length > 2 ? parts[2] : "";
                    foreach (Match rule in TraefikHost().Matches(labels))
                        foreach (Match h in Backticked().Matches(rule.Groups[1].Value))
                            if (IsRealName(h.Groups[1].Value))
                                Add(new ImportCandidate(MonitorKind.Http, h.Groups[1].Value, "https://" + h.Groups[1].Value, 0, "Traefik label", container));
                    foreach (string mapping in parts[1].Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
                    {
                        Match pm = PortMapping().Match(mapping);
                        if (!pm.Success || !pm.Groups["proto"].Value.Equals("tcp", StringComparison.OrdinalIgnoreCase)) continue;
                        string ip = pm.Groups["ip"].Value;
                        if (ip.StartsWith("127.", StringComparison.Ordinal) || ip is "[::1]" or "::1") continue; // not reachable from this PC
                        int hostPort = int.Parse(pm.Groups["host"].Value, CultureInfo.InvariantCulture);
                        int ctrPort = int.Parse(pm.Groups["ctr"].Value, CultureInfo.InvariantCulture);
                        if (hostPort == 22 || ctrPort == 22) continue;
                        bool web = WebPorts.Contains(ctrPort) || WebPorts.Contains(hostPort);
                        Add(web
                            ? new ImportCandidate(MonitorKind.Http, $"{container} :{hostPort}", $"{(ctrPort is 443 or 8443 or 9443 ? "https" : "http")}://{hostAddress}:{hostPort}", 0, "Container port", container)
                            : new ImportCandidate(MonitorKind.Tcp, $"{container} :{hostPort}", hostAddress, hostPort, "Container port", container));
                    }
                    break;
                }
            }
        }
        if (section == "NGINX") FlushNginx();
        return found.Values.ToList();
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
