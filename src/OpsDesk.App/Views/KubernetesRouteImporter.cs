using System.Net;
using System.Net.Sockets;
using OpsDesk.Core.Certificates;
using OpsDesk.Core.Monitoring;
using OpsDesk.Core.Onboarding;

namespace OpsDesk.App.Views;

/// <summary>Imports validated Kubernetes route hostnames into the existing certificate and monitor stores.</summary>
internal static class KubernetesRouteImporter
{
    public static int AddHttpMonitors(IEnumerable<string> hosts, int port = 443)
    {
        int added = 0;
        foreach ((string host, int hostPort) in ValidHosts(hosts, port))
        {
            string scheme = hostPort == 80 ? "http" : "https";
            string authority = (scheme == "https" && hostPort == 443) || (scheme == "http" && hostPort == 80)
                ? host
                : $"{host}:{hostPort}";
            string url = $"{scheme}://{authority}";
            if (App.Monitors.Items.Any(i => i.Definition.Kind == MonitorKind.Http
                && string.Equals(i.Definition.Target, url, StringComparison.OrdinalIgnoreCase)))
                continue;
            App.Monitors.Add(new MonitorDefinition
            {
                Name = $"{host} HTTP",
                Kind = MonitorKind.Http,
                Target = url,
                Port = hostPort,
                IntervalSeconds = 300,
                TimeoutSeconds = 10
            });
            added++;
        }
        return added;
    }

    public static int AddCertificateTargets(IEnumerable<string> hosts, int port = 443)
    {
        var store = new CertSettingsStore();
        CertSettings settings = store.Load();
        int added = 0;
        foreach ((string host, int hostPort) in ValidHosts(hosts, port))
        {
            if (settings.Targets.Any(t => string.Equals(t.Host, host, StringComparison.OrdinalIgnoreCase) && t.Port == hostPort))
                continue;
            settings.Targets.Add(new CertTarget { Host = host, Port = hostPort });
            added++;
        }
        if (added > 0) store.Save(settings);

        foreach ((string host, int hostPort) in ValidHosts(hosts, port))
        {
            if (App.Monitors.Items.Any(i => i.Definition.Kind == MonitorKind.Certificate
                && string.Equals(i.Definition.Target, host, StringComparison.OrdinalIgnoreCase)
                && i.Definition.Port == hostPort))
                continue;
            App.Monitors.Add(new MonitorDefinition
            {
                Name = $"{host} certificate",
                Kind = MonitorKind.Certificate,
                Target = host,
                Port = hostPort,
                IntervalSeconds = 3600,
                CertWarnDays = settings.WarnDays
            });
        }
        return added;
    }

    private static IEnumerable<(string Host, int Port)> ValidHosts(IEnumerable<string> hosts, int defaultPort)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (string raw in hosts)
        {
            if (!UrlInput.TryParseHostPort(raw, out string host, out int port)) continue;
            if (host.Length == 0 || host.Contains('*') || host.EndsWith(".local", StringComparison.OrdinalIgnoreCase)) continue;
            if (IPAddress.TryParse(host, out IPAddress? ip) && (IPAddress.IsLoopback(ip) || IsLinkLocal(ip))) continue;
            if (!IPAddress.TryParse(host, out _) && Uri.CheckHostName(host) != UriHostNameType.Dns) continue;
            if (port is < 1 or > 65535) port = defaultPort is < 1 or > 65535 ? 443 : defaultPort;
            string key = $"{host}:{port}";
            if (seen.Add(key)) yield return (host, port);
        }
    }

    private static bool IsLinkLocal(IPAddress address)
    {
        if (address.AddressFamily == AddressFamily.InterNetworkV6) return address.IsIPv6LinkLocal;
        byte[] bytes = address.GetAddressBytes();
        return bytes.Length == 4 && bytes[0] == 169 && bytes[1] == 254;
    }
}
