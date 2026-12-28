using System.Net;
using OpsDesk.Core.Dns;
using OpsDesk.Core.Models;

namespace OpsDesk.App.ViewModels;

/// <summary>Builds the managed-host IP index used by DNS record chips and health checks.</summary>
public static class DnsHostIndexBuilder
{
    public static async Task<DnsHostIndex> BuildAsync(DnsHostHistoryStore? history = null, CancellationToken ct = default)
    {
        List<DnsHostAddress> current = [];
        foreach (HostCardViewModel host in App.ViewModel.AllHosts)
        {
            ct.ThrowIfCancellationRequested();
            bool production = string.Equals(host.Config.Group, "Production", StringComparison.OrdinalIgnoreCase)
                || host.Config.Tags.Any(t => t.Equals("prod", StringComparison.OrdinalIgnoreCase) || t.Equals("production", StringComparison.OrdinalIgnoreCase));
            List<string> addresses = [];
            if (host.Audit is not null)
                foreach (NetworkInterfaceInfo nic in host.Audit.Interfaces)
                    addresses.AddRange(nic.Addresses.Split([' ', ',', ';'], StringSplitOptions.RemoveEmptyEntries));
            if (host.Config.Hostname.Length > 0)
            {
                addresses.Add(host.Config.Hostname);
                try
                {
                    foreach (IPAddress ip in await Dns.GetHostAddressesAsync(host.Config.Hostname, ct).ConfigureAwait(false))
                        addresses.Add(ip.ToString());
                }
                catch (Exception ex) when (ex is System.Net.Sockets.SocketException or ArgumentException) { }
            }

            foreach (string address in addresses.Distinct(StringComparer.OrdinalIgnoreCase))
                current.Add(new DnsHostAddress(host.Id.ToString(), host.Name, address, production));
        }

        DnsHostHistoryStore store = history ?? new DnsHostHistoryStore();
        store.Update(current, DateTimeOffset.UtcNow);
        return new DnsHostIndex(current, store.Historical(DateTimeOffset.UtcNow));
    }
}
