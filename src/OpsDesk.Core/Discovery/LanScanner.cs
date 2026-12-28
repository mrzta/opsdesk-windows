using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;

namespace OpsDesk.Core.Discovery;

public sealed record LanProgress(int Scanned, int Total, int Found);

/// <summary>
/// Finds SSH servers on the local network with plain TCP connects. Nothing is sent beyond the TCP handshake
/// and reading the SSH identification banner the server volunteers.
/// </summary>
public static partial class LanScanner
{
    public static readonly int[] DefaultPorts = [22, 2222, 8006];
    public const int MaxHostsPerSubnet = 1022;

    public static IEnumerable<IPAddress> EnumerateSubnet(IPAddress address, IPAddress mask, int max = MaxHostsPerSubnet)
    {
        if (max <= 0 || address.AddressFamily != AddressFamily.InterNetwork || mask.AddressFamily != AddressFamily.InterNetwork)
            yield break;

        uint ip = ToUInt(address), m = ToUInt(mask);
        if (m == 0 || m == uint.MaxValue || (~m & (~m + 1)) != 0) yield break;

        uint network = ip & m;
        uint broadcast = network | ~m;
        uint count = broadcast - network - 1;
        uint first = network + 1, last = broadcast - 1;

        // Huge subnets are narrowed to the window around our own address instead of scanning everything.
        if (count > max)
        {
            uint half = (uint)max / 2;
            first = ip > network + half ? ip - half : network + 1;
            last = Math.Min(first + (uint)max - 1, broadcast - 1);
        }

        for (uint cur = first; cur <= last; cur++)
            if (cur != ip) yield return FromUInt(cur);
    }

    public static bool IsPrivateIPv4(IPAddress a)
    {
        if (a.AddressFamily != AddressFamily.InterNetwork) return false;
        byte[] b = a.GetAddressBytes();
        return b[0] == 10 || (b[0] == 172 && b[1] is >= 16 and <= 31) || (b[0] == 192 && b[1] == 168);
    }

    public static List<(IPAddress Address, IPAddress Mask)> LocalSubnets(bool includePublic = false)
    {
        var list = new List<(IPAddress, IPAddress)>();
        foreach (NetworkInterface nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.OperationalStatus != OperationalStatus.Up) continue;
            if (nic.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel) continue;
            foreach (UnicastIPAddressInformation ua in nic.GetIPProperties().UnicastAddresses)
            {
                if (ua.Address.AddressFamily != AddressFamily.InterNetwork || ua.IPv4Mask is null) continue;
                byte[] b = ua.Address.GetAddressBytes();
                if (b[0] == 169 && b[1] == 254) continue;
                if (!includePublic && !IsPrivateIPv4(ua.Address)) continue;
                list.Add((ua.Address, ua.IPv4Mask));
            }
        }
        return list;
    }

    public static async Task<List<DiscoveredHost>> ScanAsync(
        IReadOnlyList<(IPAddress Address, IPAddress Mask)> subnets,
        IReadOnlyList<int>? ports = null,
        IProgress<LanProgress>? progress = null,
        CancellationToken ct = default,
        int connectTimeoutMs = 600,
        int concurrency = 128,
        bool allowPublicRanges = false)
    {
        ports ??= DefaultPorts;
        concurrency = Math.Clamp(concurrency, 1, 1024);
        List<IPAddress> targets = subnets
            .SelectMany(s => EnumerateSubnet(s.Address, s.Mask))
            .Where(a => allowPublicRanges || IsPrivateIPv4(a))
            .DistinctBy(a => a.ToString()).ToList();
        var found = new List<DiscoveredHost>();
        int scanned = 0;
        using var gate = new SemaphoreSlim(concurrency);

        IEnumerable<Task> tasks = targets.Select(async ip =>
        {
            bool acquired = false;
            try
            {
                await gate.WaitAsync(ct).ConfigureAwait(false);
                acquired = true;
                DiscoveredHost? host = await ProbeAsync(ip, ports, connectTimeoutMs, ct).ConfigureAwait(false);
                if (host is not null) lock (found) found.Add(host);
            }
            catch (OperationCanceledException) { }
            finally
            {
                if (acquired) gate.Release();
                int done = Interlocked.Increment(ref scanned);
                int n; lock (found) n = found.Count;
                progress?.Report(new LanProgress(done, targets.Count, n));
            }
        });
        await Task.WhenAll(tasks).ConfigureAwait(false);
        ct.ThrowIfCancellationRequested();

        return found.OrderBy(h => ToUInt(IPAddress.Parse(h.Hostname))).ToList();
    }

    public static async Task<DiscoveredHost?> ProbeAsync(IPAddress ip, IReadOnlyList<int> ports, int timeoutMs, CancellationToken ct)
    {
        var open = new List<int>();
        string? banner = null;
        foreach (int port in ports)
        {
            (bool isOpen, string? b) = await ConnectAsync(ip, port, timeoutMs, port != 8006, ct).ConfigureAwait(false);
            if (!isOpen) continue;
            open.Add(port);
            banner ??= b;
        }
        if (open.Count == 0) return null;

        int sshPort = open.FirstOrDefault(p => p != 8006, 22);
        string name = await ReverseLookupAsync(ip, ct).ConfigureAwait(false) ?? ip.ToString();
        string note = Describe(banner, open);
        return new DiscoveredHost(name, ip.ToString(), sshPort, "root", null, DiscoverySource.LanScan, note, open);
    }

    public static string SanitizeBanner(string? banner)
    {
        if (string.IsNullOrEmpty(banner)) return "";
        string noAnsi = AnsiRegex().Replace(banner, "");
        var sb = new StringBuilder(Math.Min(noAnsi.Length, 120));
        foreach (char c in noAnsi)
        {
            if (c is >= ' ' and <= '~') sb.Append(c);
            if (sb.Length >= 120) break;
        }

        return sb.ToString().Trim();
    }

    [System.Text.RegularExpressions.GeneratedRegex(@"\x1B(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1B]*(?:\x07|\x1B\\)?|[@-Z\\-_])")]
    private static partial System.Text.RegularExpressions.Regex AnsiRegex();

    public static string Describe(string? banner, IReadOnlyList<int> openPorts)
    {
        var parts = new List<string>();
        if (openPorts.Contains(8006)) parts.Add("Proxmox VE web UI");
        if (banner is not null)
        {
            string b = SanitizeBanner(banner);
            if (b.StartsWith("SSH-", StringComparison.Ordinal)) b = b[4..];
            parts.Add($"SSH {b}");
        }
        else if (openPorts.Any(p => p != 8006)) parts.Add("port open, no SSH banner");
        return string.Join(" · ", parts);
    }

    private static async Task<(bool Open, string? Banner)> ConnectAsync(IPAddress ip, int port, int timeoutMs, bool readBanner, CancellationToken ct)
    {
        using var client = new TcpClient();
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeoutMs);
        try
        {
            await client.ConnectAsync(ip, port, cts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch { return (false, null); }

        if (!readBanner) return (true, null);

        // The server speaks first on SSH; give it a moment, but a silent port is still "open".
        try
        {
            using var read = CancellationTokenSource.CreateLinkedTokenSource(ct);
            read.CancelAfter(1500);
            var buf = new byte[255];
            int n = await client.GetStream().ReadAsync(buf, read.Token).ConfigureAwait(false);
            string first = SanitizeBanner(Encoding.ASCII.GetString(buf, 0, n).Split('\n')[0]);
            return (true, first.StartsWith("SSH-", StringComparison.Ordinal) ? first : null);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch { return (true, null); }
    }

    private static async Task<string?> ReverseLookupAsync(IPAddress ip, CancellationToken ct)
    {
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(1000);
            IPHostEntry e = await System.Net.Dns.GetHostEntryAsync(ip.ToString(), cts.Token).ConfigureAwait(false);
            return string.IsNullOrWhiteSpace(e.HostName) || e.HostName == ip.ToString() ? null : e.HostName;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch { return null; }
    }

    private static uint ToUInt(IPAddress a)
    {
        byte[] b = a.GetAddressBytes();
        return (uint)(b[0] << 24 | b[1] << 16 | b[2] << 8 | b[3]);
    }

    private static IPAddress FromUInt(uint v) => new([(byte)(v >> 24), (byte)(v >> 16), (byte)(v >> 8), (byte)v]);
}
