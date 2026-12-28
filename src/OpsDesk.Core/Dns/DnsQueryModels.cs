using System.Net;
using System.Text.RegularExpressions;
using OpsDesk.Core.NativeInterop;

namespace OpsDesk.Core.Dns;

/// <summary>One DNS answer in a provider-neutral form.</summary>
public sealed record DnsAnswer(string Name, string Type, int Ttl, string Data);

/// <summary>Result of one DNS query. Status follows the DNS RCODE; unknown stays unknown.</summary>
public sealed record DnsQueryResult(
    string Name,
    string Type,
    int Status,
    bool Authoritative,
    bool AuthenticatedData,
    IReadOnlyList<DnsAnswer> Answers,
    IReadOnlyList<DnsAnswer> Authority,
    string? Error = null)
{
    public bool Success => Status == 0 && Error is null;
    public bool NoData => Status == 0 && Answers.Count == 0;
}

public interface IDnsQueryClient
{
    Task<DnsQueryResult> QueryAsync(string name, string type, string? resolver = null, CancellationToken ct = default);
}

public static class DnsNames
{
    private static readonly Regex LabelRx = new("^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$", RegexOptions.Compiled | RegexOptions.CultureInvariant);
    private static readonly Regex DomainRx = new("^(?=.{1,253}\\.?$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.?$", RegexOptions.Compiled | RegexOptions.CultureInvariant);
    private static readonly Regex SelectorRx = new("^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$", RegexOptions.Compiled | RegexOptions.CultureInvariant);

    /// <summary>Lowercases and validates a DNS name (not an IP literal).</summary>
    public static string ValidateDomain(string? value, string label = "Domain")
    {
        if (RustCore.TryNormalizeDnsName(value, out string nativeName))
            return nativeName;

        string name = (value ?? "").Trim().TrimEnd('.').ToLowerInvariant();
        if (name.Length == 0 || name.Length > 253 || IPAddress.TryParse(name, out _) || !DomainRx.IsMatch(name))
            throw new ArgumentException($"{label} is not a valid DNS name.", nameof(value));
        foreach (string part in name.Split('.'))
            if (!LabelRx.IsMatch(part)) throw new ArgumentException($"{label} has an invalid label.", nameof(value));
        return name;
    }

    public static string ValidateSelector(string? value)
    {
        string selector = (value ?? "").Trim().ToLowerInvariant();
        if (!SelectorRx.IsMatch(selector))
            throw new ArgumentException("DKIM selector must be a valid DNS label.", nameof(value));
        return selector;
    }

    public static string RequireIp(string? value, string label = "IP address")
    {
        string text = (value ?? "").Trim().Trim('[', ']');
        if (!IPAddress.TryParse(text, out IPAddress? ip)) throw new ArgumentException($"{label} is not a valid IP address.", nameof(value));
        return ip.ToString();
    }

    public static string ReverseName(string ip)
    {
        IPAddress address = IPAddress.Parse(RequireIp(ip));
        byte[] bytes = address.GetAddressBytes();
        if (address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
            return string.Join('.', bytes.Reverse()) + ".in-addr.arpa";
        string hex = Convert.ToHexString(bytes).ToLowerInvariant();
        return string.Join('.', hex.Reverse()) + ".ip6.arpa";
    }

    public static bool IsPrivateOrSpecial(IPAddress ip)
    {
        if (IPAddress.IsLoopback(ip)) return true;
        if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6)
            return ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal || ip.IsIPv6Multicast;
        byte[] b = ip.GetAddressBytes();
        return b[0] == 10 || (b[0] == 172 && b[1] is >= 16 and <= 31) || (b[0] == 192 && b[1] == 168)
            || (b[0] == 169 && b[1] == 254) || (b[0] == 100 && b[1] is >= 64 and <= 127) || b[0] == 127
            || b[0] == 0;
    }
}
