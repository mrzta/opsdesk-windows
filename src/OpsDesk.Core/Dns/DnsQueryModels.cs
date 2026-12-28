using System.Net;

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
    /// <summary>Lowercases and validates a DNS name (not an IP literal).</summary>
    public static string ValidateDomain(string? value, string label = "Domain") =>
        DnsCore.Text("domain", new() { ["value"] = value, ["label"] = label });

    public static string RequireIp(string? value, string label = "IP address") =>
        DnsCore.Text("ip", new() { ["value"] = value, ["label"] = label });

    public static bool IsPrivateOrSpecial(IPAddress ip) =>
        DnsCore.Call("isPrivateIp", new() { ["value"] = ip.ToString() }, DnsCoreJson.Default.Boolean);
}
