using System.Net.Http.Headers;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Serialization;
using OpsDesk.Core.Abstractions;
using OpsDesk.Core.NativeInterop;

namespace OpsDesk.Core.Certificates;

public sealed class CertTarget
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Host { get; set; } = "";
    public int Port { get; set; } = 443;
}

public sealed class CertSettings
{
    public List<CertTarget> Targets { get; set; } = [];
    public int WarnDays { get; set; } = 21;

    /// <summary>Cloudflare API token (DNS read permission), DPAPI-protected.</summary>
    public string? ProtectedCloudflareToken { get; set; }
}

[JsonSourceGenerationOptions(WriteIndented = true, PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
[JsonSerializable(typeof(CertSettings))]
internal sealed partial class CertJsonContext : JsonSerializerContext;

public sealed class CertSettingsStore
{
    private readonly string _path;

    public CertSettingsStore(string? path = null) =>
        _path = path ?? AppDataPaths.Combine("certs.json");

    public CertSettings Load()
    {
        try
        {
            if (File.Exists(_path))
                return JsonSerializer.Deserialize(OpsDesk.Core.Storage.AtomicFile.ReadAllText(_path), CertJsonContext.Default.CertSettings) ?? new CertSettings();
        }
        catch (Exception ex) when (ex is JsonException or InvalidDataException)
        {
            OpsDesk.Core.Monitoring.CorruptFile.Quarantine(_path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }

        return new CertSettings();
    }

    public void Save(CertSettings settings)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
        OpsDesk.Core.Storage.AtomicFile.WriteAllText(_path, JsonSerializer.Serialize(settings, CertJsonContext.Default.CertSettings));
    }

    public static string? Protect(ISecretProtector protector, string? token) =>
        string.IsNullOrWhiteSpace(token) ? null : protector.Protect(token.Trim());
}

public enum CertState
{
    Ok,
    Warning,
    Critical,
    Expired,
    Invalid,
    Unreachable
}

public sealed record CertInfo(
    string Host,
    int Port,
    string Subject,
    string Issuer,
    DateTimeOffset? NotAfter,
    IReadOnlyList<string> Names,
    string? Problem,
    bool Reachable,
    int LatencyMs)
{
    public int? DaysLeft => NotAfter is { } n ? (int)Math.Floor((n - DateTimeOffset.UtcNow).TotalDays) : null;

    public CertState State(int warnDays)
    {
        if (!Reachable) return CertState.Unreachable;
        if (DaysLeft is not { } d) return CertState.Invalid;
        if (d < 0) return CertState.Expired;
        if (Problem is not null) return CertState.Invalid;
        if (d < 7) return CertState.Critical;
        return d < warnDays ? CertState.Warning : CertState.Ok;
    }
}

public static class CertProbe
{
    [System.Diagnostics.CodeAnalysis.SuppressMessage("Security", "CA5359:Do not disable certificate validation", Justification = "Certificate probe captures SslPolicyErrors and returns them rather than trusting the endpoint for HTTP traffic.")]
    public static async Task<CertInfo> ProbeAsync(string host, int port = 443, TimeSpan? timeout = null, CancellationToken ct = default)
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();
        if (string.IsNullOrWhiteSpace(host) || port is < 1 or > 65535)
            return new CertInfo(host ?? "", port, "", "", null, [], "Invalid host or port", false, 0);
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeout ?? TimeSpan.FromSeconds(10));
        X509Certificate2? cert = null;
        try
        {
            using TcpClient client = new();
            await client.ConnectAsync(host, port, cts.Token);
            SslPolicyErrors errors = SslPolicyErrors.None;
            await using SslStream ssl = new(client.GetStream(), false, (_, c, _, e) =>
            {
                if (c is not null)
                {
                    X509Certificate2 copy = new(c);
                    cert?.Dispose();
                    cert = copy;
                }
                errors = e;
                return true;
            });
            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = host }, cts.Token);
            int ms = (int)sw.ElapsedMilliseconds;
            if (cert is null) return new CertInfo(host, port, "", "", null, [], "No certificate presented", true, ms);

            string? problem = errors == SslPolicyErrors.None ? null : errors.ToString();
            return new CertInfo(host, port, cert.GetNameInfo(X509NameType.SimpleName, false), cert.GetNameInfo(X509NameType.SimpleName, true),
                new DateTimeOffset(cert.NotAfter.ToUniversalTime(), TimeSpan.Zero), SubjectAltNames(cert), problem, true, ms);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is SocketException or IOException or System.Security.Authentication.AuthenticationException or OperationCanceledException)
        {
            string msg = ex is OperationCanceledException ? "Timed out" : ex.InnerException?.Message ?? ex.Message;
            return new CertInfo(host, port, "", "", null, [], msg, false, (int)sw.ElapsedMilliseconds);
        }
        finally
        {
            cert?.Dispose();
        }
    }

    private static IReadOnlyList<string> SubjectAltNames(X509Certificate2 cert)
    {
        foreach (X509Extension ext in cert.Extensions)
        {
            if (ext is X509SubjectAlternativeNameExtension san)
                return san.EnumerateDnsNames().ToList();
        }

        return [];
    }
}

public sealed record DnsZone(string Id, string Name, string Status);

public sealed record DnsRecord(string Id, string Type, string Name, string Content, bool Proxied, int Ttl, int? Priority)
{
    /// <summary>Hostname that can carry a TLS certificate (no wildcards, only address and alias records).</summary>
    public bool IsWebHost => Type is "A" or "AAAA" or "CNAME" && !Name.StartsWith('*');
}

/// <summary>Read-only Cloudflare client. Changes to DNS belong in the Terraform repository, so there is deliberately no write API here.</summary>
public sealed class CloudflareClient : IDisposable
{
    private readonly HttpClient _http;

    public CloudflareClient(string token, HttpMessageHandler? handler = null)
    {
        _http = handler is null
            ? OpsDesk.Core.Security.OpsDeskHttp.CreateClient(TimeSpan.FromSeconds(20))
            : new HttpClient(handler);
        _http.BaseAddress = new Uri("https://api.cloudflare.com/client/v4/");
        _http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
    }

    public async Task<IReadOnlyList<DnsZone>> ListZonesAsync(CancellationToken ct = default)
    {
        List<DnsZone> all = [];
        for (int page = 1; page <= 20; page++)
        {
            string body = await GetAsync($"zones?per_page=50&page={page}", ct);
            all.AddRange(ParseZones(body));
            if (page >= ParseTotalPages(body)) break;
        }

        return all.OrderBy(z => z.Name, StringComparer.OrdinalIgnoreCase).ToList();
    }

    private static int ParseTotalPages(string body)
    {
        using JsonDocument doc = JsonDocument.Parse(body);
        return doc.RootElement.TryGetProperty("result_info", out JsonElement info)
            && info.TryGetProperty("total_pages", out JsonElement tp) && tp.TryGetInt32(out int pages)
            ? Math.Max(1, pages) : 1;
    }

    public async Task<IReadOnlyList<DnsRecord>> ListRecordsAsync(string zoneId, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(zoneId) || zoneId.Any(c => !char.IsLetterOrDigit(c))) throw new ArgumentException("Invalid zone id.", nameof(zoneId));
        List<DnsRecord> all = [];
        for (int page = 1; page <= 20; page++)
        {
            string body = await GetAsync($"zones/{zoneId}/dns_records?per_page=100&page={page}", ct);
            all.AddRange(ParseRecords(body, out int totalPages));
            if (page >= totalPages) break;
        }

        return all.OrderBy(r => r.Name, StringComparer.OrdinalIgnoreCase).ThenBy(r => r.Type, StringComparer.Ordinal).ToList();
    }

    private async Task<string> GetAsync(string url, CancellationToken ct)
    {
        using HttpResponseMessage r = await _http.GetAsync(url, ct);
        string body = await r.Content.ReadAsStringAsync(ct);
        if (!r.IsSuccessStatusCode) throw new HttpRequestException(ErrorMessage(body) ?? $"Cloudflare returned {(int)r.StatusCode}");
        try
        {
            using JsonDocument doc = JsonDocument.Parse(body);
            if (doc.RootElement.TryGetProperty("success", out JsonElement ok) && ok.ValueKind == JsonValueKind.False)
                throw new HttpRequestException(ErrorMessage(body) ?? "Cloudflare reported failure.");
        }
        catch (JsonException) { throw new HttpRequestException("Cloudflare returned an unreadable response."); }
        return body;
    }

    public static string? ErrorMessage(string body)
    {
        string? native = RustCore.ParseDnsError(body);
        if (!string.IsNullOrWhiteSpace(native)) return native;

        try
        {
            using JsonDocument doc = JsonDocument.Parse(body);
            if (doc.RootElement.TryGetProperty("errors", out JsonElement errs) && errs.ValueKind == JsonValueKind.Array && errs.GetArrayLength() > 0)
                return errs[0].TryGetProperty("message", out JsonElement m) ? m.GetString() : null;
        }
        catch (JsonException) { }

        return null;
    }

    public static IReadOnlyList<DnsZone> ParseZones(string body)
    {
        string? native = RustCore.ParseDnsProviderJson("cloudflare","zones",body);
        if (!string.IsNullOrWhiteSpace(native))
        {
            try
            {
                using JsonDocument document=JsonDocument.Parse(native);
                if (document.RootElement.ValueKind==JsonValueKind.Array)
                    return document.RootElement.EnumerateArray()
                        .Select(zone=>new DnsZone(
                            zone.TryGetProperty("id",out JsonElement id)?id.GetString()??"":"",
                            zone.TryGetProperty("name",out JsonElement name)?name.GetString()??"":"",
                            zone.TryGetProperty("status",out JsonElement status)?status.GetString()??"":""))
                        .OrderBy(zone=>zone.Name,StringComparer.OrdinalIgnoreCase).ToList();
            }
            catch(JsonException){}
        }

        using JsonDocument doc = JsonDocument.Parse(body);
        if (!doc.RootElement.TryGetProperty("result", out JsonElement result) || result.ValueKind != JsonValueKind.Array) return [];
        return result.EnumerateArray()
            .Select(z => new DnsZone(Str(z, "id"), Str(z, "name"), Str(z, "status")))
            .OrderBy(z => z.Name, StringComparer.OrdinalIgnoreCase).ToList();
    }

    public static IReadOnlyList<DnsRecord> ParseRecords(string body, out int totalPages)
    {
        string? native = RustCore.ParseDnsProviderJson("cloudflare","records",body);
        if (!string.IsNullOrWhiteSpace(native))
        {
            try
            {
                using JsonDocument document=JsonDocument.Parse(native);
                if (document.RootElement.ValueKind==JsonValueKind.Array)
                {
                    var records=document.RootElement.EnumerateArray().Select(record=>{
                        int ttl=record.TryGetProperty("ttl",out JsonElement ttlElement)&&ttlElement.TryGetInt32(out int ttlValue)?ttlValue:1;
                        int? priority=record.TryGetProperty("priority",out JsonElement priorityElement)&&priorityElement.ValueKind!=JsonValueKind.Null&&priorityElement.TryGetInt32(out int priorityValue)?priorityValue:null;
                        return new DnsRecord(
                            record.TryGetProperty("id",out JsonElement id)?id.GetString()??"":"",
                            record.TryGetProperty("type",out JsonElement type)?type.GetString()??"": "",
                            record.TryGetProperty("name",out JsonElement name)?name.GetString()??"": "",
                            record.TryGetProperty("content",out JsonElement content)?content.GetString()??"": "",
                            record.TryGetProperty("proxied",out JsonElement proxied)&&proxied.ValueKind==JsonValueKind.True,
                            ttl,priority);
                    }).ToList();
                    using JsonDocument source=JsonDocument.Parse(body);
                    totalPages=source.RootElement.TryGetProperty("result_info",out JsonElement nativeInfo)&&nativeInfo.TryGetProperty("total_pages",out JsonElement nativePages)&&nativePages.TryGetInt32(out int nativeTotalValue)?Math.Max(1,nativeTotalValue):1;
                    return records;
                }
            }
            catch(JsonException){}
        }

        using JsonDocument doc = JsonDocument.Parse(body);
        totalPages = 1;
        if (doc.RootElement.TryGetProperty("result_info", out JsonElement info) && info.TryGetProperty("total_pages", out JsonElement tp) && tp.TryGetInt32(out int pages))
            totalPages = Math.Max(1, pages);
        if (!doc.RootElement.TryGetProperty("result", out JsonElement result) || result.ValueKind != JsonValueKind.Array) return [];
        return result.EnumerateArray().Select(r => new DnsRecord(
            Str(r, "id"), Str(r, "type"), Str(r, "name"), Str(r, "content"),
            r.TryGetProperty("proxied", out JsonElement p) && p.ValueKind == JsonValueKind.True,
            r.TryGetProperty("ttl", out JsonElement t) && t.TryGetInt32(out int ttl) ? ttl : 1,
            r.TryGetProperty("priority", out JsonElement pr) && pr.TryGetInt32(out int prio) ? prio : null)).ToList();
    }

    private static string Str(JsonElement e, string name) => e.TryGetProperty(name, out JsonElement v) ? v.GetString() ?? "" : "";

    public void Dispose() => _http.Dispose();
}
