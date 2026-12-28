using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using OpsDesk.Core.NativeInterop;

namespace OpsDesk.Core.Dns;

/// <summary>
/// Typed failure for read-only DNS provider calls. Messages never include the API token or secret,
/// and <see cref="StatusCode"/> is set for HTTP failures so callers can distinguish auth and rate limits.
/// </summary>
public sealed class DnsProviderException : Exception
{
    public DnsProviderException(DnsProviderKind provider, string message, HttpStatusCode? statusCode = null, Exception? innerException = null)
        : base(message, innerException)
    {
        Provider = provider;
        StatusCode = statusCode;
    }

    public DnsProviderKind Provider { get; }

    public HttpStatusCode? StatusCode { get; }

    public bool IsAuthenticationFailure => StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden;

    public bool IsRateLimited => StatusCode == HttpStatusCode.TooManyRequests;
}

/// <summary>
/// Builds read-only DNS inventory clients. Authoritative DNS changes belong in Terraform, so every
/// client issues GET requests only. Token is the plaintext API token or key;
/// secret is the plaintext second credential for Porkbun.
/// </summary>
public static class DnsProviderClients
{
    public static IDnsProviderClient Create(
        DnsProviderKind kind,
        string token,
        string? secret = null,
        HttpMessageHandler? handler = null)
    {
        if (string.IsNullOrWhiteSpace(token))
            throw new ArgumentException("A DNS provider API token is required.", nameof(token));

        string accessToken = token.Trim();
        string? second = string.IsNullOrWhiteSpace(secret) ? null : secret.Trim();
        if (second is null && kind is DnsProviderKind.Porkbun)
            throw new ArgumentException("This provider requires a second API credential (secret key).", nameof(secret));
        return kind switch
        {
            DnsProviderKind.Cloudflare => new CloudflareDnsClient(accessToken, handler),
            DnsProviderKind.DigitalOcean => new DigitalOceanDnsClient(accessToken, handler),
            DnsProviderKind.Hetzner => new HetznerDnsClient(accessToken, handler),
            DnsProviderKind.Porkbun => new PorkbunDnsClient(accessToken, second, handler),
            DnsProviderKind.Desec => new DesecDnsClient(accessToken, handler),
            DnsProviderKind.Bunny => new BunnyDnsClient(accessToken, handler),
            _ => throw new ArgumentOutOfRangeException(nameof(kind), kind, "Unsupported DNS provider.")
        };
    }
}

/// <summary>Shared GET-only transport: 10 second deadline, 20 page ceiling, bounded output and safe redirects.</summary>
internal abstract class DnsProviderClientBase : IDnsProviderClient, IDisposable
{
    protected const int MaxPages = 20;
    protected const int MaxRecords = 10_000;
    protected const int RequestTimeoutSeconds = 10;

    private readonly HttpClient _http;
    private readonly HashSet<string> _allowedHosts;
    private readonly string _redactionToken;
    private readonly string? _redactionSecret;

    protected DnsProviderClientBase(
        DnsProviderKind kind,
        string label,
        string token,
        string? secret,
        string baseAddress,
        string allowedHost,
        HttpMessageHandler? handler)
    {
        Kind = kind;
        Label = label;
        Token = token;
        Secret = secret;
        _redactionToken = token;
        _redactionSecret = secret;
        _allowedHosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { allowedHost };

        HttpMessageHandler inner = handler ?? new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate,
            ConnectTimeout = TimeSpan.FromSeconds(RequestTimeoutSeconds)
        };

        _http = new HttpClient(new DnsRedirectGuard(kind, label, _allowedHosts, inner), disposeHandler: true)
        {
            BaseAddress = new Uri(baseAddress, UriKind.Absolute),
            Timeout = TimeSpan.FromSeconds(RequestTimeoutSeconds)
        };
    }

    public DnsProviderKind Kind { get; }

    protected string Label { get; }

    protected string Token { get; }

    protected string? Secret { get; }

    public abstract Task<IReadOnlyList<DnsZoneInfo>> ListZonesAsync(CancellationToken ct = default);

    public abstract Task<IReadOnlyList<DnsRecordInfo>> ListRecordsAsync(string zoneId, string zoneName, CancellationToken ct = default);

    protected abstract void ApplyAuthorization(HttpRequestMessage request);

    protected async Task<DnsResponse> GetAsync(string url, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        ApplyAuthorization(request);
        return await SendAsync(request, ct);
    }

    protected async Task<DnsResponse> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        try
        {
            using HttpResponseMessage response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
            string body = await response.Content.ReadAsStringAsync(ct);
            if (!response.IsSuccessStatusCode)
                throw CreateHttpError(response.StatusCode, body);
            string? next = ExtractNextLink(response, request);
            return new DnsResponse(body, next);
        }
        catch (DnsProviderException)
        {
            throw;
        }
        catch (OperationCanceledException ex) when (!ct.IsCancellationRequested)
        {
            throw new DnsProviderException(Kind, $"{Label} did not respond within {RequestTimeoutSeconds} seconds.", null, ex);
        }
        catch (HttpRequestException ex)
        {
            throw new DnsProviderException(Kind, Sanitize($"{Label} request failed: {ex.Message}"), null, ex);
        }
        catch (IOException ex)
        {
            throw new DnsProviderException(Kind, Sanitize($"{Label} response could not be read: {ex.Message}"), null, ex);
        }
    }

    protected JsonDocument ParseJson(string body)
    {
        try
        {
            return JsonDocument.Parse(body);
        }
        catch (JsonException)
        {
            // Do not attach the parser exception: its message can echo a response body that contains a token.
            throw new DnsProviderException(Kind, $"{Label} returned an unreadable JSON response.");
        }
    }

    protected DnsProviderException InvalidResponse(string message) => new(Kind, Sanitize(message));

    protected DnsProviderException ApiError(string body, string fallback)
    {
        string? message = ExtractErrorMessage(body);
        return new DnsProviderException(Kind, Sanitize(string.IsNullOrWhiteSpace(message) ? fallback : message));
    }

    protected string Sanitize(string text)
    {
        string result = text;
        if (!string.IsNullOrWhiteSpace(_redactionToken))
        {
            result = result.Replace(_redactionToken, "[redacted]", StringComparison.Ordinal);
            string encoded = Uri.EscapeDataString(_redactionToken);
            if (!string.Equals(encoded, _redactionToken, StringComparison.Ordinal))
                result = result.Replace(encoded, "[redacted]", StringComparison.Ordinal);
        }
        if (!string.IsNullOrWhiteSpace(_redactionSecret))
        {
            result = result.Replace(_redactionSecret, "[redacted]", StringComparison.Ordinal);
            string encoded = Uri.EscapeDataString(_redactionSecret);
            if (!string.Equals(encoded, _redactionSecret, StringComparison.Ordinal))
                result = result.Replace(encoded, "[redacted]", StringComparison.Ordinal);
        }
        return result;
    }

    private DnsProviderException CreateHttpError(HttpStatusCode status, string body)
    {
        if (status == HttpStatusCode.Unauthorized)
            return new DnsProviderException(Kind, $"{Label} rejected the API token (HTTP 401). Check the token and its read-only DNS permissions.", status);
        if (status == HttpStatusCode.Forbidden)
            return new DnsProviderException(Kind, $"{Label} denied access (HTTP 403). The token may lack DNS read permission.", status);
        if (status == HttpStatusCode.TooManyRequests)
            return new DnsProviderException(Kind, $"{Label} rate limit reached (HTTP 429). Retry later.", status);

        string? providerMessage = ExtractErrorMessage(body);
        string message = $"{Label} request failed with HTTP {(int)status}";
        if (!string.IsNullOrWhiteSpace(providerMessage))
            message += ": " + Clip(Sanitize(providerMessage), 300);
        return new DnsProviderException(Kind, message, status);
    }

    private string? ExtractNextLink(HttpResponseMessage response, HttpRequestMessage request)
    {
        if (!response.Headers.TryGetValues("Link", out IEnumerable<string>? values) || values is null)
            return null;

        Uri baseUri = ResolveRequestUri(request);
        foreach (string value in values)
        {
            foreach (string raw in value.Split(','))
            {
                int left = raw.IndexOf('<', StringComparison.Ordinal);
                int right = raw.IndexOf('>', StringComparison.Ordinal);
                if (left < 0 || right <= left)
                    continue;
                string parameters = raw[(right + 1)..];
                if (!parameters.Contains("rel=\"next\"", StringComparison.OrdinalIgnoreCase)
                    && !parameters.Contains("rel=next", StringComparison.OrdinalIgnoreCase))
                    continue;

                string target = raw[(left + 1)..right].Trim();
                if (!Uri.TryCreate(baseUri, target, out Uri? next))
                    throw InvalidResponse($"{Label} returned an invalid pagination link.");
                if (next.Scheme != Uri.UriSchemeHttps || !_allowedHosts.Contains(next.Host))
                    throw new DnsProviderException(Kind, $"{Label} returned a pagination link to a host that is not allowlisted ({next.Host}).");
                return next.AbsoluteUri;
            }
        }
        return null;
    }

    private Uri ResolveRequestUri(HttpRequestMessage request)
    {
        if (request.RequestUri is { } uri)
            return new Uri(_http.BaseAddress!, uri);
        return _http.BaseAddress!;
    }

    private static string? ExtractErrorMessage(string body)
    {
        string? native=RustCore.ParseDnsError(body);
        if(!string.IsNullOrWhiteSpace(native))return native;

        string trimmed = body.TrimStart();
        if (trimmed.StartsWith('{') || trimmed.StartsWith('['))
        {
            try
            {
                using JsonDocument doc = JsonDocument.Parse(body);
                return JsonMessage(doc.RootElement);
            }
            catch (JsonException)
            {
                return null;
            }
        }

        return null;
    }

    private static string? JsonMessage(JsonElement root)
    {
        if (root.ValueKind != JsonValueKind.Object)
            return null;

        foreach (string name in new[] { "message", "error_description", "detail", "title" })
        {
            if (root.TryGetProperty(name, out JsonElement value) && value.ValueKind == JsonValueKind.String)
            {
                string? text = value.GetString();
                if (!string.IsNullOrWhiteSpace(text))
                    return text;
            }
        }

        if (root.TryGetProperty("error", out JsonElement error))
        {
            if (error.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(error.GetString()))
                return error.GetString();
            if (error.ValueKind == JsonValueKind.Object)
            {
                string? nested = JsonMessage(error);
                if (nested is not null)
                    return nested;
            }
        }

        if (root.TryGetProperty("errors", out JsonElement errors) && errors.ValueKind == JsonValueKind.Array && errors.GetArrayLength() > 0)
        {
            JsonElement first = errors[0];
            if (first.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(first.GetString()))
                return first.GetString();
            if (first.ValueKind == JsonValueKind.Object && first.TryGetProperty("message", out JsonElement message)
                && message.ValueKind == JsonValueKind.String)
                return message.GetString();
        }

        return null;
    }

    private static string Clip(string value, int max) => value.Length <= max ? value : value[..max] + "...";

    protected static string Str(JsonElement element, string name)
    {
        if (!element.TryGetProperty(name, out JsonElement value))
            return "";
        return value.ValueKind switch
        {
            JsonValueKind.String => value.GetString() ?? "",
            JsonValueKind.Number => value.GetRawText(),
            JsonValueKind.True => "true",
            JsonValueKind.False => "false",
            _ => ""
        };
    }

    protected static string StrAny(JsonElement element, params string[] names)
    {
        foreach (string name in names)
        {
            string value = Str(element, name);
            if (value.Length > 0)
                return value;
        }
        return "";
    }

    protected static int Int(JsonElement element, string name, int fallback = 0) => OptionalInt(element, name) ?? fallback;

    protected static int? OptionalInt(JsonElement element, string name)
    {
        if (!element.TryGetProperty(name, out JsonElement value) || value.ValueKind == JsonValueKind.Null)
            return null;
        if (value.ValueKind == JsonValueKind.Number && value.TryGetInt32(out int number))
            return number;
        if (value.ValueKind == JsonValueKind.String
            && int.TryParse(value.GetString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out number))
            return number;
        return null;
    }

    protected static int? OptionalIntAny(JsonElement element, params string[] names)
    {
        foreach (string name in names)
        {
            int? value = OptionalInt(element, name);
            if (value is not null)
                return value;
        }
        return null;
    }

    protected static string? OptionalString(JsonElement element, string name)
    {
        string value = Str(element, name);
        return string.IsNullOrWhiteSpace(value) ? null : value;
    }

    protected static string? OptionalStringAny(JsonElement element, params string[] names)
    {
        foreach (string name in names)
        {
            string? value = OptionalString(element, name);
            if (value is not null)
                return value;
        }
        return null;
    }

    protected static bool Bool(JsonElement element, string name)
    {
        if (!element.TryGetProperty(name, out JsonElement value))
            return false;
        return value.ValueKind switch
        {
            JsonValueKind.True => true,
            JsonValueKind.String => bool.TryParse(value.GetString(), out bool parsed) && parsed,
            JsonValueKind.Number => value.TryGetInt32(out int number) && number != 0,
            _ => false
        };
    }

    protected static bool BoolAny(JsonElement element, params string[] names)
    {
        foreach (string name in names)
        {
            if (Bool(element, name))
                return true;
        }
        return false;
    }

    protected static string NormalizeType(string? type) => (type ?? "").Trim().ToUpperInvariant();

    protected static string NormalizeName(string? name, string zoneName)
    {
        string zone = TrimDot(zoneName);
        string value = (name ?? "").Trim();
        if (value.Length == 0 || value == "@")
            return zone;
        if (value.EndsWith('.', StringComparison.Ordinal))
            value = value[..^1];
        if (value.Equals(zone, StringComparison.OrdinalIgnoreCase))
            return zone;
        if (zone.Length > 0 && value.EndsWith("." + zone, StringComparison.OrdinalIgnoreCase))
            return value;
        return zone.Length == 0 ? value : value + "." + zone;
    }

    protected static string TrimDot(string? value)
    {
        string text = (value ?? "").Trim();
        return text.EndsWith('.', StringComparison.Ordinal) ? text[..^1] : text;
    }

    protected static string UnquoteTxt(string value)
    {
        string text = value.Trim();
        if (text.Length < 2 || text[0] != '"' || text[^1] != '"')
            return text;

        text = text[1..^1];
        var result = new StringBuilder(text.Length);
        for (int i = 0; i < text.Length; i++)
        {
            if (text[i] == '\\' && i + 1 < text.Length)
            {
                i++;
                result.Append(text[i]);
            }
            else
            {
                result.Append(text[i]);
            }
        }
        return result.ToString();
    }

    protected static bool IsSafeSegment(string? value)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length > 200)
            return false;
        foreach (char c in value)
        {
            if (!char.IsLetterOrDigit(c) && c != '-' && c != '_')
                return false;
        }
        return true;
    }

    protected static bool IsSafeDomain(string? value)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length > 253 || value.StartsWith('.') || value.Contains("..", StringComparison.Ordinal))
            return false;
        foreach (char c in value)
        {
            if (!char.IsLetterOrDigit(c) && c != '-' && c != '.' && c != '_')
                return false;
        }
        return true;
    }

    protected static List<DnsRecordInfo> SortRecords(List<DnsRecordInfo> records) => records
        .OrderBy(r => r.Name, StringComparer.OrdinalIgnoreCase)
        .ThenBy(r => r.Type, StringComparer.Ordinal)
        .ThenBy(r => r.Content, StringComparer.OrdinalIgnoreCase)
        .ToList();

    protected bool TryParseNativeZones(string body,out IReadOnlyList<DnsZoneInfo> zones)
    {
        zones=[];
        string provider=Kind switch
        {
            DnsProviderKind.Cloudflare=>"cloudflare",
            DnsProviderKind.Hetzner=>"hetzner",DnsProviderKind.Porkbun=>"porkbun",
            DnsProviderKind.Desec=>"desec",DnsProviderKind.DigitalOcean=>"digitalocean",
            DnsProviderKind.Bunny=>"bunny",_=>""
        };
        string? json=RustCore.ParseDnsProviderJson(provider,"zones",body);
        if(string.IsNullOrWhiteSpace(json))return false;
        try
        {
            using JsonDocument document=JsonDocument.Parse(json);
            if(document.RootElement.ValueKind!=JsonValueKind.Array)return false;
            var parsed=new List<DnsZoneInfo>();
            foreach(JsonElement item in document.RootElement.EnumerateArray())
            {
                string name=NativeProviderString(item,"name");
                if(name.Length==0)continue;
                IReadOnlyList<string>? nameServers=null;
                if(item.TryGetProperty("name_servers",out JsonElement servers)&&servers.ValueKind==JsonValueKind.Array)
                {
                    var values=servers.EnumerateArray().Where(v=>v.ValueKind==JsonValueKind.String).Select(v=>v.GetString()??"").Where(v=>v.Length>0).ToList();
                    if(values.Count>0)nameServers=values;
                }
                parsed.Add(new DnsZoneInfo(Kind,NativeProviderString(item,"id"),TrimDot(name),
                    NativeProviderString(item,"status"),
                    item.TryGetProperty("is_private",out JsonElement privateElement)&&privateElement.ValueKind==JsonValueKind.True,
                    NativeProviderInt(item,"record_count")??0,nameServers));
            }
            zones=parsed;return true;
        }
        catch(JsonException){return false;}
    }

    protected bool TryParseNativeRecords(string body,string zoneId,string zoneName,out IReadOnlyList<DnsRecordInfo> records)
    {
        records=[];
        string provider=Kind switch
        {
            DnsProviderKind.Cloudflare=>"cloudflare",
            DnsProviderKind.Hetzner=>"hetzner",DnsProviderKind.Porkbun=>"porkbun",
            DnsProviderKind.Desec=>"desec",DnsProviderKind.DigitalOcean=>"digitalocean",
            DnsProviderKind.Bunny=>"bunny",_=>""
        };
        string? json=RustCore.ParseDnsProviderJson(provider,"records",body,zoneName);
        if(string.IsNullOrWhiteSpace(json))return false;
        try
        {
            using JsonDocument document=JsonDocument.Parse(json);
            if(document.RootElement.ValueKind!=JsonValueKind.Array)return false;
            var parsed=new List<DnsRecordInfo>();
            foreach(JsonElement item in document.RootElement.EnumerateArray())
            {
                parsed.Add(new DnsRecordInfo(
                    Kind,zoneId,TrimDot(zoneName),NativeProviderString(item,"id"),NativeProviderString(item,"type"),
                    NativeProviderString(item,"name"),NativeProviderString(item,"content"),
                    NativeProviderInt(item,"ttl")??0,NativeProviderInt(item,"priority"),
                    item.TryGetProperty("proxied",out JsonElement proxied)&&proxied.ValueKind==JsonValueKind.True,
                    item.TryGetProperty("disabled",out JsonElement disabled)&&disabled.ValueKind==JsonValueKind.True,
                    NativeProviderInt(item,"flags"),NativeProviderString(item,"tag") is {Length:>0} tag?tag:null,
                    NativeProviderInt(item,"port"),NativeProviderInt(item,"weight")));
            }
            records=parsed;return true;
        }
        catch(JsonException){return false;}
    }

    private static string NativeProviderString(JsonElement item,string name)=>
        item.TryGetProperty(name,out JsonElement value)&&value.ValueKind==JsonValueKind.String?value.GetString()??"": "";
    private static int? NativeProviderInt(JsonElement item,string name)=>
        item.TryGetProperty(name,out JsonElement value)&&value.ValueKind!=JsonValueKind.Null&&value.TryGetInt32(out int parsed)?parsed:null;

    protected static bool HasNextPage(JsonElement root)
    {
        if (!root.TryGetProperty("links", out JsonElement links) || links.ValueKind != JsonValueKind.Object)
            return false;
        if (!links.TryGetProperty("pages", out JsonElement pages) || pages.ValueKind != JsonValueKind.Object)
            return false;
        return pages.TryGetProperty("next", out JsonElement next)
            && next.ValueKind == JsonValueKind.String
            && !string.IsNullOrWhiteSpace(next.GetString());
    }

    public void Dispose() => _http.Dispose();
}

/// <summary>One response body plus an optional Link rel=next target.</summary>
internal readonly record struct DnsResponse(string Body, string? NextLink);

/// <summary>Follows only HTTPS redirects whose target host is on the provider allowlist.</summary>
internal sealed class DnsRedirectGuard : DelegatingHandler
{
    private const int MaxRedirects = 5;

    private readonly DnsProviderKind _kind;
    private readonly string _label;
    private readonly IReadOnlySet<string> _allowedHosts;

    public DnsRedirectGuard(DnsProviderKind kind, string label, IReadOnlySet<string> allowedHosts, HttpMessageHandler inner)
        : base(inner)
    {
        _kind = kind;
        _label = label;
        _allowedHosts = allowedHosts;
    }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        HttpResponseMessage response = await base.SendAsync(request, cancellationToken);
        HttpRequestMessage current = request;

        for (int hop = 0; ; hop++)
        {
            if (!IsRedirect(response.StatusCode) || response.Headers.Location is not Uri location)
                return response;

            if (hop >= MaxRedirects)
            {
                response.Dispose();
                throw new DnsProviderException(_kind, $"{_label} returned too many redirects.");
            }

            Uri origin = current.RequestUri!;
            Uri target = location.IsAbsoluteUri ? location : new Uri(origin, location);
            if (target.Scheme != Uri.UriSchemeHttps || !_allowedHosts.Contains(target.Host))
            {
                response.Dispose();
                throw new DnsProviderException(_kind, $"{_label} tried to redirect to a host that is not allowlisted ({target.Host}).");
            }

            var next = new HttpRequestMessage(HttpMethod.Get, target);
            foreach (var header in current.Headers)
                next.Headers.TryAddWithoutValidation(header.Key, header.Value);

            response.Dispose();
            if (!ReferenceEquals(current, request))
                current.Dispose();
            current = next;
            response = await base.SendAsync(next, cancellationToken);
        }
    }

    private static bool IsRedirect(HttpStatusCode status) =>
        status is HttpStatusCode.MovedPermanently or HttpStatusCode.Found or HttpStatusCode.SeeOther
            or HttpStatusCode.TemporaryRedirect or HttpStatusCode.PermanentRedirect;
}

internal sealed class CloudflareDnsClient : DnsProviderClientBase
{
    public CloudflareDnsClient(string token, HttpMessageHandler? handler)
        : base(DnsProviderKind.Cloudflare, "Cloudflare", token, null, "https://api.cloudflare.com/client/v4/", "api.cloudflare.com", handler)
    {
    }

    protected override void ApplyAuthorization(HttpRequestMessage request) =>
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", Token);

    public override async Task<IReadOnlyList<DnsZoneInfo>> ListZonesAsync(CancellationToken ct = default)
    {
        List<DnsZoneInfo> all = [];
        for (int page = 1; page <= MaxPages; page++)
        {
            DnsResponse response = await GetAsync($"zones?per_page=50&page={page}", ct);
            using JsonDocument doc = ParseJson(response.Body);
            EnsureSuccess(doc.RootElement, response.Body);
            if(TryParseNativeZones(response.Body,out IReadOnlyList<DnsZoneInfo> nativeZones))
            {
                foreach(DnsZoneInfo zone in nativeZones){if(all.Count>=MaxRecords)break;all.Add(zone);}
                if(all.Count>=MaxRecords||page>=TotalPages(doc.RootElement))break;
                continue;
            }
            if (!doc.RootElement.TryGetProperty("result", out JsonElement result) || result.ValueKind != JsonValueKind.Array)
                throw InvalidResponse("Cloudflare returned a zones response without a result array.");

            foreach (JsonElement zone in result.EnumerateArray())
            {
                if (all.Count >= MaxRecords)
                    break;
                all.Add(ParseZone(zone));
            }

            if (all.Count >= MaxRecords)
                break;
            if (page >= TotalPages(doc.RootElement))
                break;
        }
        return all.OrderBy(z => z.Name, StringComparer.OrdinalIgnoreCase).ToList();
    }

    public override async Task<IReadOnlyList<DnsRecordInfo>> ListRecordsAsync(string zoneId, string zoneName, CancellationToken ct = default)
    {
        if (!IsSafeSegment(zoneId))
            throw new ArgumentException("Invalid Cloudflare zone id.", nameof(zoneId));

        string zone = TrimDot(zoneName);
        List<DnsRecordInfo> all = [];
        for (int page = 1; page <= MaxPages; page++)
        {
            DnsResponse response = await GetAsync($"zones/{Uri.EscapeDataString(zoneId)}/dns_records?per_page=100&page={page}", ct);
            using JsonDocument doc = ParseJson(response.Body);
            EnsureSuccess(doc.RootElement, response.Body);
            if(TryParseNativeRecords(response.Body,zoneId,zone,out IReadOnlyList<DnsRecordInfo> nativeRecords))
            {
                foreach(DnsRecordInfo record in nativeRecords){if(all.Count>=MaxRecords)break;all.Add(record);}
                if(all.Count>=MaxRecords||page>=TotalPages(doc.RootElement))break;
                continue;
            }
            if (!doc.RootElement.TryGetProperty("result", out JsonElement result) || result.ValueKind != JsonValueKind.Array)
                throw InvalidResponse("Cloudflare returned a records response without a result array.");

            int index = 0;
            foreach (JsonElement record in result.EnumerateArray())
            {
                if (all.Count >= MaxRecords)
                    break;
                all.Add(ParseRecord(record, zoneId, zone, index++));
            }

            if (all.Count >= MaxRecords)
                break;
            if (page >= TotalPages(doc.RootElement))
                break;
        }
        return SortRecords(all);
    }

    private void EnsureSuccess(JsonElement root, string body)
    {
        if (root.TryGetProperty("success", out JsonElement success) && success.ValueKind == JsonValueKind.False)
            throw ApiError(body, "Cloudflare reported an API failure.");
    }

    private static int TotalPages(JsonElement root)
    {
        if (root.TryGetProperty("result_info", out JsonElement info)
            && info.TryGetProperty("total_pages", out JsonElement total)
            && total.TryGetInt32(out int pages))
            return Math.Max(1, pages);
        return 1;
    }

    private DnsZoneInfo ParseZone(JsonElement zone)
    {
        List<string>? nameServers = null;
        if (zone.TryGetProperty("name_servers", out JsonElement servers) && servers.ValueKind == JsonValueKind.Array)
        {
            nameServers = servers.EnumerateArray()
                .Where(s => s.ValueKind == JsonValueKind.String)
                .Select(s => s.GetString() ?? "")
                .Where(s => s.Length > 0)
                .ToList();
        }

        return new DnsZoneInfo(
            Kind,
            Str(zone, "id"),
            TrimDot(Str(zone, "name")),
            Str(zone, "status"),
            false,
            0,
            nameServers is { Count: > 0 } ? nameServers : null);
    }

    private DnsRecordInfo ParseRecord(JsonElement record, string zoneId, string zoneName, int index)
    {
        string type = NormalizeType(Str(record, "type"));
        string name = NormalizeName(Str(record, "name"), zoneName);
        string content = Str(record, "content");
        if (type == "TXT")
            content = UnquoteTxt(content);
        string id = Str(record, "id");
        if (id.Length == 0)
            id = $"{name}|{type}|{index.ToString(CultureInfo.InvariantCulture)}";

        return new DnsRecordInfo(
            Kind,
            zoneId,
            zoneName,
            id,
            type,
            name,
            content,
            OptionalInt(record, "ttl") ?? 1,
            OptionalInt(record, "priority"),
            Bool(record, "proxied"),
            Bool(record, "disabled"));
    }
}

internal sealed class DigitalOceanDnsClient : DnsProviderClientBase
{
    public DigitalOceanDnsClient(string token, HttpMessageHandler? handler)
        : base(DnsProviderKind.DigitalOcean, "DigitalOcean", token, null, "https://api.digitalocean.com/v2/", "api.digitalocean.com", handler)
    {
    }

    protected override void ApplyAuthorization(HttpRequestMessage request) =>
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", Token);

    public override async Task<IReadOnlyList<DnsZoneInfo>> ListZonesAsync(CancellationToken ct = default)
    {
        List<DnsZoneInfo> all = [];
        for (int page = 1; page <= MaxPages; page++)
        {
            DnsResponse response = await GetAsync($"domains?page={page}&per_page=200", ct);
            using JsonDocument doc = ParseJson(response.Body);
            if(TryParseNativeZones(response.Body,out IReadOnlyList<DnsZoneInfo> nativeZones))
            {
                foreach(DnsZoneInfo zone in nativeZones){if(all.Count>=MaxRecords)break;all.Add(zone);}
                if(all.Count>=MaxRecords||!HasNextPage(doc.RootElement))break;
                continue;
            }
            if (!doc.RootElement.TryGetProperty("domains", out JsonElement domains) || domains.ValueKind != JsonValueKind.Array)
                throw InvalidResponse("DigitalOcean returned a domains response without a domains array.");

            foreach (JsonElement domain in domains.EnumerateArray())
            {
                if (all.Count >= MaxRecords)
                    break;
                string name = TrimDot(Str(domain, "name"));
                if (name.Length == 0)
                    continue;
                all.Add(new DnsZoneInfo(Kind, name, name));
            }

            if (all.Count >= MaxRecords || !HasNextPage(doc.RootElement))
                break;
        }
        return all.OrderBy(z => z.Name, StringComparer.OrdinalIgnoreCase).ToList();
    }

    public override async Task<IReadOnlyList<DnsRecordInfo>> ListRecordsAsync(string zoneId, string zoneName, CancellationToken ct = default)
    {
        if (!IsSafeDomain(zoneName))
            throw new ArgumentException("Invalid DigitalOcean domain name.", nameof(zoneName));

        string zone = TrimDot(zoneName);
        List<DnsRecordInfo> all = [];
        for (int page = 1; page <= MaxPages; page++)
        {
            DnsResponse response = await GetAsync($"domains/{Uri.EscapeDataString(zone)}/records?page={page}&per_page=200", ct);
            using JsonDocument doc = ParseJson(response.Body);
            if(TryParseNativeRecords(response.Body,zoneId,zone,out IReadOnlyList<DnsRecordInfo> nativeRecords))
            {
                foreach(DnsRecordInfo record in nativeRecords){if(all.Count>=MaxRecords)break;all.Add(record);}
                if(all.Count>=MaxRecords||!HasNextPage(doc.RootElement))break;
                continue;
            }
            if (!doc.RootElement.TryGetProperty("domain_records", out JsonElement records) || records.ValueKind != JsonValueKind.Array)
                throw InvalidResponse("DigitalOcean returned a records response without a domain_records array.");

            int index = 0;
            foreach (JsonElement record in records.EnumerateArray())
            {
                if (all.Count >= MaxRecords)
                    break;
                all.Add(ParseRecord(record, zoneId, zone, index++));
            }

            if (all.Count >= MaxRecords || !HasNextPage(doc.RootElement))
                break;
        }
        return SortRecords(all);
    }

    private DnsRecordInfo ParseRecord(JsonElement record, string zoneId, string zoneName, int index)
    {
        string type = NormalizeType(Str(record, "type"));
        string name = NormalizeName(Str(record, "name"), zoneName);
        string content = Str(record, "data");
        int? flags = OptionalInt(record, "flags");
        string? tag = OptionalString(record, "tag");

        if (type == "CAA")
        {
            if ((flags is null || tag is null) && TryParseCaa(content, out int parsedFlags, out string parsedTag, out string parsedValue))
            {
                flags ??= parsedFlags;
                tag ??= parsedTag;
                content = parsedValue;
            }
            else
            {
                content = UnquoteTxt(content);
            }
        }
        else if (type == "TXT")
        {
            content = UnquoteTxt(content);
        }

        string id = Str(record, "id");
        if (id.Length == 0)
            id = $"{name}|{type}|{index.ToString(CultureInfo.InvariantCulture)}";

        return new DnsRecordInfo(
            Kind,
            zoneId,
            zoneName,
            id,
            type,
            name,
            content,
            OptionalInt(record, "ttl") ?? 0,
            OptionalInt(record, "priority"),
            false,
            false,
            flags,
            tag,
            OptionalInt(record, "port"),
            OptionalInt(record, "weight"));
    }

    private static bool TryParseCaa(string data, out int flags, out string tag, out string value)
    {
        flags = 0;
        tag = "";
        value = data;
        string[] parts = data.Split(' ', 3, StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length != 3
            || !int.TryParse(parts[0], NumberStyles.Integer, CultureInfo.InvariantCulture, out flags))
            return false;
        tag = parts[1];
        value = UnquoteTxt(parts[2]);
        return true;
    }
}

internal sealed class HetznerDnsClient : DnsProviderClientBase
{
    public HetznerDnsClient(string token, HttpMessageHandler? handler)
        : base(DnsProviderKind.Hetzner, "Hetzner Cloud", token, null, "https://api.hetzner.cloud/v1/", "api.hetzner.cloud", handler)
    {
    }

    protected override void ApplyAuthorization(HttpRequestMessage request) =>
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", Token);

    public override async Task<IReadOnlyList<DnsZoneInfo>> ListZonesAsync(CancellationToken ct = default)
    {
        List<DnsZoneInfo> all = [];
        for (int page = 1; page <= MaxPages; page++)
        {
            DnsResponse response = await GetAsync($"zones?page={page}&per_page=50", ct);
            using JsonDocument doc = ParseJson(response.Body);
            if(TryParseNativeZones(response.Body,out IReadOnlyList<DnsZoneInfo> nativeZones))
            {
                foreach(DnsZoneInfo zone in nativeZones){if(all.Count>=MaxRecords)break;all.Add(zone);}
                if(all.Count>=MaxRecords||!HetznerHasNext(doc.RootElement,page))break;
                continue;
            }
            if (!doc.RootElement.TryGetProperty("zones", out JsonElement zones) || zones.ValueKind != JsonValueKind.Array)
                throw InvalidResponse("Hetzner Cloud returned a zones response without a zones array.");

            foreach (JsonElement zone in zones.EnumerateArray())
            {
                if (all.Count >= MaxRecords)
                    break;
                all.Add(ParseZone(zone));
            }

            if (all.Count >= MaxRecords || !HetznerHasNext(doc.RootElement, page))
                break;
        }
        return all.OrderBy(z => z.Name, StringComparer.OrdinalIgnoreCase).ToList();
    }

    public override async Task<IReadOnlyList<DnsRecordInfo>> ListRecordsAsync(string zoneId, string zoneName, CancellationToken ct = default)
    {
        if (!IsSafeSegment(zoneId))
            throw new ArgumentException("Invalid Hetzner Cloud zone id.", nameof(zoneId));

        string zone = TrimDot(zoneName);
        List<DnsRecordInfo> all = [];
        for (int page = 1; page <= MaxPages; page++)
        {
            DnsResponse response = await GetAsync($"zones/{Uri.EscapeDataString(zoneId)}/rrsets?page={page}&per_page=50", ct);
            using JsonDocument doc = ParseJson(response.Body);
            if(TryParseNativeRecords(response.Body,zoneId,zone,out IReadOnlyList<DnsRecordInfo> nativeRecords))
            {
                foreach(DnsRecordInfo record in nativeRecords){if(all.Count>=MaxRecords)break;all.Add(record);}
                if(all.Count>=MaxRecords||!HetznerHasNext(doc.RootElement,page))break;
                continue;
            }
            if (!doc.RootElement.TryGetProperty("rrsets", out JsonElement rrsets) || rrsets.ValueKind != JsonValueKind.Array)
                throw InvalidResponse("Hetzner Cloud returned a records response without an rrsets array.");

            foreach (JsonElement rrset in rrsets.EnumerateArray())
            {
                if (all.Count >= MaxRecords)
                    break;
                ParseRrset(rrset, zoneId, zone, all);
            }

            if (all.Count >= MaxRecords || !HetznerHasNext(doc.RootElement, page))
                break;
        }
        return SortRecords(all);
    }

    private DnsZoneInfo ParseZone(JsonElement zone)
    {
        List<string>? nameServers = null;
        foreach (string property in new[] { "authoritative_nameservers", "nameservers" })
        {
            if (zone.TryGetProperty(property, out JsonElement servers) && servers.ValueKind == JsonValueKind.Array)
            {
                nameServers = servers.EnumerateArray()
                    .Where(s => s.ValueKind == JsonValueKind.String)
                    .Select(s => s.GetString() ?? "")
                    .Where(s => s.Length > 0)
                    .ToList();
                if (nameServers.Count > 0)
                    break;
                nameServers = null;
            }
        }

        return new DnsZoneInfo(
            Kind,
            Str(zone, "id"),
            TrimDot(Str(zone, "name")),
            Str(zone, "status"),
            false,
            Int(zone, "record_count"),
            nameServers);
    }

    private void ParseRrset(JsonElement rrset, string zoneId, string zoneName, List<DnsRecordInfo> records)
    {
        string type = NormalizeType(Str(rrset, "type"));
        string name = NormalizeName(Str(rrset, "name"), zoneName);
        int ttl = OptionalInt(rrset, "ttl") ?? 0;
        string rrsetId = Str(rrset, "id");
        if (!rrset.TryGetProperty("records", out JsonElement values) || values.ValueKind != JsonValueKind.Array)
            return;

        int index = 0;
        foreach (JsonElement value in values.EnumerateArray())
        {
            string content = Str(value, "value");
            if (type == "TXT")
                content = UnquoteTxt(content);
            string id = rrsetId.Length > 0
                ? $"{rrsetId}:{index.ToString(CultureInfo.InvariantCulture)}"
                : $"{name}|{type}|{index.ToString(CultureInfo.InvariantCulture)}";
            records.Add(new DnsRecordInfo(
                Kind,
                zoneId,
                zoneName,
                id,
                type,
                name,
                content,
                ttl,
                null,
                false,
                Bool(value, "disabled")));
            index++;
            if (records.Count >= MaxRecords)
                return;
        }
    }

    private static bool HetznerHasNext(JsonElement root, int page)
    {
        if (!root.TryGetProperty("meta", out JsonElement meta)
            || !meta.TryGetProperty("pagination", out JsonElement pagination))
            return false;
        if (pagination.TryGetProperty("next_page", out JsonElement next)
            && next.ValueKind == JsonValueKind.Number
            && next.TryGetInt32(out int nextPage)
            && nextPage > page)
            return true;
        return pagination.TryGetProperty("last_page", out JsonElement last)
            && last.ValueKind == JsonValueKind.Number
            && last.TryGetInt32(out int lastPage)
            && lastPage > page;
    }
}

internal sealed class PorkbunDnsClient : DnsProviderClientBase
{
    private const int PageSize = 1000;

    public PorkbunDnsClient(string token, string? secret, HttpMessageHandler? handler)
        : base(DnsProviderKind.Porkbun, "Porkbun", token, secret, "https://api.porkbun.com/api/json/v3/", "api.porkbun.com", handler)
    {
        if (string.IsNullOrWhiteSpace(secret))
            throw new ArgumentException("Porkbun requires an API secret key.", nameof(secret));
    }

    protected override void ApplyAuthorization(HttpRequestMessage request)
    {
        request.Headers.TryAddWithoutValidation("X-API-Key", Token);
        request.Headers.TryAddWithoutValidation("X-Secret-API-Key", Secret);
    }

    public override async Task<IReadOnlyList<DnsZoneInfo>> ListZonesAsync(CancellationToken ct = default)
    {
        List<DnsZoneInfo> all = [];
        int start = 0;
        for (int page = 1; page <= MaxPages; page++)
        {
            DnsResponse response = await GetAsync($"domain/listAll?start={start}&count={PageSize}", ct);
            using JsonDocument doc = ParseJson(response.Body);
            EnsureSuccess(doc.RootElement, response.Body);
            if(TryParseNativeZones(response.Body,out IReadOnlyList<DnsZoneInfo> nativeZones))
            {
                foreach(DnsZoneInfo zone in nativeZones){if(all.Count>=MaxRecords)break;all.Add(zone);}
                int received=doc.RootElement.GetProperty("domains").GetArrayLength();
                if(all.Count>=MaxRecords||received<PageSize)break;
                start+=received;continue;
            }
            if (!doc.RootElement.TryGetProperty("domains", out JsonElement domains) || domains.ValueKind != JsonValueKind.Array)
                throw InvalidResponse("Porkbun returned a domains response without a domains array.");

            int count = domains.GetArrayLength();
            foreach (JsonElement domain in domains.EnumerateArray())
            {
                if (all.Count >= MaxRecords)
                    break;
                DnsZoneInfo? zone = ParseDomain(domain);
                if (zone is not null)
                    all.Add(zone);
            }

            if (all.Count >= MaxRecords || count < PageSize || count == 0)
                break;
            start += count;
        }
        return all.OrderBy(z => z.Name, StringComparer.OrdinalIgnoreCase).ToList();
    }

    public override async Task<IReadOnlyList<DnsRecordInfo>> ListRecordsAsync(string zoneId, string zoneName, CancellationToken ct = default)
    {
        if (!IsSafeDomain(zoneName))
            throw new ArgumentException("Invalid Porkbun domain name.", nameof(zoneName));

        string zone = TrimDot(zoneName);
        DnsResponse response = await GetAsync($"dns/retrieve/{Uri.EscapeDataString(zone)}", ct);
        using JsonDocument doc = ParseJson(response.Body);
        EnsureSuccess(doc.RootElement, response.Body);
        if(TryParseNativeRecords(response.Body,zoneId,zone,out IReadOnlyList<DnsRecordInfo> nativeRecords))
            return SortRecords(nativeRecords.ToList());
        if (!doc.RootElement.TryGetProperty("records", out JsonElement records) || records.ValueKind != JsonValueKind.Array)
            throw InvalidResponse("Porkbun returned a records response without a records array.");

        List<DnsRecordInfo> all = [];
        int index = 0;
        foreach (JsonElement record in records.EnumerateArray())
        {
            if (all.Count >= MaxRecords)
                break;
            all.Add(ParseRecord(record, zoneId, zone, index++));
        }
        return SortRecords(all);
    }

    private DnsZoneInfo? ParseDomain(JsonElement domain)
    {
        if (domain.ValueKind == JsonValueKind.String)
        {
            string plain = TrimDot(domain.GetString());
            return plain.Length == 0 ? null : new DnsZoneInfo(Kind, plain, plain);
        }

        if (domain.ValueKind != JsonValueKind.Object)
            return null;
        string name = TrimDot(Str(domain, "domain"));
        if (name.Length == 0)
            return null;
        return new DnsZoneInfo(Kind, name, name, Str(domain, "status"));
    }

    private DnsRecordInfo ParseRecord(JsonElement record, string zoneId, string zoneName, int index)
    {
        string type = NormalizeType(Str(record, "type"));
        string name = NormalizeName(Str(record, "name"), zoneName);
        string content = Str(record, "content");
        if (type == "TXT")
            content = UnquoteTxt(content);
        string id = Str(record, "id");
        if (id.Length == 0)
            id = $"{name}|{type}|{index.ToString(CultureInfo.InvariantCulture)}";

        return new DnsRecordInfo(
            Kind,
            zoneId,
            zoneName,
            id,
            type,
            name,
            content,
            OptionalInt(record, "ttl") ?? 0,
            OptionalInt(record, "prio"));
    }

    private void EnsureSuccess(JsonElement root, string body)
    {
        if (root.TryGetProperty("status", out JsonElement status)
            && status.ValueKind == JsonValueKind.String
            && !string.Equals(status.GetString(), "SUCCESS", StringComparison.OrdinalIgnoreCase))
            throw ApiError(body, "Porkbun reported an API failure.");
    }
}

internal sealed class DesecDnsClient : DnsProviderClientBase
{
    public DesecDnsClient(string token, HttpMessageHandler? handler)
        : base(DnsProviderKind.Desec, "deSEC", token, null, "https://desec.io/api/v1/", "desec.io", handler)
    {
    }

    protected override void ApplyAuthorization(HttpRequestMessage request) =>
        request.Headers.Authorization = new AuthenticationHeaderValue("Token", Token);

    public override async Task<IReadOnlyList<DnsZoneInfo>> ListZonesAsync(CancellationToken ct = default)
    {
        List<DnsZoneInfo> all = [];
        string? next = "domains/";
        for (int page = 1; page <= MaxPages && next is not null; page++)
        {
            DnsResponse response = await GetAsync(next, ct);
            using JsonDocument doc = ParseJson(response.Body);
            if(TryParseNativeZones(response.Body,out IReadOnlyList<DnsZoneInfo> nativeZones))
            {
                foreach(DnsZoneInfo zone in nativeZones){if(all.Count>=MaxRecords)break;all.Add(zone);}
                if(all.Count>=MaxRecords)break;
                next=response.NextLink;continue;
            }
            if (doc.RootElement.ValueKind != JsonValueKind.Array)
                throw InvalidResponse("deSEC returned a domains response that is not an array.");

            foreach (JsonElement domain in doc.RootElement.EnumerateArray())
            {
                if (all.Count >= MaxRecords)
                    break;
                string name = TrimDot(Str(domain, "name"));
                if (name.Length == 0)
                    continue;
                List<string>? nameServers = null;
                if (domain.TryGetProperty("nameservers", out JsonElement servers) && servers.ValueKind == JsonValueKind.Array)
                {
                    nameServers = servers.EnumerateArray()
                        .Where(s => s.ValueKind == JsonValueKind.String)
                        .Select(s => s.GetString() ?? "")
                        .Where(s => s.Length > 0)
                        .ToList();
                }
                string status = domain.TryGetProperty("published", out JsonElement published)
                    && published.ValueKind == JsonValueKind.String
                    && !string.IsNullOrWhiteSpace(published.GetString())
                    ? "published"
                    : "unpublished";
                all.Add(new DnsZoneInfo(Kind, name, name, status, false, 0, nameServers is { Count: > 0 } ? nameServers : null));
            }

            if (all.Count >= MaxRecords)
                break;
            next = response.NextLink;
        }
        return all.OrderBy(z => z.Name, StringComparer.OrdinalIgnoreCase).ToList();
    }

    public override async Task<IReadOnlyList<DnsRecordInfo>> ListRecordsAsync(string zoneId, string zoneName, CancellationToken ct = default)
    {
        if (!IsSafeDomain(zoneName))
            throw new ArgumentException("Invalid deSEC domain name.", nameof(zoneName));

        string zone = TrimDot(zoneName);
        List<DnsRecordInfo> all = [];
        string? next = $"domains/{Uri.EscapeDataString(zone)}/rrsets/";
        for (int page = 1; page <= MaxPages && next is not null; page++)
        {
            DnsResponse response = await GetAsync(next, ct);
            using JsonDocument doc = ParseJson(response.Body);
            if(TryParseNativeRecords(response.Body,zoneId,zone,out IReadOnlyList<DnsRecordInfo> nativeRecords))
            {
                foreach(DnsRecordInfo record in nativeRecords){if(all.Count>=MaxRecords)break;all.Add(record);}
                if(all.Count>=MaxRecords)break;
                next=response.NextLink;continue;
            }
            if (doc.RootElement.ValueKind != JsonValueKind.Array)
                throw InvalidResponse("deSEC returned an rrsets response that is not an array.");

            int index = 0;
            foreach (JsonElement rrset in doc.RootElement.EnumerateArray())
            {
                if (all.Count >= MaxRecords)
                    break;
                ParseRrset(rrset, zoneId, zone, all, ref index);
            }

            if (all.Count >= MaxRecords)
                break;
            next = response.NextLink;
        }
        return SortRecords(all);
    }

    private void ParseRrset(JsonElement rrset, string zoneId, string zoneName, List<DnsRecordInfo> records, ref int index)
    {
        string type = NormalizeType(Str(rrset, "type"));
        string fqdn = Str(rrset, "name");
        string subname = Str(rrset, "subname");
        string name = NormalizeName(fqdn.Length > 0 ? fqdn : subname, zoneName);
        int ttl = OptionalInt(rrset, "ttl") ?? 0;
        string rrsetId = Str(rrset, "id");
        if (!rrset.TryGetProperty("records", out JsonElement values) || values.ValueKind != JsonValueKind.Array)
            return;

        foreach (JsonElement valueElement in values.EnumerateArray())
        {
            if (records.Count >= MaxRecords)
                return;
            string content = valueElement.ValueKind == JsonValueKind.String ? valueElement.GetString() ?? "" : valueElement.GetRawText();
            if (type == "TXT")
                content = UnquoteTxt(content);
            string id = rrsetId.Length > 0
                ? $"{rrsetId}:{index.ToString(CultureInfo.InvariantCulture)}"
                : $"{name}|{type}|{index.ToString(CultureInfo.InvariantCulture)}";
            records.Add(new DnsRecordInfo(Kind, zoneId, zoneName, id, type, name, content, ttl));
            index++;
        }
    }
}

internal sealed class BunnyDnsClient : DnsProviderClientBase
{
    private const int PageSize = 100;

    public BunnyDnsClient(string token, HttpMessageHandler? handler)
        : base(DnsProviderKind.Bunny, "Bunny DNS", token, null, "https://api.bunny.net/", "api.bunny.net", handler)
    {
    }

    protected override void ApplyAuthorization(HttpRequestMessage request) =>
        request.Headers.TryAddWithoutValidation("AccessKey", Token);

    public override async Task<IReadOnlyList<DnsZoneInfo>> ListZonesAsync(CancellationToken ct = default)
    {
        List<DnsZoneInfo> all = [];
        for (int page = 1; page <= MaxPages; page++)
        {
            DnsResponse response = await GetAsync($"dnszone?page={page}&perPage={PageSize}", ct);
            using JsonDocument doc = ParseJson(response.Body);
            if(TryParseNativeZones(response.Body,out IReadOnlyList<DnsZoneInfo> nativeZones))
            {
                foreach(DnsZoneInfo zone in nativeZones){if(all.Count>=MaxRecords)break;all.Add(zone);}
                if(all.Count>=MaxRecords||ZonesElement(doc.RootElement).GetArrayLength()<PageSize)break;
                continue;
            }
            JsonElement zones = ZonesElement(doc.RootElement);
            int count = zones.ValueKind == JsonValueKind.Array ? zones.GetArrayLength() : 0;

            foreach (JsonElement zone in zones.EnumerateArray())
            {
                if (all.Count >= MaxRecords)
                    break;
                string id = StrAny(zone, "Id", "id");
                string name = TrimDot(StrAny(zone, "Domain", "domain"));
                if (id.Length == 0 || name.Length == 0)
                    continue;

                List<string>? nameServers = null;
                foreach (string property in new[] { "Nameservers", "nameservers" })
                {
                    if (zone.TryGetProperty(property, out JsonElement servers) && servers.ValueKind == JsonValueKind.Array)
                    {
                        nameServers = servers.EnumerateArray()
                            .Where(s => s.ValueKind == JsonValueKind.String)
                            .Select(s => s.GetString() ?? "")
                            .Where(s => s.Length > 0)
                            .ToList();
                        if (nameServers.Count > 0)
                            break;
                        nameServers = null;
                    }
                }

                all.Add(new DnsZoneInfo(
                    Kind,
                    id,
                    name,
                    "",
                    false,
                    OptionalIntAny(zone, "Records", "records") ?? 0,
                    nameServers is { Count: > 0 } ? nameServers : null));
            }

            if (all.Count >= MaxRecords || count < PageSize || count == 0)
                break;
        }
        return all.OrderBy(z => z.Name, StringComparer.OrdinalIgnoreCase).ToList();
    }

    public override async Task<IReadOnlyList<DnsRecordInfo>> ListRecordsAsync(string zoneId, string zoneName, CancellationToken ct = default)
    {
        if (!IsSafeSegment(zoneId))
            throw new ArgumentException("Invalid Bunny DNS zone id.", nameof(zoneId));

        DnsResponse response = await GetAsync($"dnszone/{Uri.EscapeDataString(zoneId)}/records", ct);
        using JsonDocument doc = ParseJson(response.Body);
        if(TryParseNativeRecords(response.Body,zoneId,zoneName,out IReadOnlyList<DnsRecordInfo> nativeRecords))
            return SortRecords(nativeRecords.ToList());
        JsonElement records = RecordsElement(doc.RootElement);
        if (records.ValueKind != JsonValueKind.Array)
            throw InvalidResponse("Bunny DNS returned a records response that is not an array.");

        string zone = TrimDot(zoneName);
        List<DnsRecordInfo> all = [];
        int index = 0;
        foreach (JsonElement record in records.EnumerateArray())
        {
            if (all.Count >= MaxRecords)
                break;
            all.Add(ParseRecord(record, zoneId, zone, index++));
        }
        return SortRecords(all);
    }

    private DnsRecordInfo ParseRecord(JsonElement record, string zoneId, string zoneName, int index)
    {
        string type = ParseType(record);
        string name = NormalizeName(StrAny(record, "Name", "name"), zoneName);
        string content = StrAny(record, "Value", "value");
        if (type == "TXT")
            content = UnquoteTxt(content);
        string id = StrAny(record, "Id", "id");
        if (id.Length == 0)
            id = $"{name}|{type}|{index.ToString(CultureInfo.InvariantCulture)}";

        return new DnsRecordInfo(
            Kind,
            zoneId,
            zoneName,
            id,
            type,
            name,
            content,
            OptionalIntAny(record, "Ttl", "ttl") ?? 0,
            OptionalIntAny(record, "Priority", "priority"),
            false,
            BoolAny(record, "Disabled", "disabled"),
            OptionalIntAny(record, "Flags", "flags"),
            OptionalStringAny(record, "Tag", "tag"),
            OptionalIntAny(record, "Port", "port"),
            OptionalIntAny(record, "Weight", "weight"));
    }

    private static JsonElement ZonesElement(JsonElement root)
    {
        if (root.ValueKind == JsonValueKind.Array)
            return root;
        if (root.ValueKind == JsonValueKind.Object)
        {
            foreach (string property in new[] { "Items", "items", "Zones", "zones" })
            {
                if (root.TryGetProperty(property, out JsonElement items) && items.ValueKind == JsonValueKind.Array)
                    return items;
            }
        }
        throw new DnsProviderException(DnsProviderKind.Bunny, "Bunny DNS returned a zones response in an unexpected shape.");
    }

    private static JsonElement RecordsElement(JsonElement root)
    {
        if (root.ValueKind == JsonValueKind.Array)
            return root;
        if (root.ValueKind == JsonValueKind.Object
            && root.TryGetProperty("Items", out JsonElement items)
            && items.ValueKind == JsonValueKind.Array)
            return items;
        return root;
    }

    private static string ParseType(JsonElement record)
    {
        if (!record.TryGetProperty("Type", out JsonElement value) && !record.TryGetProperty("type", out value))
            return "";
        if (value.ValueKind == JsonValueKind.Number && value.TryGetInt32(out int number))
            return MapType(number);
        if (value.ValueKind == JsonValueKind.String)
        {
            string text = value.GetString() ?? "";
            if (int.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out number))
                return MapType(number);
            return NormalizeType(text);
        }
        return "";
    }

    private static string MapType(int type) => type switch
    {
        0 => "A",
        1 => "AAAA",
        2 => "CNAME",
        3 => "TXT",
        4 => "MX",
        8 => "SRV",
        9 => "CAA",
        10 => "PTR",
        12 => "NS",
        _ => "TYPE" + type.ToString(CultureInfo.InvariantCulture)
    };
}
