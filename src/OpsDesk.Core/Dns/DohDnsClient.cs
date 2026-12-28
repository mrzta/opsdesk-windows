using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using OpsDesk.Core.NativeInterop;

namespace OpsDesk.Core.Dns;

/// <summary>Raised when a caller asks for a resolver that is not one of the fixed DoH providers.</summary>
public sealed class DnsResolverNotSupportedException : NotSupportedException
{
    public DnsResolverNotSupportedException(string resolver)
        : base($"Resolver '{resolver}' is not supported. Supported resolvers: 1.1.1.1, 8.8.8.8, 9.9.9.9.")
    {
    }
}

/// <summary>
/// Bounded DNS-over-HTTPS JSON client for Cloudflare, Google and Quad9.
/// Only HTTPS GET requests are sent, redirects are never followed and unknown resolvers fail
/// explicitly instead of being mapped to a public resolver.
/// </summary>
public sealed class DohDnsClient : IDnsQueryClient, IDisposable
{
    public const int DefaultMaxResponseBytes = DnsAuditLimits.MaxDohResponseBytes;

    public static readonly TimeSpan DefaultTimeout = DnsAuditLimits.QueryTimeout;

    public static readonly IReadOnlyList<string> SupportedResolvers = ["1.1.1.1", "8.8.8.8", "9.9.9.9"];

    private static readonly Dictionary<string, Uri> Endpoints = new(StringComparer.OrdinalIgnoreCase)
    {
        ["1.1.1.1"] = new Uri("https://cloudflare-dns.com/dns-query"),
        ["cloudflare"] = new Uri("https://cloudflare-dns.com/dns-query"),
        ["cloudflare-dns.com"] = new Uri("https://cloudflare-dns.com/dns-query"),
        ["8.8.8.8"] = new Uri("https://dns.google/resolve"),
        ["google"] = new Uri("https://dns.google/resolve"),
        ["dns.google"] = new Uri("https://dns.google/resolve"),
        ["9.9.9.9"] = new Uri("https://dns.quad9.net/dns-query"),
        ["quad9"] = new Uri("https://dns.quad9.net/dns-query"),
        ["dns.quad9.net"] = new Uri("https://dns.quad9.net/dns-query")
    };

    private static readonly Dictionary<int, string> TypeCodes = new()
    {
        [1] = "A",
        [2] = "NS",
        [5] = "CNAME",
        [6] = "SOA",
        [12] = "PTR",
        [13] = "HINFO",
        [15] = "MX",
        [16] = "TXT",
        [17] = "RP",
        [18] = "AFSDB",
        [24] = "SIG",
        [25] = "KEY",
        [28] = "AAAA",
        [29] = "LOC",
        [33] = "SRV",
        [35] = "NAPTR",
        [36] = "KX",
        [37] = "CERT",
        [39] = "DNAME",
        [42] = "APL",
        [43] = "DS",
        [44] = "SSHFP",
        [45] = "IPSECKEY",
        [46] = "RRSIG",
        [47] = "NSEC",
        [48] = "DNSKEY",
        [49] = "DHCID",
        [50] = "NSEC3",
        [51] = "NSEC3PARAM",
        [52] = "TLSA",
        [53] = "SMIMEA",
        [55] = "HIP",
        [59] = "CDS",
        [60] = "CDNSKEY",
        [61] = "OPENPGPKEY",
        [62] = "CSYNC",
        [63] = "ZONEMD",
        [64] = "SVCB",
        [65] = "HTTPS",
        [99] = "SPF",
        [108] = "EUI48",
        [109] = "EUI64",
        [249] = "TKEY",
        [250] = "TSIG",
        [251] = "IXFR",
        [252] = "AXFR",
        [255] = "ANY",
        [256] = "URI",
        [257] = "CAA",
        [259] = "DOA"
    };

    private readonly HttpClient _http;
    private readonly int _maxResponseBytes;

    public DohDnsClient(
        HttpMessageHandler? handler = null,
        TimeSpan? timeout = null,
        int maxResponseBytes = DefaultMaxResponseBytes)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxResponseBytes);
        TimeSpan effectiveTimeout = timeout ?? DefaultTimeout;
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(effectiveTimeout, TimeSpan.Zero, nameof(timeout));

        _http = new HttpClient(handler ?? CreateHandler(), disposeHandler: handler is null)
        {
            Timeout = effectiveTimeout
        };
        _maxResponseBytes = maxResponseBytes;
    }

    public async Task<DnsQueryResult> QueryAsync(
        string name,
        string type,
        string? resolver = null,
        CancellationToken ct = default)
    {
        string queryName = NormalizeQueryName(name);
        string queryType = NormalizeQueryType(type);
        Uri endpoint = ResolveEndpoint(resolver);

        string url = $"{endpoint.AbsoluteUri}?name={Uri.EscapeDataString(queryName)}&type={Uri.EscapeDataString(queryType)}";
        string? lastError = null;

        for (int attempt = 0; attempt < 2; attempt++)
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(url));
                request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/dns-json"));

                using HttpResponseMessage response = await _http
                    .SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct)
                    .ConfigureAwait(false);

                if (IsRedirect(response.StatusCode))
                    return Failure(queryName, queryType, "redirects are not followed");

                if (!response.IsSuccessStatusCode)
                {
                    lastError = $"HTTP {(int)response.StatusCode} {response.ReasonPhrase}".TrimEnd();
                    if (IsTransient(response.StatusCode)) continue;
                    return Failure(queryName, queryType, lastError);
                }

                byte[] body;
                try
                {
                    body = await ReadCappedAsync(response.Content, _maxResponseBytes, ct).ConfigureAwait(false);
                }
                catch (DnsResponseTooLargeException)
                {
                    return Failure(queryName, queryType, $"response exceeded {_maxResponseBytes} bytes");
                }

                return Parse(queryName, queryType, body);
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                lastError = "query timed out";
            }
            catch (HttpRequestException ex)
            {
                lastError = ex.Message;
            }
        }

        return Failure(queryName, queryType, lastError ?? "query failed");
    }

    public void Dispose()
    {
        _http.Dispose();
        GC.SuppressFinalize(this);
    }

    internal static string NormalizeQueryType(string? type)
    {
        if (RustCore.TryNormalizeDnsType(type, out string nativeType))
            return nativeType;

        string value = (type ?? "").Trim().ToUpperInvariant();
        if (value.Length is 0 or > 16)
            throw new ArgumentException("DNS record type is not valid.", nameof(type));
        foreach (char c in value)
        {
            if (!char.IsAsciiLetterOrDigit(c))
                throw new ArgumentException("DNS record type is not valid.", nameof(type));
        }

        if (value is "ANY" or "AXFR" or "IXFR" or "MAILA" or "MAILB")
            throw new ArgumentException($"{value} queries are not allowed; use a specific record type.", nameof(type));

        return value;
    }

    internal static string NormalizeQueryName(string? name)
    {
        if (RustCore.TryNormalizeDnsName(name, out string nativeName))
            return nativeName;

        string value = (name ?? "").Trim().TrimEnd('.').ToLowerInvariant();
        if (value.Length is 0 or > 253)
            throw new ArgumentException("DNS name is not valid.", nameof(name));
        if (IPAddress.TryParse(value, out _))
            throw new ArgumentException("DNS name must not be an IP literal.", nameof(name));

        foreach (string label in value.Split('.'))
        {
            if (label.Length is 0 or > 63)
                throw new ArgumentException("DNS name has an invalid label.", nameof(name));
            foreach (char c in label)
            {
                if (!char.IsAsciiLetterOrDigit(c) && c != '-' && c != '_')
                    throw new ArgumentException("DNS name has an invalid character.", nameof(name));
            }
        }

        return value;
    }

    internal static Uri ResolveEndpoint(string? resolver)
    {
        string key = string.IsNullOrWhiteSpace(resolver) ? "1.1.1.1" : resolver.Trim();
        if (Endpoints.TryGetValue(key, out Uri? endpoint)) return endpoint;
        throw new DnsResolverNotSupportedException(key);
    }

    private static DnsQueryResult Parse(string name, string type, byte[] body)
    {
        string? nativeJson = RustCore.ParseDohResponse(name, type, System.Text.Encoding.UTF8.GetString(body));
        if (!string.IsNullOrWhiteSpace(nativeJson))
        {
            try
            {
                using JsonDocument document = JsonDocument.Parse(nativeJson);
                JsonElement root = document.RootElement;
                int status = root.TryGetProperty("status", out JsonElement s) && s.TryGetInt32(out int code) ? code : -1;
                bool authoritative = root.TryGetProperty("authoritative", out JsonElement aa) && aa.ValueKind == JsonValueKind.True;
                bool authenticated = root.TryGetProperty("authenticated", out JsonElement ad) && ad.ValueKind == JsonValueKind.True;
                string? error = root.TryGetProperty("error", out JsonElement e) && e.ValueKind == JsonValueKind.String ? e.GetString() : null;
                IReadOnlyList<DnsAnswer> answers = ParseNativeAnswers(root, "answers", name);
                IReadOnlyList<DnsAnswer> authority = ParseNativeAnswers(root, "authority", name);
                return new DnsQueryResult(name, type, status, authoritative, authenticated, answers, authority, error);
            }
            catch (JsonException) { }
        }

        try
        {
            using JsonDocument document = JsonDocument.Parse(body);
            JsonElement root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
                return Failure(name, type, "invalid DoH JSON response");

            int status = GetInt(root, "Status") ?? -1;
            if (status is < 0 or > 15)
                return Failure(name, type, "DoH response has no valid DNS status");

            bool authoritative = GetBool(root, "AA");
            bool authenticated = GetBool(root, "AD");
            IReadOnlyList<DnsAnswer> answers = ParseAnswers(root, "Answer", name);
            IReadOnlyList<DnsAnswer> authority = ParseAnswers(root, "Authority", name);

            return new DnsQueryResult(name, type, status, authoritative, authenticated, answers, authority);
        }
        catch (JsonException)
        {
            return Failure(name, type, "invalid DoH JSON response");
        }
    }

    private static IReadOnlyList<DnsAnswer> ParseNativeAnswers(JsonElement root, string property, string fallbackName)
    {
        if (!root.TryGetProperty(property, out JsonElement array) || array.ValueKind != JsonValueKind.Array)
            return [];
        var answers = new List<DnsAnswer>();
        foreach (JsonElement item in array.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Object) continue;
            string answerName = item.TryGetProperty("name", out JsonElement n) && n.ValueKind == JsonValueKind.String
                ? n.GetString() ?? fallbackName : fallbackName;
            string answerType = item.TryGetProperty("type", out JsonElement t) && t.ValueKind == JsonValueKind.String
                ? t.GetString() ?? "UNKNOWN" : "UNKNOWN";
            int ttl = item.TryGetProperty("ttl", out JsonElement ttlElement) && ttlElement.TryGetInt32(out int ttlValue)
                ? ttlValue : 0;
            string? data = item.TryGetProperty("data", out JsonElement d) && d.ValueKind == JsonValueKind.String
                ? d.GetString() : null;
            if (data is not null) answers.Add(new DnsAnswer(answerName, answerType, ttl, data));
        }
        return answers;
    }

    private static IReadOnlyList<DnsAnswer> ParseAnswers(JsonElement root, string property, string fallbackName)
    {
        if (!TryGetProperty(root, property, out JsonElement array) || array.ValueKind != JsonValueKind.Array)
            return [];

        var answers = new List<DnsAnswer>();
        foreach (JsonElement item in array.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Object) continue;

            string answerName = GetString(item, "name") ?? fallbackName;
            string answerType = ParseAnswerType(item);
            int ttl = GetInt(item, "TTL") ?? GetInt(item, "ttl") ?? 0;
            string? data = GetString(item, "data");
            if (data is null) continue;
            answers.Add(new DnsAnswer(answerName, answerType, ttl, data));
        }

        return answers;
    }

    private static string ParseAnswerType(JsonElement item)
    {
        if (!TryGetProperty(item, "type", out JsonElement value)) return "UNKNOWN";
        if (value.ValueKind == JsonValueKind.Number && value.TryGetInt32(out int numeric))
            return TypeCodes.TryGetValue(numeric, out string? mapped) ? mapped : $"TYPE{numeric}";
        if (value.ValueKind == JsonValueKind.String)
        {
            string? text = value.GetString()?.Trim().ToUpperInvariant();
            if (string.IsNullOrEmpty(text)) return "UNKNOWN";
            if (int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out int code))
                return TypeCodes.TryGetValue(code, out string? mapped) ? mapped : $"TYPE{code}";
            return text;
        }

        return "UNKNOWN";
    }

    private static bool TryGetProperty(JsonElement element, string name, out JsonElement value)
    {
        foreach (JsonProperty property in element.EnumerateObject())
        {
            if (string.Equals(property.Name, name, StringComparison.OrdinalIgnoreCase))
            {
                value = property.Value;
                return true;
            }
        }

        value = default;
        return false;
    }

    private static string? GetString(JsonElement element, string name)
    {
        if (!TryGetProperty(element, name, out JsonElement value)) return null;
        return value.ValueKind == JsonValueKind.String ? value.GetString() : null;
    }

    private static int? GetInt(JsonElement element, string name)
    {
        if (!TryGetProperty(element, name, out JsonElement value)) return null;
        if (value.ValueKind == JsonValueKind.Number && value.TryGetInt32(out int number)) return number;
        if (value.ValueKind == JsonValueKind.String &&
            int.TryParse(value.GetString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsed))
            return parsed;
        return null;
    }

    private static bool GetBool(JsonElement element, string name)
    {
        if (!TryGetProperty(element, name, out JsonElement value)) return false;
        return value.ValueKind switch
        {
            JsonValueKind.True => true,
            JsonValueKind.False => false,
            JsonValueKind.Number => value.TryGetInt32(out int number) && number != 0,
            JsonValueKind.String => bool.TryParse(value.GetString(), out bool parsed) && parsed,
            _ => false
        };
    }

    private static bool IsRedirect(HttpStatusCode code) =>
        code is HttpStatusCode.MovedPermanently or HttpStatusCode.Found or HttpStatusCode.SeeOther
            or HttpStatusCode.TemporaryRedirect or HttpStatusCode.PermanentRedirect
            or HttpStatusCode.MultipleChoices;

    private static bool IsTransient(HttpStatusCode code) =>
        (int)code >= 500 || code is HttpStatusCode.TooManyRequests or HttpStatusCode.RequestTimeout;

    private static DnsQueryResult Failure(string name, string type, string error) =>
        new(name, type, -1, false, false, [], [], error);

    private static SocketsHttpHandler CreateHandler() => new()
    {
        AllowAutoRedirect = false,
        UseCookies = false,
        AutomaticDecompression = System.Net.DecompressionMethods.GZip | System.Net.DecompressionMethods.Deflate,
        ConnectTimeout = DefaultTimeout,
        PooledConnectionLifetime = TimeSpan.FromMinutes(2),
        PooledConnectionIdleTimeout = TimeSpan.FromMinutes(1)
    };

    private static async Task<byte[]> ReadCappedAsync(HttpContent content, int maxBytes, CancellationToken ct)
    {
        if (content.Headers.ContentLength is long length && length > maxBytes)
            throw new DnsResponseTooLargeException();

        await using Stream stream = await content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        using var buffer = new MemoryStream();
        byte[] chunk = new byte[16 * 1024];
        int total = 0;
        int read;
        while ((read = await stream.ReadAsync(chunk, ct).ConfigureAwait(false)) > 0)
        {
            total += read;
            if (total > maxBytes) throw new DnsResponseTooLargeException();
            buffer.Write(chunk, 0, read);
        }

        return buffer.ToArray();
    }

    private sealed class DnsResponseTooLargeException : Exception;
}
