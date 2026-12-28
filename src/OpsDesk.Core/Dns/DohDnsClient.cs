using System.Net;
using System.Net.Http.Headers;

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
        DnsDohRequest query = DnsCore.Call("dohRequest",
            new() { ["name"] = name, ["type"] = type, ["resolver"] = resolver }, DnsCoreJson.Default.DnsDohRequest)!;
        if (query.Unsupported is { } unsupported) throw new DnsResolverNotSupportedException(unsupported);
        (string queryName, string queryType) = (query.Name, query.Type);
        string? lastError = null;

        for (int attempt = 0; attempt < 2; attempt++)
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(query.Url));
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

    private static DnsQueryResult Parse(string name, string type, byte[] body) =>
        DnsCore.Call("dohResponse", new()
        {
            ["name"] = name,
            ["type"] = type,
            ["body"] = System.Text.Encoding.UTF8.GetString(body)
        }, DnsCoreJson.Default.DnsQueryResult)!;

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
