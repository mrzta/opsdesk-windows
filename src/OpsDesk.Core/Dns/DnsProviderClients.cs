using System.Net;
using System.Net.Http.Headers;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization.Metadata;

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
            DnsProviderKind.Cloudflare => new DnsProviderClient(kind, "Cloudflare", "https://api.cloudflare.com/client/v4/",
                [accessToken], Bearer(accessToken), handler),
            DnsProviderKind.DigitalOcean => new DnsProviderClient(kind, "DigitalOcean", "https://api.digitalocean.com/v2/",
                [accessToken], Bearer(accessToken), handler),
            DnsProviderKind.Hetzner => new DnsProviderClient(kind, "Hetzner Cloud", "https://api.hetzner.cloud/v1/",
                [accessToken], Bearer(accessToken), handler),
            DnsProviderKind.Porkbun => new DnsProviderClient(kind, "Porkbun", "https://api.porkbun.com/api/json/v3/",
                [accessToken, second!], [("X-API-Key", accessToken), ("X-Secret-API-Key", second!)], handler),
            DnsProviderKind.Desec => new DnsProviderClient(kind, "deSEC", "https://desec.io/api/v1/",
                [accessToken], [("Authorization", "Token " + accessToken)], handler),
            DnsProviderKind.Bunny => new DnsProviderClient(kind, "Bunny DNS", "https://api.bunny.net/",
                [accessToken], [("AccessKey", accessToken)], handler),
            _ => throw new ArgumentOutOfRangeException(nameof(kind), kind, "Unsupported DNS provider.")
        };
    }

    private static (string, string)[] Bearer(string token) => [("Authorization", "Bearer " + token)];
}

/// <summary>
/// GET-only transport for every provider: 10 second deadline and safe redirects. The Rust core
/// chooses the pages, reads them and enforces the page and record limits.
/// </summary>
internal sealed class DnsProviderClient : IDnsProviderClient
{
    private const int RequestTimeoutSeconds = 10;

    private readonly HttpClient _http;
    private readonly string _allowedHost;
    private readonly string[] _secrets;
    private readonly (string Name, string Value)[] _headers;

    internal DnsProviderClient(
        DnsProviderKind kind,
        string label,
        string baseAddress,
        string[] secrets,
        (string Name, string Value)[] headers,
        HttpMessageHandler? handler)
    {
        Kind = kind;
        Label = label;
        _secrets = secrets;
        _headers = headers;
        var address = new Uri(baseAddress, UriKind.Absolute);
        _allowedHost = address.Host;

        HttpMessageHandler inner = handler ?? new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate,
            ConnectTimeout = TimeSpan.FromSeconds(RequestTimeoutSeconds)
        };

        _http = new HttpClient(new DnsRedirectGuard(kind, label, _allowedHost, inner), disposeHandler: true)
        {
            BaseAddress = address,
            Timeout = TimeSpan.FromSeconds(RequestTimeoutSeconds)
        };
    }

    public DnsProviderKind Kind { get; }

    private string Label { get; }

    public Task<IReadOnlyList<DnsZoneInfo>> ListZonesAsync(CancellationToken ct = default) =>
        ListAsync(new() { ["operation"] = "zones" }, DnsCoreJson.Default.ZonePage, DnsCoreJson.Default.IReadOnlyListDnsZoneInfo, ct);

    public Task<IReadOnlyList<DnsRecordInfo>> ListRecordsAsync(string zoneId, string zoneName, CancellationToken ct = default) =>
        ListAsync(new() { ["operation"] = "records", ["zoneId"] = zoneId, ["zoneName"] = zoneName },
            DnsCoreJson.Default.RecordPage, DnsCoreJson.Default.IReadOnlyListDnsRecordInfo, ct);

    private async Task<IReadOnlyList<T>> ListAsync<T>(
        JsonObject args,
        JsonTypeInfo<DnsProviderPage<T>> pageType,
        JsonTypeInfo<IReadOnlyList<T>> listType,
        CancellationToken ct)
    {
        args["provider"] = Kind.ToString();
        args["label"] = Label;
        var all = new List<T>();
        for (int number = 0; ; number++)
        {
            args["page"] = number;
            args["known"] = all.Count;
            DnsProviderPage<T> page;
            try
            {
                page = DnsCore.Call("providerPage", args, pageType)!;
            }
            catch (DnsCoreException ex)
            {
                // Its message can echo a response body, so it is cleaned and not attached.
                throw new DnsProviderException(Kind, Sanitize(ex.Message));
            }
            all.AddRange(page.Items);
            if (page.Url is not { } url) break;
            DnsResponse response = await GetAsync(url, ct).ConfigureAwait(false);
            args["body"] = response.Body;
            args["nextLink"] = response.NextLink;
            args["start"] = page.Start;
        }
        return DnsCore.Call("providerSort", new() { ["items"] = DnsCore.Node(all, listType) }, listType)!;
    }

    private async Task<DnsResponse> GetAsync(string url, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        foreach ((string name, string value) in _headers) request.Headers.TryAddWithoutValidation(name, value);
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

    private string Sanitize(string text) =>
        DnsCore.Text("providerRedact", new() { ["value"] = text, ["secrets"] = DnsCore.Strings(_secrets) });

    private DnsProviderException CreateHttpError(HttpStatusCode status, string body) =>
        new(Kind, DnsCore.Text("providerError", new()
        {
            ["label"] = Label,
            ["status"] = (int)status,
            ["body"] = body,
            ["secrets"] = DnsCore.Strings(_secrets)
        }), status);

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
                    throw new DnsProviderException(Kind, $"{Label} returned an invalid pagination link.");
                if (next.Scheme != Uri.UriSchemeHttps || !next.Host.Equals(_allowedHost, StringComparison.OrdinalIgnoreCase))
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

    public void Dispose() => _http.Dispose();
}

/// <summary>One response body plus an optional Link rel=next target.</summary>
internal readonly record struct DnsResponse(string Body, string? NextLink);

/// <summary>Follows only HTTPS redirects whose target host is the provider's own.</summary>
internal sealed class DnsRedirectGuard : DelegatingHandler
{
    private const int MaxRedirects = 5;

    private readonly DnsProviderKind _kind;
    private readonly string _label;
    private readonly string _allowedHost;

    public DnsRedirectGuard(DnsProviderKind kind, string label, string allowedHost, HttpMessageHandler inner)
        : base(inner)
    {
        _kind = kind;
        _label = label;
        _allowedHost = allowedHost;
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
            if (target.Scheme != Uri.UriSchemeHttps || !target.Host.Equals(_allowedHost, StringComparison.OrdinalIgnoreCase))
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
