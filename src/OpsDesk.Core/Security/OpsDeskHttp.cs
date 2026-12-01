using System.Net;

namespace OpsDesk.Core.Security;

/// <summary>
/// Provides pooled <see cref="HttpClient"/> instances backed by a shared <see cref="SocketsHttpHandler"/>
/// with finite connection lifetime so callers avoid socket exhaustion and stale DNS entries.
/// Cookies are disabled and redirects are followed by <see cref="SafeRedirectHandler"/>.
/// </summary>
public static class OpsDeskHttp
{
    private static readonly SafeRedirectHandler SharedHandler = new(new SocketsHttpHandler
    {
        PooledConnectionLifetime = TimeSpan.FromMinutes(2),
        PooledConnectionIdleTimeout = TimeSpan.FromMinutes(1),
        AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate,
        UseCookies = false,
        AllowAutoRedirect = false
    });

    public static HttpClient CreateClient(TimeSpan timeout) =>
        new(SharedHandler, disposeHandler: false)
        {
            Timeout = timeout
        };
}

/// <summary>
/// Follows redirects manually: never downgrades HTTPS to HTTP and drops Authorization and any custom
/// headers (API keys) when a redirect leaves the original host.
/// </summary>
public sealed class SafeRedirectHandler : DelegatingHandler
{
    private const int MaxRedirects = 10;

    private static readonly HashSet<string> CrossHostSafeHeaders = new(StringComparer.OrdinalIgnoreCase)
    {
        "Accept", "Accept-Encoding", "Accept-Language", "User-Agent"
    };

    public SafeRedirectHandler(HttpMessageHandler inner) : base(inner) { }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        HttpResponseMessage response = await base.SendAsync(request, cancellationToken).ConfigureAwait(false);
        HttpRequestMessage current = request;

        try
        {
            for (int hop = 0; ; hop++)
            {
                if (!IsRedirect(response.StatusCode) || response.Headers.Location is not Uri location)
                    return response;

                if (hop >= MaxRedirects)
                {
                    response.Dispose();
                    throw new HttpRequestException("Too many redirects.");
                }

                Uri origin = current.RequestUri!;
                Uri target = location.IsAbsoluteUri ? location : new Uri(origin, location);

                if (origin.Scheme == Uri.UriSchemeHttps && target.Scheme != Uri.UriSchemeHttps)
                {
                    response.Dispose();
                    throw new HttpRequestException("Refusing to follow a redirect from HTTPS to a non-HTTPS URL.");
                }
                if (target.Scheme != Uri.UriSchemeHttps && target.Scheme != Uri.UriSchemeHttp)
                {
                    response.Dispose();
                    throw new HttpRequestException("Refusing to follow a redirect to an unsupported URL scheme.");
                }

                bool keepMethod = response.StatusCode is HttpStatusCode.TemporaryRedirect or HttpStatusCode.PermanentRedirect;
                bool sameHost = string.Equals(origin.Host, target.Host, StringComparison.OrdinalIgnoreCase) &&
                                origin.Port == target.Port;
                HttpMethod method = keepMethod || current.Method == HttpMethod.Head ? current.Method : HttpMethod.Get;

                var next = new HttpRequestMessage(method, target) { Version = current.Version };
                if (keepMethod && sameHost) next.Content = current.Content;

                foreach (var header in current.Headers)
                {
                    if (sameHost || CrossHostSafeHeaders.Contains(header.Key))
                        next.Headers.TryAddWithoutValidation(header.Key, header.Value);
                }

                response.Dispose();
                if (!ReferenceEquals(current, request))
                {
                    current.Content = null; // now owned by next (or the caller)
                    current.Dispose();
                }
                current = next;
                response = await base.SendAsync(current, cancellationToken).ConfigureAwait(false);
            }
        }
        catch
        {
            if (!ReferenceEquals(current, request))
            {
                current.Content = null;
                current.Dispose();
            }
            throw;
        }
    }

    private static bool IsRedirect(HttpStatusCode code) =>
        code is HttpStatusCode.MovedPermanently or HttpStatusCode.Found or HttpStatusCode.SeeOther
            or HttpStatusCode.TemporaryRedirect or HttpStatusCode.PermanentRedirect;
}
