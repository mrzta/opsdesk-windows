using System.Net;
using System.Net.Http.Headers;
using System.Text;

namespace OpsDesk.Core.Dns;

/// <summary>
/// Read-only DNS and email posture audit. Every check is observational: no DNS zone is
/// modified, no report is sent and no URL taken from DMARC, TLS-RPT or CAA is fetched.
/// The Rust core decides what to look up and rates the answers.
/// </summary>
public sealed class DnsAuditEngine : IDisposable
{
    private readonly IDnsQueryClient _dns;
    private readonly HttpClient _http;
    private readonly TimeSpan _httpTimeout;

    public DnsAuditEngine(
        IDnsQueryClient dns,
        HttpMessageHandler? httpHandler = null,
        TimeSpan? httpTimeout = null)
    {
        _dns = dns ?? throw new ArgumentNullException(nameof(dns));
        _httpTimeout = httpTimeout ?? DnsAuditLimits.HttpTimeout;
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(_httpTimeout, TimeSpan.Zero, nameof(httpTimeout));

        _http = new HttpClient(httpHandler ?? CreateHttpHandler(), disposeHandler: httpHandler is null)
        {
            Timeout = Timeout.InfiniteTimeSpan
        };
    }

    public async Task<DnsDomainAudit> AuditDomainAsync(
        string domain,
        DnsAuditOptions? options = null,
        CancellationToken ct = default)
    {
        options ??= new DnsAuditOptions();
        // The deadline of the current web request; redirects share it.
        CancellationTokenSource? deadline = null;
        try
        {
            return await DnsCore.RunAsync(
                "audit",
                new()
                {
                    ["domain"] = domain,
                    ["mailIp"] = options.MailIp,
                    ["dkimSelectors"] = DnsCore.Strings(options.DkimSelectors),
                    ["dnsblZones"] = DnsCore.Strings(options.DnsblZones),
                    ["includeRdap"] = options.IncludeRdap,
                    ["timeoutSeconds"] = _httpTimeout.TotalSeconds
                },
                DnsCoreJson.Default.DnsDomainAudit,
                query => _dns.QueryAsync(query.Name, query.Type, null, ct),
                request =>
                {
                    if (deadline is null || !request.SameDeadline)
                    {
                        deadline?.Dispose();
                        deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
                        deadline.CancelAfter(_httpTimeout);
                    }
                    return FetchAsync(request, deadline.Token, ct);
                },
                keepPartial: false).ConfigureAwait(false);
        }
        finally
        {
            deadline?.Dispose();
        }
    }

    /// <summary>
    /// Weighted posture score in the range 0-100. Unknown checks are excluded; warnings
    /// receive half credit and failures receive none.
    /// </summary>
    public static int ComputeScore(IReadOnlyList<DnsCheckResult> checks)
    {
        ArgumentNullException.ThrowIfNull(checks);
        return DnsCore.Call("auditScore",
            new() { ["checks"] = DnsCore.Node(checks, DnsCoreJson.Default.IReadOnlyListDnsCheckResult) },
            DnsCoreJson.Default.Int32);
    }

    public void Dispose()
    {
        _http.Dispose();
        GC.SuppressFinalize(this);
    }

    /// <summary>One HTTPS GET. Redirects are reported, never followed here.</summary>
    private async Task<DnsCoreFetchReply> FetchAsync(DnsCoreFetch fetch, CancellationToken deadline, CancellationToken ct)
    {
        Uri url = fetch.Base is { } origin ? new Uri(new Uri(origin), fetch.Url) : new Uri(fetch.Url);
        if (url.Scheme != Uri.UriSchemeHttps || url.UserInfo.Length > 0)
            return new() { Blocked = "Only HTTPS addresses without a user name are requested." };
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, url);
            foreach (string type in fetch.Accept) request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue(type));
            using HttpResponseMessage response = await _http
                .SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline)
                .ConfigureAwait(false);

            byte[] body = response.IsSuccessStatusCode
                ? await ReadCappedAsync(response.Content, fetch.MaxBytes, deadline).ConfigureAwait(false)
                : [];
            return new()
            {
                Status = (int)response.StatusCode,
                Url = url.AbsoluteUri,
                Location = response.Headers.Location?.OriginalString,
                Body = Encoding.UTF8.GetString(body)
            };
        }
        catch (DnsResponseTooLargeException) { return new() { TooLarge = true }; }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return new() { TimedOut = true }; }
        catch (HttpRequestException ex) { return new() { Failed = ex.Message }; }
        catch (IOException) { return new(); }
    }

    private static SocketsHttpHandler CreateHttpHandler() => new()
    {
        AllowAutoRedirect = false,
        UseCookies = false,
        AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate,
        ConnectTimeout = DnsAuditLimits.HttpTimeout,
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
