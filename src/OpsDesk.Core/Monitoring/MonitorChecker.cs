using System.Diagnostics;
using System.Net.NetworkInformation;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;

namespace OpsDesk.Core.Monitoring;

/// <summary>Runs a single probe. Never throws: every failure becomes an unsuccessful <see cref="CheckResult"/>.</summary>
public static class MonitorChecker
{
    public static async Task<CheckResult> RunAsync(MonitorDefinition def, CancellationToken ct = default)
    {
        Stopwatch sw = Stopwatch.StartNew();
        using CancellationTokenSource timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(Math.Clamp(def.TimeoutSeconds, 1, 120)));

        try
        {
            return def.Kind switch
            {
                MonitorKind.Http or MonitorKind.Keyword => await CheckHttpAsync(def, sw, timeout.Token),
                MonitorKind.Tcp => await CheckTcpAsync(def, sw, timeout.Token),
                MonitorKind.Ping => await CheckPingAsync(def, sw, timeout.Token),
                MonitorKind.Certificate => await CheckCertificateAsync(def, sw, timeout.Token),
                MonitorKind.Dns => await CheckDnsAsync(def, sw, timeout.Token),
                _ => Fail(sw, "Unknown monitor type")
            };
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return Fail(sw, $"Timed out after {def.TimeoutSeconds}s");
        }
        catch (Exception ex)
        {
            return Fail(sw, ex.InnerException?.Message ?? ex.Message);
        }
    }

    private static CheckResult Ok(Stopwatch sw, string message, int? certDays = null) =>
        new(DateTimeOffset.UtcNow, true, (int)sw.ElapsedMilliseconds, message, certDays);

    private static CheckResult Fail(Stopwatch sw, string message, int? certDays = null) =>
        new(DateTimeOffset.UtcNow, false, (int)sw.ElapsedMilliseconds, message, certDays);

    private static async Task<CheckResult> CheckHttpAsync(MonitorDefinition def, Stopwatch sw, CancellationToken ct)
    {
        if (!Uri.TryCreate(def.Target, UriKind.Absolute, out Uri? uri) || uri.Scheme is not ("http" or "https"))
            return Fail(sw, "Invalid URL");

        if (def.Kind == MonitorKind.Keyword && string.IsNullOrWhiteSpace(def.Keyword))
            return Fail(sw, "Keyword monitor has no keyword configured");

        HttpClient client = def.FollowRedirects ? SharedHttp : NoRedirectHttp;
        using var request = new HttpRequestMessage(def.Method.Equals("HEAD", StringComparison.OrdinalIgnoreCase) && def.Kind != MonitorKind.Keyword ? HttpMethod.Head : HttpMethod.Get, uri);
        using HttpResponseMessage response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
        int status = (int)response.StatusCode;
        Uri? finalUri = response.RequestMessage?.RequestUri ?? uri;
        int? days = finalUri.Scheme == Uri.UriSchemeHttps && SeenCertExpiry.TryGetValue((NormalizeHostKey(finalUri.Host), finalUri.Port), out DateTime e)
            ? (int)Math.Floor((e - DateTime.UtcNow).TotalDays)
            : null;
        string headers = KeyHeaders(response);

        bool statusOk = def.ExpectedStatus > 0 ? status == def.ExpectedStatus : status is >= 200 and < 400;
        if (!statusOk) return Fail(sw, $"HTTP {status} {response.ReasonPhrase}", days) with { HttpStatus = status, Detail = headers };

        if (def.Kind == MonitorKind.Keyword)
        {
            string body = await ReadLimitedAsync(response, ct);
            string detail = headers + "\n\n" + (body.Length > 500 ? body[..500] : body);
            bool found = body.Contains(def.Keyword, StringComparison.OrdinalIgnoreCase);
            if (found == def.KeywordAbsent)
                return Fail(sw, def.KeywordAbsent ? $"HTTP {status}, keyword \"{def.Keyword}\" present" : $"HTTP {status}, keyword \"{def.Keyword}\" not found", days) with { HttpStatus = status, Detail = detail };
            return Ok(sw, $"HTTP {status}", days) with { HttpStatus = status, Detail = detail };
        }

        return Ok(sw, $"HTTP {status}", days) with { HttpStatus = status, Detail = headers };
    }

    /// <summary>A few response headers worth showing (never cookies or auth).</summary>
    private static string KeyHeaders(HttpResponseMessage r)
    {
        var lines = new List<string>();
        foreach (string name in new[] { "Server", "Content-Type", "Content-Length", "Location", "Cache-Control" })
        {
            if (r.Headers.TryGetValues(name, out var v) || r.Content.Headers.TryGetValues(name, out v))
                lines.Add($"{name.ToLowerInvariant()}: {string.Join(", ", v)}");
        }
        return string.Join("\n", lines);
    }

    private static async Task<CheckResult> CheckDnsAsync(MonitorDefinition def, Stopwatch sw, CancellationToken ct)
    {
        string name = def.Target.Trim();
        if (name.Length == 0 || name.Length > 253) return Fail(sw, "Invalid name");
        System.Net.IPAddress[] addresses = await System.Net.Dns.GetHostAddressesAsync(name, ct);
        if (addresses.Length == 0) return Fail(sw, "Name did not resolve");
        string first = addresses[0].ToString();
        if (!string.IsNullOrWhiteSpace(def.DnsExpected) && !addresses.Any(a => a.ToString().Equals(def.DnsExpected.Trim(), StringComparison.OrdinalIgnoreCase)))
            return Fail(sw, $"Resolves to {first}, expected {def.DnsExpected.Trim()}") with { Detail = string.Join(", ", addresses.Select(a => a.ToString())) };
        return Ok(sw, $"Resolves to {first}") with { Detail = string.Join(", ", addresses.Select(a => a.ToString())) };
    }

    // One pooled client for all HTTP monitors; the cert expiry is recorded per host at handshake time and
    // connections are recycled every few minutes so it stays fresh.
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<(string Host, int Port), DateTime> SeenCertExpiry = new();
    private const int MaxSeenCerts = 512;
    private const int MaxBodyBytes = 1024 * 1024;

    // SslStream.InnerStream is protected, so the ports seen by ConnectCallback are remembered per (normalised) host for the handshake
    // that follows. When several ports of one host connect close together the expiry is recorded for each of them.
    private static readonly Dictionary<string, HashSet<int>> RecentConnectPorts = new(StringComparer.OrdinalIgnoreCase);
    private static readonly object ConnectPortsLock = new();

    private static string NormalizeHostKey(string host)
    {
        string h = host.Trim().TrimStart('[').TrimEnd(']');
        int zone = h.IndexOf('%');
        if (zone > 0) h = h[..zone];
        return h.ToLowerInvariant();
    }

    private static void EvictOnePortEntry()
    {
        lock (ConnectPortsLock)
        {
            foreach (string k in RecentConnectPorts.Keys) { RecentConnectPorts.Remove(k); break; }
        }
    }

    private static void NoteConnectPort(string host, int port)
    {
        lock (ConnectPortsLock)
        {
            if (RecentConnectPorts.Count >= MaxSeenCerts) EvictOnePortEntry();
            string key = NormalizeHostKey(host);
            if (!RecentConnectPorts.TryGetValue(key, out HashSet<int>? ports))
                RecentConnectPorts[key] = ports = [];
            if (ports.Count >= 8) ports.Clear();
            ports.Add(port);
        }
    }

    private static int[] GetConnectPorts(string host)
    {
        lock (ConnectPortsLock)
            return RecentConnectPorts.TryGetValue(NormalizeHostKey(host), out HashSet<int>? ports) && ports.Count > 0 ? [.. ports] : [443];
    }

    internal static void RecordCertExpiry(string host, int port, DateTime notAfterUtc)
    {
        if (SeenCertExpiry.Count >= MaxSeenCerts)
        {
            foreach (var k in SeenCertExpiry.Keys) { SeenCertExpiry.TryRemove(k, out _); break; }
        }
        SeenCertExpiry[(NormalizeHostKey(host), port)] = notAfterUtc;
    }

    private static readonly HttpClient SharedHttp = CreateSharedHttp(followRedirects: true);
    private static readonly HttpClient NoRedirectHttp = CreateSharedHttp(followRedirects: false);

    private static HttpClient CreateSharedHttp(bool followRedirects)
    {
        SocketsHttpHandler handler = new()
        {
            AllowAutoRedirect = followRedirects,
            MaxAutomaticRedirections = 5,
            PooledConnectionLifetime = TimeSpan.FromMinutes(5),
            UseCookies = false,
            ConnectCallback = async (context, token) =>
            {
                Socket socket = new(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
                try
                {
                    await socket.ConnectAsync(context.DnsEndPoint, token).ConfigureAwait(false);
                    NoteConnectPort(context.DnsEndPoint.Host, context.DnsEndPoint.Port);
                    return new NetworkStream(socket, true);
                }
                catch
                {
                    socket.Dispose();
                    throw;
                }
            }
        };
        handler.SslOptions.RemoteCertificateValidationCallback = (sender, cert, _, errors) =>
        {
            if (errors == SslPolicyErrors.None && cert is not null &&
                sender is SslStream { TargetHostName: { Length: > 0 } host } ssl)
            {
                using var c = new X509Certificate2(cert);
                DateTime notAfter = c.NotAfter.ToUniversalTime();
                foreach (int port in GetConnectPorts(host))
                    RecordCertExpiry(host, port, notAfter);
            }
            return errors == SslPolicyErrors.None;
        };
        HttpClient http = new(handler) { Timeout = Timeout.InfiniteTimeSpan };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("OpsDesk-Monitor/1.0");
        return http;
    }

    private static async Task<string> ReadLimitedAsync(HttpResponseMessage response, CancellationToken ct)
    {
        await using Stream stream = await response.Content.ReadAsStreamAsync(ct);
        byte[] buffer = System.Buffers.ArrayPool<byte>.Shared.Rent(1024 * 1024);
        try
        {
            int total = 0, read;
            while (total < MaxBodyBytes && (read = await stream.ReadAsync(buffer.AsMemory(total, MaxBodyBytes - total), ct)) > 0) total += read;
            return System.Text.Encoding.UTF8.GetString(buffer, 0, total);
        }
        finally
        {
            System.Buffers.ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
        }
    }

    private static async Task<CheckResult> CheckTcpAsync(MonitorDefinition def, Stopwatch sw, CancellationToken ct)
    {
        if (def.Port is < 1 or > 65535) return Fail(sw, "Invalid port");
        using TcpClient client = new();
        await client.ConnectAsync(def.Target, def.Port, ct);
        return Ok(sw, "Port open");
    }

    private static async Task<CheckResult> CheckPingAsync(MonitorDefinition def, Stopwatch sw, CancellationToken ct)
    {
        using Ping ping = new();
        PingReply reply = await ping.SendPingAsync(def.Target, TimeSpan.FromSeconds(Math.Clamp(def.TimeoutSeconds, 1, 120)), cancellationToken: ct);
        return reply.Status == IPStatus.Success
            ? new CheckResult(DateTimeOffset.UtcNow, true, (int)reply.RoundtripTime, "Reply")
            : Fail(sw, reply.Status.ToString());
    }

    [System.Diagnostics.CodeAnalysis.SuppressMessage("Security", "CA5359:Do not disable certificate validation", Justification = "Certificate expiry monitor inspects SslPolicyErrors explicitly on line 130 instead of aborting the handshake.")]
    private static async Task<CheckResult> CheckCertificateAsync(MonitorDefinition def, Stopwatch sw, CancellationToken ct)
    {
        int port = def.Port == 0 ? 443 : def.Port;
        using TcpClient client = new();
        await client.ConnectAsync(def.Target, port, ct);

        SslPolicyErrors? errors = null;
        DateTime? expiry = null;
        await using SslStream ssl = new(client.GetStream(), false, (_, cert, _, e) =>
        {
            errors = e;
            if (cert is not null)
            {
                using var c = new X509Certificate2(cert);
                expiry = c.NotAfter.ToUniversalTime();
            }
            return true;
        });
        await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = def.Target }, ct);

        if (expiry is not { } notAfter) return Fail(sw, "No certificate presented");
        int days = (int)Math.Floor((notAfter - DateTime.UtcNow).TotalDays);

        if (errors is not (null or SslPolicyErrors.None)) return Fail(sw, $"Certificate invalid: {errors}", days);
        if (days < def.CertWarnDays) return Fail(sw, days < 0 ? $"Certificate expired {-days} day(s) ago" : $"Certificate expires in {days} day(s)", days);
        return Ok(sw, $"Valid for {days} more day(s)", days);
    }
}
