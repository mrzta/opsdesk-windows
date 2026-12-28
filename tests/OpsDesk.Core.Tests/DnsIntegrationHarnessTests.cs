using System.Net;
using System.Net.Sockets;
using System.Text;
using OpsDesk.Core.Certificates;
using OpsDesk.Core.Dns;
using Xunit;

namespace OpsDesk.Core.Tests;

/// <summary>
/// Loopback HTTP integration coverage for the real provider, DoH and RDAP clients. Production endpoints stay fixed;
/// only the test handler forwards their paths to an ephemeral local server.
/// </summary>
public sealed class DnsIntegrationHarnessTests
{
    private sealed class LoopbackServer : IAsyncDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly CancellationTokenSource _cts = new();
        private readonly Task _loop;
        private readonly Func<string, string> _respond;

        public LoopbackServer(Func<string, string> respond)
        {
            _respond = respond;
            _listener.Start();
            BaseUri = new Uri($"http://127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port}/");
            _loop = Task.Run(LoopAsync);
        }

        public Uri BaseUri { get; }

        private async Task LoopAsync()
        {
            while (!_cts.IsCancellationRequested)
            {
                using TcpClient client = await _listener.AcceptTcpClientAsync(_cts.Token);
                using NetworkStream stream = client.GetStream();
                using var reader = new StreamReader(stream, Encoding.ASCII, leaveOpen: true);
                string? request = await reader.ReadLineAsync(_cts.Token);
                if (request is null) continue;
                string path = request.Split(' ').Length > 1 ? request.Split(' ')[1] : "/";
                while (!string.IsNullOrEmpty(await reader.ReadLineAsync(_cts.Token))) { }
                string body = _respond(path);
                byte[] payload = Encoding.UTF8.GetBytes(body);
                byte[] headers = Encoding.ASCII.GetBytes(
                    $"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {payload.Length}\r\nConnection: close\r\n\r\n");
                await stream.WriteAsync(headers, _cts.Token);
                await stream.WriteAsync(payload, _cts.Token);
            }
        }

        public async ValueTask DisposeAsync()
        {
            _cts.Cancel();
            _listener.Stop();
            try { await _loop; }
            catch (Exception ex) when (ex is OperationCanceledException or SocketException or ObjectDisposedException) { }
            _cts.Dispose();
        }
    }

    private sealed class LoopbackForwardHandler(Uri baseUri) : HttpMessageHandler
    {
        private readonly HttpClient _client = new(new SocketsHttpHandler { AllowAutoRedirect = false });

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            using var local = new HttpRequestMessage(request.Method, new Uri(baseUri, request.RequestUri!.PathAndQuery));
            foreach (KeyValuePair<string, IEnumerable<string>> header in request.Headers)
                local.Headers.TryAddWithoutValidation(header.Key, header.Value);
            return await _client.SendAsync(local, cancellationToken);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing) _client.Dispose();
            base.Dispose(disposing);
        }
    }

    [Fact]
    public async Task Optional_public_test_domain_mode_performs_read_only_doh_query()
    {
        string? domain = Environment.GetEnvironmentVariable("OPSDESK_DNS_TEST_DOMAIN");
        if (string.IsNullOrWhiteSpace(domain)) return;
        using var client = new DohDnsClient();
        DnsQueryResult result = await client.QueryAsync(domain, "A", "1.1.1.1", TestContext.Current.CancellationToken);
        Assert.True(result.Success, result.Error ?? "Public DNS query failed.");
        Assert.NotEmpty(result.Answers);
    }

    private static string PathOnly(string path)
    {
        int query = path.IndexOf('?');
        return query >= 0 ? path[..query] : path;
    }

    [Fact]
    public async Task Cloudflare_inventory_round_trips_over_loopback_http()
    {
        await using var server = new LoopbackServer(path => PathOnly(path).EndsWith("/zones", StringComparison.Ordinal)
            ? """{"success":true,"result":[{"id":"z1","name":"example.com","status":"active"}],"result_info":{"total_pages":1}}"""
            : """{"success":true,"result":[{"id":"r1","type":"A","name":"app.example.com","content":"192.0.2.10","ttl":300,"proxied":false}],"result_info":{"total_pages":1}}""");
        using var handler = new LoopbackForwardHandler(server.BaseUri);
        IDnsProviderClient client = DnsProviderClients.Create(DnsProviderKind.Cloudflare, "read-only-token", handler: handler);
        try
        {
            IReadOnlyList<DnsZoneInfo> zones = await client.ListZonesAsync(TestContext.Current.CancellationToken);
            IReadOnlyList<DnsRecordInfo> records = await client.ListRecordsAsync("z1", "example.com", TestContext.Current.CancellationToken);
            Assert.Equal("example.com", Assert.Single(zones).Name);
            DnsRecordInfo record = Assert.Single(records);
            Assert.Equal("A", record.Type);
            Assert.Equal("192.0.2.10", record.Content);
        }
        finally
        {
            if (client is IDisposable disposable) disposable.Dispose();
        }
    }

    [Fact]
    public async Task Doh_client_parses_ad_and_answers_over_loopback_http()
    {
        await using var server = new LoopbackServer(_ => """{"Status":0,"AD":true,"AA":false,"Answer":[{"name":"app.example.com","type":1,"TTL":42,"data":"192.0.2.10"}]}""");
        using var handler = new LoopbackForwardHandler(server.BaseUri);
        using var client = new DohDnsClient(handler);
        DnsQueryResult result = await client.QueryAsync("app.example.com", "A", "1.1.1.1", TestContext.Current.CancellationToken);
        Assert.True(result.Success);
        Assert.True(result.AuthenticatedData);
        Assert.Equal("192.0.2.10", Assert.Single(result.Answers).Data);
    }

    [Fact]
    public async Task Rdap_client_uses_bootstrap_and_parses_expiry_over_loopback_http()
    {
        string rdapBody = """{"ldhName":"example.com","status":["active"],"events":[{"eventAction":"expiration","eventDate":"2027-01-02T00:00:00Z"}]}""";
        await using var server = new LoopbackServer(path => PathOnly(path).EndsWith("/dns.json", StringComparison.Ordinal)
            ? """{"version":"1.0","services":[[["com"],["https://rdap.example.test/"]]]}"""
            : rdapBody);
        using var handler = new LoopbackForwardHandler(server.BaseUri);
        using var client = new RdapExpiryClient(handler);
        RdapExpiryResult result = await client.LookupAsync("example.com", TestContext.Current.CancellationToken);
        Assert.True(result.Success);
        Assert.Equal(new DateTimeOffset(2027, 1, 2, 0, 0, 0, TimeSpan.Zero), result.ExpiresAt);
    }

    [Fact]
    public async Task Doh_client_cancellation_stops_an_in_flight_request()
    {
        using var handler = new NeverHandler();
        using var client = new DohDnsClient(handler, timeout: TimeSpan.FromSeconds(5));
        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(25));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => client.QueryAsync("app.example.com", "A", "1.1.1.1", cts.Token));
    }

    private sealed class NeverHandler : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            await Task.Delay(Timeout.Infinite, cancellationToken);
            throw new OperationCanceledException(cancellationToken);
        }
    }
}
