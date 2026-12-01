using System.Net;
using System.Text;
using OpsDesk.Core.Certificates;
using Xunit;

namespace OpsDesk.Core.Tests;

public class CertificateTests
{
    [Fact]
    public void ParseZones_SortsByName()
    {
        string json = """{"success":true,"result":[{"id":"z2","name":"b.uk","status":"active"},{"id":"z1","name":"a.uk","status":"active"}]}""";
        IReadOnlyList<DnsZone> zones = CloudflareClient.ParseZones(json);
        Assert.Equal(["a.uk", "b.uk"], zones.Select(z => z.Name));
    }

    [Fact]
    public void ParseRecords_ReadsFieldsAndPaging()
    {
        string json = """
            {"result":[{"id":"1","type":"A","name":"app.a.uk","content":"1.2.3.4","proxied":true,"ttl":1},
                       {"id":"2","type":"MX","name":"a.uk","content":"mail.a.uk","proxied":false,"ttl":300,"priority":10},
                       {"id":"3","type":"CNAME","name":"*.a.uk","content":"app.a.uk","proxied":false,"ttl":1}],
             "result_info":{"page":1,"total_pages":3}}
            """;
        IReadOnlyList<DnsRecord> recs = CloudflareClient.ParseRecords(json, out int pages);
        Assert.Equal(3, pages);
        Assert.True(recs[0].Proxied);
        Assert.Equal(10, recs[1].Priority);
        Assert.True(recs[0].IsWebHost);
        Assert.False(recs[1].IsWebHost);
        Assert.False(recs[2].IsWebHost);
    }

    [Fact]
    public void ErrorMessage_ExtractsCloudflareError() =>
        Assert.Equal("Invalid API Token", CloudflareClient.ErrorMessage("""{"success":false,"errors":[{"code":1000,"message":"Invalid API Token"}]}"""));

    private sealed class Stub(string body, HttpStatusCode code = HttpStatusCode.OK) : HttpMessageHandler
    {
        public HttpRequestMessage? Last { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Last = request;
            return Task.FromResult(new HttpResponseMessage(code) { Content = new StringContent(body, Encoding.UTF8, "application/json") });
        }
    }

    [Fact]
    public async Task Client_SendsBearerToken_AndOnlyReads()
    {
        var stub = new Stub("""{"result":[{"id":"z1","name":"a.uk","status":"active"}]}""");
        using var client = new CloudflareClient("tok123", stub);
        IReadOnlyList<DnsZone> zones = await client.ListZonesAsync(TestContext.Current.CancellationToken);
        Assert.Single(zones);
        Assert.Equal("Bearer", stub.Last!.Headers.Authorization!.Scheme);
        Assert.Equal("tok123", stub.Last.Headers.Authorization.Parameter);
        Assert.Equal(HttpMethod.Get, stub.Last.Method);
    }

    [Fact]
    public async Task Client_SurfacesApiErrors()
    {
        using var client = new CloudflareClient("bad", new Stub("""{"errors":[{"message":"Invalid API Token"}]}""", HttpStatusCode.Forbidden));
        var ex = await Assert.ThrowsAsync<HttpRequestException>(() => client.ListZonesAsync(TestContext.Current.CancellationToken));
        Assert.Contains("Invalid API Token", ex.Message);
    }

    [Fact]
    public async Task ListRecords_RejectsBadZoneId()
    {
        using var client = new CloudflareClient("t", new Stub("{}"));
        await Assert.ThrowsAsync<ArgumentException>(() => client.ListRecordsAsync("../x", TestContext.Current.CancellationToken));
    }

    [Theory]
    [InlineData(40, null, CertState.Ok)]
    [InlineData(10, null, CertState.Warning)]
    [InlineData(3, null, CertState.Critical)]
    [InlineData(-2, null, CertState.Expired)]
    [InlineData(40, "RemoteCertificateNameMismatch", CertState.Invalid)]
    public void State_ClassifiesByDaysLeft(int days, string? problem, CertState expected)
    {
        var info = new CertInfo("h", 443, "s", "i", DateTimeOffset.UtcNow.AddDays(days).AddHours(1), [], problem, true, 5);
        Assert.Equal(expected, info.State(21));
    }

    [Fact]
    public void State_Unreachable() =>
        Assert.Equal(CertState.Unreachable, new CertInfo("h", 443, "", "", null, [], "refused", false, 1).State(21));

    [Fact]
    public async Task Probe_UnreachablePortReportsFailure()
    {
        CertInfo info = await CertProbe.ProbeAsync("127.0.0.1", 1, TimeSpan.FromSeconds(3), TestContext.Current.CancellationToken);
        Assert.False(info.Reachable);
    }

    [Fact]
    public void Store_RoundTrips()
    {
        string path = Path.Combine(Path.GetTempPath(), "certs-" + Guid.NewGuid().ToString("N") + ".json");
        try
        {
            var store = new CertSettingsStore(path);
            store.Save(new CertSettings { Targets = [new CertTarget { Host = "a.uk" }], WarnDays = 30, ProtectedCloudflareToken = "enc" });
            CertSettings loaded = store.Load();
            Assert.Equal("a.uk", loaded.Targets[0].Host);
            Assert.Equal(30, loaded.WarnDays);
            Assert.Equal("enc", loaded.ProtectedCloudflareToken);
        }
        finally { File.Delete(path); }
    }
}
