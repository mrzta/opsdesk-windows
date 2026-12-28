using OpsDesk.Core.Certificates;
using OpsDesk.Core.Dns;
using Xunit;

namespace OpsDesk.Core.Tests;

public sealed class RustDnsCertificateCompatibilityTests
{
    [Fact]
    public void DnsNamesUseNativeCompatibleNormalization()
    {
        Assert.Equal("app.example.com", DnsNames.ValidateDomain(" App.Example.COM. "));
        Assert.Throws<ArgumentException>(() => DnsNames.ValidateDomain("bad domain"));
        Assert.Equal("192.0.2.10", DdnsDnsNameIp("::ffff:192.0.2.10"));
    }

    private static string DdnsDnsNameIp(string value) =>
        DdnsComparer.NormalizeIp(value) ?? throw new InvalidOperationException("Expected native IP normalization.");

    [Fact]
    public async Task DohResponseParserKeepsProviderNeutralResultShape()
    {
        string body = """
            {"Status":0,"AA":true,"AD":false,"Answer":[
              {"name":"app.example.com","type":1,"TTL":300,"data":"192.0.2.10"}
            ]}
            """;
        using var client = new DohDnsClient(new StubHandler(body));
        DnsQueryResult result = await client.QueryAsync("app.example.com", "A", "1.1.1.1", TestContext.Current.CancellationToken);
        Assert.True(result.Success);
        Assert.True(result.Authoritative);
        DnsAnswer answer = Assert.Single(result.Answers);
        Assert.Equal("A", answer.Type);
        Assert.Equal("192.0.2.10", answer.Data);
    }

    [Fact]
    public void DnsPropagationHostParserPreservesReadOnlyAnswers()
    {
        const string output = """
            @@DNS|NS|ns1.example.com|192.0.2.53
            @@DNS|ANS|ns1.example.com|192.0.2.10
            @@DNS|END|ns1.example.com
            """;
        IReadOnlyList<DnsObservation> observations =
            DnsPropagation.ParseHostProbe(output, "app.example.com", "A");
        DnsObservation observation = Assert.Single(observations);
        Assert.Equal("authoritative", observation.Role);
        Assert.True(observation.Result.Success);
        Assert.Equal("192.0.2.10", Assert.Single(observation.Result.Answers).Data);
    }

    [Fact]
    public void CloudflareLegacyAndProviderParsersRemainCompatible()
    {
        const string body = """
            {"result":[
              {"id":"r1","type":"A","name":"app.example.com","content":"192.0.2.10","ttl":300,"proxied":true},
              {"id":"r2","type":"TXT","name":"example.com","content":"\"v=spf1 -all\"","ttl":300}
            ]}
            """;
        IReadOnlyList<DnsRecord> records = CloudflareClient.ParseRecords(body, out int pages);
        Assert.Equal(1, pages);
        Assert.True(records[0].Proxied);
        Assert.Equal("v=spf1 -all", records[1].Content);
    }

    [Fact]
    public void AcmeAndDdnsModelsRemainNativeCompatible()
    {
        string output = """
            @@ACME_AGENT|certbot|present
            @@ACME_TIMER|certbot.timer|certbot.service|active|enabled|@1796000000|@1795900000|success|0|inactive
            @@CERTBOT|Certificate Name: example.com
            @@CERTBOT|Domains: example.com www.example.com
            @@CERTBOT|Expiry Date: 2027-01-01 00:00:00+00:00
            """;
        AcmeInventory inventory = AcmeInventoryParser.ParseInventory(output);
        Assert.Contains(AcmeAgentKind.Certbot, inventory.Agents);
        AcmeCertificate certificate = Assert.Single(inventory.Certificates);
        Assert.Equal("example.com", certificate.Name);
        Assert.Equal(["example.com", "www.example.com"], certificate.Domains);
        Assert.NotNull(certificate.ExpiresAt);

        var watch = new DdnsWatch
        {
            Host = "192.0.2.10",
            Hostname = "host.example.com",
            RecordType = DdnsRecordType.A
        };
        DdnsComparison comparison = DdnsComparer.Compare(watch, "::ffff:192.0.2.10",
            [new DdnsRecordAnswer("192.0.2.10")]);
        Assert.True(comparison.Match);
    }

    private sealed class StubHandler(string body) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(System.Net.HttpStatusCode.OK)
            {
                Content = new StringContent(body, System.Text.Encoding.UTF8, "application/dns-json")
            });
    }
}
