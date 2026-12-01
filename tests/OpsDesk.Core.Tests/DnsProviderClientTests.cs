using System.Net;
using System.Security.Cryptography;
using System.Text;
using OpsDesk.Core.Abstractions;
using OpsDesk.Core.Dns;
using Xunit;

namespace OpsDesk.Core.Tests;

public class DnsProviderClientTests
{
    private const string Token = "token-abc-123";
    private const string Secret = "secret-xyz-789";
    private const string AccessKeyId = "AKIDEXAMPLE";
    private const string SessionToken = "session-token-example";

    private sealed class FakeHandler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        public List<HttpRequestMessage> Requests { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests.Add(request);
            return Task.FromResult(respond(request));
        }
    }

    private sealed class DnsTestSecretProtector : ISecretProtector
    {
        public string? Protect(string? plaintext) => string.IsNullOrEmpty(plaintext) ? null : "protected:" + plaintext;

        public string? Unprotect(string? ciphertext)
        {
            if (string.IsNullOrEmpty(ciphertext) || ciphertext.StartsWith("unreadable:", StringComparison.Ordinal))
                return null;
            return ciphertext.StartsWith("protected:", StringComparison.Ordinal) ? ciphertext["protected:".Length..] : ciphertext;
        }
    }

    private static HttpResponseMessage Json(string body, HttpStatusCode status = HttpStatusCode.OK) =>
        new(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") };

    private static HttpResponseMessage Xml(string body, HttpStatusCode status = HttpStatusCode.OK) =>
        new(status) { Content = new StringContent(body, Encoding.UTF8, "application/xml") };

    private static HttpResponseMessage Linked(string body, string next) =>
        Json(body) is { } response && response.Headers.TryAddWithoutValidation("Link", $"<{next}>; rel=\"next\"")
            ? response
            : throw new InvalidOperationException("Could not add Link header.");

    private static string Query(HttpRequestMessage request, string name)
    {
        foreach (string pair in request.RequestUri!.Query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            int equals = pair.IndexOf('=', StringComparison.Ordinal);
            string key = equals < 0 ? pair : pair[..equals];
            if (string.Equals(Uri.UnescapeDataString(key), name, StringComparison.Ordinal))
                return equals < 0 ? "" : Uri.UnescapeDataString(pair[(equals + 1)..]);
        }
        return "";
    }

    private static void AssertGetOnly(FakeHandler handler) =>
        Assert.All(handler.Requests, request => Assert.Equal(HttpMethod.Get, request.Method));

    private static string Header(FakeHandler handler, int index, string name) =>
        Assert.Single(handler.Requests[index].Headers.GetValues(name));

    private static string ExpectedSigV4Signature(HttpRequestMessage request, string secretKey, string region, string signedHeaders)
    {
        Uri uri = request.RequestUri!;
        string amzDate = Assert.Single(request.Headers.GetValues("x-amz-date"));
        string payloadHash = Assert.Single(request.Headers.GetValues("x-amz-content-sha256"));
        string canonicalQuery = string.Join('&', uri.Query.TrimStart('?')
            .Split('&', StringSplitOptions.RemoveEmptyEntries)
            .OrderBy(pair => pair, StringComparer.Ordinal));
        var canonicalHeaders = new StringBuilder();
        foreach (string name in signedHeaders.Split(';', StringSplitOptions.RemoveEmptyEntries))
        {
            string value = name == "host" ? uri.Host : Assert.Single(request.Headers.GetValues(name));
            canonicalHeaders.Append(name).Append(':').Append(value).Append('\n');
        }
        string canonicalRequest = $"GET\n{uri.AbsolutePath}\n{canonicalQuery}\n{canonicalHeaders}\n{signedHeaders}\n{payloadHash}";
        string dateStamp = amzDate[..8];
        string scope = $"{dateStamp}/{region}/route53/aws4_request";
        string stringToSign = $"AWS4-HMAC-SHA256\n{amzDate}\n{scope}\n{Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(canonicalRequest))).ToLowerInvariant()}";
        byte[] dateKey = HMACSHA256.HashData(Encoding.UTF8.GetBytes("AWS4" + secretKey), Encoding.UTF8.GetBytes(dateStamp));
        byte[] regionKey = HMACSHA256.HashData(dateKey, Encoding.UTF8.GetBytes(region));
        byte[] serviceKey = HMACSHA256.HashData(regionKey, Encoding.UTF8.GetBytes("route53"));
        byte[] signingKey = HMACSHA256.HashData(serviceKey, Encoding.UTF8.GetBytes("aws4_request"));
        return Convert.ToHexString(HMACSHA256.HashData(signingKey, Encoding.UTF8.GetBytes(stringToSign))).ToLowerInvariant();
    }

    [Fact]
    public async Task Cloudflare_ListsZonesAndRecordsWithPaging()
    {
        var handler = new FakeHandler(request =>
        {
            string path = request.RequestUri!.AbsolutePath;
            if (path.EndsWith("/zones", StringComparison.Ordinal))
            {
                return Query(request, "page") == "1"
                    ? Json("""
                        {"success":true,"result":[
                          {"id":"z1","name":"a.example.com","status":"active","name_servers":["ns1.example.com"]}
                        ],"result_info":{"total_pages":2}}
                        """)
                    : Json("""
                        {"success":true,"result":[
                          {"id":"z2","name":"b.example.com","status":"active"}
                        ],"result_info":{"total_pages":2}}
                        """);
            }

            if (path.EndsWith("/dns_records", StringComparison.Ordinal))
            {
                Assert.Equal("z1", path.Split('/')[4]);
                return Query(request, "page") == "1"
                    ? Json("""
                        {"success":true,"result":[
                          {"id":"r1","type":"A","name":"app.example.com","content":"192.0.2.10","ttl":1,"proxied":true},
                          {"id":"r2","type":"MX","name":"example.com","content":"mail.example.com","ttl":300,"priority":10}
                        ],"result_info":{"total_pages":2}}
                        """)
                    : Json("""
                        {"success":true,"result":[
                          {"id":"r3","type":"TXT","name":"example.com","content":"v=spf1 -all","ttl":300,"disabled":true}
                        ],"result_info":{"total_pages":2}}
                        """);
            }

            throw new InvalidOperationException("Unexpected path " + path);
        });

        IDnsProviderClient client = DnsProviderClients.Create(DnsProviderKind.Cloudflare, Token, handler: handler);
        IReadOnlyList<DnsZoneInfo> zones = await client.ListZonesAsync(TestContext.Current.CancellationToken);
        IReadOnlyList<DnsRecordInfo> records = await client.ListRecordsAsync("z1", "example.com", TestContext.Current.CancellationToken);

        Assert.Equal(["a.example.com", "b.example.com"], zones.Select(z => z.Name));
        Assert.Equal("active", zones[0].Status);
        Assert.Equal(["ns1.example.com"], zones[0].NameServers);
        Assert.Equal(3, records.Count);

        DnsRecordInfo a = Assert.Single(records, r => r.Id == "r1");
        Assert.True(a.Proxied);
        Assert.Equal(1, a.Ttl);
        Assert.Equal("app.example.com", a.Name);
        DnsRecordInfo mx = Assert.Single(records, r => r.Id == "r2");
        Assert.Equal(10, mx.Priority);
        Assert.Equal("example.com", mx.Name);
        DnsRecordInfo txt = Assert.Single(records, r => r.Id == "r3");
        Assert.True(txt.Disabled);
        Assert.Equal("v=spf1 -all", txt.Content);

        AssertGetOnly(handler);
        Assert.Equal(4, handler.Requests.Count);
        Assert.All(handler.Requests, request =>
        {
            Assert.Equal("Bearer", request.Headers.Authorization?.Scheme);
            Assert.Equal(Token, request.Headers.Authorization?.Parameter);
            Assert.DoesNotContain(Token, request.RequestUri!.ToString());
        });
    }

    [Fact]
    public async Task DigitalOcean_NormalizesApexAndParsesCaaFields()
    {
        var handler = new FakeHandler(request =>
        {
            string path = request.RequestUri!.AbsolutePath;
            if (path == "/v2/domains")
            {
                return Query(request, "page") == "1"
                    ? Json("""
                        {"domains":[{"name":"example.com"}],"links":{"pages":{"next":"https://api.digitalocean.com/v2/domains?page=2&per_page=200"}}}
                        """)
                    : Json("""
                        {"domains":[{"name":"second.example.com"}],"links":{}}
                        """);
            }

            if (path == "/v2/domains/example.com/records")
            {
                return Query(request, "page") == "1"
                    ? Json("""
                        {"domain_records":[
                          {"id":1,"type":"A","name":"@","data":"192.0.2.5","ttl":3600},
                          {"id":2,"type":"CAA","name":"www","data":"letsencrypt.org","ttl":3600,"flags":0,"tag":"issue"},
                          {"id":3,"type":"CAA","name":"caa","data":"0 issue \"pki.goog\"","ttl":3600},
                          {"id":4,"type":"MX","name":"@","data":"mail.example.com","ttl":3600,"priority":10}
                        ],"links":{"pages":{"next":"https://api.digitalocean.com/v2/domains/example.com/records?page=2&per_page=200"}}}
                        """)
                    : Json("""
                        {"domain_records":[{"id":5,"type":"TXT","name":"txt","data":"hello","ttl":1800}],"links":{}}
                        """);
            }

            throw new InvalidOperationException("Unexpected path " + path);
        });

        IDnsProviderClient client = DnsProviderClients.Create(DnsProviderKind.DigitalOcean, Token, handler: handler);
        IReadOnlyList<DnsZoneInfo> zones = await client.ListZonesAsync(TestContext.Current.CancellationToken);
        IReadOnlyList<DnsRecordInfo> records = await client.ListRecordsAsync("example.com", "example.com", TestContext.Current.CancellationToken);

        Assert.Equal(["example.com", "second.example.com"], zones.Select(z => z.Name));
        Assert.Equal(5, records.Count);
        Assert.Equal("example.com", Assert.Single(records, r => r.Id == "1").Name);
        Assert.Equal("www.example.com", Assert.Single(records, r => r.Id == "2").Name);
        Assert.Equal("txt.example.com", Assert.Single(records, r => r.Id == "5").Name);

        DnsRecordInfo caaExplicit = Assert.Single(records, r => r.Id == "2");
        Assert.Equal(0, caaExplicit.Flags);
        Assert.Equal("issue", caaExplicit.Tag);
        Assert.Equal("letsencrypt.org", caaExplicit.Content);

        DnsRecordInfo caaInline = Assert.Single(records, r => r.Id == "3");
        Assert.Equal(0, caaInline.Flags);
        Assert.Equal("issue", caaInline.Tag);
        Assert.Equal("pki.goog", caaInline.Content);

        Assert.Equal(10, Assert.Single(records, r => r.Id == "4").Priority);
        AssertGetOnly(handler);
        Assert.All(handler.Requests, request =>
        {
            Assert.Equal("Bearer", request.Headers.Authorization?.Scheme);
            Assert.Equal(Token, request.Headers.Authorization?.Parameter);
        });
        Assert.Contains(handler.Requests, r => Query(r, "page") == "2");
    }

    [Fact]
    public async Task Hetzner_ReadsRrsetsAndUsesZeroTtlForZoneDefault()
    {
        var handler = new FakeHandler(request =>
        {
            string path = request.RequestUri!.AbsolutePath;
            if (path == "/v1/zones")
            {
                return Query(request, "page") == "1"
                    ? Json("""
                        {"zones":[
                          {"id":42,"name":"example.com","status":"ok","ttl":3600,"record_count":3,"authoritative_nameservers":["ns1.example.com"]}
                        ],"meta":{"pagination":{"page":1,"last_page":2,"next_page":2}}}
                        """)
                    : Json("""
                        {"zones":[{"id":43,"name":"second.example.com","status":"ok","ttl":3600,"record_count":1}],"meta":{"pagination":{"page":2,"last_page":2,"next_page":null}}}
                        """);
            }

            if (path == "/v1/zones/42/rrsets")
            {
                return Query(request, "page") == "1"
                    ? Json("""
                        {"rrsets":[
                          {"id":7,"name":"@","type":"A","ttl":null,"records":[{"value":"192.0.2.7"},{"value":"192.0.2.8","disabled":true}]}
                        ],"meta":{"pagination":{"page":1,"last_page":2,"next_page":2}}}
                        """)
                    : Json("""
                        {"rrsets":[
                          {"id":8,"name":"_sip._tcp","type":"SRV","ttl":300,"records":[{"value":"10 5 5060 sip.example.com."}]}
                        ],"meta":{"pagination":{"page":2,"last_page":2,"next_page":null}}}
                        """);
            }

            throw new InvalidOperationException("Unexpected path " + path);
        });

        IDnsProviderClient client = DnsProviderClients.Create(DnsProviderKind.Hetzner, Token, handler: handler);
        IReadOnlyList<DnsZoneInfo> zones = await client.ListZonesAsync(TestContext.Current.CancellationToken);
        IReadOnlyList<DnsRecordInfo> records = await client.ListRecordsAsync("42", "example.com", TestContext.Current.CancellationToken);

        Assert.Equal(2, zones.Count);
        Assert.Equal(42, int.Parse(zones[0].Id, System.Globalization.CultureInfo.InvariantCulture));
        Assert.Equal(3, zones[0].RecordCount);
        Assert.Equal(["ns1.example.com"], zones[0].NameServers);
        Assert.Equal(3, records.Count);

        DnsRecordInfo apex = Assert.Single(records, r => r.Id == "7:0");
        Assert.Equal("example.com", apex.Name);
        Assert.Equal(0, apex.Ttl);
        Assert.True(Assert.Single(records, r => r.Id == "7:1").Disabled);
        Assert.Equal("_sip._tcp.example.com", Assert.Single(records, r => r.Id == "8:0").Name);

        AssertGetOnly(handler);
        Assert.All(handler.Requests, request =>
        {
            Assert.Equal("Bearer", request.Headers.Authorization?.Scheme);
            Assert.Equal(Token, request.Headers.Authorization?.Parameter);
        });
        Assert.Contains(handler.Requests, r => Query(r, "page") == "2");
    }

    [Fact]
    public async Task Porkbun_LoopsStartCountAndParsesStringTtlAndPrio()
    {
        var handler = new FakeHandler(request =>
        {
            string path = request.RequestUri!.AbsolutePath;
            if (path == "/api/json/v3/domain/listAll")
            {
                if (Query(request, "start") == "0")
                {
                    var body = new StringBuilder("""{"status":"SUCCESS","domains":[""");
                    for (int i = 0; i < 1000; i++)
                    {
                        if (i > 0) body.Append(',');
                        body.Append("""{"domain":"z""").Append(i.ToString(System.Globalization.CultureInfo.InvariantCulture)).Append(".example.com\",\"status\":\"ACTIVE\"}");
                    }
                    body.Append("]}");
                    return Json(body.ToString());
                }
                return Json("""{"status":"SUCCESS","domains":[{"domain":"last.example.com","status":"ACTIVE"}]}""");
            }

            if (path == "/api/json/v3/dns/retrieve/example.com")
            {
                return Json("""
                    {"status":"SUCCESS","records":[
                      {"id":"1","name":"","type":"A","content":"192.0.2.1","ttl":"600","prio":"0"},
                      {"id":"2","name":"www","type":"MX","content":"mail.example.com","ttl":"3600","prio":"10"},
                      {"id":"3","name":"txt","type":"TXT","content":"\"v=spf1 -all\"","ttl":"600","prio":""}
                    ]}
                    """);
            }

            throw new InvalidOperationException("Unexpected path " + path);
        });

        IDnsProviderClient client = DnsProviderClients.Create(DnsProviderKind.Porkbun, Token, Secret, handler: handler);
        IReadOnlyList<DnsZoneInfo> zones = await client.ListZonesAsync(TestContext.Current.CancellationToken);
        IReadOnlyList<DnsRecordInfo> records = await client.ListRecordsAsync("example.com", "example.com", TestContext.Current.CancellationToken);

        Assert.Equal(1001, zones.Count);
        Assert.Equal("example.com", Assert.Single(records, r => r.Id == "1").Name);
        Assert.Equal(600, Assert.Single(records, r => r.Id == "1").Ttl);
        Assert.Equal(0, Assert.Single(records, r => r.Id == "1").Priority);
        Assert.Equal(10, Assert.Single(records, r => r.Id == "2").Priority);
        Assert.Equal("v=spf1 -all", Assert.Single(records, r => r.Id == "3").Content);

        AssertGetOnly(handler);
        Assert.Equal(2, handler.Requests.Count(r => r.RequestUri!.AbsolutePath == "/api/json/v3/domain/listAll"));
        Assert.Equal("0", Query(handler.Requests[0], "start"));
        Assert.Equal("1000", Query(handler.Requests[0], "count"));
        Assert.Equal("1000", Query(handler.Requests[1], "start"));
        Assert.All(handler.Requests, request =>
        {
            Assert.Equal(Token, Assert.Single(request.Headers.GetValues("X-API-Key")));
            Assert.Equal(Secret, Assert.Single(request.Headers.GetValues("X-Secret-API-Key")));
        });
    }

    [Fact]
    public async Task Desec_FollowsLinkAndUnquotesTxt()
    {
        var handler = new FakeHandler(request =>
        {
            string path = request.RequestUri!.AbsolutePath;
            if (path == "/api/v1/domains/")
            {
                return string.IsNullOrEmpty(Query(request, "cursor"))
                    ? Linked("""[{"name":"example.com","published":"2026-01-01T00:00:00Z"}]""", "https://desec.io/api/v1/domains/?cursor=domains-next")
                    : Json("""[{"name":"second.example.com"}]""");
            }

            if (path == "/api/v1/domains/example.com/rrsets/")
            {
                return string.IsNullOrEmpty(Query(request, "cursor"))
                    ? Linked("""
                        [
                          {"name":"example.com.","subname":"","type":"TXT","ttl":300,"records":["\"v=spf1 -all\"","\"google-site-verification=abc\""]},
                          {"name":"www.example.com.","subname":"www","type":"A","ttl":600,"records":["192.0.2.9"]}
                        ]
                        """, "https://desec.io/api/v1/domains/example.com/rrsets/?cursor=rr-next")
                    : Json("""
                        [{"name":"example.com.","subname":"","type":"MX","ttl":300,"records":["10 mail.example.com."]}]
                        """);
            }

            throw new InvalidOperationException("Unexpected path " + path);
        });

        IDnsProviderClient client = DnsProviderClients.Create(DnsProviderKind.Desec, Token, handler: handler);
        IReadOnlyList<DnsZoneInfo> zones = await client.ListZonesAsync(TestContext.Current.CancellationToken);
        IReadOnlyList<DnsRecordInfo> records = await client.ListRecordsAsync("example.com", "example.com", TestContext.Current.CancellationToken);

        Assert.Equal(["example.com", "second.example.com"], zones.Select(z => z.Name));
        Assert.Equal("published", zones[0].Status);
        Assert.Equal("unpublished", zones[1].Status);
        Assert.Equal(4, records.Count);
        Assert.Equal(2, records.Count(r => r.Type == "TXT" && r.Name == "example.com"));
        Assert.Contains(records, r => r.Type == "TXT" && r.Content == "v=spf1 -all");
        Assert.Contains(records, r => r.Type == "TXT" && r.Content == "google-site-verification=abc");
        Assert.Equal("www.example.com", Assert.Single(records, r => r.Type == "A").Name);

        AssertGetOnly(handler);
        Assert.Contains(handler.Requests, r => Query(r, "cursor") == "domains-next");
        Assert.Contains(handler.Requests, r => Query(r, "cursor") == "rr-next");
        Assert.All(handler.Requests, request =>
        {
            Assert.Equal("Token", request.Headers.Authorization?.Scheme);
            Assert.Equal(Token, request.Headers.Authorization?.Parameter);
        });
    }

    [Fact]
    public async Task Desec_RejectsForeignPaginationLink()
    {
        var handler = new FakeHandler(_ =>
            Linked("""[{"name":"example.com"}]""", "https://evil.example.com/api/v1/domains/?cursor=x"));

        IDnsProviderClient client = DnsProviderClients.Create(DnsProviderKind.Desec, Token, handler: handler);
        var exception = await Assert.ThrowsAsync<DnsProviderException>(
            () => client.ListZonesAsync(TestContext.Current.CancellationToken));

        Assert.Contains("not allowlisted", exception.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Single(handler.Requests);
        Assert.DoesNotContain(Token, exception.ToString());
    }

    [Fact]
    public async Task Desec_CapsRecordsAtTenThousand()
    {
        var body = new StringBuilder("""[{"name":"example.com.","subname":"","type":"TXT","ttl":300,"records":[""");
        for (int i = 0; i < 10_001; i++)
        {
            if (i > 0) body.Append(',');
            body.Append("\"v=").Append(i.ToString(System.Globalization.CultureInfo.InvariantCulture)).Append('"');
        }
        body.Append("]}]");

        var handler = new FakeHandler(_ => Json(body.ToString()));
        IDnsProviderClient client = DnsProviderClients.Create(DnsProviderKind.Desec, Token, handler: handler);
        IReadOnlyList<DnsRecordInfo> records = await client.ListRecordsAsync("example.com", "example.com", TestContext.Current.CancellationToken);

        Assert.Equal(10_000, records.Count);
    }

    [Fact]
    public async Task Bunny_MapsNumericTypesAndReadsExtendedFields()
    {
        var handler = new FakeHandler(request =>
        {
            string path = request.RequestUri!.AbsolutePath;
            if (path == "/dnszone")
            {
                if (Query(request, "page") == "1")
                {
                    var body = new StringBuilder("[");
                    for (int i = 0; i < 100; i++)
                    {
                        if (i > 0) body.Append(',');
                        body.Append("""{"Id":""").Append(i + 1).Append(",\"Domain\":\"z").Append(i).Append(".example.com\",\"Records\":1}");
                    }
                    body.Append(']');
                    return Json(body.ToString());
                }
                return Json("""[{"Id":101,"Domain":"last.example.com","Records":2,"Nameservers":["ns1.example.com"]}]""");
            }

            if (path == "/dnszone/42/records")
            {
                return Json("""
                    [
                      {"Id":1,"Type":0,"Ttl":300,"Value":"192.0.2.4","Name":"@","Disabled":false},
                      {"Id":2,"Type":9,"Ttl":600,"Value":"letsencrypt.org","Name":"www","Flags":0,"Tag":"issue"},
                      {"Id":3,"Type":8,"Ttl":300,"Value":"sip.example.com","Name":"_sip._tcp","Priority":10,"Weight":5,"Port":5060},
                      {"Id":4,"Type":12,"Ttl":300,"Value":"ns1.example.com","Name":"@","Disabled":true}
                    ]
                    """);
            }

            throw new InvalidOperationException("Unexpected path " + path);
        });

        IDnsProviderClient client = DnsProviderClients.Create(DnsProviderKind.Bunny, Token, handler: handler);
        IReadOnlyList<DnsZoneInfo> zones = await client.ListZonesAsync(TestContext.Current.CancellationToken);
        IReadOnlyList<DnsRecordInfo> records = await client.ListRecordsAsync("42", "example.com", TestContext.Current.CancellationToken);

        Assert.Equal(101, zones.Count);
        Assert.Single(zones, z => z.Id == "101" && z.RecordCount == 2);
        Assert.Equal(4, records.Count);
        Assert.Equal("A", Assert.Single(records, r => r.Id == "1").Type);
        DnsRecordInfo caa = Assert.Single(records, r => r.Id == "2");
        Assert.Equal("CAA", caa.Type);
        Assert.Equal(0, caa.Flags);
        Assert.Equal("issue", caa.Tag);
        DnsRecordInfo srv = Assert.Single(records, r => r.Id == "3");
        Assert.Equal("SRV", srv.Type);
        Assert.Equal(10, srv.Priority);
        Assert.Equal(5, srv.Weight);
        Assert.Equal(5060, srv.Port);
        Assert.Equal("NS", Assert.Single(records, r => r.Id == "4").Type);
        Assert.True(Assert.Single(records, r => r.Id == "4").Disabled);
        Assert.Equal("example.com", Assert.Single(records, r => r.Id == "1").Name);

        AssertGetOnly(handler);
        Assert.Equal(Token, Header(handler, 0, "AccessKey"));
    }

    [Fact]
    public async Task Route53_ListsZonesWithNormalizedIdsAndSigV4()
    {
        var handler = new FakeHandler(request =>
        {
            Assert.Equal("/2013-04-01/hostedzone", request.RequestUri!.AbsolutePath);
            return string.IsNullOrEmpty(Query(request, "marker"))
                ? Xml("""
                    <?xml version="1.0" encoding="UTF-8"?>
                    <ListHostedZonesResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/">
                      <HostedZones>
                        <HostedZone>
                          <Id>/hostedzone/Z123</Id>
                          <Name>example.com.</Name>
                          <Config><PrivateZone>true</PrivateZone></Config>
                          <ResourceRecordSetCount>4</ResourceRecordSetCount>
                        </HostedZone>
                      </HostedZones>
                      <IsTruncated>true</IsTruncated>
                      <NextMarker>next-page</NextMarker>
                      <MaxItems>100</MaxItems>
                    </ListHostedZonesResponse>
                    """)
                : Xml("""
                    <?xml version="1.0" encoding="UTF-8"?>
                    <ListHostedZonesResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/">
                      <HostedZones>
                        <HostedZone>
                          <Id>/hostedzone/Z456</Id>
                          <Name>second.example.com.</Name>
                          <Config><PrivateZone>false</PrivateZone></Config>
                          <ResourceRecordSetCount>1</ResourceRecordSetCount>
                        </HostedZone>
                      </HostedZones>
                      <IsTruncated>false</IsTruncated>
                      <MaxItems>100</MaxItems>
                    </ListHostedZonesResponse>
                    """);
        });

        IDnsProviderClient client = DnsProviderClients.Create(DnsProviderKind.Route53, "AKIDEXAMPLE", Secret, handler: handler);
        IReadOnlyList<DnsZoneInfo> zones = await client.ListZonesAsync(TestContext.Current.CancellationToken);

        Assert.Equal(["example.com", "second.example.com"], zones.Select(z => z.Name));
        Assert.Equal("Z123", zones[0].Id);
        Assert.Equal("Z456", zones[1].Id);
        Assert.True(zones[0].IsPrivate);
        Assert.False(zones[1].IsPrivate);
        Assert.Equal(4, zones[0].RecordCount);
        Assert.Equal("next-page", Query(handler.Requests[1], "marker"));

        AssertGetOnly(handler);
        Assert.Equal(2, handler.Requests.Count);
        string authorization = Header(handler, 0, "Authorization");
        Assert.StartsWith("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/", authorization, StringComparison.Ordinal);
        Assert.Contains("/us-east-1/route53/aws4_request", authorization, StringComparison.Ordinal);
        Assert.Contains("SignedHeaders=host;x-amz-content-sha256;x-amz-date", authorization, StringComparison.Ordinal);
        Assert.Contains("Signature=", authorization, StringComparison.Ordinal);
        Assert.DoesNotContain(Secret, authorization, StringComparison.Ordinal);
        Assert.True(handler.Requests[0].Headers.Contains("x-amz-date"));
        Assert.False(handler.Requests[0].Headers.Contains("x-amz-security-token"));
        Assert.DoesNotContain("x-amz-security-token", authorization, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Route53_SessionTokenIsSentAndIncludedInSigV4Signature()
    {
        var handler = new FakeHandler(_ => Xml("""
            <?xml version="1.0" encoding="UTF-8"?>
            <ListHostedZonesResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/">
              <HostedZones />
              <IsTruncated>false</IsTruncated>
            </ListHostedZonesResponse>
            """));

        IDnsProviderClient client = DnsProviderClients.Create(
            DnsProviderKind.Route53, AccessKeyId, Secret, "eu-west-1", handler, SessionToken);
        await client.ListZonesAsync(TestContext.Current.CancellationToken);

        HttpRequestMessage request = Assert.Single(handler.Requests);
        Assert.Equal(SessionToken, Header(handler, 0, "x-amz-security-token"));
        string authorization = Header(handler, 0, "Authorization");
        const string signedHeaders = "host;x-amz-content-sha256;x-amz-date;x-amz-security-token";
        Assert.Contains($"SignedHeaders={signedHeaders}", authorization, StringComparison.Ordinal);
        Assert.Contains($"Signature={ExpectedSigV4Signature(request, Secret, "eu-west-1", signedHeaders)}", authorization, StringComparison.Ordinal);
        Assert.DoesNotContain(SessionToken, authorization, StringComparison.Ordinal);
        Assert.DoesNotContain(SessionToken, request.RequestUri!.ToString(), StringComparison.Ordinal);
        AssertGetOnly(handler);
    }

    [Fact]
    public async Task Route53_ParsesAliasAndMxAndUsesRecordPaging()
    {
        var handler = new FakeHandler(request =>
        {
            Assert.Equal("/2013-04-01/hostedzone/Z123/rrset", request.RequestUri!.AbsolutePath);
            return string.IsNullOrEmpty(Query(request, "name"))
                ? Xml("""
                    <?xml version="1.0" encoding="UTF-8"?>
                    <ListResourceRecordSetsResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/">
                      <ResourceRecordSets>
                        <ResourceRecordSet>
                          <Name>www.example.com.</Name><Type>A</Type><TTL>300</TTL>
                          <ResourceRecords><ResourceRecord><Value>192.0.2.20</Value></ResourceRecord></ResourceRecords>
                        </ResourceRecordSet>
                        <ResourceRecordSet>
                          <Name>example.com.</Name><Type>MX</Type><TTL>600</TTL>
                          <ResourceRecords><ResourceRecord><Value>10 mail.example.com.</Value></ResourceRecord></ResourceRecords>
                        </ResourceRecordSet>
                        <ResourceRecordSet>
                          <Name>alias.example.com.</Name><Type>A</Type>
                          <AliasTarget>
                            <HostedZoneId>Z999</HostedZoneId>
                            <DNSName>dualstack.example.com.</DNSName>
                            <EvaluateTargetHealth>false</EvaluateTargetHealth>
                          </AliasTarget>
                        </ResourceRecordSet>
                      </ResourceRecordSets>
                      <IsTruncated>true</IsTruncated>
                      <NextRecordName>zzz.example.com.</NextRecordName>
                      <NextRecordType>TXT</NextRecordType>
                      <MaxItems>300</MaxItems>
                    </ListResourceRecordSetsResponse>
                    """)
                : Xml("""
                    <?xml version="1.0" encoding="UTF-8"?>
                    <ListResourceRecordSetsResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/">
                      <ResourceRecordSets>
                        <ResourceRecordSet>
                          <Name>zzz.example.com.</Name><Type>TXT</Type><TTL>300</TTL>
                          <ResourceRecords><ResourceRecord><Value>"v=spf1 -all"</Value></ResourceRecord></ResourceRecords>
                        </ResourceRecordSet>
                      </ResourceRecordSets>
                      <IsTruncated>false</IsTruncated>
                      <MaxItems>300</MaxItems>
                    </ListResourceRecordSetsResponse>
                    """);
        });

        IDnsProviderClient client = DnsProviderClients.Create(DnsProviderKind.Route53, "AKIDEXAMPLE", Secret, handler: handler);
        IReadOnlyList<DnsRecordInfo> records = await client.ListRecordsAsync("/hostedzone/Z123", "example.com.", TestContext.Current.CancellationToken);

        Assert.Equal(4, records.Count);
        Assert.All(records, record => Assert.Equal("Z123", record.ZoneId));
        Assert.Equal("www.example.com", Assert.Single(records, r => r.Type == "A" && r.Name == "www.example.com").Name);
        DnsRecordInfo mx = Assert.Single(records, r => r.Type == "MX");
        Assert.Equal(10, mx.Priority);
        Assert.Equal("mail.example.com", mx.Content);
        DnsRecordInfo alias = Assert.Single(records, r => r.Name == "alias.example.com");
        Assert.Equal(0, alias.Ttl);
        Assert.Equal("dualstack.example.com", alias.Content);
        Assert.True(alias.IsAlias);
        Assert.Equal("dualstack.example.com", alias.AliasTarget);
        Assert.Equal("Z999", alias.AliasHostedZoneId);
        Assert.False(alias.AliasEvaluateTargetHealth);
        Assert.Equal("SIMPLE", alias.RoutingPolicy);
        Assert.Equal("v=spf1 -all", Assert.Single(records, r => r.Name == "zzz.example.com").Content);

        AssertGetOnly(handler);
        Assert.Equal("zzz.example.com.", Query(handler.Requests[1], "name"));
        Assert.Equal("TXT", Query(handler.Requests[1], "type"));
        Assert.DoesNotContain(Secret, Header(handler, 0, "Authorization"));
    }

    [Fact]
    public async Task Route53_PreservesRoutingPoliciesAndSetIdentifiers()
    {
        var handler = new FakeHandler(_ => Xml("""
            <?xml version="1.0" encoding="UTF-8"?>
            <ListResourceRecordSetsResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/">
              <ResourceRecordSets>
                <ResourceRecordSet>
                  <Name>app.example.com.</Name><Type>A</Type><TTL>60</TTL>
                  <SetIdentifier>blue</SetIdentifier><Weight>25</Weight><HealthCheckId>hc-weighted</HealthCheckId>
                  <ResourceRecords><ResourceRecord><Value>192.0.2.21</Value></ResourceRecord></ResourceRecords>
                </ResourceRecordSet>
                <ResourceRecordSet>
                  <Name>app.example.com.</Name><Type>A</Type><TTL>60</TTL><SetIdentifier>us-west</SetIdentifier>
                  <GeoLocation><CountryCode>US</CountryCode><SubdivisionCode>CA</SubdivisionCode></GeoLocation>
                  <ResourceRecords><ResourceRecord><Value>192.0.2.22</Value></ResourceRecord></ResourceRecords>
                </ResourceRecordSet>
                <ResourceRecordSet>
                  <Name>app.example.com.</Name><Type>A</Type><TTL>60</TTL><SetIdentifier>primary</SetIdentifier>
                  <Failover>PRIMARY</Failover><HealthCheckId>hc-primary</HealthCheckId>
                  <ResourceRecords><ResourceRecord><Value>192.0.2.23</Value></ResourceRecord></ResourceRecords>
                </ResourceRecordSet>
                <ResourceRecordSet>
                  <Name>app.example.com.</Name><Type>A</Type><TTL>60</TTL><SetIdentifier>europe</SetIdentifier>
                  <Region>eu-west-1</Region>
                  <ResourceRecords><ResourceRecord><Value>192.0.2.24</Value></ResourceRecord></ResourceRecords>
                </ResourceRecordSet>
                <ResourceRecordSet>
                  <Name>app.example.com.</Name><Type>A</Type><TTL>60</TTL><SetIdentifier>multi</SetIdentifier>
                  <MultiValueAnswer>true</MultiValueAnswer>
                  <ResourceRecords><ResourceRecord><Value>192.0.2.25</Value></ResourceRecord></ResourceRecords>
                </ResourceRecordSet>
              </ResourceRecordSets>
              <IsTruncated>false</IsTruncated>
            </ListResourceRecordSetsResponse>
            """));

        IDnsProviderClient client = DnsProviderClients.Create(DnsProviderKind.Route53, AccessKeyId, Secret, handler: handler);
        IReadOnlyList<DnsRecordInfo> records = await client.ListRecordsAsync("Z123", "example.com", TestContext.Current.CancellationToken);

        Assert.Equal(5, records.Count);
        DnsRecordInfo weighted = Assert.Single(records, r => r.SetIdentifier == "blue");
        Assert.Equal("app.example.com|A|blue", weighted.Id);
        Assert.Equal("WEIGHTED", weighted.RoutingPolicy);
        Assert.Equal(25, weighted.Weight);
        Assert.Equal("hc-weighted", weighted.HealthCheckId);

        DnsRecordInfo geo = Assert.Single(records, r => r.SetIdentifier == "us-west");
        Assert.Equal("GEO", geo.RoutingPolicy);
        Assert.Equal("US", geo.GeoCountryCode);
        Assert.Equal("CA", geo.GeoSubdivisionCode);

        DnsRecordInfo failover = Assert.Single(records, r => r.SetIdentifier == "primary");
        Assert.Equal("FAILOVER", failover.RoutingPolicy);
        Assert.Equal("PRIMARY", failover.Failover);
        Assert.Equal("hc-primary", failover.HealthCheckId);

        DnsRecordInfo latency = Assert.Single(records, r => r.SetIdentifier == "europe");
        Assert.Equal("LATENCY", latency.RoutingPolicy);
        Assert.Equal("eu-west-1", latency.Region);

        DnsRecordInfo multiValue = Assert.Single(records, r => r.SetIdentifier == "multi");
        Assert.Equal("MULTIVALUE", multiValue.RoutingPolicy);
        Assert.True(multiValue.MultiValueAnswer);
        AssertGetOnly(handler);
    }

    [Fact]
    public async Task Route53_RecordPaginationIncludesSetIdentifier()
    {
        var handler = new FakeHandler(request =>
        {
            Assert.Equal("/2013-04-01/hostedzone/Z123/rrset", request.RequestUri!.AbsolutePath);
            return string.IsNullOrEmpty(Query(request, "identifier"))
                ? Xml("""
                    <?xml version="1.0" encoding="UTF-8"?>
                    <ListResourceRecordSetsResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/">
                      <ResourceRecordSets>
                        <ResourceRecordSet>
                          <Name>www.example.com.</Name><Type>A</Type><TTL>60</TTL><SetIdentifier>blue</SetIdentifier><Weight>50</Weight>
                          <ResourceRecords><ResourceRecord><Value>192.0.2.30</Value></ResourceRecord></ResourceRecords>
                        </ResourceRecordSet>
                      </ResourceRecordSets>
                      <IsTruncated>true</IsTruncated>
                      <NextRecordName>www.example.com.</NextRecordName><NextRecordType>A</NextRecordType>
                      <NextRecordIdentifier>green</NextRecordIdentifier>
                    </ListResourceRecordSetsResponse>
                    """)
                : Xml("""
                    <?xml version="1.0" encoding="UTF-8"?>
                    <ListResourceRecordSetsResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/">
                      <ResourceRecordSets>
                        <ResourceRecordSet>
                          <Name>www.example.com.</Name><Type>A</Type><TTL>60</TTL><SetIdentifier>green</SetIdentifier><Weight>50</Weight>
                          <ResourceRecords><ResourceRecord><Value>192.0.2.31</Value></ResourceRecord></ResourceRecords>
                        </ResourceRecordSet>
                      </ResourceRecordSets>
                      <IsTruncated>false</IsTruncated>
                    </ListResourceRecordSetsResponse>
                    """);
        });

        IDnsProviderClient client = DnsProviderClients.Create(DnsProviderKind.Route53, AccessKeyId, Secret, handler: handler);
        IReadOnlyList<DnsRecordInfo> records = await client.ListRecordsAsync("Z123", "example.com", TestContext.Current.CancellationToken);

        Assert.Equal(["blue", "green"], records.Select(r => r.SetIdentifier));
        Assert.Equal(2, handler.Requests.Count);
        Assert.Equal("www.example.com.", Query(handler.Requests[1], "name"));
        Assert.Equal("A", Query(handler.Requests[1], "type"));
        Assert.Equal("green", Query(handler.Requests[1], "identifier"));
        AssertGetOnly(handler);
    }

    [Fact]
    public async Task Route53_UsesProvidedRegionInSignatureScope()
    {
        var handler = new FakeHandler(_ => Xml("""
            <?xml version="1.0" encoding="UTF-8"?>
            <ListHostedZonesResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/">
              <HostedZones />
              <IsTruncated>false</IsTruncated>
            </ListHostedZonesResponse>
            """));

        IDnsProviderClient client = DnsProviderClients.Create(DnsProviderKind.Route53, "AKIDEXAMPLE", Secret, "eu-west-1", handler);
        await client.ListZonesAsync(TestContext.Current.CancellationToken);

        Assert.Contains("/eu-west-1/route53/aws4_request", Header(handler, 0, "Authorization"), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Cloudflare_StopsAtTwentyPages()
    {
        var handler = new FakeHandler(request => Json("""
            {"success":true,"result":[{"id":"z1","name":"example.com","status":"active"}],"result_info":{"total_pages":1000}}
            """));

        IDnsProviderClient client = DnsProviderClients.Create(DnsProviderKind.Cloudflare, Token, handler: handler);
        IReadOnlyList<DnsZoneInfo> zones = await client.ListZonesAsync(TestContext.Current.CancellationToken);

        Assert.Equal(20, zones.Count);
        Assert.Equal(20, handler.Requests.Count);
        AssertGetOnly(handler);
    }

    [Fact]
    public async Task RedirectToForeignHostIsRejected()
    {
        var handler = new FakeHandler(_ =>
        {
            var response = new HttpResponseMessage(HttpStatusCode.Found);
            response.Headers.Location = new Uri("https://evil.example.com/collect");
            return response;
        });

        IDnsProviderClient client = DnsProviderClients.Create(DnsProviderKind.Cloudflare, Token, handler: handler);
        var exception = await Assert.ThrowsAsync<DnsProviderException>(
            () => client.ListZonesAsync(TestContext.Current.CancellationToken));

        Assert.Contains("not allowlisted", exception.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Single(handler.Requests);
        Assert.DoesNotContain(Token, exception.ToString());
    }

    [Theory]
    [InlineData(DnsProviderKind.Cloudflare, HttpStatusCode.Unauthorized)]
    [InlineData(DnsProviderKind.Cloudflare, HttpStatusCode.Forbidden)]
    [InlineData(DnsProviderKind.Cloudflare, HttpStatusCode.TooManyRequests)]
    [InlineData(DnsProviderKind.DigitalOcean, HttpStatusCode.Unauthorized)]
    [InlineData(DnsProviderKind.DigitalOcean, HttpStatusCode.Forbidden)]
    [InlineData(DnsProviderKind.DigitalOcean, HttpStatusCode.TooManyRequests)]
    [InlineData(DnsProviderKind.Hetzner, HttpStatusCode.Unauthorized)]
    [InlineData(DnsProviderKind.Hetzner, HttpStatusCode.Forbidden)]
    [InlineData(DnsProviderKind.Hetzner, HttpStatusCode.TooManyRequests)]
    [InlineData(DnsProviderKind.Porkbun, HttpStatusCode.Unauthorized)]
    [InlineData(DnsProviderKind.Porkbun, HttpStatusCode.Forbidden)]
    [InlineData(DnsProviderKind.Porkbun, HttpStatusCode.TooManyRequests)]
    [InlineData(DnsProviderKind.Desec, HttpStatusCode.Unauthorized)]
    [InlineData(DnsProviderKind.Desec, HttpStatusCode.Forbidden)]
    [InlineData(DnsProviderKind.Desec, HttpStatusCode.TooManyRequests)]
    [InlineData(DnsProviderKind.Bunny, HttpStatusCode.Unauthorized)]
    [InlineData(DnsProviderKind.Bunny, HttpStatusCode.Forbidden)]
    [InlineData(DnsProviderKind.Bunny, HttpStatusCode.TooManyRequests)]
    [InlineData(DnsProviderKind.Route53, HttpStatusCode.Unauthorized)]
    [InlineData(DnsProviderKind.Route53, HttpStatusCode.Forbidden)]
    [InlineData(DnsProviderKind.Route53, HttpStatusCode.TooManyRequests)]
    public async Task AuthAndRateLimitFailuresAreTypedAndRedacted(DnsProviderKind kind, HttpStatusCode status)
    {
        var handler = new FakeHandler(_ =>
            Json($$"""{"message":"bad credential {{Token}} / {{Secret}}"}""", status));

        IDnsProviderClient client = DnsProviderClients.Create(kind, Token, Secret, handler: handler);
        var exception = await Assert.ThrowsAsync<DnsProviderException>(
            () => client.ListZonesAsync(TestContext.Current.CancellationToken));

        Assert.Equal(kind, exception.Provider);
        Assert.Equal(status, exception.StatusCode);
        if (status == HttpStatusCode.TooManyRequests)
            Assert.True(exception.IsRateLimited);
        else
            Assert.True(exception.IsAuthenticationFailure);
        Assert.DoesNotContain(Token, exception.ToString());
        Assert.DoesNotContain(Secret, exception.ToString());
        Assert.DoesNotContain("bad credential", exception.Message, StringComparison.OrdinalIgnoreCase);
        AssertGetOnly(handler);
    }

    [Fact]
    public async Task ProviderErrorBodyIsRedacted()
    {
        var handler = new FakeHandler(_ =>
            Json($$"""{"message":"bad token {{Token}}"}""", HttpStatusCode.BadRequest));

        IDnsProviderClient client = DnsProviderClients.Create(DnsProviderKind.Cloudflare, Token, handler: handler);
        var exception = await Assert.ThrowsAsync<DnsProviderException>(
            () => client.ListZonesAsync(TestContext.Current.CancellationToken));

        Assert.Equal(HttpStatusCode.BadRequest, exception.StatusCode);
        Assert.Contains("HTTP 400", exception.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(Token, exception.ToString());
    }

    [Fact]
    public void Create_RequiresPorkbunSecret()
    {
        Assert.Throws<ArgumentException>(() => DnsProviderClients.Create(DnsProviderKind.Porkbun, Token));
        Assert.Throws<ArgumentException>(() => DnsProviderClients.Create(DnsProviderKind.Route53, "AKIDEXAMPLE"));
    }

    [Fact]
    public async Task InvalidZoneIdFailsBeforeAnyRequest()
    {
        var handler = new FakeHandler(_ => Json("{}"));
        IDnsProviderClient client = DnsProviderClients.Create(DnsProviderKind.Cloudflare, Token, handler: handler);

        await Assert.ThrowsAsync<ArgumentException>(
            () => client.ListRecordsAsync("../bad", "example.com", TestContext.Current.CancellationToken));
        Assert.Empty(handler.Requests);
    }

    [Theory]
    [InlineData("token")]
    [InlineData("secret")]
    [InlineData("sessionToken")]
    public void DnsProviderStore_DetectsAndPreservesUnreadableProtectedValues(string field)
    {
        string directory = Path.Combine(Path.GetTempPath(), $"opsdesk-dns-test-{Guid.NewGuid():N}");
        string path = Path.Combine(directory, "dns-providers.json");
        try
        {
            var store = new DnsProviderStore(new DnsTestSecretProtector(), path);
            var settings = new DnsProviderSettings();
            store.Upsert(settings, DnsProviderKind.Route53, AccessKeyId, Secret, "us-east-1", SessionToken);
            DnsProviderCredential credential = Assert.Single(settings.Providers);
            string unreadable = "unreadable:" + field;
            switch (field)
            {
                case "token": credential.ProtectedToken = unreadable; break;
                case "secret": credential.ProtectedSecret = unreadable; break;
                case "sessionToken": credential.ProtectedSessionToken = unreadable; break;
                default: throw new ArgumentOutOfRangeException(nameof(field));
            }

            Assert.True(store.HasUnreadableSecrets(settings));
            Assert.True(credential.HasUnreadableSecrets);

            store.Upsert(settings, DnsProviderKind.Route53, null, null, "eu-west-1");
            credential = Assert.Single(settings.Providers);
            Assert.Equal(unreadable, ProtectedValue(credential, field));
            Assert.True(credential.HasUnreadableSecrets);
            Assert.Null(store.Token(credential));
            Assert.Null(store.Secret(credential));
            Assert.Null(store.SessionToken(credential));

            store.Save(settings);
            DnsProviderSettings reloaded = store.Load();
            credential = Assert.Single(reloaded.Providers);
            Assert.Equal(unreadable, ProtectedValue(credential, field));
            Assert.Equal("eu-west-1", credential.Region);
            Assert.True(store.HasUnreadableSecrets(reloaded));
            Assert.True(credential.HasUnreadableSecrets);

            static string? ProtectedValue(DnsProviderCredential value, string name) => name switch
            {
                "token" => value.ProtectedToken,
                "secret" => value.ProtectedSecret,
                "sessionToken" => value.ProtectedSessionToken,
                _ => throw new ArgumentOutOfRangeException(nameof(name))
            };
        }
        finally
        {
            if (Directory.Exists(directory))
                Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public void DnsProviderStore_ExplicitValuesReplaceUnreadableProtectedValues()
    {
        var store = new DnsProviderStore(new DnsTestSecretProtector());
        var settings = new DnsProviderSettings();
        store.Upsert(settings, DnsProviderKind.Route53, AccessKeyId, Secret, sessionToken: SessionToken);
        DnsProviderCredential credential = Assert.Single(settings.Providers);
        credential.ProtectedToken = "unreadable:token";
        credential.ProtectedSecret = "unreadable:secret";
        credential.ProtectedSessionToken = "unreadable:sessionToken";

        store.Upsert(settings, DnsProviderKind.Route53, "new-access-key", "new-secret", sessionToken: "new-session");

        credential = Assert.Single(settings.Providers);
        Assert.False(store.HasUnreadableSecrets(settings));
        Assert.False(credential.HasUnreadableSecrets);
        Assert.Equal("new-access-key", store.Token(credential));
        Assert.Equal("new-secret", store.Secret(credential));
        Assert.Equal("new-session", store.SessionToken(credential));
    }
}
