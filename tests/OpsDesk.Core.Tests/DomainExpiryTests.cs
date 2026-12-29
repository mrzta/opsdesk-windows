using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using OpsDesk.Core.Certificates;
using Xunit;

namespace OpsDesk.Core.Tests;

public sealed class DomainExpiryTests
{
    private sealed class FakeHandler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        public List<HttpRequestMessage> Requests { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests.Add(request);
            return Task.FromResult(respond(request));
        }
    }

    private sealed class FakeTimeProvider(DateTimeOffset now) : TimeProvider
    {
        public DateTimeOffset UtcNow { get; set; } = now;

        public override DateTimeOffset GetUtcNow() => UtcNow;

        public void Advance(TimeSpan amount) => UtcNow = UtcNow.Add(amount);
    }

    private static HttpResponseMessage Json(
        string body,
        HttpStatusCode status = HttpStatusCode.OK,
        string mediaType = "application/rdap+json") =>
        new(status) { Content = new StringContent(body, Encoding.UTF8, mediaType) };

    private const string IanaBootstrapUrl = "https://data.iana.org/rdap/dns.json";
    private const string ExampleServiceUrl = "https://rdap.example.test/base";

    private const string ExampleBootstrap = """
        {
          "services": [
            [["CO.UK."], ["https://rdap.example.test/co-uk/"]],
            [["UK"], ["https://rdap.example.test/uk"]],
            [["COM"], ["https://rdap.example.test/base"]],
            [["\u0440\u0444."], ["https://rdap.example.test/idn"]]
          ]
        }
        """;

    private static string BootstrapFor(string serviceUrl) =>
        $$"""{"services": [[["com"], ["{{serviceUrl}}"]]]}""";

    private static HttpResponseMessage StandardResponse(HttpRequestMessage request) =>
        request.RequestUri!.AbsoluteUri == IanaBootstrapUrl
            ? Json(ExampleBootstrap, mediaType: "application/json")
            : Json(ExampleRdap);

    private const string ExampleRdap = """
        {
          "ldhName": "example.com",
          "status": ["client transfer prohibited"],
          "events": [
            { "eventAction": "registration", "eventDate": "2019-01-02T00:00:00Z" },
            { "eventAction": "expiration", "eventDate": "2027-01-02T00:00:00Z" },
            { "eventAction": "last changed", "eventDate": "2026-01-02T00:00:00Z" }
          ],
          "entities": [
            {
              "roles": ["registrar"],
              "vcardArray": ["vcard", [["fn", {}, "text", "Example Registrar"], ["tel", {}, "text", "+1.5550100"]]]
            }
          ],
          "nameservers": [{ "ldhName": "NS1.EXAMPLE.COM." }, { "ldhName": "ns2.example.com." }],
          "secureDNS": { "delegationSigned": true }
        }
        """;

    private static TrackedDomain Track(string domain = "example.com", int? warn = null, int? critical = null) =>
        new() { Domain = domain, WarnDays = warn, CriticalDays = critical };

    private static RdapExpiryResult Result(DateTimeOffset? expires, params string[] statuses) =>
        new("example.com", true, expires, statuses, null);

    [Theory]
    [InlineData(400, DomainExpiryState.Ok)]
    [InlineData(31, DomainExpiryState.Ok)]
    [InlineData(30, DomainExpiryState.Warning)]
    [InlineData(8, DomainExpiryState.Warning)]
    [InlineData(7, DomainExpiryState.Critical)]
    [InlineData(1, DomainExpiryState.Critical)]
    [InlineData(0, DomainExpiryState.Critical)]
    [InlineData(-1, DomainExpiryState.Expired)]
    public void Classify_uses_default_thresholds(int days, DomainExpiryState expected)
    {
        DateTimeOffset now = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
        DomainExpirySnapshot snapshot = DomainExpiryLogic.Classify(Track(), Result(now.AddDays(days)), now);
        Assert.Equal(expected, snapshot.State);
        Assert.Equal(days, snapshot.DaysLeft);
    }

    [Fact]
    public void Classify_honours_per_domain_thresholds_and_registry_hold()
    {
        DateTimeOffset now = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
        DomainExpirySnapshot custom = DomainExpiryLogic.Classify(
            Track(warn: 60, critical: 14), Result(now.AddDays(45)), now);
        Assert.Equal(DomainExpiryState.Warning, custom.State);

        DomainExpirySnapshot hold = DomainExpiryLogic.Classify(
            Track(), Result(now.AddDays(20), "client hold"), now);
        Assert.Equal(DomainExpiryState.Invalid, hold.State);
        Assert.True(DomainExpiryLogic.IsAlerting(hold.State));
    }

    [Fact]
    public void Failed_lookup_is_unknown_and_never_resolves()
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        RdapExpiryResult failed = new("example.com", false, null, [], "HTTP 503")
        {
            ServiceSource = RdapServiceSource.RdapOrgFallback,
            ServiceUrl = "https://rdap.org",
            StatusCode = HttpStatusCode.ServiceUnavailable,
            RetryAfter = TimeSpan.FromSeconds(30),
            RetryAt = now.AddSeconds(30),
            BootstrapError = "Bootstrap unavailable."
        };
        DomainExpirySnapshot snapshot = DomainExpiryLogic.Classify(Track(), failed, now);
        Assert.Equal(DomainExpiryState.Unknown, snapshot.State);
        Assert.Equal(RdapServiceSource.RdapOrgFallback, snapshot.ServiceSource);
        Assert.Equal("https://rdap.org", snapshot.ServiceUrl);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, snapshot.StatusCode);
        Assert.Equal(TimeSpan.FromSeconds(30), snapshot.RetryAfter);
        Assert.Equal(now.AddSeconds(30), snapshot.RetryAt);
        Assert.Equal("Bootstrap unavailable.", snapshot.BootstrapError);
        Assert.False(DomainExpiryLogic.IsAlerting(snapshot.State));
        Assert.False(DomainExpiryLogic.ShouldPublish(true, snapshot.State));
        Assert.False(DomainExpiryLogic.ShouldPublish(false, snapshot.State));
        Assert.True(DomainExpiryLogic.ShouldPublish(true, DomainExpiryState.Ok));
        Assert.True(DomainExpiryLogic.ShouldPublish(false, DomainExpiryState.Warning));
    }

    [Fact]
    public void RuleId_is_deterministic_and_normalized()
    {
        Guid a = DomainExpiryLogic.RuleId("Example.COM.");
        Guid b = DomainExpiryLogic.RuleId(" example.com ");
        Assert.Equal(a, b);
        Assert.NotEqual(a, DomainExpiryLogic.RuleId("example.net"));
        Assert.Equal(
            DomainExpiryLogic.RuleId("XN--E1AFMKFD.XN--P1AI."),
            DomainExpiryLogic.RuleId("\u043f\u0440\u0438\u043c\u0435\u0440.\u0440\u0444"));
    }

    [Fact]
    public async Task Rdap_lookup_parses_dates_registrar_status_and_nameservers_without_contacts()
    {
        var handler = new FakeHandler(StandardResponse);
        using var client = new RdapExpiryClient(handler);
        RdapExpiryResult result = await client.LookupAsync("example.com", TestContext.Current.CancellationToken);

        Assert.True(result.Success);
        Assert.Equal(new DateTimeOffset(2027, 1, 2, 0, 0, 0, TimeSpan.Zero), result.ExpiresAt);
        Assert.Equal(new DateTimeOffset(2019, 1, 2, 0, 0, 0, TimeSpan.Zero), result.RegisteredAt);
        Assert.Equal("Example Registrar", result.Registrar);
        Assert.True(result.SecureDns);
        Assert.Contains("client transfer prohibited", result.Statuses);
        Assert.Equal(["ns1.example.com", "ns2.example.com"], result.Nameservers);
        Assert.Equal(RdapServiceSource.IanaBootstrap, result.ServiceSource);
        Assert.Equal(ExampleServiceUrl, result.ServiceUrl);
        Assert.Equal(HttpStatusCode.OK, result.StatusCode);
        Assert.Equal(2, handler.Requests.Count);
        Assert.Equal(IanaBootstrapUrl, handler.Requests[0].RequestUri!.AbsoluteUri);
        Assert.Equal(ExampleServiceUrl + "/domain/example.com", handler.Requests[1].RequestUri!.AbsoluteUri);
        Assert.Equal(HttpMethod.Get, handler.Requests[1].Method);
        Assert.DoesNotContain("+1.5550100", JsonSerializer.Serialize(result), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Rdap_lookup_maps_404_and_invalid_json_to_unknown()
    {
        using var notFound = new RdapExpiryClient(new FakeHandler(request =>
            request.RequestUri!.AbsoluteUri == IanaBootstrapUrl
                ? Json(ExampleBootstrap, mediaType: "application/json")
                : Json("{}", HttpStatusCode.NotFound)));
        RdapExpiryResult missing = await notFound.LookupAsync("example.com", TestContext.Current.CancellationToken);
        Assert.False(missing.Success);
        Assert.Contains("does not publish", missing.Error, StringComparison.OrdinalIgnoreCase);

        using var broken = new RdapExpiryClient(new FakeHandler(request =>
            request.RequestUri!.AbsoluteUri == IanaBootstrapUrl
                ? Json(ExampleBootstrap, mediaType: "application/json")
                : Json("{not json")));
        RdapExpiryResult invalid = await broken.LookupAsync("example.com", TestContext.Current.CancellationToken);
        Assert.False(invalid.Success);
        Assert.Contains("Invalid RDAP", invalid.Error, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("http://rdap.example.net/domain/example.com")]
    [InlineData("https://user@rdap.example.net/domain/example.com")]
    public async Task Rdap_lookup_rejects_insecure_or_userinfo_redirect(string location)
    {
        var handler = new FakeHandler(request =>
        {
            if (request.RequestUri!.AbsoluteUri == IanaBootstrapUrl)
                return Json(ExampleBootstrap, mediaType: "application/json");
            var response = Json("{}", HttpStatusCode.Redirect);
            response.Headers.Location = new Uri(location);
            return response;
        });
        using var client = new RdapExpiryClient(handler);
        RdapExpiryResult result = await client.LookupAsync("example.com", TestContext.Current.CancellationToken);
        Assert.False(result.Success);
        Assert.Contains("redirect", result.Error, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(2, handler.Requests.Count);
        Assert.Single(handler.Requests, request => request.RequestUri!.AbsoluteUri != IanaBootstrapUrl);
    }

    [Theory]
    [InlineData("WWW.Example.CO.UK.", "www.example.co.uk", "https://rdap.example.test/co-uk/domain/www.example.co.uk")]
    [InlineData("\u043f\u0440\u0438\u043c\u0435\u0440.\u0440\u0444", "xn--e1afmkfd.xn--p1ai", "https://rdap.example.test/idn/domain/xn--e1afmkfd.xn--p1ai")]
    public async Task Rdap_lookup_uses_longest_suffix_and_idn_normalization(
        string input,
        string expectedDomain,
        string expectedUrl)
    {
        var handler = new FakeHandler(StandardResponse);
        using var client = new RdapExpiryClient(handler);
        RdapExpiryResult result = await client.LookupAsync(input, TestContext.Current.CancellationToken);

        Assert.True(result.Success);
        Assert.Equal(expectedDomain, result.Domain);
        Assert.Equal(RdapServiceSource.IanaBootstrap, result.ServiceSource);
        Assert.Equal(expectedUrl, handler.Requests[1].RequestUri!.AbsoluteUri);
    }

    [Fact]
    public async Task Rdap_lookup_rejects_invalid_punycode_before_network()
    {
        var handler = new FakeHandler(_ => Json(ExampleRdap));
        using var client = new RdapExpiryClient(handler);
        await Assert.ThrowsAsync<ArgumentException>(() =>
            client.LookupAsync("example.xn--a", TestContext.Current.CancellationToken));
        Assert.Empty(handler.Requests);
    }

    [Fact]
    public async Task Rdap_bootstrap_success_is_cached_for_24_hours()
    {
        DateTimeOffset now = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
        var time = new FakeTimeProvider(now);
        string serviceUrl = "https://rdap.first.test/root";
        int bootstrapRequests = 0;
        var handler = new FakeHandler(request =>
        {
            if (request.RequestUri!.AbsoluteUri != IanaBootstrapUrl) return Json(ExampleRdap);
            bootstrapRequests++;
            return Json(BootstrapFor(serviceUrl), mediaType: "application/json");
        });
        using var client = new RdapExpiryClient(handler, null, time);

        RdapExpiryResult first = await client.LookupAsync("example.com", TestContext.Current.CancellationToken);
        time.Advance(RdapExpiryClient.BootstrapCacheDuration - TimeSpan.FromSeconds(1));
        RdapExpiryResult cached = await client.LookupAsync("example.com", TestContext.Current.CancellationToken);
        Assert.Equal(1, bootstrapRequests);
        Assert.Equal(serviceUrl, first.ServiceUrl);
        Assert.Equal(serviceUrl, cached.ServiceUrl);

        serviceUrl = "https://rdap.second.test/root";
        time.Advance(TimeSpan.FromSeconds(1));
        RdapExpiryResult refreshed = await client.LookupAsync("example.com", TestContext.Current.CancellationToken);
        Assert.Equal(2, bootstrapRequests);
        Assert.Equal(serviceUrl, refreshed.ServiceUrl);
    }

    [Fact]
    public async Task Bootstrap_failure_uses_cached_fallback_then_retries_after_bound()
    {
        DateTimeOffset now = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
        var time = new FakeTimeProvider(now);
        bool failBootstrap = true;
        int bootstrapRequests = 0;
        var handler = new FakeHandler(request =>
        {
            if (request.RequestUri!.AbsoluteUri != IanaBootstrapUrl) return Json(ExampleRdap);
            bootstrapRequests++;
            if (failBootstrap) throw new HttpRequestException("Bootstrap unavailable.");
            return Json(BootstrapFor(ExampleServiceUrl), mediaType: "application/json");
        });
        using var client = new RdapExpiryClient(handler, null, time);

        RdapExpiryResult first = await client.LookupAsync("example.com", TestContext.Current.CancellationToken);
        RdapExpiryResult cached = await client.LookupAsync("example.com", TestContext.Current.CancellationToken);
        Assert.True(first.Success);
        Assert.True(cached.Success);
        Assert.Equal(RdapServiceSource.RdapOrgFallback, first.ServiceSource);
        Assert.Equal("https://rdap.org", first.ServiceUrl);
        Assert.NotNull(first.BootstrapError);
        Assert.Equal("https://rdap.org/domain/example.com", handler.Requests[1].RequestUri!.AbsoluteUri);
        Assert.Equal(1, bootstrapRequests);

        time.Advance(RdapExpiryClient.BootstrapFailureCacheDuration - TimeSpan.FromSeconds(1));
        RdapExpiryResult stillCached = await client.LookupAsync("example.com", TestContext.Current.CancellationToken);
        Assert.Equal(RdapServiceSource.RdapOrgFallback, stillCached.ServiceSource);
        Assert.Equal(1, bootstrapRequests);

        failBootstrap = false;
        time.Advance(TimeSpan.FromSeconds(1));
        RdapExpiryResult recovered = await client.LookupAsync("example.com", TestContext.Current.CancellationToken);
        Assert.Equal(RdapServiceSource.IanaBootstrap, recovered.ServiceSource);
        Assert.Equal(ExampleServiceUrl, recovered.ServiceUrl);
        Assert.Equal(2, bootstrapRequests);
    }

    [Fact]
    public async Task Rdap_lookup_honours_delta_retry_after_and_does_not_busy_retry()
    {
        DateTimeOffset now = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
        var time = new FakeTimeProvider(now);
        int domainRequests = 0;
        var handler = new FakeHandler(request =>
        {
            if (request.RequestUri!.AbsoluteUri == IanaBootstrapUrl)
                return Json(ExampleBootstrap, mediaType: "application/json");
            domainRequests++;
            if (domainRequests > 1) return Json(ExampleRdap);
            var response = Json("{}", HttpStatusCode.TooManyRequests);
            response.Headers.RetryAfter = new RetryConditionHeaderValue(TimeSpan.FromSeconds(120));
            return response;
        });
        using var client = new RdapExpiryClient(handler, null, time);

        RdapExpiryResult first = await client.LookupAsync("example.com", TestContext.Current.CancellationToken);
        Assert.False(first.Success);
        Assert.Equal(HttpStatusCode.TooManyRequests, first.StatusCode);
        Assert.Equal(TimeSpan.FromSeconds(120), first.RetryAfter);
        Assert.Equal(now.AddSeconds(120), first.RetryAt);

        RdapExpiryResult cached = await client.LookupAsync("example.com", TestContext.Current.CancellationToken);
        Assert.False(cached.Success);
        Assert.Equal(TimeSpan.FromSeconds(120), cached.RetryAfter);
        Assert.Equal(first.RetryAt, cached.RetryAt);
        Assert.Equal(1, domainRequests);

        RdapExpiryResult otherDomain = await client.LookupAsync("other.com", TestContext.Current.CancellationToken);
        Assert.False(otherDomain.Success);
        Assert.Equal(first.RetryAt, otherDomain.RetryAt);
        Assert.Equal(1, domainRequests);

        time.Advance(TimeSpan.FromSeconds(119));
        RdapExpiryResult waiting = await client.LookupAsync("example.com", TestContext.Current.CancellationToken);
        Assert.False(waiting.Success);
        Assert.Equal(TimeSpan.FromSeconds(1), waiting.RetryAfter);
        Assert.Equal(1, domainRequests);

        time.Advance(TimeSpan.FromSeconds(1));
        RdapExpiryResult recovered = await client.LookupAsync("example.com", TestContext.Current.CancellationToken);
        Assert.True(recovered.Success);
        Assert.Null(recovered.RetryAfter);
        Assert.Equal(2, domainRequests);
    }

    [Fact]
    public async Task Rdap_lookup_honours_http_date_retry_after_for_503()
    {
        DateTimeOffset now = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
        var time = new FakeTimeProvider(now);
        int domainRequests = 0;
        var handler = new FakeHandler(request =>
        {
            if (request.RequestUri!.AbsoluteUri == IanaBootstrapUrl)
                return Json(ExampleBootstrap, mediaType: "application/json");
            domainRequests++;
            var response = Json("{}", HttpStatusCode.ServiceUnavailable);
            response.Headers.RetryAfter = new RetryConditionHeaderValue(now.AddSeconds(90));
            return response;
        });
        using var client = new RdapExpiryClient(handler, null, time);

        RdapExpiryResult first = await client.LookupAsync("example.com", TestContext.Current.CancellationToken);
        Assert.False(first.Success);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, first.StatusCode);
        Assert.Equal(TimeSpan.FromSeconds(90), first.RetryAfter);
        Assert.Equal(now.AddSeconds(90), first.RetryAt);

        time.Advance(TimeSpan.FromSeconds(30));
        RdapExpiryResult waiting = await client.LookupAsync("example.com", TestContext.Current.CancellationToken);
        Assert.False(waiting.Success);
        Assert.Equal(TimeSpan.FromSeconds(60), waiting.RetryAfter);
        Assert.Equal(1, domainRequests);
    }

    [Fact]
    public async Task Bootstrap_429_honours_retry_after_while_using_explicit_fallback()
    {
        DateTimeOffset now = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
        var time = new FakeTimeProvider(now);
        int bootstrapRequests = 0;
        var handler = new FakeHandler(request =>
        {
            if (request.RequestUri!.AbsoluteUri != IanaBootstrapUrl) return Json(ExampleRdap);
            bootstrapRequests++;
            if (bootstrapRequests > 1) return Json(BootstrapFor(ExampleServiceUrl), mediaType: "application/json");
            var response = Json("{}", HttpStatusCode.TooManyRequests);
            response.Headers.RetryAfter = new RetryConditionHeaderValue(TimeSpan.FromSeconds(60));
            return response;
        });
        using var client = new RdapExpiryClient(handler, null, time);

        RdapExpiryResult first = await client.LookupAsync("example.com", TestContext.Current.CancellationToken);
        Assert.True(first.Success);
        Assert.Equal(RdapServiceSource.RdapOrgFallback, first.ServiceSource);
        Assert.Contains("HTTP 429", first.BootstrapError, StringComparison.Ordinal);
        Assert.Equal(TimeSpan.FromSeconds(60), first.RetryAfter);
        Assert.Equal(now.AddSeconds(60), first.RetryAt);

        time.Advance(TimeSpan.FromSeconds(59));
        RdapExpiryResult cached = await client.LookupAsync("example.com", TestContext.Current.CancellationToken);
        Assert.Equal(RdapServiceSource.RdapOrgFallback, cached.ServiceSource);
        Assert.Equal(TimeSpan.FromSeconds(1), cached.RetryAfter);
        Assert.Equal(now.AddSeconds(60), cached.RetryAt);
        Assert.Equal(1, bootstrapRequests);

        time.Advance(TimeSpan.FromSeconds(1));
        RdapExpiryResult recovered = await client.LookupAsync("example.com", TestContext.Current.CancellationToken);
        Assert.Equal(RdapServiceSource.IanaBootstrap, recovered.ServiceSource);
        Assert.Equal(2, bootstrapRequests);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("not-a-date")]
    public async Task Rdap_429_without_valid_retry_after_keeps_retry_timing_unknown(string? header)
    {
        int domainRequests = 0;
        var handler = new FakeHandler(request =>
        {
            if (request.RequestUri!.AbsoluteUri == IanaBootstrapUrl)
                return Json(ExampleBootstrap, mediaType: "application/json");
            domainRequests++;
            var response = Json("{}", HttpStatusCode.TooManyRequests);
            if (header is not null) response.Headers.TryAddWithoutValidation("Retry-After", header);
            return response;
        });
        using var client = new RdapExpiryClient(handler);

        RdapExpiryResult first = await client.LookupAsync("example.com", TestContext.Current.CancellationToken);
        RdapExpiryResult second = await client.LookupAsync("example.com", TestContext.Current.CancellationToken);
        Assert.False(first.Success);
        Assert.False(second.Success);
        Assert.Equal(HttpStatusCode.TooManyRequests, first.StatusCode);
        Assert.Null(first.RetryAfter);
        Assert.Null(first.RetryAt);
        Assert.Null(second.RetryAfter);
        Assert.Null(second.RetryAt);
        Assert.Equal(2, domainRequests);
    }

    [Fact]
    public async Task Rdap_lookup_follows_https_redirects_and_reports_selected_service()
    {
        const string selectedUrl = ExampleServiceUrl + "/domain/example.com";
        const string redirectUrl = "https://registry.example.test/domain/example.com";
        var handler = new FakeHandler(request =>
        {
            if (request.RequestUri!.AbsoluteUri == IanaBootstrapUrl)
                return Json(ExampleBootstrap, mediaType: "application/json");
            if (request.RequestUri.AbsoluteUri != selectedUrl) return Json(ExampleRdap);
            var response = Json("{}", HttpStatusCode.TemporaryRedirect);
            response.Headers.Location = new Uri(redirectUrl);
            return response;
        });
        using var client = new RdapExpiryClient(handler);
        RdapExpiryResult result = await client.LookupAsync("example.com", TestContext.Current.CancellationToken);

        Assert.True(result.Success);
        Assert.Equal(ExampleServiceUrl, result.ServiceUrl);
        Assert.Equal(3, handler.Requests.Count);
        Assert.Equal(redirectUrl, handler.Requests[2].RequestUri!.AbsoluteUri);
    }

    [Fact]
    public async Task Oversized_bootstrap_is_rejected_and_uses_fallback()
    {
        var handler = new FakeHandler(request => request.RequestUri!.AbsoluteUri == IanaBootstrapUrl
            ? Json(new string('x', RdapExpiryClient.MaxResponseBytes + 1), mediaType: "application/json")
            : Json(ExampleRdap));
        using var client = new RdapExpiryClient(handler);
        RdapExpiryResult result = await client.LookupAsync("example.com", TestContext.Current.CancellationToken);

        Assert.True(result.Success);
        Assert.Equal(RdapServiceSource.RdapOrgFallback, result.ServiceSource);
        Assert.Contains("size limit", result.BootstrapError, StringComparison.OrdinalIgnoreCase);
        Assert.Equal("https://rdap.org/domain/example.com", handler.Requests[1].RequestUri!.AbsoluteUri);
    }

    [Fact]
    public async Task Excessively_nested_bootstrap_is_rejected_and_uses_fallback()
    {
        string nested = new string('[', RdapExpiryClient.MaxJsonDepth + 1);
        string body = "{\"services\":" + nested + "0" + new string(']', nested.Length) + "}";
        var handler = new FakeHandler(request => request.RequestUri!.AbsoluteUri == IanaBootstrapUrl
            ? Json(body, mediaType: "application/json")
            : Json(ExampleRdap));
        using var client = new RdapExpiryClient(handler);
        RdapExpiryResult result = await client.LookupAsync("example.com", TestContext.Current.CancellationToken);

        Assert.True(result.Success);
        Assert.Equal(RdapServiceSource.RdapOrgFallback, result.ServiceSource);
        Assert.Contains("JSON", result.BootstrapError, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Rdap_response_still_enforces_1_mib_cap()
    {
        var handler = new FakeHandler(request => request.RequestUri!.AbsoluteUri == IanaBootstrapUrl
            ? Json(ExampleBootstrap, mediaType: "application/json")
            : Json(new string('x', RdapExpiryClient.MaxResponseBytes + 1)));
        using var client = new RdapExpiryClient(handler);
        RdapExpiryResult result = await client.LookupAsync("example.com", TestContext.Current.CancellationToken);

        Assert.False(result.Success);
        Assert.Contains("size limit", result.Error, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(RdapServiceSource.IanaBootstrap, result.ServiceSource);
    }

    [Fact]
    public void A_domain_added_during_a_check_is_not_lost()
    {
        string path = Path.Combine(Path.GetTempPath(), "opsdesk-domain-expiry-" + Guid.NewGuid().ToString("N") + ".json");
        try
        {
            var store = new DomainExpiryStore(path);
            store.Save(new DomainExpirySettings { Domains = [new TrackedDomain { Domain = "example.com" }] });
            DomainExpirySettings duringTheCheck = store.Load();
            store.Update(s => s.Domains.Add(new TrackedDomain { Domain = "example.org" }));
            var found = new DomainExpirySnapshot("example.com", DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddDays(100), DomainExpiryState.Ok, "ok");
            store.Update(s => s.Snapshots = [found]);
            Assert.Single(duringTheCheck.Domains);
            Assert.Equal(["example.com", "example.org"], store.Load().Domains.Select(d => d.Domain));
            Assert.Single(store.Load().Snapshots);
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public void Store_round_trips_domains_and_snapshots_without_secrets()
    {
        string path = Path.Combine(Path.GetTempPath(), "opsdesk-domain-expiry-" + Guid.NewGuid().ToString("N") + ".json");
        try
        {
            var store = new DomainExpiryStore(path);
            var settings = new DomainExpirySettings { WarnDays = 45, CriticalDays = 10 };
            settings.Domains.Add(new TrackedDomain { Domain = "example.com", Source = "provider zone" });
            DateTimeOffset now = DateTimeOffset.UtcNow;
            settings.Snapshots.Add(new DomainExpirySnapshot("example.com", now,
                now.AddDays(100), DomainExpiryState.Ok, "ok")
            {
                Registrar = "Example Registrar",
                ServiceSource = RdapServiceSource.IanaBootstrap,
                ServiceUrl = ExampleServiceUrl,
                StatusCode = HttpStatusCode.OK,
                RetryAfter = TimeSpan.FromSeconds(30),
                RetryAt = now.AddSeconds(30),
                BootstrapError = "bootstrap warning"
            });
            store.Save(settings);

            DomainExpirySettings loaded = store.Load();
            Assert.Equal(45, loaded.WarnDays);
            Assert.Single(loaded.Domains);
            Assert.Single(loaded.Snapshots);
            Assert.Equal("Example Registrar", loaded.Snapshots[0].Registrar);
            Assert.Equal(RdapServiceSource.IanaBootstrap, loaded.Snapshots[0].ServiceSource);
            Assert.Equal(ExampleServiceUrl, loaded.Snapshots[0].ServiceUrl);
            Assert.Equal(HttpStatusCode.OK, loaded.Snapshots[0].StatusCode);
            Assert.Equal(TimeSpan.FromSeconds(30), loaded.Snapshots[0].RetryAfter);
            Assert.Equal(now.AddSeconds(30), loaded.Snapshots[0].RetryAt);
            Assert.Equal("bootstrap warning", loaded.Snapshots[0].BootstrapError);
            string json = File.ReadAllText(path);
            Assert.DoesNotContain("token", json, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("password", json, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            if (File.Exists(path)) File.Delete(path);
        }
    }
}
