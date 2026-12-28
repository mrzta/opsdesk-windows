using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using OpsDesk.Core.Dns;
using Xunit;

namespace OpsDesk.Core.Tests;

public sealed class DnsAuditTests
{
    private static CancellationToken Token => TestContext.Current.CancellationToken;

    // ------------------------------------------------------------ DoH client

    [Fact]
    public async Task Doh_ParsesStatusFlagsAnswersAndAuthority()
    {
        var handler = new FakeHttp(_ => Json("""
            {"Status":0,"AD":true,"AA":true,
             "Answer":[{"name":"example.com.","type":16,"TTL":120,"data":"\"v=spf1 -all\""}],
             "Authority":[{"name":"example.com.","type":6,"TTL":300,"data":"ns.example.com. hostmaster.example.com. 1 2 3 4 5"}]}
            """));

        using var client = new DohDnsClient(handler);
        DnsQueryResult result = await client.QueryAsync("example.com", "txt", null, Token);

        Assert.True(result.Success);
        Assert.True(result.AuthenticatedData);
        Assert.True(result.Authoritative);
        Assert.Equal("TXT", result.Answers[0].Type);
        Assert.Equal("\"v=spf1 -all\"", result.Answers[0].Data);
        Assert.Equal("SOA", result.Authority[0].Type);

        HttpCall call = Assert.Single(handler.Calls);
        Assert.Equal(HttpMethod.Get, call.Method);
        Assert.Equal("https", call.Uri.Scheme);
        Assert.Contains("application/dns-json", call.Accept, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("name=example.com", call.Uri.Query, StringComparison.Ordinal);
        Assert.Contains("type=TXT", call.Uri.Query, StringComparison.Ordinal);
        Assert.False(call.HasBody);
    }

    [Theory]
    [InlineData("1.1.1.1", "cloudflare-dns.com")]
    [InlineData("8.8.8.8", "dns.google")]
    [InlineData("9.9.9.9", "dns.quad9.net")]
    public async Task Doh_UsesFixedHttpsProviderEndpoints(string resolver, string host)
    {
        var handler = new FakeHttp(_ => Json("""{"Status":0}"""));
        using var client = new DohDnsClient(handler);

        DnsQueryResult result = await client.QueryAsync("example.com", "TXT", resolver, Token);

        Assert.True(result.Success);
        HttpCall call = Assert.Single(handler.Calls);
        Assert.Equal(host, call.Uri.Host);
        Assert.Equal("https", call.Uri.Scheme);
    }

    [Fact]
    public async Task Doh_CustomResolverThrowsTypedErrorAndSendsNothing()
    {
        var handler = new FakeHttp(_ => Json("""{"Status":0}"""));
        using var client = new DohDnsClient(handler);

        await Assert.ThrowsAsync<DnsResolverNotSupportedException>(
            () => client.QueryAsync("example.com", "TXT", "192.0.2.53", Token));
        Assert.Empty(handler.Calls);
    }

    [Fact]
    public async Task Doh_DoesNotFollowRedirects()
    {
        var handler = new FakeHttp(_ => Redirect("https://evil.example.com/dns-query"));
        using var client = new DohDnsClient(handler);

        DnsQueryResult result = await client.QueryAsync("example.com", "TXT", null, Token);

        Assert.False(result.Success);
        Assert.Contains("redirect", result.Error, StringComparison.OrdinalIgnoreCase);
        Assert.Single(handler.Calls);
    }

    [Fact]
    public async Task Doh_RejectsAnyAndTransferQueries()
    {
        var handler = new FakeHttp(_ => Json("""{"Status":0}"""));
        using var client = new DohDnsClient(handler);

        await Assert.ThrowsAsync<ArgumentException>(() => client.QueryAsync("example.com", "ANY", null, Token));
        await Assert.ThrowsAsync<ArgumentException>(() => client.QueryAsync("example.com", "AXFR", null, Token));
        Assert.Empty(handler.Calls);
    }

    [Fact]
    public async Task Doh_ParsesServFailStatus()
    {
        var handler = new FakeHttp(_ => Json("""{"Status":2}"""));
        using var client = new DohDnsClient(handler);

        DnsQueryResult result = await client.QueryAsync("example.com", "TXT", null, Token);

        Assert.Equal(2, result.Status);
        Assert.False(result.Success);
        Assert.Empty(result.Answers);
    }

    [Fact]
    public async Task Doh_RetriesOnceOnTransportFailure()
    {
        int calls = 0;
        var handler = new FakeHttp(_ =>
        {
            calls++;
            if (calls == 1) throw new HttpRequestException("temporary failure");
            return Json("""{"Status":0,"Answer":[{"name":"example.com.","type":1,"TTL":60,"data":"192.0.2.1"}]}""");
        });
        using var client = new DohDnsClient(handler);

        DnsQueryResult result = await client.QueryAsync("example.com", "A", null, Token);

        Assert.True(result.Success);
        Assert.Single(result.Answers);
        Assert.Equal(2, calls);
    }

    [Fact]
    public async Task Doh_ReturnsErrorForOversizedResponse()
    {
        var handler = new FakeHttp(_ => Json("""{"Status":0,"padding":"0123456789012345678901234567890123456789"}"""));
        using var client = new DohDnsClient(handler, maxResponseBytes: 32);

        DnsQueryResult result = await client.QueryAsync("example.com", "TXT", null, Token);

        Assert.False(result.Success);
        Assert.Contains("exceeded", result.Error, StringComparison.OrdinalIgnoreCase);
    }

    // ------------------------------------------------------------ SPF

    [Fact]
    public async Task Spf_ElevenLookupTermsFailsLimit()
    {
        string[] terms = Enumerable.Range(0, 11).Select(i => $"include:s{i}.example.com").Append("-all").ToArray();
        var dns = new FakeDns((name, type) => TxtFor(name, type, "example.com", Spf(terms)));
        DnsDomainAudit audit = await AuditAsync(dns);

        DnsCheckResult lookup = Check(audit, DnsCheckNames.SpfLookups);
        Assert.Equal(DnsCheckStatus.Fail, lookup.Status);
        Assert.Contains("11", lookup.Observed, StringComparison.Ordinal);
        Assert.True(dns.Queries.Count <= DnsAuditLimits.MaxQueriesPerDomain);
        Assert.DoesNotContain(dns.Queries, q => q.Type is "ANY" or "AXFR");
    }

    [Fact]
    public async Task Spf_MultipleRecordsFails()
    {
        var dns = new FakeDns((name, type) => TxtFor(name, type, "example.com", "v=spf1 -all", "v=spf1 ~all"));
        DnsDomainAudit audit = await AuditAsync(dns);

        DnsCheckResult records = Check(audit, DnsCheckNames.SpfRecords);
        Assert.Equal(DnsCheckStatus.Fail, records.Status);
        Assert.Contains("2", records.Observed, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Spf_ValidRecordPassesSyntaxLookupsVoidsAndAll()
    {
        var dns = new FakeDns((name, type) => TxtFor(name, type, "example.com", "v=spf1 ip4:192.0.2.0/24 -all"));
        DnsDomainAudit audit = await AuditAsync(dns);

        Assert.Equal(DnsCheckStatus.Pass, Check(audit, DnsCheckNames.SpfRecords).Status);
        Assert.Equal(DnsCheckStatus.Pass, Check(audit, DnsCheckNames.SpfSyntax).Status);
        Assert.Equal(DnsCheckStatus.Pass, Check(audit, DnsCheckNames.SpfLookups).Status);
        Assert.Equal(DnsCheckStatus.Pass, Check(audit, DnsCheckNames.SpfVoids).Status);
        Assert.Equal(DnsCheckStatus.Pass, Check(audit, DnsCheckNames.SpfAll).Status);
        Assert.Equal("-all", audit.EmailPosture!.SpfAllPolicy);
    }

    [Fact]
    public async Task Spf_AcceptsIpWithoutPrefixAndUnderscoreInclude()
    {
        var dns = new FakeDns((name, type) => (name, type) switch
        {
            ("example.com", "TXT") => Ok(name, type, false,
                "v=spf1 ip4:192.0.2.10 include:_spf.example.com -all"),
            ("_spf.example.com", "TXT") => Ok(name, type, false, "v=spf1 -all"),
            _ => NoData(name, type)
        });
        DnsDomainAudit audit = await AuditAsync(dns);

        Assert.Equal(DnsCheckStatus.Pass, Check(audit, DnsCheckNames.SpfSyntax).Status);
        Assert.Equal(DnsCheckStatus.Pass, Check(audit, DnsCheckNames.SpfLookups).Status);
        Assert.Equal(DnsCheckStatus.Pass, Check(audit, DnsCheckNames.SpfVoids).Status);
    }

    [Fact]
    public async Task Spf_InvalidIp4FailsSyntax()
    {
        var dns = new FakeDns((name, type) => TxtFor(name, type, "example.com", "v=spf1 ip4:999.0.0.1 -all"));
        DnsDomainAudit audit = await AuditAsync(dns);

        DnsCheckResult syntax = Check(audit, DnsCheckNames.SpfSyntax);
        Assert.Equal(DnsCheckStatus.Fail, syntax.Status);
        Assert.Contains("CIDR", syntax.Evidence, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Spf_PlusAllFailsAllPolicy()
    {
        var dns = new FakeDns((name, type) => TxtFor(name, type, "example.com", "v=spf1 +all"));
        DnsDomainAudit audit = await AuditAsync(dns);

        DnsCheckResult all = Check(audit, DnsCheckNames.SpfAll);
        Assert.Equal(DnsCheckStatus.Fail, all.Status);
        Assert.Contains("+all", all.Observed, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Spf_TooManyVoidsFails()
    {
        var dns = new FakeDns((name, type) => TxtFor(name, type, "example.com",
            "v=spf1 include:a.example.com include:b.example.com include:c.example.com -all"));
        DnsDomainAudit audit = await AuditAsync(dns);

        DnsCheckResult voids = Check(audit, DnsCheckNames.SpfVoids);
        Assert.Equal(DnsCheckStatus.Fail, voids.Status);
        Assert.Contains("3", voids.Observed, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Spf_ServFailIsUnknownNotFail()
    {
        var dns = new FakeDns((name, type) =>
            name == "example.com" && type == "TXT"
                ? ServFail(name, type)
                : NoData(name, type));
        DnsDomainAudit audit = await AuditAsync(dns);

        Assert.Equal(DnsCheckStatus.Unknown, Check(audit, DnsCheckNames.SpfRecords).Status);
    }

    [Fact]
    public async Task Spf_TimeoutIsUnknownNotFail()
    {
        var dns = new FakeDns((name, type) =>
            name == "example.com" && type == "TXT"
                ? Timeout(name, type)
                : NoData(name, type));
        DnsDomainAudit audit = await AuditAsync(dns);

        DnsCheckResult records = Check(audit, DnsCheckNames.SpfRecords);
        Assert.Equal(DnsCheckStatus.Unknown, records.Status);
        Assert.NotEqual(DnsCheckStatus.Fail, records.Status);
    }

    // ------------------------------------------------------------ DMARC

    [Fact]
    public async Task Dmarc_MissingPolicyFails()
    {
        var dns = new FakeDns((name, type) => TxtFor(name, type, "_dmarc.example.com",
            "v=DMARC1; rua=mailto:dmarc@example.com"));
        DnsDomainAudit audit = await AuditAsync(dns);

        DnsCheckResult dmarc = Check(audit, DnsCheckNames.Dmarc);
        Assert.Equal(DnsCheckStatus.Fail, dmarc.Status);
        Assert.Contains("p", dmarc.Evidence, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Dmarc_PctRfRiAreIgnored()
    {
        var dns = new FakeDns((name, type) => TxtFor(name, type, "_dmarc.example.com",
            "v=DMARC1; p=reject; pct=1; rf=iodef; ri=86400; fo=0; rua=mailto:dmarc@example.com"));
        DnsDomainAudit audit = await AuditAsync(dns);

        DnsCheckResult dmarc = Check(audit, DnsCheckNames.Dmarc);
        Assert.Equal(DnsCheckStatus.Pass, dmarc.Status);
        Assert.Contains("p=reject", dmarc.Observed, StringComparison.Ordinal);
        Assert.Contains("ignored", dmarc.Evidence, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Dmarc_NonePolicyWarns()
    {
        var dns = new FakeDns((name, type) => TxtFor(name, type, "_dmarc.example.com", "v=DMARC1; p=none"));
        DnsDomainAudit audit = await AuditAsync(dns);

        DnsCheckResult dmarc = Check(audit, DnsCheckNames.Dmarc);
        Assert.Equal(DnsCheckStatus.Warn, dmarc.Status);
        Assert.Contains("monitor", dmarc.Evidence, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Dmarc_MissingRecordFails()
    {
        var dns = new FakeDns((name, type) => NoData(name, type));
        DnsDomainAudit audit = await AuditAsync(dns);

        DnsCheckResult dmarc = Check(audit, DnsCheckNames.Dmarc);
        Assert.Equal(DnsCheckStatus.Fail, dmarc.Status);
        Assert.False(audit.EmailPosture!.DmarcPresent);
    }

    // ------------------------------------------------------------ DKIM

    [Fact]
    public async Task Dkim_RevokedEmptyKeyFails()
    {
        var dns = new FakeDns((name, type) =>
            TxtFor(name, type, "default._domainkey.example.com", "v=DKIM1; k=rsa; p="));
        DnsDomainAudit audit = await AuditAsync(dns, options: DkimOptions());

        DnsCheckResult dkim = Check(audit, DnsCheckNames.Dkim);
        Assert.Equal(DnsCheckStatus.Fail, dkim.Status);
        Assert.Contains("revoked", dkim.Evidence, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Dkim_ValidRsaKeyReportsBits()
    {
        using RSA rsa = RSA.Create(2048);
        string key = Convert.ToBase64String(rsa.ExportSubjectPublicKeyInfo());
        var dns = new FakeDns((name, type) =>
            TxtFor(name, type, "default._domainkey.example.com", $"v=DKIM1; k=rsa; p={key}"));
        DnsDomainAudit audit = await AuditAsync(dns, options: DkimOptions());

        DnsCheckResult dkim = Check(audit, DnsCheckNames.Dkim);
        Assert.Equal(DnsCheckStatus.Pass, dkim.Status);
        Assert.Contains("2048", dkim.Evidence, StringComparison.Ordinal);
        Assert.True(audit.EmailPosture!.DkimKeyFound);
    }

    [Fact]
    public async Task Dkim_WrongVersionFails()
    {
        var dns = new FakeDns((name, type) =>
            TxtFor(name, type, "default._domainkey.example.com", "v=DKIM2; k=rsa; p=AAAA"));
        DnsDomainAudit audit = await AuditAsync(dns, options: DkimOptions());

        Assert.Equal(DnsCheckStatus.Fail, Check(audit, DnsCheckNames.Dkim).Status);
    }

    [Fact]
    public async Task Dkim_AbsenceIsUnknownNotProof()
    {
        var dns = new FakeDns((name, type) => NoData(name, type));
        DnsDomainAudit audit = await AuditAsync(dns, options: DkimOptions());

        DnsCheckResult dkim = Check(audit, DnsCheckNames.Dkim);
        Assert.Equal(DnsCheckStatus.Unknown, dkim.Status);
        Assert.Contains("not proof", dkim.Evidence, StringComparison.OrdinalIgnoreCase);
    }

    // ------------------------------------------------------------ MTA-STS and TLS-RPT

    [Fact]
    public async Task MtaSts_PolicyIsFetchedOverHttpsAndParsed()
    {
        var dns = new FakeDns((name, type) => TxtFor(name, type, "_mta-sts.example.com", "v=STSv1; id=20260101"));
        var http = new FakeHttp(request => request.RequestUri!.Host == "mta-sts.example.com"
            ? Text("version: STSv1\nmode: enforce\nmax_age: 86400\nmx: mail.example.com\n")
            : Redirect("https://evil.example.com/policy"));

        DnsDomainAudit audit = await AuditAsync(dns, handler: http);

        Assert.Equal(DnsCheckStatus.Pass, Check(audit, DnsCheckNames.MtaSts).Status);
        Assert.Equal(DnsCheckStatus.Pass, Check(audit, DnsCheckNames.MtaStsPolicy).Status);
        HttpCall call = Assert.Single(http.Calls);
        Assert.Equal(HttpMethod.Get, call.Method);
        Assert.Equal("https", call.Uri.Scheme);
        Assert.Equal("mta-sts.example.com", call.Uri.Host);
        Assert.Equal("/.well-known/mta-sts.txt", call.Uri.AbsolutePath);
    }

    [Fact]
    public async Task MtaSts_MissingTxtDoesNotFetchPolicy()
    {
        var dns = new FakeDns((name, type) => NoData(name, type));
        var http = new FakeHttp(_ => throw new InvalidOperationException("No policy fetch expected."));

        DnsDomainAudit audit = await AuditAsync(dns, handler: http);

        Assert.Equal(DnsCheckStatus.Warn, Check(audit, DnsCheckNames.MtaSts).Status);
        Assert.DoesNotContain(audit.Checks, c => c.Check == DnsCheckNames.MtaStsPolicy);
        Assert.Empty(http.Calls);
    }

    [Fact]
    public async Task MtaSts_PolicyRedirectIsNotFollowed()
    {
        var dns = new FakeDns((name, type) => TxtFor(name, type, "_mta-sts.example.com", "v=STSv1; id=1"));
        var http = new FakeHttp(_ => Redirect("https://evil.example.com/policy"));

        DnsDomainAudit audit = await AuditAsync(dns, handler: http);

        DnsCheckResult policy = Check(audit, DnsCheckNames.MtaStsPolicy);
        Assert.Equal(DnsCheckStatus.Unknown, policy.Status);
        Assert.Contains("redirect", policy.Observed, StringComparison.OrdinalIgnoreCase);
        Assert.Single(http.Calls);
    }

    [Fact]
    public async Task MtaSts_OversizedPolicyIsUnknown()
    {
        var dns = new FakeDns((name, type) => TxtFor(name, type, "_mta-sts.example.com", "v=STSv1; id=1"));
        var http = new FakeHttp(_ => Text(new string('x', 70_000)));

        DnsDomainAudit audit = await AuditAsync(dns, handler: http);

        DnsCheckResult policy = Check(audit, DnsCheckNames.MtaStsPolicy);
        Assert.Equal(DnsCheckStatus.Unknown, policy.Status);
        Assert.Contains("64 KiB", policy.Observed, StringComparison.Ordinal);
    }

    [Fact]
    public async Task TlsRpt_RecordWithRuaPasses()
    {
        var dns = new FakeDns((name, type) => TxtFor(name, type, "_smtp._tls.example.com",
            "v=TLSRPTv1; rua=mailto:tls@example.com"));
        DnsDomainAudit audit = await AuditAsync(dns);

        Assert.Equal(DnsCheckStatus.Pass, Check(audit, DnsCheckNames.TlsRpt).Status);
        Assert.True(audit.EmailPosture!.TlsRptPresent);
    }

    // ------------------------------------------------------------ CAA

    [Fact]
    public async Task Caa_WalksToParentAndDoesNotFetchIodef()
    {
        var dns = new FakeDns((name, type) =>
        {
            if (type == "CAA" && name == "example.com")
                return Ok(name, type, false, "0 issue \"letsencrypt.org\"", "0 iodef \"mailto:security@example.com\"");
            return NoData(name, type);
        });
        var http = new FakeHttp(_ => throw new InvalidOperationException("No HTTP fetch expected."));

        DnsDomainAudit audit = await AuditAsync(dns, "www.example.com", handler: http);

        DnsCheckResult caa = Check(audit, DnsCheckNames.Caa);
        Assert.Equal(DnsCheckStatus.Pass, caa.Status);
        Assert.Contains("CAA at example.com", caa.Observed, StringComparison.Ordinal);
        Assert.Contains("never fetched", caa.Evidence, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(dns.Queries, q => q.Name == "www.example.com" && q.Type == "CAA");
        Assert.Contains(dns.Queries, q => q.Name == "example.com" && q.Type == "CAA");
        Assert.DoesNotContain(dns.Queries, q => q.Name == "com" && q.Type == "CAA");
        Assert.Empty(http.Calls);
        Assert.All(http.Calls, call => Assert.Equal(HttpMethod.Get, call.Method));
    }

    // ------------------------------------------------------------ DNSSEC

    [Fact]
    public async Task Dnssec_NoDsWarnsAndReportsPresenceOnly()
    {
        var dns = new FakeDns((name, type) =>
        {
            if (type == "DNSKEY") return Ok(name, type, false, "257 3 13 AAAA");
            return NoData(name, type);
        });
        DnsDomainAudit audit = await AuditAsync(dns);

        DnsCheckResult dnssec = Check(audit, DnsCheckNames.Dnssec);
        Assert.Equal(DnsCheckStatus.Warn, dnssec.Status);
        Assert.Contains("DS=absent", dnssec.Observed, StringComparison.Ordinal);
        Assert.Contains("no cryptographic chain validation", dnssec.Evidence, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Dnssec_DsDnskeyAndAdPass()
    {
        var dns = new FakeDns((name, type) => type switch
        {
            "DS" => Ok(name, type, true, "2371 13 2 AABBCCDD"),
            "DNSKEY" => Ok(name, type, true, "257 3 13 AABBCCDD"),
            _ => NoData(name, type)
        });
        DnsDomainAudit audit = await AuditAsync(dns);

        DnsCheckResult dnssec = Check(audit, DnsCheckNames.Dnssec);
        Assert.Equal(DnsCheckStatus.Pass, dnssec.Status);
        Assert.Contains("AD=true", dnssec.Observed, StringComparison.Ordinal);
    }

    // ------------------------------------------------------------ PTR and DNSBL

    [Fact]
    public async Task Ptr_ForwardConfirmedPasses()
    {
        var dns = new FakeDns((name, type) => (name, type) switch
        {
            ("25.2.0.192.in-addr.arpa", "PTR") => Ok(name, type, false, "mail.example.com."),
            ("mail.example.com", "A") => Ok(name, type, false, "192.0.2.25"),
            _ => NoData(name, type)
        });
        DnsDomainAudit audit = await AuditAsync(dns, options: MailOptions());

        DnsCheckResult ptr = Check(audit, DnsCheckNames.PtrLookup);
        Assert.Equal(DnsCheckStatus.Pass, ptr.Status);
        Assert.Contains("forward-confirmed=yes", ptr.Observed, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Ptr_MismatchFails()
    {
        var dns = new FakeDns((name, type) => (name, type) switch
        {
            ("25.2.0.192.in-addr.arpa", "PTR") => Ok(name, type, false, "mail.example.com."),
            ("mail.example.com", "A") => Ok(name, type, false, "192.0.2.26"),
            _ => NoData(name, type)
        });
        DnsDomainAudit audit = await AuditAsync(dns, options: MailOptions());

        Assert.Equal(DnsCheckStatus.Fail, Check(audit, DnsCheckNames.PtrLookup).Status);
    }

    [Fact]
    public async Task Dnsbl_ListedAddressFails()
    {
        var dns = new FakeDns((name, type) =>
            name == "25.2.0.192.zen.spamhaus.org" && type == "A"
                ? Ok(name, type, false, "127.0.0.2")
                : NoData(name, type));
        DnsDomainAudit audit = await AuditAsync(dns, options: DnsblOptions());

        DnsCheckResult dnsbl = Check(audit, DnsCheckNames.Dnsbl);
        Assert.Equal(DnsCheckStatus.Fail, dnsbl.Status);
        Assert.Contains("listed", dnsbl.Observed, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Dnsbl_ZoneErrorCodesAreUnknown()
    {
        var dns = new FakeDns((name, type) =>
            name == "25.2.0.192.zen.spamhaus.org" && type == "A"
                ? Ok(name, type, false, "127.255.255.254")
                : NoData(name, type));
        DnsDomainAudit audit = await AuditAsync(dns, options: DnsblOptions());

        DnsCheckResult dnsbl = Check(audit, DnsCheckNames.Dnsbl);
        Assert.Equal(DnsCheckStatus.Unknown, dnsbl.Status);
        Assert.Contains("127.255.255.254", dnsbl.Evidence, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Dnsbl_NotListedPasses()
    {
        var dns = new FakeDns((name, type) =>
            name == "25.2.0.192.zen.spamhaus.org" && type == "A"
                ? Nx(name, type)
                : NoData(name, type));
        DnsDomainAudit audit = await AuditAsync(dns, options: DnsblOptions());

        Assert.Equal(DnsCheckStatus.Pass, Check(audit, DnsCheckNames.Dnsbl).Status);
    }

    // ------------------------------------------------------------ RDAP

    [Fact]
    public async Task Rdap_MissingExpirationIsUnknown()
    {
        var http = new FakeHttp(_ => Json("""
            {"ldhName":"example.com","status":["active"],
             "events":[{"eventAction":"registration","eventDate":"2020-01-01T00:00:00Z"}]}
            """));
        var dns = new FakeDns((name, type) => NoData(name, type));

        DnsDomainAudit audit = await AuditAsync(dns, options: new DnsAuditOptions(), handler: http);

        DnsCheckResult rdap = Check(audit, DnsCheckNames.Rdap);
        Assert.Equal(DnsCheckStatus.Unknown, rdap.Status);
        Assert.Contains("expiration not published", rdap.Observed, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Rdap_FollowsHttpsRedirectAndReadsExpiration()
    {
        string future = DateTimeOffset.UtcNow.AddDays(365).ToString("O", System.Globalization.CultureInfo.InvariantCulture);
        var http = new FakeHttp(request => request.RequestUri!.Host switch
        {
            "rdap.org" => Redirect("https://rdap.example.com/domain/example.com"),
            "rdap.example.com" => Json($$"""{"ldhName":"example.com","status":["active"],"events":[{"eventAction":"expiration","eventDate":"{{future}}"}]}"""),
            _ => Redirect("https://evil.example.com/")
        });
        var dns = new FakeDns((name, type) => NoData(name, type));

        DnsDomainAudit audit = await AuditAsync(dns, options: new DnsAuditOptions(), handler: http);

        Assert.Equal(DnsCheckStatus.Pass, Check(audit, DnsCheckNames.Rdap).Status);
        Assert.Equal(2, http.Calls.Count);
        Assert.All(http.Calls, call => Assert.Equal(HttpMethod.Get, call.Method));
        Assert.All(http.Calls, call => Assert.Equal("https", call.Uri.Scheme));
    }

    // ------------------------------------------------------------ Cross-cutting

    [Fact]
    public async Task Rdap_HttpRedirectIsBlocked()
    {
        var http = new FakeHttp(_ => Redirect("http://rdap.example.com/domain/example.com"));
        var dns = new FakeDns((name, type) => NoData(name, type));

        DnsDomainAudit audit = await AuditAsync(dns, options: new DnsAuditOptions(), handler: http);

        DnsCheckResult rdap = Check(audit, DnsCheckNames.Rdap);
        Assert.Equal(DnsCheckStatus.Unknown, rdap.Status);
        Assert.Equal("RDAP redirect blocked", rdap.Observed);
        Assert.Single(http.Calls);
    }

    [Fact]
    public async Task Audit_OnlySendsReadRequests()
    {
        var dns = new FakeDns((name, type) => TxtFor(name, type, "_mta-sts.example.com", "v=STSv1; id=1"));
        var http = new FakeHttp(request => request.RequestUri!.Host switch
        {
            "mta-sts.example.com" => Text("version: STSv1\nmode: enforce\nmax_age: 86400\nmx: mail.example.com\n"),
            _ => Json("""{"status":["active"],"events":[]}""")
        });

        DnsDomainAudit audit = await AuditAsync(dns, options: new DnsAuditOptions(), handler: http);

        Assert.NotEmpty(audit.Checks);
        Assert.All(http.Calls, call => Assert.Equal(HttpMethod.Get, call.Method));
        Assert.All(dns.Queries, query => Assert.DoesNotContain(query.Type, new[] { "ANY", "AXFR", "IXFR" }));
        Assert.True(dns.Queries.Count <= DnsAuditLimits.MaxQueriesPerDomain);
    }

    [Fact]
    public void Score_ExcludesUnknownAndWeightsWarnings()
    {
        Assert.Equal(0, DnsAuditEngine.ComputeScore([]));
        Assert.Equal(100, DnsAuditEngine.ComputeScore(
        [
            Check("a", DnsCheckStatus.Pass, DnsCheckSeverity.High, "ok", "ok")
        ]));
        Assert.Equal(50, DnsAuditEngine.ComputeScore(
        [
            Check("a", DnsCheckStatus.Pass, DnsCheckSeverity.High, "ok", "ok"),
            Check("b", DnsCheckStatus.Fail, DnsCheckSeverity.High, "bad", "ok")
        ]));
        Assert.Equal(75, DnsAuditEngine.ComputeScore(
        [
            Check("a", DnsCheckStatus.Pass, DnsCheckSeverity.Medium, "ok", "ok"),
            Check("b", DnsCheckStatus.Warn, DnsCheckSeverity.Medium, "warn", "ok")
        ]));
        Assert.Equal(100, DnsAuditEngine.ComputeScore(
        [
            Check("a", DnsCheckStatus.Pass, DnsCheckSeverity.Low, "ok", "ok"),
            Check("b", DnsCheckStatus.Unknown, DnsCheckSeverity.Critical, "unknown", "ok")
        ]));
    }

    [Fact]
    public async Task Audit_UnknownTimeoutDoesNotBecomeFail()
    {
        var dns = new FakeDns((name, type) =>
            name == "example.com" && type == "TXT" ? Timeout(name, type) : NoData(name, type));

        DnsDomainAudit audit = await AuditAsync(dns, options: new DnsAuditOptions
        {
            IncludeRdap = false,
            MailIp = "192.0.2.25",
            DkimSelectors = ["default"],
            DnsblZones = ["zen.spamhaus.org"]
        });

        Assert.Equal(DnsCheckStatus.Unknown, Check(audit, DnsCheckNames.SpfRecords).Status);
        Assert.Equal(DnsCheckStatus.Unknown, Check(audit, DnsCheckNames.Dkim).Status);
        Assert.Contains(audit.Checks, c => c.Status == DnsCheckStatus.Unknown);
        Assert.True(audit.Score is >= 0 and <= 100);
    }

    [Fact]
    public async Task Audit_RejectsInvalidOptionsBeforeQuerying()
    {
        var dns = new FakeDns((name, type) => NoData(name, type));
        using var engine = new DnsAuditEngine(dns, new NoHttpHandler());

        await Assert.ThrowsAsync<ArgumentException>(() => engine.AuditDomainAsync(
            "example.com",
            new DnsAuditOptions { MailIp = "not-an-ip" },
            Token));
        Assert.Empty(dns.Queries);
    }

    // ------------------------------------------------------------ Helpers

    private static DnsAuditOptions DkimOptions() => new()
    {
        IncludeRdap = false,
        DkimSelectors = ["default"]
    };

    private static DnsAuditOptions MailOptions() => new()
    {
        IncludeRdap = false,
        MailIp = "192.0.2.25",
        DkimSelectors = ["default"],
        DnsblZones = []
    };

    private static DnsAuditOptions DnsblOptions() => new()
    {
        IncludeRdap = false,
        MailIp = "192.0.2.25",
        DkimSelectors = ["default"],
        DnsblZones = ["zen.spamhaus.org"]
    };

    private static async Task<DnsDomainAudit> AuditAsync(
        IDnsQueryClient dns,
        string domain = "example.com",
        DnsAuditOptions? options = null,
        HttpMessageHandler? handler = null)
    {
        using var engine = new DnsAuditEngine(dns, handler ?? new NoHttpHandler());
        return await engine.AuditDomainAsync(
            domain,
            options ?? new DnsAuditOptions { IncludeRdap = false },
            Token);
    }

    private static DnsCheckResult Check(DnsDomainAudit audit, string name) =>
        audit.Checks.Single(c => string.Equals(c.Check, name, StringComparison.Ordinal));

    private static DnsCheckResult Check(
        string name,
        DnsCheckStatus status,
        DnsCheckSeverity severity,
        string observed,
        string expected) =>
        new(name, status, severity, observed, expected);

    private static string Spf(params string[] terms) => "v=spf1 " + string.Join(' ', terms);

    private static DnsQueryResult TxtFor(string name, string type, string expectedName, params string[] values) =>
        name == expectedName && type == "TXT"
            ? Ok(name, type, false, values)
            : NoData(name, type);

    private static DnsQueryResult Ok(string name, string type, bool ad, params string[] data)
    {
        var answers = data
            .Select(value => new DnsAnswer(name.EndsWith('.') ? name : name + ".", type, 300, value))
            .ToArray();
        return new DnsQueryResult(name, type, 0, false, ad, answers, [], null);
    }

    private static DnsQueryResult NoData(string name, string type) =>
        new(name, type, 0, false, false, [], [], null);

    private static DnsQueryResult Nx(string name, string type) =>
        new(name, type, 3, false, false, [], [], null);

    private static DnsQueryResult ServFail(string name, string type) =>
        new(name, type, 2, false, false, [], [], null);

    private static DnsQueryResult Timeout(string name, string type) =>
        new(name, type, -1, false, false, [], [], "query timed out");

    private sealed class FakeDns : IDnsQueryClient
    {
        private readonly Func<string, string, DnsQueryResult> _responder;

        public FakeDns(Func<string, string, DnsQueryResult> responder) => _responder = responder;

        public ConcurrentQueue<(string Name, string Type, string? Resolver)> Queries { get; } = new();

        public Task<DnsQueryResult> QueryAsync(
            string name,
            string type,
            string? resolver = null,
            CancellationToken ct = default)
        {
            ct.ThrowIfCancellationRequested();
            Queries.Enqueue((name, type, resolver));
            return Task.FromResult(_responder(name, type));
        }
    }

    private sealed record HttpCall(HttpMethod Method, Uri Uri, string Accept, bool HasBody);

    private sealed class FakeHttp : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, HttpResponseMessage> _responder;

        public FakeHttp(Func<HttpRequestMessage, HttpResponseMessage> responder) => _responder = responder;

        public ConcurrentQueue<HttpCall> Calls { get; } = new();

        protected override async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            Calls.Enqueue(new HttpCall(
                request.Method,
                request.RequestUri!,
                request.Headers.Accept.ToString(),
                request.Content is not null));
            await Task.CompletedTask.ConfigureAwait(false);
            return _responder(request);
        }
    }

    private sealed class NoHttpHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken) =>
            throw new InvalidOperationException($"Unexpected HTTP request to {request.RequestUri}.");
    }

    private static HttpResponseMessage Json(string json) =>
        new(HttpStatusCode.OK) { Content = new StringContent(json, Encoding.UTF8, "application/json") };

    private static HttpResponseMessage Text(string text) =>
        new(HttpStatusCode.OK) { Content = new StringContent(text, Encoding.UTF8, "text/plain") };

    private static HttpResponseMessage Redirect(string location)
    {
        var response = new HttpResponseMessage(HttpStatusCode.Found);
        response.Headers.Location = new Uri(location, UriKind.Absolute);
        return response;
    }
}

