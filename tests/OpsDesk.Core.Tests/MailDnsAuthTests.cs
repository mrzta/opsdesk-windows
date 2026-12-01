using OpsDesk.Core.Mail;
using Xunit;

namespace OpsDesk.Core.Tests;

public sealed class MailDnsAuthTests
{
    private static DmarcPolicyConfig Dmarc(
        string policy = "reject",
        int pct = 100,
        string? rua = "mailto:dmarc@example.com",
        string? sp = null,
        string adkim = "r",
        string aspf = "r",
        string? ruf = null) =>
        new("example.com", policy, sp, pct, adkim, aspf, rua, ruf);

    private static SpfPolicyConfig Spf(
        bool mx = true,
        bool a = false,
        string[]? ip4 = null,
        string[]? ip6 = null,
        string[]? includes = null,
        string qualifier = "~all") =>
        new("example.com", mx, a, ip4 ?? [], ip6 ?? [], includes ?? [], qualifier);

    // --- DMARC ---

    [Fact]
    public void Dmarc_RejectBuildsMinimalRecord()
    {
        GeneratedDnsRecord r = MailDnsAuth.BuildDmarcRecord(Dmarc(policy: "REJECT", rua: null));
        Assert.Equal("_dmarc.example.com", r.Host);
        Assert.Equal("TXT", r.Type);
        Assert.Equal("v=DMARC1; p=reject", r.Value);
        Assert.Contains("cloudflare_record", r.TerraformSnippet);
        Assert.Contains("_dmarc", r.TerraformSnippet);
        Assert.Contains("v=DMARC1; p=reject", r.TerraformSnippet);
        Assert.Contains(r.Warnings, w => w.Contains("rua"));
    }

    [Fact]
    public void Dmarc_NonePolicyWarnsMonitoringOnly()
    {
        GeneratedDnsRecord r = MailDnsAuth.BuildDmarcRecord(Dmarc(policy: "none"));
        Assert.Contains("p=none", r.Value);
        Assert.Contains(r.Warnings, w => w.Contains("monitoring only"));
    }

    [Fact]
    public void Dmarc_PctClampAndWarnings()
    {
        GeneratedDnsRecord high = MailDnsAuth.BuildDmarcRecord(Dmarc(pct: 250));
        Assert.DoesNotContain("pct=", high.Value);

        GeneratedDnsRecord low = MailDnsAuth.BuildDmarcRecord(Dmarc(pct: -5));
        Assert.Contains("pct=0", low.Value);
        Assert.Contains(low.Warnings, w => w.Contains("pct=0"));

        GeneratedDnsRecord half = MailDnsAuth.BuildDmarcRecord(Dmarc(pct: 50));
        Assert.Contains("pct=50", half.Value);
        Assert.Contains(half.Warnings, w => w.Contains("50"));
    }

    [Fact]
    public void Dmarc_FullOptions()
    {
        var cfg = Dmarc(policy: "quarantine", pct: 25, sp: "reject", adkim: "s", aspf: "s", ruf: "forensic@example.com");
        GeneratedDnsRecord r = MailDnsAuth.BuildDmarcRecord(cfg);
        Assert.Contains("p=quarantine", r.Value);
        Assert.Contains("sp=reject", r.Value);
        Assert.Contains("pct=25", r.Value);
        Assert.Contains("adkim=s", r.Value);
        Assert.Contains("aspf=s", r.Value);
        Assert.Contains("rua=mailto:dmarc@example.com", r.Value);
        Assert.Contains("ruf=mailto:forensic@example.com", r.Value);
    }

    [Fact]
    public void Dmarc_OmitsDefaults()
    {
        GeneratedDnsRecord r = MailDnsAuth.BuildDmarcRecord(Dmarc());
        Assert.DoesNotContain("adkim=", r.Value);
        Assert.DoesNotContain("aspf=", r.Value);
        Assert.DoesNotContain("pct=", r.Value);
        Assert.DoesNotContain("sp=", r.Value);
    }

    [Theory]
    [InlineData("allow")]
    [InlineData("block")]
    [InlineData("")]
    public void Dmarc_RejectsBadPolicy(string policy) =>
        Assert.Throws<ArgumentException>(() => MailDnsAuth.BuildDmarcRecord(Dmarc(policy: policy)));

    [Fact]
    public void Dmarc_RejectsBadInputs()
    {
        Assert.Throws<ArgumentException>(() => MailDnsAuth.BuildDmarcRecord(Dmarc() with { Domain = "bad..domain" }));
        Assert.Throws<ArgumentException>(() => MailDnsAuth.BuildDmarcRecord(Dmarc() with { Adkim = "x" }));
        Assert.Throws<ArgumentException>(() => MailDnsAuth.BuildDmarcRecord(Dmarc() with { Aspf = "strict" }));
        Assert.Throws<ArgumentException>(() => MailDnsAuth.BuildDmarcRecord(Dmarc(rua: "not-an-email")));
        Assert.Throws<ArgumentException>(() => MailDnsAuth.BuildDmarcRecord(Dmarc(rua: "a@b; rm")));
        Assert.Throws<ArgumentException>(() => MailDnsAuth.BuildDmarcRecord(Dmarc(sp: "bogus")));
    }

    [Fact]
    public void Dmarc_ParseBestEffort()
    {
        var (policy, pct, hasRua) = MailDnsAuth.ParseDmarcRecord("v=DMARC1; p=Quarantine; pct=50; rua=mailto:dmarc@example.com");
        Assert.Equal("quarantine", policy);
        Assert.Equal(50, pct);
        Assert.True(hasRua);

        var missing = MailDnsAuth.ParseDmarcRecord("v=DMARC1; p=reject");
        Assert.Equal("reject", missing.Policy);
        Assert.Equal(100, missing.Pct);
        Assert.False(missing.HasRua);

        var empty = MailDnsAuth.ParseDmarcRecord(null);
        Assert.Null(empty.Policy);
        Assert.Equal(100, empty.Pct);

        var upper = MailDnsAuth.ParseDmarcRecord("V=DMARC1 ; P=NONE ; RUA=mailto:a@example.com");
        Assert.Equal("none", upper.Policy);
        Assert.True(upper.HasRua);
    }

    // --- SPF ---

    [Fact]
    public void Spf_BasicRecord()
    {
        GeneratedDnsRecord r = MailDnsAuth.BuildSpfRecord(
            Spf(mx: true, a: true, ip4: ["192.0.2.0/24"], ip6: ["2001:db8::/32"],
                includes: ["spf.example.com"], qualifier: "~all"));
        Assert.Equal("example.com", r.Host);
        Assert.Equal("TXT", r.Type);
        Assert.Equal("v=spf1 mx a ip4:192.0.2.0/24 ip6:2001:db8::/32 include:spf.example.com ~all", r.Value);
        Assert.Contains("cloudflare_record", r.TerraformSnippet);
        Assert.Contains("v=spf1", r.TerraformSnippet);
        Assert.Empty(r.Warnings);
    }

    [Fact]
    public void Spf_LookupLimitWarning()
    {
        string[] includes = Enumerable.Range(0, 11).Select(i => $"s{i}.example.com").ToArray();
        GeneratedDnsRecord r = MailDnsAuth.BuildSpfRecord(Spf(mx: false, includes: includes));
        Assert.Equal(11, includes.Length);
        Assert.Contains(r.Warnings, w => w.Contains("10") && w.Contains("RFC 7208"));
    }

    [Fact]
    public void Spf_PlusAllWarns()
    {
        GeneratedDnsRecord r = MailDnsAuth.BuildSpfRecord(Spf(mx: false, qualifier: "+all"));
        Assert.Contains("v=spf1 +all", r.Value);
        Assert.Contains(r.Warnings, w => w.Contains("authorizes the whole internet"));
    }

    [Fact]
    public void Spf_DefaultQualifierWarns()
    {
        var cfg = new SpfPolicyConfig("example.com", false, false, [], [], [], null!);
        GeneratedDnsRecord r = MailDnsAuth.BuildSpfRecord(cfg);
        Assert.EndsWith("~all", r.Value);
        Assert.Contains(r.Warnings, w => w.Contains("~all"));
    }

    [Theory]
    [InlineData("192.0.2.1/33")]
    [InlineData("999.0.0.1")]
    [InlineData("-192.0.2.1")]
    [InlineData("192.0.2.1\0")]
    [InlineData("192.0.2.1\n")]
    [InlineData("2001:db8::1")]
    [InlineData("not-an-ip")]
    [InlineData("192.0.2.0/bogus")]
    public void Spf_RejectsBadIp4(string ip) =>
        Assert.Throws<ArgumentException>(() => MailDnsAuth.BuildSpfRecord(Spf(mx: false, ip4: [ip])));

    [Theory]
    [InlineData("2001:db8::/129")]
    [InlineData("192.0.2.1")]
    [InlineData("-2001:db8::1")]
    public void Spf_RejectsBadIp6(string ip) =>
        Assert.Throws<ArgumentException>(() => MailDnsAuth.BuildSpfRecord(Spf(mx: false, ip6: [ip])));

    [Fact]
    public void Spf_RejectsBadQualifierAndInclude() =>
        Assert.Throws<ArgumentException>(() => MailDnsAuth.BuildSpfRecord(Spf(qualifier: "all")));
    [Fact]
    public void Spf_RejectsBadIncludeDomain() =>
        Assert.Throws<ArgumentException>(() => MailDnsAuth.BuildSpfRecord(Spf(mx: false, includes: ["bad..domain"]))); 
    [Fact]
    public void Spf_RejectsBadDomain() =>
        Assert.Throws<ArgumentException>(() => MailDnsAuth.BuildSpfRecord(Spf() with { Domain = "example.com; rm" }));

    [Fact]
    public void Spf_ParseCounts()
    {
        var ok = MailDnsAuth.ParseSpfRecord("v=spf1 mx a include:spf.example.com -all");
        Assert.True(ok.IsSpf);
        Assert.Equal(3, ok.LookupCount);
        Assert.False(ok.HasPlusAll);
        Assert.Null(ok.Redirect);

        var plus = MailDnsAuth.ParseSpfRecord("v=spf1 ip4:192.0.2.0/24 +all");
        Assert.True(plus.HasPlusAll);
        Assert.Equal(0, plus.LookupCount);

        var bare = MailDnsAuth.ParseSpfRecord("v=spf1 all");
        Assert.True(bare.HasPlusAll);

        var redir = MailDnsAuth.ParseSpfRecord("v=spf1 include:spf.example.com redirect=other.example.com");
        Assert.Equal(2, redir.LookupCount);
        Assert.Equal("other.example.com", redir.Redirect);

        var not = MailDnsAuth.ParseSpfRecord("\"some other txt\"");
        Assert.False(not.IsSpf);

        var exp = MailDnsAuth.ParseSpfRecord("v=spf1 mx exp=why.example.com -all");
        Assert.Equal(2, exp.LookupCount);
    }

    // --- TXT join + DKIM ---

    [Fact]
    public void JoinTxtChunks_JoinsMultiChunk()
    {
        Assert.Equal("ab", MailDnsAuth.JoinTxtChunks("\"a\" \"b\""));
        Assert.Equal("v=spf1 mx", MailDnsAuth.JoinTxtChunks("\"v=spf1 \" \"mx\""));
    }

    private static string AuditProbe(string dkimChunks, string localP) => $"""
        @@DNS|MX|10 mail.example.com. 20 mail2.example.com.
        @@DNS|TXT|"v=spf1 mx ~all" "other=1"
        @@DNS|DMARC|"v=DMARC1; p=reject; rua=mailto:dmarc@example.com"
        @@DNS|DKIM|{dkimChunks}
        @@DNS|MTASTS|"v=STSv1; id=1"
        @@DNS|PTR|mail.example.com.
        """;

    [Fact]
    public void Dkim_MultiChunkMatch()
    {
        var local = new DkimKeyInfo("example.com", "default", "MIIB secondpart", "/etc/opendkim/keys/default.txt");
        MailDnsAudit audit = MailDnsAuth.EvaluateDnsAudit(
            "example.com", AuditProbe("\"v=DKIM1; k=rsa; p=MIIB\" \" secondpart\"", "x"), local);
        Assert.True(audit.DkimChecked);
        Assert.True(audit.DkimMatchesLocal);
        Assert.Contains(audit.Passing, p => p == "DKIM matches server key");
        Assert.Equal("default", audit.DkimSelector);
        Assert.True(audit.HasMx);
        Assert.Contains(audit.Passing, p => p == "MX records present (2)");
        Assert.Contains(audit.Passing, p => p == "SPF within lookup limit (1/10)");
        Assert.Equal("reject", audit.DmarcPolicy);
    }

    [Fact]
    public void Dkim_MultiChunkMismatch()
    {
        var local = new DkimKeyInfo("example.com", "default", "DIFFERENTKEY", "/etc/opendkim/keys/default.txt");
        MailDnsAudit audit = MailDnsAuth.EvaluateDnsAudit(
            "example.com", AuditProbe("\"v=DKIM1; k=rsa; p=MIIB\" \" secondpart\"", "x"), local);
        Assert.True(audit.DkimChecked);
        Assert.False(audit.DkimMatchesLocal);
        Assert.Contains(audit.Warnings, w => w.Contains("does not match"));
    }

    [Fact]
    public void Audit_MissingRecordsWarn()
    {
        MailDnsAudit audit = MailDnsAuth.EvaluateDnsAudit("example.com", "@@DNS|MX|none\n@@DNS|TXT|none\n", null);
        Assert.False(audit.HasMx);
        Assert.Null(audit.SpfRecord);
        Assert.Null(audit.DmarcRecord);
        Assert.False(audit.DkimChecked);
        Assert.Contains(audit.Warnings, w => w.Contains("MX"));
        Assert.Contains(audit.Warnings, w => w.Contains("SPF"));
        Assert.Contains(audit.Warnings, w => w.Contains("DMARC"));
    }

    // --- Probe ---

    [Fact]
    public void Probe_ContainsDigChecksAndQuoting()
    {
        string probe = MailDnsAuth.BuildDnsVerifyProbe("example.com", "default", "192.0.2.1");
        Assert.StartsWith("export LC_ALL=C LANG=C;", probe);
        Assert.Contains("dig +short MX 'example.com'", probe);
        Assert.Contains("dig +short TXT 'example.com'", probe);
        Assert.Contains("dig +short TXT '_dmarc.example.com'", probe);
        Assert.Contains("dig +short TXT 'default._domainkey.example.com'", probe);
        Assert.Contains("dig +short TXT '_mta-sts.example.com'", probe);
        Assert.Contains("dig +short -x '192.0.2.1'", probe);
        Assert.Contains("@@DNS|MX|", probe);
        Assert.Contains("@@DNS|TXT|", probe);
        Assert.Contains("@@DNS|DMARC|", probe);
        Assert.Contains("@@DNS|DKIM|", probe);
        Assert.Contains("@@DNS|MTASTS|", probe);
        Assert.Contains("@@DNS|PTR|", probe);
        Assert.Contains("| tr '\\n' ' '", probe);
        Assert.Contains("|| echo", probe);
        Assert.DoesNotContain('\r', probe);
    }

    [Fact]
    public void Probe_OmitsOptionalChecks()
    {
        string probe = MailDnsAuth.BuildDnsVerifyProbe("example.com", null, null);
        Assert.DoesNotContain("@@DNS|DKIM|", probe);
        Assert.DoesNotContain("@@DNS|PTR|", probe);
    }

    [Fact]
    public void Probe_HasNoElevation()
    {
        string probe = MailDnsAuth.BuildDnsVerifyProbe("example.com", "s1", "192.0.2.53");
        Assert.DoesNotContain("sudo", probe, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("doas", probe, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("systemd-run", probe, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("bad..domain")]
    [InlineData("example.com; rm")]
    [InlineData("")]
    public void Probe_RejectsBadDomain(string domain) =>
        Assert.Throws<ArgumentException>(() => MailDnsAuth.BuildDnsVerifyProbe(domain, null, null));

    [Theory]
    [InlineData("bad selector")]
    [InlineData("-sel")]
    public void Probe_RejectsBadSelector(string selector) =>
        Assert.Throws<ArgumentException>(() => MailDnsAuth.BuildDnsVerifyProbe("example.com", selector, null));

    [Fact]
    public void Probe_RejectsBadIp() =>
        Assert.Throws<ArgumentException>(() => MailDnsAuth.BuildDnsVerifyProbe("example.com", null, "not-an-ip"));
}
