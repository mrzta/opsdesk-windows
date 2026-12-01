using System.Net;
using OpsDesk.Core.Abstractions;
using OpsDesk.Core.Alerts;
using OpsDesk.Core.Certificates;
using OpsDesk.Core.Dns;
using OpsDesk.Core.Notifications;
using Xunit;

namespace OpsDesk.Core.Tests;

public class DnsZoneTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 1, 12, 0, 0, TimeSpan.Zero);
    private static readonly DnsZoneInfo Zone = new(DnsProviderKind.Cloudflare, "zone-1", "example.com", "active", false, 8,
        ["ada.ns.cloudflare.com", "bob.ns.cloudflare.com"]);

    private static DnsRecordInfo Rec(string type, string name, string content, bool proxied = false, int ttl = 300, string? id = null) =>
        new(DnsProviderKind.Cloudflare, Zone.Id, Zone.Name, id ?? Guid.NewGuid().ToString("N"), type, name, content, ttl, null, proxied);

    private static DnsZoneProbe Probe(
        IReadOnlyList<string>? ns = null,
        IReadOnlyList<string>? caa = null,
        IReadOnlyList<string>? spf = null,
        IReadOnlyList<string>? dmarc = null,
        IReadOnlyDictionary<string, IReadOnlyList<string>>? dkim = null,
        IReadOnlyDictionary<string, IReadOnlyList<string>>? targets = null,
        bool dnssec = false) =>
        new(ns ?? ["ada.ns.cloudflare.com", "bob.ns.cloudflare.com"], Zone.NameServers, caa ?? ["0 issue \"letsencrypt.org\""],
            spf ?? ["v=spf1 include:_spf.example.net -all"], dmarc ?? ["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"],
            dkim ?? new Dictionary<string, IReadOnlyList<string>> { ["default"] = ["v=DKIM1; k=rsa; p=" + Convert.ToBase64String(new byte[256])] },
            dnssec, targets ?? new Dictionary<string, IReadOnlyList<string>>());

    private static DnsHostIndex Hosts(params DnsHostAddress[] hosts) => new(hosts);

    [Fact]
    public void ProviderCatalog_UsesOnlyRelevantFields()
    {
        DnsProviderProfile cloudflare = DnsProviderCatalog.For(DnsProviderKind.Cloudflare);
        Assert.False(cloudflare.NeedsSecret);
        Assert.False(cloudflare.NeedsSessionToken);
        Assert.False(cloudflare.NeedsRegion);
        Assert.Contains("DNS", cloudflare.ScopeHint);

        DnsProviderProfile route53 = DnsProviderCatalog.For(DnsProviderKind.Route53);
        Assert.True(route53.NeedsSecret);
        Assert.True(route53.NeedsSessionToken);
        Assert.True(route53.NeedsRegion);

        Assert.True(DnsProviderCatalog.For(DnsProviderKind.Porkbun).NeedsSecret);
        Assert.False(DnsProviderCatalog.For(DnsProviderKind.Hetzner).NeedsSecret);
    }

    [Fact]
    public void LegacyCloudflareToken_MigratesToProviderStore()
    {
        using TempFile certs = new();
        using TempFile providers = new();
        var protector = new FakeProtector();
        var certStore = new CertSettingsStore(certs.Path);
        var settings = new CertSettings { ProtectedCloudflareToken = protector.Protect("cf-token") };
        certStore.Save(settings);
        var dnsStore = new DnsProviderStore(protector, providers.Path);
        var dns = new DnsProviderSettings();

        DnsLegacyMigration.Outcome result = DnsLegacyMigration.Migrate(settings, certStore, dns, dnsStore, protector);

        Assert.True(result.Changed);
        Assert.Null(settings.ProtectedCloudflareToken);
        DnsProviderSettings reloaded = dnsStore.Load();
        DnsProviderCredential credential = Assert.Single(reloaded.Providers);
        Assert.Equal(DnsProviderKind.Cloudflare, credential.Kind);
        Assert.Equal("cf-token", dnsStore.Token(credential));
    }

    [Fact]
    public void LegacyMigration_LeavesUnreadableToken()
    {
        using TempFile certs = new();
        using TempFile providers = new();
        var protector = new FakeProtector();
        var certStore = new CertSettingsStore(certs.Path);
        var settings = new CertSettings { ProtectedCloudflareToken = "unreadable:token" };
        certStore.Save(settings);
        var dnsStore = new DnsProviderStore(protector, providers.Path);

        DnsLegacyMigration.Outcome result = DnsLegacyMigration.Migrate(settings, certStore, new DnsProviderSettings(), dnsStore, protector);

        Assert.False(result.Changed);
        Assert.Equal("unreadable:token", certStore.Load().ProtectedCloudflareToken);
    }

    [Fact]
    public void OriginLeak_IsCriticalForProductionHost()
    {
        var hosts = Hosts(new DnsHostAddress("h1", "US Server", "203.0.113.10", true));
        DnsZoneHealth health = DnsZoneAnalyzer.Analyze(Zone,
            [Rec("A", "app", "203.0.113.10", true), Rec("A", "origin", "203.0.113.10")],
            hosts, Probe(), Now);
        DnsZoneIssue leak = Assert.Single(health.Issues, i => i.Id.StartsWith("origin-leak", StringComparison.Ordinal));
        Assert.Equal(DnsIssueSeverity.Critical, leak.Severity);
    }

    [Fact]
    public void OriginLeak_IsWarningForUnknownHost()
    {
        DnsZoneHealth health = DnsZoneAnalyzer.Analyze(Zone,
            [Rec("A", "app", "203.0.113.99", true), Rec("A", "origin", "203.0.113.99")],
            DnsHostIndex.Empty, Probe(), Now);
        Assert.Equal(DnsIssueSeverity.Warning, health.Issues.Single(i => i.Id.StartsWith("origin-leak", StringComparison.Ordinal)).Severity);
    }

    [Fact]
    public void DanglingCname_IsCriticalAndFlagsTakeoverService()
    {
        var probe = Probe(targets: new Dictionary<string, IReadOnlyList<string>>
        {
            ["old.github.io"] = [],
            ["missing.example.net"] = []
        });
        DnsZoneHealth health = DnsZoneAnalyzer.Analyze(Zone,
            [Rec("CNAME", "blog", "old.github.io"), Rec("CNAME", "api", "missing.example.net")],
            DnsHostIndex.Empty, probe, Now);
        Assert.Equal(2, health.Issues.Count(i => i.Id.StartsWith("dangling:", StringComparison.Ordinal)));
        Assert.Contains(health.Issues, i => i.Title.Contains("takeover", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void MxWithoutAddress_IsCritical()
    {
        var probe = Probe(targets: new Dictionary<string, IReadOnlyList<string>> { ["mail.example.com"] = [] });
        DnsZoneHealth health = DnsZoneAnalyzer.Analyze(Zone, [Rec("MX", "@", "mail.example.com")], DnsHostIndex.Empty, probe, Now);
        Assert.Contains(health.Issues, i => i.Id.StartsWith("mx-unresolved", StringComparison.Ordinal) && i.Severity == DnsIssueSeverity.Critical);
    }

    [Fact]
    public void NameserverMismatch_IsCritical()
    {
        DnsZoneHealth health = DnsZoneAnalyzer.Analyze(Zone, [], DnsHostIndex.Empty,
            Probe(ns: ["other.ns.example.com"]), Now);
        Assert.Equal(DnsCheckState.Fail, health.Check("ns"));
        Assert.Contains(health.Issues, i => i.Id == "ns-mismatch" && i.Severity == DnsIssueSeverity.Critical);
    }

    [Fact]
    public void Spf_LookupCounterAndMultipleRecords()
    {
        string many = "v=spf1 " + string.Join(' ', Enumerable.Range(1, 11).Select(n => "include:spf" + n + ".example.net")) + " -all";
        DnsEmailRecords.SpfAnalysis analysis = DnsEmailRecords.AnalyzeSpf(["v=spf1 include:a.example -all", many]);
        Assert.Equal(2, analysis.Count);
        Assert.True(analysis.Lookups > 10);
        DnsZoneHealth health = DnsZoneAnalyzer.Analyze(Zone, [], DnsHostIndex.Empty,
            Probe(spf: ["v=spf1 include:a.example -all", many]), Now);
        Assert.Contains(health.Issues, i => i.Id == "spf-multiple");
        Assert.Contains(health.Issues, i => i.Id == "spf-lookups");
    }

    [Fact]
    public void Spf_DuplicateQuotedAnswersAreNotMultipleRecords()
    {
        DnsEmailRecords.SpfAnalysis analysis = DnsEmailRecords.AnalyzeSpf(["\"v=spf1 mx -all\"", "v=spf1 mx -all"]);
        Assert.Equal(1, analysis.Count);
    }

    [Fact]
    public void DmarcAndDkim_AreParsed()
    {
        Assert.Equal("reject", DnsEmailRecords.AnalyzeDmarc(["v=DMARC1; p=reject"]).Policy);
        Assert.Equal("none", DnsEmailRecords.AnalyzeDmarc(["v=DMARC1; p=none"]).Policy);
        DnsEmailRecords.DkimAnalysis weak = DnsEmailRecords.AnalyzeDkim(["v=DKIM1; k=rsa; p=" + Convert.ToBase64String(new byte[128])]);
        Assert.Equal(1024, weak.Bits);
        DnsEmailRecords.DkimAnalysis strong = DnsEmailRecords.AnalyzeDkim(["v=DKIM1; k=rsa; p=" + Convert.ToBase64String(new byte[256])]);
        Assert.Equal(2048, strong.Bits);
    }

    [Fact]
    public void HostMatching_FlagsHistoricalAndMismatch()
    {
        var hosts = new DnsHostIndex(
            [new("h1", "US Server", "203.0.113.10", false)],
            [new("h2", "Old Server", "203.0.113.20", false, true)]);
        DnsZoneHealth health = DnsZoneAnalyzer.Analyze(Zone,
            [Rec("A", "old", "203.0.113.20"), Rec("A", "app", "203.0.113.10"), Rec("AAAA", "app", "2001:db8::99")],
            hosts, Probe(), Now);
        Assert.Contains(health.Issues, i => i.Title.Contains("decommissioned", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(health.Issues, i => i.Id.StartsWith("a-aaaa", StringComparison.Ordinal));
    }

    [Fact]
    public void TtlAndRelativeNames_AreHumanReadable()
    {
        Assert.Equal("@", DnsZoneDisplay.RelativeName("example.com", "example.com"));
        Assert.Equal("us", DnsZoneDisplay.RelativeName("us.example.com.", "example.com"));
        Assert.Equal("mail._domainkey", DnsZoneDisplay.RelativeName("mail._domainkey.example.com", "example.com"));
        Assert.Equal("auto", DnsZoneDisplay.Ttl(1));
        Assert.Equal("5m", DnsZoneDisplay.Ttl(300));
        Assert.Equal("SPF", DnsZoneDisplay.Label(Rec("TXT", "@", "v=spf1 -all")));
    }

    [Fact]
    public void TerraformDrift_MatchesDiffersAndMissing()
    {
        string json = """
        {"values":{"root_module":{"resources":[
          {"type":"cloudflare_record","values":{"name":"www","type":"A","content":"203.0.113.10","ttl":300,"proxied":false}},
          {"type":"cloudflare_record","values":{"name":"api","type":"A","content":"203.0.113.11","ttl":300,"proxied":false}},
          {"type":"cloudflare_record","values":{"name":"new","type":"TXT","content":"hello","ttl":300,"proxied":false}}
        ]}}}
        """;
        IReadOnlyList<DnsTerraformRecord> state = DnsTerraformDrift.ParseState(json);
        Assert.Equal(3, state.Count);
        DnsRecordInfo[] live =
        [
            Rec("A", "www.example.com", "203.0.113.10", ttl: 300),
            Rec("A", "api.example.com", "203.0.113.99", ttl: 300),
            Rec("TXT", "old.example.com", "old", ttl: 300)
        ];
        DnsTerraformDriftReport report = DnsTerraformDrift.Compare(live, state, "example.com");
        Assert.Equal(1, report.Matches);
        Assert.Equal(1, report.Differs);
        Assert.Equal(1, report.NotInTerraform);
        Assert.Equal(1, report.NotInLive);
    }

    [Fact]
    public void ProxySymbol_IsTheSingleSourceForTheTable()
    {
        Assert.Equal("☁", DnsZoneDisplay.ProxySymbol(Rec("A", "app", "203.0.113.10", true)));
        Assert.Equal("○", DnsZoneDisplay.ProxySymbol(Rec("A", "app", "203.0.113.10")));
    }

    [Fact]
    public void TerraformFixes_RecommendCaaAndDmarc()
    {
        string caa = DnsZoneFixes.CaaTerraform("zone-1", "example.com");
        Assert.Contains("type    = \"CAA\"", caa);
        Assert.Contains("tag   = \"issue\"", caa);
        Assert.Contains("tag   = \"issuewild\"", caa);
        Assert.Contains("letsencrypt.org", caa);

        string dmarc = DnsZoneFixes.DmarcTerraform("zone-1", "example.com", "v=DMARC1; p=none; rua=mailto:reports@example.com");
        Assert.Contains("p=quarantine", dmarc);
        Assert.Contains("rua=mailto:reports@example.com", dmarc);
        Assert.Contains("name    = \"_dmarc\"", dmarc);
    }

    [Fact]
    public void AcceptedRisk_RemovesTheIssueFromTheEffectiveHealth()
    {
        DnsZoneHealth health = DnsZoneAnalyzer.Analyze(Zone, [], DnsHostIndex.Empty, Probe(), Now);
        DnsZoneIssue issue = health.Issues.First();
        DnsZoneHealth filtered = health.FilterAccepted(new HashSet<string> { issue.Id });
        Assert.DoesNotContain(filtered.Issues, i => i.Id == issue.Id);
        Assert.Contains(health.Issues, i => i.Id == issue.Id);
    }

    [Fact]
    public void Attention_ProducesStableNoticeIdsAndAlerts()
    {
        DnsZoneHealth health = DnsZoneAnalyzer.Analyze(Zone,
            [Rec("A", "app", "203.0.113.10", true), Rec("A", "origin", "203.0.113.10")],
            DnsHostIndex.Empty, Probe(), Now);
        IReadOnlyList<NoticeIssue> notices = DnsZoneAttention.Notices([health], Now);
        Assert.NotEmpty(notices);
        Assert.Equal("dns-example.com", notices[0].Group);
        Assert.Equal(NoticeKind.DnsZoneIssue, notices[0].Kind);
        AlertEvent? alert = DnsZoneAttention.Alert(health, Now);
        Assert.NotNull(alert);
        Assert.Equal("DNS zone", alert!.RuleName);
        Assert.Equal(DnsZoneAttention.RuleId(Zone), DnsZoneAttention.RuleId(Zone.Provider, Zone.Id));
        Assert.Equal(AlertEventKind.Fired, alert.Kind);
    }

    [Fact]
    public void HealthStore_RoundTrips()
    {
        using TempFile file = new();
        DnsZoneHealth health = DnsZoneAnalyzer.Analyze(Zone, [], DnsHostIndex.Empty, Probe(), Now);
        var store = new DnsZoneHealthStore(file.Path, () => Now);
        store.Save([health]);
        DnsZoneHealth? loaded = new DnsZoneHealthStore(file.Path, () => Now).Get(Zone.Provider, Zone.Id);
        Assert.NotNull(loaded);
        Assert.Equal(Zone.Name, loaded!.ZoneName);
        Assert.Equal(health.Issues.Count, loaded.Issues.Count);
    }

    [Fact]
    public void ZoneSettings_TerraformOffByDefault()
    {
        using TempFile file = new();
        var store = new DnsZoneSettingsStore(file.Path);
        DnsZoneConfig config = store.For(Zone);
        Assert.False(config.TerraformEnabled);
        config.TerraformPath = "C:/terraform/state.json";
        store.Save(store.Load());
        Assert.Equal("C:/terraform/state.json", new DnsZoneSettingsStore(file.Path).For(Zone).TerraformPath);
    }

    private sealed class FakeProtector : ISecretProtector
    {
        public string? Protect(string? plaintext) => string.IsNullOrEmpty(plaintext) ? null : "protected:" + plaintext;

        public string? Unprotect(string? ciphertext)
        {
            if (string.IsNullOrEmpty(ciphertext) || ciphertext.StartsWith("unreadable:", StringComparison.Ordinal)) return null;
            return ciphertext.StartsWith("protected:", StringComparison.Ordinal) ? ciphertext["protected:".Length..] : ciphertext;
        }
    }

    private sealed class TempFile : IDisposable
    {
        public string Path { get; } = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "opsdesk-dns-tests-" + Guid.NewGuid().ToString("N") + ".json");
        public void Dispose()
        {
            try { File.Delete(Path); } catch (IOException) { }
            try { File.Delete(Path + ".corrupt"); } catch (IOException) { }
        }
    }
}
