using System.Globalization;
using OpsDesk.Core.Models;
using OpsDesk.Core.Security;
using Xunit;

namespace OpsDesk.Core.Tests;

public class CrowdSecTests
{
    private const string DecisionsJson = """
        [
          {"id":1,"origin":"crowdsec","type":"ban","scope":"Ip","value":"192.0.2.44","duration":"3h59m","scenario":"crowdsecurity/ssh-bf","expiration":"2026-11-29T18:00:00Z","expired":false},
          {"id":2,"origin":"capi","type":"ban","scope":"Ip","value":"192.0.2.45","duration":"23h","scenario":"crowdsecurity/http-probing","expiration":"2026-11-30T10:00:00Z","expired":false},
          {"id":3,"origin":"cscli","type":"ban","scope":"Ip","value":"192.0.2.46","scenario":"manual","expiration":"2026-11-29T12:00:00Z","expired":true}
        ]
        """;

    [Fact]
    public void ParseDecisions_reads_fields_and_puts_expired_last()
    {
        IReadOnlyList<CrowdSecDecision> list = CrowdSecParser.ParseDecisions(DecisionsJson);
        Assert.Equal(3, list.Count);
        Assert.Equal("192.0.2.44", list[0].Ip);
        Assert.Equal("crowdsecurity/ssh-bf", list[0].Scenario);
        Assert.Equal("Local", list[0].Source);
        Assert.Equal("Community", list[1].Source);
        Assert.True(list[2].Expired);
        Assert.Equal("192.0.2.46", list[2].Ip);
    }

    [Fact]
    public void ParseDecisions_flattens_grouped_alerts_and_computes_expiry()
    {
        const string json = """
            [
              {
                "capacity": 1,
                "created_at": "2026-11-29T10:00:00Z",
                "decisions": [
                  {"origin":"crowdsec","type":"ban","value":"192.0.2.44","scenario":"crowdsecurity/http-probing","duration":"4h"}
                ]
              },
              {"origin":"capi","type":"ban","value":"192.0.2.45","scenario":"crowdsecurity/community-blocklist","expired":false}
            ]
            """;
        IReadOnlyList<CrowdSecDecision> list = CrowdSecParser.ParseDecisions(json);
        Assert.Equal(2, list.Count);
        CrowdSecDecision grouped = Assert.Single(list, d => d.Ip == "192.0.2.44");
        Assert.Equal("crowdsecurity/http-probing", grouped.Scenario);
        Assert.Equal(
            DateTimeOffset.Parse("2026-11-29T14:00:00Z", CultureInfo.InvariantCulture),
            DateTimeOffset.Parse(grouped.Expires, CultureInfo.InvariantCulture));
        Assert.Equal("Community", Assert.Single(list, d => d.Ip == "192.0.2.45").Source);
    }

    [Fact]
    public void ParseDecisions_ignores_warnings_and_bad_json()
    {
        string noisy = "time=\"2026-11-29T10:00:00Z\" level=warning msg=\"config\"\n" + DecisionsJson;
        Assert.Equal(3, CrowdSecParser.ParseDecisions(noisy).Count);
        Assert.Empty(CrowdSecParser.ParseDecisions("not json at all"));
        Assert.Empty(CrowdSecParser.ParseDecisions(null));
    }

    [Fact]
    public void ParseBouncers_marks_revoked_as_inactive()
    {
        const string json = """
            [
              {"name":"cs-firewall-bouncer-1","version":"v0.0.30","last_pull":"2026-11-29T10:00:00Z","revoked":false},
              {"name":"old-bouncer","version":"v0.0.20","last_pull":"2026-01-01T10:00:00Z","revoked":true}
            ]
            """;
        IReadOnlyList<CrowdSecBouncer> list = CrowdSecParser.ParseBouncers(json);
        Assert.Equal(2, list.Count);
        Assert.True(list[0].Active);
        Assert.False(list[1].Active);
        Assert.Equal("2026-11-29T10:00:00Z", list[0].LastPull);
    }

    [Fact]
    public void ParseCapiStatus_recognizes_success_log_and_rejects_forbidden()
    {
        const string success = "time=\"2026-11-29T10:00:00Z\" level=info msg=\"You can successfully interact with Central API (CAPI)\"";
        Assert.True(CrowdSecParser.ParseCapiStatus(success).Enrolled);
        Assert.True(CrowdSecParser.ParseCapiStatus(success).Sharing);
        Assert.False(CrowdSecParser.ParseCapiStatus("Error: cscli capi status: failed to authenticate to Central API (CAPI): API error: Forbidden").Enrolled);
        Assert.False(CrowdSecParser.ParseCapiStatus("You are not enrolled in the CrowdSec Central API.").Enrolled);
        Assert.False(CrowdSecParser.ParseCapiStatus("").Enrolled);
    }

    [Fact]
    public void ParseCapiLocal_uses_credentials_and_default_true_for_nil()
    {
        const string output = """
            @@CAPI_SHARING|nil
            @@CAPI_CREDENTIALS|/etc/crowdsec/online_api_credentials.yaml
            @@CAPI_COMMUNITY|nil
            @@CAPI_ENROLLED|1
            """;
        CrowdSecCapi capi = CrowdSecParser.ParseCapiLocal(output);
        Assert.True(capi.Enrolled);
        Assert.True(capi.Sharing);
        Assert.True(capi.PullCommunity);
    }

    [Fact]
    public void ParseCapiLocal_distinguishes_sharing_off_and_not_enrolled()
    {
        CrowdSecCapi off = CrowdSecParser.ParseCapiLocal("@@CAPI_SHARING|false\n@@CAPI_CREDENTIALS|/etc/crowdsec/online_api_credentials.yaml\n@@CAPI_COMMUNITY|true\n@@CAPI_ENROLLED|1\n");
        Assert.True(off.Enrolled);
        Assert.False(off.Sharing);
        Assert.True(off.PullCommunity);

        CrowdSecCapi absent = CrowdSecParser.ParseCapiLocal("@@CAPI_SHARING|nil\n@@CAPI_CREDENTIALS|/etc/crowdsec/online_api_credentials.yaml\n@@CAPI_COMMUNITY|nil\n@@CAPI_ENROLLED|0\n");
        Assert.False(absent.Enrolled);
        Assert.False(absent.Sharing);
    }

    [Fact]
    public void LiveProbe_never_calls_remote_capi_status()
    {
        string script = CrowdSecProbe.Live();
        Assert.DoesNotContain("cscli capi status", script, StringComparison.Ordinal);
        Assert.Contains("cscli config show", script, StringComparison.Ordinal);
        Assert.Contains("cscli decisions list -o json --all", script, StringComparison.Ordinal);
        Assert.Contains("@@CAPI_ENROLLED|", script, StringComparison.Ordinal);
    }

    [Fact]
    public void ParseLive_reads_all_sections()
    {
        const string output = """
            @@CS_INSTALLED|1
            @@CS_SERVICE|active
            @@CS_BOUNCER_SERVICE|inactive
            @@DECISIONS_BEGIN
            [{"origin":"crowdsec","type":"ban","value":"192.0.2.44","scenario":"crowdsecurity/ssh-bf","expired":false}]
            @@DECISIONS_END
            @@BOUNCERS_BEGIN
            [{"name":"cs-firewall-bouncer-1","version":"v0.0.30","last_pull":"2026-11-29T10:00:00Z","revoked":false}]
            @@BOUNCERS_END
            @@CAPI_SHARING|nil
            @@CAPI_CREDENTIALS|/etc/crowdsec/online_api_credentials.yaml
            @@CAPI_COMMUNITY|nil
            @@CAPI_ENROLLED|1
            @@ALLOWFILE|/etc/crowdsec/parsers/s02-enrich/whitelists.yaml
            """;
        CrowdSecLive live = CrowdSecParser.ParseLive(output);
        Assert.True(live.Installed);
        Assert.Equal("active", live.ServiceState);
        Assert.Equal("inactive", live.BouncerServiceState);
        Assert.Single(live.Decisions);
        Assert.Single(live.Bouncers);
        Assert.True(live.Capi.Enrolled);
        Assert.True(live.Capi.Sharing);
        Assert.Equal("/etc/crowdsec/parsers/s02-enrich/whitelists.yaml", Assert.Single(live.AllowlistFiles));
    }

    [Fact]
    public void ParseLive_not_installed_has_no_sections()
    {
        CrowdSecLive live = CrowdSecParser.ParseLive("@@CS_INSTALLED|0\n");
        Assert.False(live.Installed);
        Assert.Empty(live.Decisions);
        Assert.Empty(live.AllowlistFiles);
    }

    [Fact]
    public void InsertAllowlistEntry_adds_after_last_existing_ip()
    {
        const string original = """
            name: opsdesk-allow
            whitelist:
              reason: trusted admins
              ip:
                - "192.0.2.10"
            """;
        string updated = CrowdSecParser.InsertAllowlistEntry(original, "192.0.2.11");
        Assert.Contains("    - \"192.0.2.11\"", updated);
        int ten = updated.IndexOf("192.0.2.10", StringComparison.Ordinal);
        int eleven = updated.IndexOf("192.0.2.11", StringComparison.Ordinal);
        Assert.True(eleven > ten);
        Assert.Contains("whitelist:", updated);
    }

    [Fact]
    public void InsertAllowlistEntry_creates_managed_block_for_empty_file()
    {
        string updated = CrowdSecParser.InsertAllowlistEntry("", "192.0.2.12");
        Assert.Contains("whitelist:", updated);
        Assert.Contains("- \"192.0.2.12\"", updated);
    }

    [Fact]
    public void RemoveAllowlistEntry_removes_only_the_matching_line()
    {
        const string original = """
            whitelist:
              ip:
                - "192.0.2.10"
                - "192.0.2.11"
            """;
        string updated = CrowdSecParser.RemoveAllowlistEntry(original, "192.0.2.10");
        Assert.DoesNotContain("192.0.2.10", updated);
        Assert.Contains("192.0.2.11", updated);
    }

    [Fact]
    public void ParseAllowlistEntries_skips_comments_and_yaml_keys()
    {
        const string text = """
            # comment
            name: opsdesk-allow
            whitelist:
              ip:
                - "192.0.2.10"
                - 192.0.2.11
            """;
        IReadOnlyList<(int Line, string Value)> entries = CrowdSecParser.ParseAllowlistEntries(text);
        Assert.Equal(2, entries.Count);
        Assert.Equal("192.0.2.10", entries[0].Value);
        Assert.Equal("192.0.2.11", entries[1].Value);
    }

    [Theory]
    [InlineData("192.0.2.5")]
    [InlineData("192.0.2.0/24")]
    public void ValidateIpOrCidr_accepts_documentation_values(string value) =>
        Assert.Equal(value, CrowdSecProbe.ValidateIpOrCidr(value));

    [Theory]
    [InlineData("192.0.2.5; rm -rf /")]
    [InlineData("-192.0.2.5")]
    [InlineData("192.0.2.5/99")]
    [InlineData("not-an-ip")]
    [InlineData("")]
    public void ValidateIpOrCidr_rejects_injection_and_junk(string value) =>
        Assert.Throws<ArgumentException>(() => CrowdSecProbe.ValidateIpOrCidr(value));

    [Theory]
    [InlineData("/etc/passwd")]
    [InlineData("/etc/crowdsec/../passwd")]
    [InlineData("/etc/crowdsec/whitelist.yaml\nid")]
    public void ValidateAllowlistPath_rejects_outside_paths(string value) =>
        Assert.Throws<ArgumentException>(() => CrowdSecProbe.ValidateAllowlistPath(value));

    [Fact]
    public void Unban_quotes_the_ip_and_targets_decisions_delete()
    {
        string script = CrowdSecProbe.Unban("192.0.2.44", PrivilegeEscalationMode.None);
        Assert.Contains("cscli decisions delete -- '192.0.2.44'", script);
    }

    [Fact]
    public void BouncerService_allows_only_known_actions()
    {
        Assert.Contains("systemctl stop crowdsec-firewall-bouncer", CrowdSecProbe.BouncerService("stop"));
        Assert.Throws<ArgumentException>(() => CrowdSecProbe.BouncerService("disable; reboot"));
    }

    [Fact]
    public void SetSharing_backs_up_config_and_validates_before_reload()
    {
        string script = CrowdSecProbe.SetSharing(false);
        Assert.Contains("/etc/crowdsec/config.yaml", script);
        Assert.Contains(".opsdesk-sharing.bak", script);
        Assert.Contains("enabled=\"false\"", script);
        Assert.Contains("sharing: ", script);
        Assert.Contains("crowdsec -t", script);
        Assert.Contains("systemctl reload crowdsec", script);
    }

    [Fact]
    public void BuildAllowlistInstallScript_backs_up_validates_and_restores()
    {
        string script = CrowdSecProbe.BuildAllowlistInstallScript("/tmp/staged.yaml", "/etc/crowdsec/parsers/s02-enrich/whitelists.yaml");
        Assert.Contains(".bak", script);
        Assert.Contains("crowdsec -t", script);
        Assert.Contains("restoring the previous allowlist", script);
        Assert.Contains("systemctl reload crowdsec", script);
    }

    [Fact]
    public void Stats_count_active_by_source_and_keep_session_deltas()
    {
        IReadOnlyList<CrowdSecDecision> decisions = CrowdSecParser.ParseDecisions(DecisionsJson);
        CrowdSecStats stats = CrowdSecStats.From(decisions, newSinceOpen: 2, expiredSinceOpen: 1);
        Assert.Equal(2, stats.Active);
        Assert.Equal(1, stats.Community);
        Assert.Equal(1, stats.Local);
        Assert.Equal(2, stats.NewSinceOpen);
        Assert.Equal(1, stats.ExpiredSinceOpen);
    }
}
