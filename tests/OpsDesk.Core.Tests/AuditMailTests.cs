using OpsDesk.Core.Mail;
using OpsDesk.Core.Mail.Backends;
using OpsDesk.Core.Models;
using Xunit;

namespace OpsDesk.Core.Tests;

public class AuditMailTests
{
    private static SpfPolicyConfig Spf(string[] ip4, string[] ip6) =>
        new("example.com", false, false, ip4, ip6, [], "~all");

    [Theory]
    [InlineData("192.0.2.1")]
    [InlineData("192.0.2.0/24")]
    public void Spf_accepts_full_ipv4(string ip) =>
        Assert.Contains("ip4:" + ip, MailDnsAuth.BuildSpfRecord(Spf([ip], [])).Value);

    [Theory]
    [InlineData("192.0.2")]
    [InlineData("1")]
    [InlineData("192.0.2.1%eth0")]
    public void Spf_rejects_short_forms_and_scope_ids(string ip) =>
        Assert.Throws<ArgumentException>(() => MailDnsAuth.BuildSpfRecord(Spf([ip], [])));

    [Fact]
    public void Spf_rejects_ipv6_scope_id() =>
        Assert.Throws<ArgumentException>(() => MailDnsAuth.BuildSpfRecord(Spf([], ["fe80::1%eth0"])));

    [Fact]
    public void Spf_normalises_ipv6()
    {
        string v = MailDnsAuth.BuildSpfRecord(Spf([], ["2001:0DB8:0:0:0:0:0:1/64"])).Value;
        Assert.Contains("ip6:2001:db8::1/64", v);
    }

    [Fact]
    public void Passwd_alias_scripts_use_environ_and_exact_field_match()
    {
        var backend = new PostfixDovecotPasswdBackend();
        var detected = new DetectedMailBackend(backend.Id, backend.DisplayName, null, "/etc/dovecot/users", "/etc/postfix/virtual",
            new MailCapabilities(true, true, true, false, false, true, false, false, true), null);
        string add = backend.BuildAddAliasScript(detected, "a@example.com", "b@example.com", PrivilegeEscalationMode.None);
        Assert.Contains("ENVIRON[\"alias\"]", add);
        Assert.DoesNotContain("index($0", add);
        Assert.DoesNotContain("awk -v", add);

        string acct = backend.BuildDeleteAccountScript(detected, "a@example.com", false, PrivilegeEscalationMode.None);
        Assert.Contains("ENVIRON[\"email\"]", acct);
        Assert.DoesNotContain("awk -F: -v", acct);
    }
}
