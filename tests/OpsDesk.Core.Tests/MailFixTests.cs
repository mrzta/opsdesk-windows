using OpsDesk.Core.Mail;
using OpsDesk.Core.Mail.Backends;
using OpsDesk.Core.Models;
using Xunit;

namespace OpsDesk.Core.Tests;

public class MailFixTests
{
    private const string Pw = "Sup3r-Secret-Pw9";
    private const PrivilegeEscalationMode None = PrivilegeEscalationMode.None;

    private static DetectedMailBackend DockerDetected() => new(
        MailBackendRegistry.DockerMailserverId, "Docker Mailserver", "mailserver",
        null, null, MailBackendRegistry.DockerMailserverCaps, null);

    private static DetectedMailBackend PasswdDetected() => new(
        MailBackendRegistry.PostfixDovecotPasswdId, "Postfix + Dovecot (passwd file)", null,
        "/etc/dovecot/users", "/etc/postfix/virtual",
        MailBackendRegistry.PostfixDovecotPasswdCaps, null);

    [Fact]
    public void StagedPasswordIsNewlineTerminated()
    {
        string b64 = Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(Pw));
        string docker = new DockerMailserverBackend().BuildChangePasswordScript(DockerDetected(), "alice@example.com", Pw, None);
        string passwd = new PostfixDovecotPasswdBackend().BuildChangePasswordScript(PasswdDetected(), "alice@example.com", Pw, None);
        Assert.Contains($"printf '%s\\n' '{b64}'", docker);
        Assert.Contains($"printf '%s\\n' '{b64}'", passwd);
    }

    [Fact]
    public void PasswdUpsertPreservesFieldsAndRollsBack()
    {
        string s = new PostfixDovecotPasswdBackend().BuildChangePasswordScript(PasswdDetected(), "alice@example.com", Pw, None);
        Assert.Contains("{SHA512-CRYPT}$h", s);
        Assert.Contains("$2 = h", s);
        Assert.DoesNotContain("printf '%s:%s::::::", s);
        Assert.Contains("[ ! -L \"$ufile\" ]", s);
        Assert.Contains("mktemp \"$(dirname -- \"$ufile\")/.opsdesk.XXXXXX\"", s);
        Assert.Contains("cp -p -- \"$ufile.bak\" \"$ufile\"", s);
        Assert.Contains("if ! doveconf -n", s);
    }

    [Fact]
    public void PasswdAliasEditRejectsSymlinkAndRollsBackOnPostmapFailure()
    {
        string s = new PostfixDovecotPasswdBackend().BuildAddAliasScript(PasswdDetected(), "a@example.com", "b@example.com", None);
        Assert.Contains("[ ! -L \"$afile\" ]", s);
        Assert.Contains("mktemp \"$(dirname -- \"$afile\")/.opsdesk.XXXXXX\"", s);
        Assert.Contains("if postmap \"$afile\" && postfix check", s);
        Assert.Contains("cp -p -- \"$afile.bak\" \"$afile\"", s);
    }

    [Fact]
    public void DnsProbeHasNoDoubleDashSeparator()
    {
        string s = MailDnsAuth.BuildDnsVerifyProbe("example.com", "default", "192.0.2.10");
        Assert.DoesNotContain(" -- ", s);
        Assert.Contains("dig +short MX 'example.com'", s);
    }

    [Theory]
    [InlineData("-example.com", null)]
    [InlineData("example.com", "-sel")]
    public void DnsProbeRejectsLeadingDash(string domain, string? selector) =>
        Assert.Throws<ArgumentException>(() => MailDnsAuth.BuildDnsVerifyProbe(domain, selector, null));

    [Fact]
    public void PostsuperHasNoDoubleDashAndIsHexOnly()
    {
        string docker = new DockerMailserverBackend().BuildDeleteQueueItemCommand(DockerDetected(), "ABC123def0", None);
        string passwd = new PostfixDovecotPasswdBackend().BuildDeleteQueueItemCommand(PasswdDetected(), "ABC123def0", None);
        Assert.Contains("postsuper -d 'ABC123def0'", docker);
        Assert.Contains("postsuper -d 'ABC123def0'", passwd);
        Assert.DoesNotContain("postsuper -d --", docker);
        Assert.DoesNotContain("postsuper -d --", passwd);

        foreach (string bad in new[] { "ALL", "-ABCDEF", "ABC123;rm", "ABC 123456" })
        {
            Assert.ThrowsAny<ArgumentException>(() => new DockerMailserverBackend().BuildDeleteQueueItemCommand(DockerDetected(), bad, None));
            Assert.ThrowsAny<ArgumentException>(() => new PostfixDovecotPasswdBackend().BuildDeleteQueueItemCommand(PasswdDetected(), bad, None));
        }
    }

    [Fact]
    public void DockerSetupSyntax()
    {
        var b = new DockerMailserverBackend();
        string suspend = b.BuildSuspendAccountScript(DockerDetected(), "alice@example.com", true, None);
        string restore = b.BuildSuspendAccountScript(DockerDetected(), "alice@example.com", false, None);
        Assert.Contains("setup email restrict add send 'alice@example.com'", suspend);
        Assert.Contains("setup email restrict add receive 'alice@example.com'", suspend);
        Assert.Contains("setup email restrict del send 'alice@example.com'", restore);
        Assert.Contains("setup email restrict del receive 'alice@example.com'", restore);
        Assert.DoesNotContain("restrict remove", restore);

        string all = suspend + restore
            + b.BuildAddAccountScript(DockerDetected(), "alice@example.com", Pw, "1G", None)
            + b.BuildChangePasswordScript(DockerDetected(), "alice@example.com", Pw, None)
            + b.BuildDeleteAccountScript(DockerDetected(), "alice@example.com", false, None)
            + b.BuildAddAliasScript(DockerDetected(), "a@example.com", "b@example.com", None)
            + b.BuildRemoveAliasScript(DockerDetected(), "a@example.com", "b@example.com", None)
            + b.BuildSetQuotaScript(DockerDetected(), "alice@example.com", "1G", None);
        Assert.DoesNotContain("setup email add --", all);
        Assert.DoesNotContain("setup email update --", all);
        Assert.DoesNotContain("setup email del --", all);
        Assert.DoesNotContain("setup alias add --", all);
        Assert.DoesNotContain("setup alias del --", all);
        Assert.DoesNotContain("setup quota set --", all);
    }
}
