using OpsDesk.Core.Mail;
using OpsDesk.Core.Onboarding;
using OpsDesk.Core.Updates;
using Xunit;

namespace OpsDesk.Core.Tests;

public class Audit2DataTests
{
    [Fact]
    public void Onboarding_corrupt_file_is_quarantined()
    {
        string dir = Path.Combine(AppContext.BaseDirectory, "onb-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        string path = Path.Combine(dir, "onboarding.json");
        try
        {
            File.WriteAllText(path, "{ not json");
            var store = new OnboardingStore(path);
            Assert.Empty(store.Progress.Status);
            Assert.False(File.Exists(path));
            Assert.True(File.Exists(path + ".corrupt"));
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }

    [Theory]
    [InlineData("4Xk3j2m1Zcz1b2C")]
    [InlineData("A1B2C3D4E5")]
    [InlineData("1pXyZ1-000abc-AB")]
    public void QueueId_accepts_postfix_long_and_exim_ids(string id) =>
        Assert.Equal(id, MailValidation.ValidateQueueId(id));

    [Theory]
    [InlineData("ALL")]
    [InlineData("A1B2C3/../x")]
    public void QueueId_rejects_postsuper_keyword_and_paths(string id) =>
        Assert.Throws<ArgumentException>(() => MailValidation.ValidateQueueId(id));

    [Fact]
    public void Ptr_probe_does_not_pass_double_dash_to_dig_x()
    {
        string probe = MailDnsAuth.BuildDnsVerifyProbe("example.com", null, "192.0.2.1");
        Assert.Contains("dig +short -x '192.0.2.1'", probe);
        Assert.DoesNotContain("-x --", probe);
    }

    [Fact]
    public void Dkim_matches_real_bind_style_key_file()
    {
        const string file = "mail._domainkey\tIN\tTXT\t( \"v=DKIM1; h=sha256; k=rsa; \"\n\t  \"p=MIIBabc+/12\" \"34==\" )  ; ----- DKIM key mail for example.com\n";
        var local = new DkimKeyInfo("example.com", "mail", file, "/etc/opendkim/keys/example.com/mail.txt");
        const string probe = "@@DNS|MX|10 mail.example.com.\n@@DNS|DKIM|\"v=DKIM1; k=rsa; p=MIIBabc+/12\" \"34==\"\n";
        Assert.True(MailDnsAuth.EvaluateDnsAudit("example.com", probe, local).DkimMatchesLocal);
    }

}
