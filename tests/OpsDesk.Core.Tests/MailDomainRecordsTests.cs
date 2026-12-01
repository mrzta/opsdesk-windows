using OpsDesk.Core.Mail;
using Xunit;

namespace OpsDesk.Core.Tests;

public class MailDomainRecordsTests
{
    [Fact]
    public void Builds_full_record_set_with_dkim()
    {
        var dkim = new DkimKeyInfo("example.com", "mail", "MIIBIjAN", "/x");
        var r = MailDomainRecords.Build("example.com", "mail.example.com", "192.0.2.10", dkim);

        Assert.Contains(r, x => x.Type == "MX" && x.Value == "10 mail.example.com.");
        Assert.Contains(r, x => x.Type == "A" && x.Host == "mail.example.com" && x.Value == "192.0.2.10");
        Assert.Contains(r, x => x.Type == "TXT" && x.Value.StartsWith("v=spf1 mx ip4:192.0.2.10"));
        Assert.Contains(r, x => x.Host == "mail._domainkey.example.com" && x.Value == "v=DKIM1; k=rsa; p=MIIBIjAN");
        Assert.Contains(r, x => x.Host == "_dmarc.example.com");
    }

    [Fact]
    public void Missing_dkim_and_ip_give_placeholders_not_failures()
    {
        var r = MailDomainRecords.Build("example.com", null, "mail.internal", null);
        Assert.Contains(r, x => x.Type == "A" && x.Value == "<server-public-ip>");
        Assert.Contains(r, x => x.Host.EndsWith("._domainkey.example.com") && x.Value == "");
    }

    [Fact]
    public void Invalid_domain_is_rejected()
    {
        Assert.ThrowsAny<ArgumentException>(() => MailDomainRecords.Build("bad domain;rm", null, null, null));
    }
}
