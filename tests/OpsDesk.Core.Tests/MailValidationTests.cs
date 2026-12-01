using OpsDesk.Core.Mail;
using Xunit;

namespace OpsDesk.Core.Tests;

public sealed class MailValidationTests
{
    [Fact]
    public void Email_Valid()
    {
        Assert.Equal("user@example.com", MailValidation.ValidateEmail("user@example.com"));
        Assert.Equal("a.b+c-d@example.com", MailValidation.ValidateEmail("a.b+c-d@example.com"));
    }

    [Theory]
    [InlineData("a@b; rm")]
    [InlineData("a\0b@example.com")]
    [InlineData("a\nb@example.com")]
    [InlineData("a\rb@example.com")]
    [InlineData("-user@example.com")]
    [InlineData("a..b@example.com")]
    [InlineData(".a@example.com")]
    [InlineData("a.@example.com")]
    [InlineData("user@exam..ple.com")]
    [InlineData("user@example.com; rm -rf /")]
    [InlineData("user@-example.com")]
    [InlineData("not-an-email")]
    [InlineData("")]
    public void Email_RejectsInjectionAndMalformed(string email) =>
        Assert.Throws<ArgumentException>(() => MailValidation.ValidateEmail(email));

    [Fact]
    public void Domain_Valid()
    {
        Assert.Equal("example.com", MailValidation.ValidateDomain("example.com"));
        Assert.Equal("mail.example.com", MailValidation.ValidateDomain("mail.example.com"));
    }

    [Theory]
    [InlineData("-example.com")]
    [InlineData("example.com.")]
    [InlineData(".example.com")]
    [InlineData("exam..ple.com")]
    [InlineData("exam_ple.com")]
    [InlineData("example.com; rm")]
    [InlineData("example\0.com")]
    [InlineData("example\n.com")]
    [InlineData("")]
    public void Domain_RejectsInjectionAndMalformed(string domain) =>
        Assert.Throws<ArgumentException>(() => MailValidation.ValidateDomain(domain));

    [Theory]
    [InlineData("0")]
    [InlineData("1")]
    [InlineData("1024")]
    [InlineData("500M")]
    [InlineData("1G")]
    [InlineData("2T")]
    [InlineData("10K")]
    [InlineData("3P")]
    public void Quota_AcceptsForms(string quota) =>
        Assert.Equal(quota, MailValidation.ValidateQuota(quota));

    [Theory]
    [InlineData("")]
    [InlineData("-1")]
    [InlineData("1.5G")]
    [InlineData("00")]
    [InlineData("10m")]
    [InlineData("abc")]
    public void Quota_RejectsBadForms(string quota) =>
        Assert.Throws<ArgumentException>(() => MailValidation.ValidateQuota(quota));

    [Fact]
    public void QueueId_Valid() =>
        Assert.Equal("A1B2C3", MailValidation.ValidateQueueId("A1B2C3"));

    [Theory]
    [InlineData("xyz")]
    [InlineData("A1B2C3; rm")]
    [InlineData("A1\nB2")]
    [InlineData("-A1B2C3")]
    [InlineData("")]
    public void QueueId_RejectsBad(string id) =>
        Assert.Throws<ArgumentException>(() => MailValidation.ValidateQueueId(id));

    [Fact]
    public void Selector_Valid() =>
        Assert.Equal("default", MailValidation.ValidateDkimSelector("default"));

    [Theory]
    [InlineData("-sel")]
    [InlineData("a..b")]
    [InlineData("sel; rm")]
    [InlineData("sel\nx")]
    [InlineData("")]
    public void Selector_RejectsBad(string selector) =>
        Assert.Throws<ArgumentException>(() => MailValidation.ValidateDkimSelector(selector));

    [Fact]
    public void Password_Valid() =>
        Assert.Equal("s3cur3-pass", MailValidation.ValidatePassword("s3cur3-pass"));

    [Theory]
    [InlineData("short")]
    [InlineData("")]
    [InlineData("has\0nul-here")]
    [InlineData("has\nnewline-here")]
    public void Password_RejectsBad(string password) =>
        Assert.Throws<ArgumentException>(() => MailValidation.ValidatePassword(password));

    [Fact]
    public void Path_Valid() =>
        Assert.Equal("/var/mail", MailValidation.ValidateUnixFilePath("/var/mail"));

    [Theory]
    [InlineData("relative/path")]
    [InlineData("/a/../b")]
    [InlineData("/a\0b")]
    [InlineData("/a\nb")]
    [InlineData("")]
    public void Path_RejectsBad(string path) =>
        Assert.Throws<ArgumentException>(() => MailValidation.ValidateUnixFilePath(path));

    [Fact]
    public void BuildClientConfigText_ContainsExpectedPorts()
    {
        string text = MailValidation.BuildClientConfigText("user@example.com", "mail.example.com");
        Assert.Contains("993", text);
        Assert.Contains("587", text);
        Assert.Contains("465", text);
        Assert.Contains("user@example.com", text);
        Assert.Contains("mail.example.com", text);
    }
}
