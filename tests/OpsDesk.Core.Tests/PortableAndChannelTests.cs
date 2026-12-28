using OpsDesk.Core;
using OpsDesk.Core.Abstractions;
using OpsDesk.Core.Alerts;
using OpsDesk.Core.Security;
using Xunit;

namespace OpsDesk.Core.Tests;

public class PortableAndChannelTests
{
    private sealed class Plain : ISecretProtector
    {
        public string? Protect(string? p) => p is null ? null : "enc:" + p;
        public string? Unprotect(string? c) => c is not null && c.StartsWith("enc:") ? c[4..] : null;
    }

    private static string TempDir()
    {
        string d = Path.Combine(Path.GetTempPath(), "opsdesk-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(d);
        return d;
    }

    [Theory]
    [InlineData("smtp.example.com", "smtp.example.com", 587)]
    [InlineData("smtp.example.com:2525", "smtp.example.com", 2525)]
    public void SmtpServerParses(string input, string host, int port) =>
        Assert.Equal((host, port), EmailSender.ParseServer(input));

    [Theory]
    [InlineData("")]
    [InlineData("smtp.example.com:abc")]
    [InlineData("smtp.example.com:99999")]
    [InlineData("https://smtp.example.com")]
    public void BadSmtpServerIsRejected(string input) => Assert.Null(EmailSender.ParseServer(input));

    [Fact]
    public void EmailSubjectCannotInjectHeaders()
    {
        var ch = new NotificationChannel { Kind = ChannelKind.Email, Url = "smtp.example.com", Username = "ops@example.com", Target = "me@example.com" };
        using var mail = EmailSender.BuildMessage(ch, "disk full\r\nBcc: evil@example.com");
        Assert.NotNull(mail);
        Assert.DoesNotContain('\n', mail!.Subject);
        Assert.Empty(mail.Bcc);
        Assert.Null(EmailSender.BuildMessage(new NotificationChannel { Kind = ChannelKind.Email, Username = "not-an-address", Target = "me@example.com" }, "x"));
    }

    [Fact]
    public async Task AppriseChannelPostsJson()
    {
        var ch = new NotificationChannel { Kind = ChannelKind.Apprise, Url = "https://apprise.example.com/notify/key" };
        Assert.True(ch.IsUsable);
        using HttpRequestMessage req = ch.BuildRequest("down", new Plain())!;
        Assert.Equal(HttpMethod.Post, req.Method);
        string body = await req.Content!.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.Contains("\"body\":\"down\"", body);
    }
}
