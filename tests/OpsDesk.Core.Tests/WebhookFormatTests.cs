using OpsDesk.Core.Abstractions;
using OpsDesk.Core.Alerts;
using Xunit;

namespace OpsDesk.Core.Tests;

public class WebhookFormatTests
{
    private sealed class NoSecrets : ISecretProtector
    {
        public string? Protect(string? value) => value;
        public string? Unprotect(string? value) => value;
    }

    private static HttpRequestMessage Request(string url, string message) => new NotificationChannel { Url = url }.BuildRequest(message, new NoSecrets())!;

    [Theory]
    [InlineData("https://ntfy.sh/topic", "disk full")]
    [InlineData("https://ntfy.example.com/alerts", "disk full")]
    [InlineData("https://hooks.slack.com/services/T/B/x", "{\"text\":\"disk full\"}")]
    [InlineData("https://discord.com/api/webhooks/1/abc", "{\"content\":\"disk full\"}")]
    [InlineData("https://gotify.example.com/message?token=abc", "{\"title\":\"OpsDesk\",\"message\":\"disk full\",\"priority\":5}")]
    [InlineData("https://api.telegram.org/botABC/sendMessage?chat_id=42", "{\"chat_id\":\"42\",\"text\":\"disk full\"}")]
    [InlineData("https://example.com/hook", "{\"content\":\"disk full\",\"text\":\"disk full\"}")]
    public async Task EachServiceGetsWhatItExpects(string url, string body)
    {
        using HttpRequestMessage request = Request(url, "disk full");
        Assert.Equal(body, await request.Content!.ReadAsStringAsync(TestContext.Current.CancellationToken));
        Assert.Equal(url.Contains("ntfy", StringComparison.Ordinal), request.Headers.Contains("Title"));
        Assert.Equal(url.Contains("telegram", StringComparison.Ordinal) ? "https://api.telegram.org/botABC/sendMessage" : url, request.RequestUri!.AbsoluteUri);
    }

    [Fact]
    public async Task DiscordMessageIsTruncatedToLimit()
    {
        using HttpRequestMessage request = Request("https://discord.com/api/webhooks/1/abc", new string('x', 5000));
        string body = await request.Content!.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.True(body.Length < 2100);
    }

    [Theory]
    [InlineData("")]
    [InlineData("ftp://ntfy.sh/x")]
    [InlineData("file:///c:/x")]
    public void OnlyWebAddressesAreUsed(string url) => Assert.Null(new NotificationChannel { Url = url }.BuildRequest("x", new NoSecrets()));
}
