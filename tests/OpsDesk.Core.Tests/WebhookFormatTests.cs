using OpsDesk.Core.Alerts;
using Xunit;

namespace OpsDesk.Core.Tests;

public class WebhookFormatTests
{
    [Theory]
    [InlineData("https://ntfy.sh/topic", WebhookKind.Ntfy)]
    [InlineData("https://ntfy.example.com/alerts", WebhookKind.Ntfy)]
    [InlineData("https://hooks.slack.com/services/T/B/x", WebhookKind.Slack)]
    [InlineData("https://discord.com/api/webhooks/1/abc", WebhookKind.Discord)]
    [InlineData("https://gotify.example.com/message?token=abc", WebhookKind.Gotify)]
    [InlineData("https://api.telegram.org/botABC/sendMessage?chat_id=42", WebhookKind.Telegram)]
    [InlineData("https://example.com/hook", WebhookKind.Generic)]
    public void DetectsDestination(string url, WebhookKind expected) =>
        Assert.Equal(expected, WebhookFormat.Detect(new Uri(url)));

    [Fact]
    public async Task NtfyBodyIsPlainTextWithTitle()
    {
        using HttpRequestMessage req = WebhookFormat.BuildRequest(new Uri("https://ntfy.example.com/t"), "disk full");
        Assert.Equal("disk full", await req.Content!.ReadAsStringAsync(TestContext.Current.CancellationToken));
        Assert.Equal("OpsDesk", req.Headers.GetValues("Title").Single());
    }

    [Fact]
    public async Task TelegramMovesChatIdIntoBody()
    {
        using HttpRequestMessage req = WebhookFormat.BuildRequest(new Uri("https://api.telegram.org/botABC/sendMessage?chat_id=42"), "hi");
        Assert.DoesNotContain("chat_id", req.RequestUri!.Query);
        string body = await req.Content!.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.Contains("\"chat_id\":\"42\"", body);
        Assert.Contains("\"text\":\"hi\"", body);
    }

    [Fact]
    public async Task DiscordMessageIsTruncatedToLimit()
    {
        using HttpRequestMessage req = WebhookFormat.BuildRequest(new Uri("https://discord.com/api/webhooks/1/abc"), new string('x', 5000));
        string body = await req.Content!.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.True(body.Length < 2100);
    }
}
