using OpsDesk.Core.Abstractions;
using OpsDesk.Core.Alerts;
using Xunit;

namespace OpsDesk.Core.Tests;

public class NotificationChannelTests
{
    private sealed class Rot : ISecretProtector
    {
        public string? Protect(string? p) => p is null ? null : "enc:" + p;
        public string? Unprotect(string? c) => c?.StartsWith("enc:") == true ? c[4..] : c;
    }

    [Fact]
    public async Task PushoverPostsFormWithDecryptedToken()
    {
        var ch = new NotificationChannel { Kind = ChannelKind.Pushover, Target = "userkey", ProtectedToken = "enc:apptoken" };
        using HttpRequestMessage req = ch.BuildRequest("down", new Rot())!;
        string body = await req.Content!.        ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.Contains("token=apptoken", body);
        Assert.Contains("user=userkey", body);
    }

    [Fact]
    public void MatrixUsesPutWithBearerAndEscapedRoom()
    {
        var ch = new NotificationChannel { Kind = ChannelKind.Matrix, Url = "https://matrix.example.com", Target = "!room:example.com", ProtectedToken = "enc:tok" };
        using HttpRequestMessage req = ch.BuildRequest("x", new Rot())!;
        Assert.Equal(HttpMethod.Put, req.Method);
        Assert.Equal("Bearer", req.Headers.Authorization!.Scheme);
        Assert.Equal("tok", req.Headers.Authorization.Parameter);
        Assert.Contains("%21room%3Aexample.com", req.RequestUri!.AbsoluteUri);
    }

    [Fact]
    public void MatrixKeepsTheBasePathOfTheHomeserver()
    {
        var ch = new NotificationChannel { Kind = ChannelKind.Matrix, Url = "https://example.com/synapse/", Target = "!room:example.com", ProtectedToken = "enc:tok" };
        using HttpRequestMessage req = ch.BuildRequest("x", new Rot())!;
        Assert.StartsWith("https://example.com/synapse/_matrix/client/v3/rooms/", req.RequestUri!.AbsoluteUri);
    }

    [Theory]
    [InlineData(ChannelKind.Url, "", "", null, "The address is missing.")]
    [InlineData(ChannelKind.Pushover, "", "user", null, "The Pushover app token is missing.")]
    [InlineData(ChannelKind.Matrix, "https://example.com", "", "enc:tok", "The room id is missing.")]
    [InlineData(ChannelKind.Email, "smtp.example.com", " ", null, "The recipient is missing.")]
    [InlineData(ChannelKind.Email, "smtp.example.com", "me@example.com", null, "")]
    public void SaysWhatAChannelStillNeeds(ChannelKind kind, string url, string target, string? token, string missing) =>
        Assert.Equal(missing, new NotificationChannel { Kind = kind, Url = url, Target = target, ProtectedToken = token }.Missing);

    [Fact]
    public void IncompleteChannelsAreNotUsable()
    {
        Assert.False(new NotificationChannel { Kind = ChannelKind.Pushover }.IsUsable);
        Assert.False(new NotificationChannel { Kind = ChannelKind.Url, Enabled = false, Url = "https://ntfy.sh/a" }.IsUsable);
        Assert.Null(new NotificationChannel { Kind = ChannelKind.Matrix }.BuildRequest("x", new Rot()));
    }

    [Fact]
    public void PolicyRoutesBySeverityAcrossChannels()
    {
        var settings = new AlertSettings
        {
            WebhookUrl = string.Empty,
            Channels = [new NotificationChannel { Url = "https://ntfy.sh/a", MinSeverity = AlertSeverity.Critical }]
        };
        Assert.Single(settings.Targets());
        Assert.DoesNotContain(settings.Targets(), c => AlertSeverity.Warning >= c.MinSeverity);
        Assert.Contains(settings.Targets(), c => AlertSeverity.Critical >= c.MinSeverity);
    }

    [Fact]
    public void LegacyWebhookStillCounts()
    {
        var settings = new AlertSettings { WebhookUrl = "https://ntfy.sh/a" };
        Assert.Single(settings.Targets());
    }
}
