using System.Net;
using System.Text;
using OpsDesk.Core.Alerts;
using Xunit;

namespace OpsDesk.Core.Tests;

public sealed class WebhookNotifierTests
{
    [Fact]
    public async Task SendAsync_PostsContentAndTextFields()
    {
        int port = Random.Shared.Next(20000, 40000);
        string url = $"http://127.0.0.1:{port}/hook/";
        using HttpListener listener = new();
        listener.Prefixes.Add(url);
        listener.Start();

        Task<string> received = Task.Run(async () =>
        {
            HttpListenerContext ctx = await listener.GetContextAsync();
            using StreamReader reader = new(ctx.Request.InputStream, Encoding.UTF8);
            string body = await reader.ReadToEndAsync();
            ctx.Response.StatusCode = 204;
            ctx.Response.Close();
            return body;
        });

        Assert.True(await WebhookNotifier.SendAsync(new NotificationChannel { Url = url }, new NoSecrets(), "disk full", TestContext.Current.CancellationToken));
        string json = await received;
        Assert.Contains("\"content\":\"disk full\"", json);
        Assert.Contains("\"text\":\"disk full\"", json);
    }

    [Fact]
    public async Task SendAsync_RejectsBadUrls() =>
        Assert.False(await WebhookNotifier.SendAsync(new NotificationChannel { Url = "ftp://ntfy.sh/x" }, new NoSecrets(), "x", TestContext.Current.CancellationToken));

    private sealed class NoSecrets : OpsDesk.Core.Abstractions.ISecretProtector
    {
        public string? Protect(string? value) => value;
        public string? Unprotect(string? value) => value;
    }
}
