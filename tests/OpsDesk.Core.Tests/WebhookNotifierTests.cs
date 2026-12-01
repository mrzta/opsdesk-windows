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

        Assert.True(await WebhookNotifier.SendAsync(url, "disk full", TestContext.Current.CancellationToken));
        string json = await received;
        Assert.Contains("\"content\":\"disk full\"", json);
        Assert.Contains("\"text\":\"disk full\"", json);
    }

    [Fact]
    public async Task SendAsync_RejectsBadUrls_Ntfy()
    {
        Assert.False(await WebhookNotifier.SendAsync("ftp://ntfy.sh/x", "x", TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task SendAsync_RejectsBadUrls()
    {
        Assert.False(await WebhookNotifier.SendAsync("", "x", TestContext.Current.CancellationToken));
        Assert.False(await WebhookNotifier.SendAsync("file:///c:/x", "x", TestContext.Current.CancellationToken));
    }
}
