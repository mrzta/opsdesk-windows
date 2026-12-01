using System.Net;
using OpsDesk.Core.Security;
using OpsDesk.Core.Updates;
using Xunit;

namespace OpsDesk.Core.Tests;

public class ReviewFinalCoreTests
{
    private sealed class FakeHandler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (request.Content is not null) await request.Content.ReadAsStringAsync(cancellationToken);
            return respond(request);
        }
    }

    private static HttpResponseMessage Redirect(HttpStatusCode code, string to)
    {
        var r = new HttpResponseMessage(code);
        r.Headers.Location = new Uri(to);
        return r;
    }

    [Fact]
    public async Task MultiHop307KeepsBodyReadable()
    {
        int n = 0;
        var handler = new FakeHandler(req => ++n <= 3
            ? Redirect(HttpStatusCode.TemporaryRedirect, $"https://a.example.com/{n}")
            : new HttpResponseMessage(HttpStatusCode.OK));
        using var http = new HttpClient(new SafeRedirectHandler(handler));
        using var content = new StringContent("payload");
        using var resp = await http.PostAsync("https://a.example.com/0", content, TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        Assert.Equal("payload", await content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task OkOnTenthRedirectIsReturnedAndEleventhThrows()
    {
        int n = 0;
        var ok = new FakeHandler(_ => n++ < 10
            ? Redirect(HttpStatusCode.Found, $"https://a.example.com/{n}")
            : new HttpResponseMessage(HttpStatusCode.OK));
        using var http = new HttpClient(new SafeRedirectHandler(ok));
        using var resp = await http.GetAsync("https://a.example.com/", TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);

        var loop = new FakeHandler(_ => Redirect(HttpStatusCode.Found, "https://a.example.com/x"));
        using var http2 = new HttpClient(new SafeRedirectHandler(loop));
        await Assert.ThrowsAsync<HttpRequestException>(() => http2.GetAsync("https://a.example.com/", TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task HeadStaysHeadOn302()
    {
        HttpMethod? seen = null;
        int n = 0;
        var handler = new FakeHandler(req =>
        {
            if (n++ == 0) return Redirect(HttpStatusCode.Found, "https://a.example.com/b");
            seen = req.Method;
            return new HttpResponseMessage(HttpStatusCode.OK);
        });
        using var http = new HttpClient(new SafeRedirectHandler(handler));
        using var req = new HttpRequestMessage(HttpMethod.Head, "https://a.example.com/a");
        using var resp = await http.SendAsync(req, TestContext.Current.CancellationToken);
        Assert.Equal(HttpMethod.Head, seen);
    }

    [Fact]
    public void DownloadOriginRequiresSamePort()
    {
        Assert.True(UpdateChecker.IsAllowedDownloadOrigin("https://feed.example.com:8443/a", "https://feed.example.com:8443/api"));
        Assert.False(UpdateChecker.IsAllowedDownloadOrigin("https://feed.example.com:9443/a", "https://feed.example.com:8443/api"));
    }

    [Fact]
    public async Task ReadLimitedStringStripsBom()
    {
        using var resp = new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new ByteArrayContent([0xEF, 0xBB, 0xBF, (byte)'h', (byte)'i'])
        };
        string s = await UpdateChecker.ReadLimitedStringAsync(resp, 100, "x", TestContext.Current.CancellationToken);
        Assert.Equal("hi", s);
    }
}
