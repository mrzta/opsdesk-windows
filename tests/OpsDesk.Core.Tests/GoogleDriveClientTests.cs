using System.Net;
using System.Text;
using OpsDesk.Core.Sync;
using Xunit;

namespace OpsDesk.Core.Tests;

public sealed class GoogleDriveClientTests
{
    private sealed class FakeHandler(Func<HttpRequestMessage, string, HttpResponseMessage> respond) : HttpMessageHandler
    {
        public List<string> Calls { get; } = [];
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Calls.Add($"{request.Method} {request.RequestUri}");
            string body = request.Content is null ? "" : await request.Content.ReadAsStringAsync(ct);
            return respond(request, body);
        }
    }

    private static HttpResponseMessage Json(HttpStatusCode code, string json) =>
        new(code) { Content = new StringContent(json, Encoding.UTF8, "application/json") };

    private static (GoogleDriveClient, GoogleDriveSettingsStore, string) Make(FakeHandler h)
    {
        string path = Path.Combine(Path.GetTempPath(), "gd-" + Guid.NewGuid().ToString("N") + ".json");
        var store = new GoogleDriveSettingsStore(path);
        store.Settings.RefreshToken = "rt1";
        return (new GoogleDriveClient(store, new HttpClient(h), "test-client", "test-secret"), store, path);
    }

    private const string Token = """{"access_token":"at","expires_in":3600}""";

    [Fact]
    public async Task Upload_creates_file_in_appdata_when_missing()
    {
        var h = new FakeHandler((req, body) =>
        {
            string url = req.RequestUri!.ToString();
            if (url.EndsWith("/token")) return Json(HttpStatusCode.OK, Token);
            if (req.Method == HttpMethod.Get) return Json(HttpStatusCode.OK, """{"files":[]}""");
            Assert.Equal(HttpMethod.Post, req.Method);
            Assert.Contains("uploadType=multipart", url);
            Assert.Contains("appDataFolder", body);
            return Json(HttpStatusCode.OK, "{}");
        });
        var (client, store, path) = Make(h);
        try
        {
            await client.UploadBackupAsync([1, 2, 3]);
            Assert.NotNull(store.Settings.LastUploadUtc);
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public async Task Upload_updates_existing_file()
    {
        var h = new FakeHandler((req, _) =>
        {
            string url = req.RequestUri!.ToString();
            if (url.EndsWith("/token")) return Json(HttpStatusCode.OK, Token);
            if (req.Method == HttpMethod.Get) return Json(HttpStatusCode.OK, """{"files":[{"id":"abc123","size":"3"}]}""");
            Assert.Equal(HttpMethod.Patch, req.Method);
            Assert.Contains("/files/abc123?uploadType=media", url);
            return Json(HttpStatusCode.OK, "{}");
        });
        var (client, _, path) = Make(h);
        try { await client.UploadBackupAsync([1]); }
        finally { File.Delete(path); }
    }

    [Fact]
    public async Task Download_returns_null_when_absent_and_bytes_when_present()
    {
        bool present = false;
        var h = new FakeHandler((req, _) =>
        {
            string url = req.RequestUri!.ToString();
            if (url.EndsWith("/token")) return Json(HttpStatusCode.OK, Token);
            if (url.Contains("alt=media")) return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent([9, 8, 7]) };
            return Json(HttpStatusCode.OK, present ? """{"files":[{"id":"f1"}]}""" : """{"files":[]}""");
        });
        var (client, _, path) = Make(h);
        try
        {
            Assert.Null(await client.DownloadBackupAsync());
            present = true;
            Assert.Equal(new byte[] { 9, 8, 7 }, await client.DownloadBackupAsync());
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public async Task Revoked_token_unlinks()
    {
        var (client, store, path) = Make(new FakeHandler((_, _) => Json(HttpStatusCode.BadRequest, """{"error":"invalid_grant"}""")));
        try
        {
            await Assert.ThrowsAsync<GoogleDriveException>(() => client.GetBackupInfoAsync());
            Assert.False(store.Settings.IsLinked);
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public async Task Sign_in_unavailable_without_client_id()
    {
        string path = Path.Combine(Path.GetTempPath(), "gd-" + Guid.NewGuid().ToString("N") + ".json");
        try
        {
            var client = new GoogleDriveClient(new GoogleDriveSettingsStore(path), new HttpClient(new FakeHandler((_, _) => Json(HttpStatusCode.OK, "{}"))), "", "");
            await Assert.ThrowsAsync<GoogleDriveException>(() => client.BeginLoginAsync());
        }
        finally { File.Delete(path); }
    }
}
