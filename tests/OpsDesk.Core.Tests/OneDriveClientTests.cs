using System.Net;
using System.Text;
using OpsDesk.Core.Sync;
using Xunit;

namespace OpsDesk.Core.Tests;

public sealed class OneDriveClientTests
{
    private sealed class FakeHandler(Func<HttpRequestMessage, string, HttpResponseMessage> respond) : HttpMessageHandler
    {
        public List<string> Urls { get; } = [];
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Urls.Add(request.RequestUri!.ToString());
            string body = request.Content is null ? "" : await request.Content.ReadAsStringAsync(ct);
            return respond(request, body);
        }
    }

    private static HttpResponseMessage Json(HttpStatusCode code, string json) =>
        new(code) { Content = new StringContent(json, Encoding.UTF8, "application/json") };

    private static (OneDriveClient, OneDriveSettingsStore, string) Make(FakeHandler h)
    {
        string path = Path.Combine(Path.GetTempPath(), "od-" + Guid.NewGuid().ToString("N") + ".json");
        var store = new OneDriveSettingsStore(path);
        store.Settings.ClientId = "11111111-2222-3333-4444-555555555555";
        return (new OneDriveClient(store, new HttpClient(h)), store, path);
    }

    [Fact]
    public async Task Begin_requires_valid_client_id()
    {
        var (client, store, path) = Make(new FakeHandler((_, _) => Json(HttpStatusCode.OK, "{}")));
        try
        {
            store.Settings.ClientId = "not-a-guid";
            await Assert.ThrowsAsync<OneDriveException>(() => client.BeginLoginAsync());
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public async Task Upload_refreshes_token_and_puts_to_approot()
    {
        var h = new FakeHandler((req, body) =>
        {
            string url = req.RequestUri!.ToString();
            if (url.EndsWith("/token")) return Json(HttpStatusCode.OK, """{"access_token":"at","expires_in":3600,"refresh_token":"rt2"}""");
            Assert.Equal("Bearer", req.Headers.Authorization!.Scheme);
            Assert.Equal(HttpMethod.Put, req.Method);
            Assert.Contains("/me/drive/special/approot:/opsdesk-profile.opsdesk-backup:/content", url);
            return Json(HttpStatusCode.Created, "{}");
        });
        var (client, store, path) = Make(h);
        try
        {
            store.Settings.RefreshToken = "rt1";
            await client.UploadBackupAsync([1, 2, 3]);
            Assert.Equal("rt2", store.Settings.RefreshToken);
            Assert.NotNull(store.Settings.LastUploadUtc);
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public async Task Revoked_refresh_token_unlinks()
    {
        var (client, store, path) = Make(new FakeHandler((_, _) => Json(HttpStatusCode.BadRequest, """{"error":"invalid_grant"}""")));
        try
        {
            store.Settings.RefreshToken = "rt1";
            await Assert.ThrowsAsync<OneDriveException>(() => client.GetBackupInfoAsync());
            Assert.False(store.Settings.IsLinked);
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public async Task Download_returns_null_when_missing()
    {
        var h = new FakeHandler((req, _) => req.RequestUri!.ToString().EndsWith("/token")
            ? Json(HttpStatusCode.OK, """{"access_token":"at","expires_in":3600}""")
            : Json(HttpStatusCode.NotFound, "{}"));
        var (client, store, path) = Make(h);
        try
        {
            store.Settings.RefreshToken = "rt1";
            Assert.Null(await client.DownloadBackupAsync());
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public async Task Upload_404_provisions_the_app_folder_then_retries_by_folder_id()
    {
        int puts = 0;
        var h = new FakeHandler((req, _) =>
        {
            string url = req.RequestUri!.ToString();
            if (url.EndsWith("/token")) return Json(HttpStatusCode.OK, """{"access_token":"at","expires_in":3600}""");
            if (req.Method == HttpMethod.Put)
            {
                puts++;
                return puts == 1
                    ? Json(HttpStatusCode.NotFound, """{"error":{"code":"itemNotFound","message":"secret detail"}}""")
                    : Json(HttpStatusCode.Created, "{}");
            }
            Assert.EndsWith("/me/drive/special/approot", url);
            return Json(HttpStatusCode.OK, """{"id":"FOLDER!1"}""");
        });
        var (client, store, path) = Make(h);
        try
        {
            store.Settings.RefreshToken = "rt1";
            await client.UploadBackupAsync([1, 2, 3]);

            Assert.Equal(2, puts);
            Assert.Contains(h.Urls, u => u.Contains("/me/drive/items/FOLDER%211:/opsdesk-profile.opsdesk-backup:/content"));
            Assert.NotNull(store.Settings.LastUploadUtc);
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public async Task Provider_errors_are_sanitized_before_reaching_the_UI()
    {
        var h = new FakeHandler((req, _) => req.RequestUri!.ToString().EndsWith("/token")
            ? Json(HttpStatusCode.OK, """{"access_token":"at","expires_in":3600}""")
            : Json(HttpStatusCode.InternalServerError, """{"error":{"code":"generalException<script>","message":"token=abc"}}"""));
        var (client, store, path) = Make(h);
        try
        {
            store.Settings.RefreshToken = "rt1";
            var ex = await Assert.ThrowsAsync<OneDriveException>(() => client.GetBackupInfoAsync());
            Assert.DoesNotContain("<", ex.Message);
            Assert.DoesNotContain("abc", ex.Message);
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public async Task Download_rejects_oversize_content()
    {
        var h = new FakeHandler((req, _) =>
        {
            if (req.RequestUri!.ToString().EndsWith("/token")) return Json(HttpStatusCode.OK, """{"access_token":"at","expires_in":3600}""");
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(new byte[(int)Opsdesk_Max + 10]) };
        });
        var (client, store, path) = Make(h);
        try
        {
            store.Settings.RefreshToken = "rt1";
            await Assert.ThrowsAsync<CloudSyncException>(() => client.DownloadBackupAsync());
        }
        finally { File.Delete(path); }
    }

    private const long Opsdesk_Max = OpsDesk.Core.Storage.ProfileBackup.MaxBackupBytes;

    [Fact]
    public async Task Malformed_token_response_is_reported_not_thrown_raw()
    {
        var h = new FakeHandler((_, _) => Json(HttpStatusCode.OK, """{"unexpected":true}"""));
        var (client, store, path) = Make(h);
        try
        {
            store.Settings.RefreshToken = "rt1";
            await Assert.ThrowsAsync<CloudSyncException>(() => client.GetBackupInfoAsync());
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public async Task Oversize_upload_is_rejected()
    {
        var (client, store, path) = Make(new FakeHandler((_, _) => Json(HttpStatusCode.OK, "{}")));
        try
        {
            store.Settings.RefreshToken = "rt1";
            await Assert.ThrowsAsync<OneDriveException>(() => client.UploadBackupAsync(new byte[OneDriveClient.MaxUploadBytes + 1]));
        }
        finally { File.Delete(path); }
    }
}
