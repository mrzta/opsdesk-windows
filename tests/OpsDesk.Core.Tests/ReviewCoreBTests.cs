using System.Net;
using System.Runtime.InteropServices;
using OpsDesk.Core.Abstractions;
using OpsDesk.Core.Activity;
using OpsDesk.Core.Ai;
using OpsDesk.Core.Certificates;
using OpsDesk.Core.Fleet;
using OpsDesk.Core.Security;
using OpsDesk.Core.Storage;
using OpsDesk.Core.Updates;
using Xunit;

namespace OpsDesk.Core.Tests;

public class ReviewCoreBTests
{
    private sealed class StubHandler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        public List<HttpRequestMessage> Seen { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Seen.Add(request);
            return Task.FromResult(respond(request));
        }
    }

    private sealed class FakeProtector : ISecretProtector
    {
        public string? Protect(string? plaintext) => plaintext is null ? null : "P:" + plaintext;
        public string? Unprotect(string? ciphertext) => ciphertext is { } c && c.StartsWith("P:") ? c[2..] : null;
    }

    private static string TempDir()
    {
        string dir = Path.Combine(Path.GetTempPath(), "opsdesk-reviewb-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        return dir;
    }

    // ---- redirects ----

    [Fact]
    public async Task Redirect_to_other_host_drops_authorization_and_custom_headers()
    {
        var handler = new StubHandler(r => r.RequestUri!.Host == "a.example.com"
            ? new HttpResponseMessage(HttpStatusCode.Found) { Headers = { Location = new Uri("https://b.example.com/x") } }
            : new HttpResponseMessage(HttpStatusCode.OK));
        using var client = new HttpClient(new SafeRedirectHandler(handler));
        using var req = new HttpRequestMessage(HttpMethod.Get, "https://a.example.com/start");
        req.Headers.TryAddWithoutValidation("Authorization", "Bearer secret");
        req.Headers.TryAddWithoutValidation("X-Api-Key", "k");
        req.Headers.TryAddWithoutValidation("User-Agent", "t");

        using HttpResponseMessage resp = await client.SendAsync(req, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        HttpRequestMessage second = handler.Seen[1];
        Assert.False(second.Headers.Contains("Authorization"));
        Assert.False(second.Headers.Contains("X-Api-Key"));
        Assert.True(second.Headers.Contains("User-Agent"));
    }

    [Fact]
    public async Task Redirect_from_https_to_http_is_refused()
    {
        var handler = new StubHandler(_ => new HttpResponseMessage(HttpStatusCode.Found) { Headers = { Location = new Uri("http://a.example.com/x") } });
        using var client = new HttpClient(new SafeRedirectHandler(handler));

        await Assert.ThrowsAsync<HttpRequestException>(() => client.GetAsync("https://a.example.com/", TestContext.Current.CancellationToken));
    }

    // ---- updates ----

    [Fact]
    public void ParseLatest_skips_unsafe_asset_names_and_wrong_architecture()
    {
        const string json = """
            {
              "tag_name": "v1.3.0", "draft": false, "prerelease": false,
              "assets": [
                { "name": "..\\evil-win-x64.exe", "browser_download_url": "https://example.com/dl/a" },
                { "name": "OpsDesk-v1.3.0-win-arm64.exe", "browser_download_url": "https://example.com/dl/arm" },
                { "name": "OpsDesk-v1.3.0-win-x64.exe", "browser_download_url": "https://example.com/dl/x64" }
              ]
            }
            """;

        ReleaseInfo? r = UpdateChecker.ParseLatest(json, Architecture.X64);

        Assert.Equal("OpsDesk-v1.3.0-win-x64.exe", r!.ExeName);
        Assert.Equal("https://example.com/dl/x64", r.ExeUrl);
        Assert.Equal("OpsDesk-v1.3.0-win-arm64.exe", UpdateChecker.ParseLatest(json, Architecture.Arm64)!.ExeName);
    }

    [Theory]
    [InlineData("v1.4.0-rc1")]
    [InlineData("1.4.0-beta")]
    public void Prerelease_tags_are_not_treated_as_final_versions(string tag) =>
        Assert.False(UpdateChecker.TryParseVersion(tag, out _));

    [Fact]
    public void Download_origin_is_pinned_to_https_and_project_hosts()
    {
        const string feed = "https://feed.example.com/api/latest";
        Assert.True(UpdateChecker.IsAllowedDownloadOrigin("https://feed.example.com/dl/a.exe", feed));
        Assert.False(UpdateChecker.IsAllowedDownloadOrigin("https://evil.example.net/a.exe", feed));
        Assert.False(UpdateChecker.IsAllowedDownloadOrigin("http://feed.example.com/a.exe", feed));
    }

    [Fact]
    public async Task FetchLatest_rejects_plain_http_and_oversized_checksums()
    {
        using var http = new HttpClient(new StubHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)));
        await Assert.ThrowsAnyAsync<Exception>(() => UpdateChecker.FetchLatestAsync(http, "http://example.com/latest", TestContext.Current.CancellationToken));

        string big = new('a', 300 * 1024);
        using var http2 = new HttpClient(new StubHandler(_ => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(big) }));
        await Assert.ThrowsAsync<InvalidDataException>(() => UpdateChecker.FetchChecksumsAsync(http2, "https://example.com/SHA256SUMS.txt", TestContext.Current.CancellationToken));
    }

    // ---- DPAPI ----

    [Fact]
    public void Dpapi_purpose_roundtrips_reads_legacy_values_and_survives_garbage()
    {
        if (!OperatingSystem.IsWindows()) return;

        var legacy = new DpapiSecretProtector();
        var scoped = new DpapiSecretProtector("keepass");
        Assert.Equal("hunter2", scoped.Unprotect(scoped.Protect("hunter2")));
        Assert.Equal("old", scoped.Unprotect(legacy.Protect("old")));
        Assert.Null(scoped.Unprotect(Convert.ToBase64String([1, 2, 3, 4])));
        Assert.Null(scoped.Unprotect("not base64 !!"));
    }

    // ---- AI ----

    [Fact]
    public void Ai_defaults_are_safe_and_hermes_command_is_staged()
    {
        var cfg = new AiConfig();
        Assert.NotEqual(AiProviderPreset.HermesSsh, cfg.Preset);
        Assert.True(cfg.HermesSafeMode);
        Assert.Contains("#!opsdesk-staged", HybridAiClient.BuildHermesCommand(cfg, "$(whoami)"));
    }

    [Fact]
    public async Task Custom_headers_are_encrypted_at_rest_and_legacy_plain_values_still_load()
    {
        string dir = TempDir();
        try
        {
            string path = Path.Combine(dir, "ai.json");
            var store = new JsonAiConfigStore(path, new FakeProtector());
            await store.SaveAsync(new AiConfig { CustomHeaders = "X-Token: abc123" }, TestContext.Current.CancellationToken);

            // Whole-file DataVault envelope on top of the per-header DPAPI protection.
            string raw = File.ReadAllText(path);
            Assert.DoesNotContain("abc123", raw);
            Assert.True(DataVault.LooksEncrypted(raw.Trim()) || raw.Contains("enc:v1:"));
            Assert.Equal("X-Token: abc123", store.LoadSnapshot().CustomHeaders);

            File.WriteAllText(path, "{\"customHeaders\":\"X-Legacy: 1\"}");
            Assert.Equal("X-Legacy: 1", (await store.LoadAsync(TestContext.Current.CancellationToken)).CustomHeaders);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public async Task Sse_reader_turns_stall_into_error_and_returns_lines()
    {
        using var reader = new StreamReader(new MemoryStream("data: x\n"u8.ToArray()));
        (string? line, string? err) = await OpenAiCompatibleAiClient.ReadSseLineAsync(reader, TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);
        Assert.Equal("data: x", line);
        Assert.Null(err);

        using var hang = new StreamReader(new HangingStream());
        (string? l2, string? e2) = await OpenAiCompatibleAiClient.ReadSseLineAsync(hang, TimeSpan.FromMilliseconds(100), TestContext.Current.CancellationToken);
        Assert.Null(l2);
        Assert.Contains("stalled", e2);
    }

    private sealed class HangingStream : Stream
    {
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            await Task.Delay(Timeout.Infinite, cancellationToken);
            return 0;
        }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    // ---- storage ----

    [Fact]
    public void ActivityLog_transient_read_failure_does_not_wipe_existing_entries()
    {
        string dir = TempDir();
        try
        {
            string path = Path.Combine(dir, "activity.jsonl");
            var seed = new ActivityLog(path);
            seed.Append(new ActivityEntry(DateTimeOffset.UtcNow, "h", "first", true, 0, 1, ""));

            var log = new ActivityLog(path);
            using (new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                log.Append(new ActivityEntry(DateTimeOffset.UtcNow, "h", "during-lock", true, 0, 1, ""));
            }
            log.Append(new ActivityEntry(DateTimeOffset.UtcNow, "h", "after", true, 0, 1, ""));

            string text = File.ReadAllText(path);
            Assert.Contains("first", text);
            Assert.Contains("after", text);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void CertSettingsStore_save_leaves_no_temp_file()
    {
        string dir = TempDir();
        try
        {
            string path = Path.Combine(dir, "certs.json");
            var store = new CertSettingsStore(path);
            store.Save(new CertSettings { WarnDays = 5 });
            Assert.Equal(5, store.Load().WarnDays);
            Assert.False(File.Exists(path + ".tmp"));
        }
        finally { Directory.Delete(dir, true); }
    }

    // ---- certificates ----

    [Fact]
    public async Task CertProbe_rejects_invalid_port_and_rethrows_caller_cancellation()
    {
        CertInfo bad = await CertProbe.ProbeAsync("example.com", 70000, ct: TestContext.Current.CancellationToken);
        Assert.False(bad.Reachable);

        using var cts = new CancellationTokenSource();
        cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => CertProbe.ProbeAsync("192.0.2.1", 443, ct: cts.Token));
    }

    [Fact]
    public async Task Cloudflare_failure_flag_and_empty_zone_id_are_rejected()
    {
        var handler = new StubHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent("{\"success\":false,\"errors\":[{\"message\":\"nope\"}],\"result\":[]}")
        });
        using var client = new CloudflareClient("t", handler);

        await Assert.ThrowsAsync<HttpRequestException>(() => client.ListZonesAsync(TestContext.Current.CancellationToken));
        await Assert.ThrowsAsync<ArgumentException>(() => client.ListRecordsAsync("", TestContext.Current.CancellationToken));
    }

    // ---- schedules ----

    [Fact]
    public void Schedule_slot_before_midnight_is_still_due_just_after_midnight()
    {
        var job = new ScheduledJob { Hour = 23, Minute = 30, Enabled = true };
        var now = new DateTimeOffset(2026, 3, 10, 0, 15, 0, TimeSpan.Zero);

        Assert.True(ScheduleLogic.IsDue(job, now));

        job.LastRunUtc = now.AddMinutes(-30);
        Assert.False(ScheduleLogic.IsDue(job, now));
    }
}
