using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Xml.Linq;
using OpsDesk.Core.Updates;
using Xunit;

namespace OpsDesk.Core.Tests;

public class UpdateAndManifestTests
{
    [Fact]
    public void ParseLatest_extracts_checksums_url_and_asset_names()
    {
        const string json = """
            {
              "tag_name": "v1.3.0",
              "html_url": "https://example.com/releases/v1.3.0",
              "body": "Bug fixes",
              "draft": false,
              "prerelease": false,
              "assets": [
                { "name": "OpsDesk-v1.3.0-win-x64.exe", "browser_download_url": "https://example.com/dl/OpsDesk-v1.3.0-win-x64.exe" },
                { "name": "OpsDesk-v1.3.0-win-x64-setup.exe", "browser_download_url": "https://example.com/dl/OpsDesk-v1.3.0-win-x64-setup.exe" },
                { "name": "SHA256SUMS.txt", "browser_download_url": "https://example.com/dl/SHA256SUMS.txt" }
              ]
            }
            """;

        ReleaseInfo? r = UpdateChecker.ParseLatest(json);

        Assert.NotNull(r);
        Assert.Equal("https://example.com/dl/SHA256SUMS.txt", r!.ChecksumsUrl);
        Assert.Equal("OpsDesk-v1.3.0-win-x64-setup.exe", r.InstallerName);
        Assert.Equal("OpsDesk-v1.3.0-win-x64.exe", r.ExeName);
    }

    [Fact]
    public void ParseLatest_picks_the_highest_finished_version_of_this_app_from_a_shared_list()
    {
        static string Row(string tag, string more = "") => $$"""
            { "tag_name": "{{tag}}", "html_url": "https://github.com/o/r/releases/tag/{{tag}}", {{more}} "assets": [
              { "name": "OpsDesk-x-win-x64-setup.exe", "browser_download_url": "https://github.com/o/r/releases/download/{{tag}}/OpsDesk-x-win-x64-setup.exe" },
              { "name": "SHA256SUMS.txt", "browser_download_url": "https://github.com/o/r/releases/download/{{tag}}/SHA256SUMS.txt" } ] }
            """;
        string json = "[" + string.Join(",", Row("desktop-v9.0.0"), Row("opsdesk-windows-v2.2.9"), Row("opsdesk-windows-v2.10.0"),
            Row("opsdesk-windows-v3.0.0", "\"draft\": true,"), Row("opsdesk-windows-v3.0.0-rc1"), Row("android-v9.0.0")) + "]";

        ReleaseInfo? r = UpdateChecker.ParseLatest(json, System.Runtime.InteropServices.Architecture.X64);

        Assert.NotNull(r);
        Assert.Equal(new Version(2, 10, 0), r!.Version);
        Assert.Equal("v2.10.0", r.Tag);
        Assert.EndsWith("/opsdesk-windows-v2.10.0/OpsDesk-x-win-x64-setup.exe", r.InstallerUrl);
        Assert.Null(UpdateChecker.ParseLatest("[]"));
    }

    [Theory]
    [InlineData("https://github.com/o/r/f.exe", "https://release-assets.githubusercontent.com/x", true)]
    [InlineData("https://github.com/o/r/f.exe", "https://evil.example/x", false)]
    [InlineData("https://github.com/o/r/f.exe", "https://release-assets.githubusercontent.com.evil.example/x", false)]
    [InlineData("https://example.com/f.exe", "https://release-assets.githubusercontent.com/x", false)]
    public async Task FetchChecksums_follows_github_only_to_its_own_file_store(string asked, string landed, bool ok)
    {
        using var http = new HttpClient(new LandsOn(landed));
        Task<IReadOnlyDictionary<string, string>> get = UpdateChecker.FetchChecksumsAsync(http, asked, TestContext.Current.CancellationToken);
        if (ok) Assert.Single(await get);
        else await Assert.ThrowsAsync<InvalidDataException>(() => get);
    }

    private sealed class LandsOn(string url) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage
            {
                Content = new StringContent(new string('a', 64) + "  f.exe\n"),
                RequestMessage = new HttpRequestMessage(HttpMethod.Get, url),
            });
    }

    [Fact]
    public void ParseChecksums_handles_standard_and_binary_prefixes_and_ignores_invalid_lines()
    {
        string h1 = new('A', 64);
        string h2 = new('b', 64);
        string text = $"""
            # comment line
            {h1}  OpsDesk-v1.3.0-win-x64-setup.exe
            {h2} *./dist/OpsDesk-v1.3.0-win-x64.exe
            not-a-valid-hash  evil.exe
            {new string('z', 64)}  invalidhex.exe
            """;

        IReadOnlyDictionary<string, string> sums = UpdateChecker.ParseChecksums(text);

        Assert.Equal(2, sums.Count);
        Assert.Equal(new string('a', 64), sums["opsdesk-v1.3.0-win-x64-setup.exe"]);
        Assert.Equal(h2, sums["OpsDesk-v1.3.0-win-x64.exe"]);
    }

    [Fact]
    public void DetectInstallKind_distinguishes_store_scoop_winget_installer_and_standalone()
    {
        Assert.Equal(InstallKind.Store, UpdateChecker.DetectInstallKind(@"D:\Apps\OpsDesk.exe", isPackaged: true));
        Assert.Equal(InstallKind.Scoop, UpdateChecker.DetectInstallKind(@"D:\Tools\scoop\apps\opsdesk\1.0.9\OpsDesk.exe", isPackaged: false));
        Assert.Equal(InstallKind.WinGetPortable, UpdateChecker.DetectInstallKind(@"D:\Local\Microsoft\WinGet\Packages\OpsDesk.OpsDesk\OpsDesk.exe", isPackaged: false));
        Assert.Equal(InstallKind.Chocolatey, UpdateChecker.DetectInstallKind(@"C:\ProgramData\chocolatey\lib\opsdesk\tools\OpsDesk.exe", isPackaged: false));

        string tempRoot = Path.Combine(Path.GetTempPath(), "OpsDeskTests-" + Guid.NewGuid().ToString("N"));
        try
        {
            string installerDir = Path.Combine(tempRoot, "installed");
            Directory.CreateDirectory(installerDir);
            string installedExe = Path.Combine(installerDir, "OpsDesk.exe");
            File.WriteAllText(installedExe, "stub");
            File.WriteAllText(Path.Combine(installerDir, "unins000.exe"), "stub");

            string standaloneDir = Path.Combine(tempRoot, "portable");
            Directory.CreateDirectory(standaloneDir);
            string standaloneExe = Path.Combine(standaloneDir, "OpsDesk.exe");
            File.WriteAllText(standaloneExe, "stub");

            Assert.Equal(InstallKind.Installer, UpdateChecker.DetectInstallKind(installedExe, isPackaged: false));
            Assert.Equal(InstallKind.Standalone, UpdateChecker.DetectInstallKind(standaloneExe, isPackaged: false));
        }
        finally
        {
            if (Directory.Exists(tempRoot)) Directory.Delete(tempRoot, recursive: true);
        }
    }

    [Fact]
    public async Task DownloadVerifiedAsync_verifies_sha256_and_writes_destination()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        byte[] payload = Encoding.UTF8.GetBytes("verified-opsdesk-binary-payload");
        string expectedHex = Convert.ToHexString(SHA256.HashData(payload)).ToLowerInvariant();

        using var http = new HttpClient(new StubHandler(payload));
        string tempDir = Path.Combine(Path.GetTempPath(), "OpsDeskVerifyOk-" + Guid.NewGuid().ToString("N"));
        string dest = Path.Combine(tempDir, "OpsDesk-v1.3.0-win-x64.exe");

        try
        {
            double lastProgress = 0;
            var progress = new SyncProgress(p => lastProgress = p);

            VerifiedAsset verified = await UpdateChecker.DownloadVerifiedAsync(
                http,
                "https://example.com/dl/OpsDesk-v1.3.0-win-x64.exe",
                expectedHex.ToUpperInvariant(),
                dest,
                progress,
                ct);

            Assert.Equal(expectedHex, verified.Sha256);
            Assert.Equal(payload, await File.ReadAllBytesAsync(dest, ct));
            Assert.Equal(1.0, lastProgress);
            Assert.Empty(Directory.GetFiles(tempDir, "*.part"));
        }
        finally
        {
            if (Directory.Exists(tempRootOrDir(tempDir))) Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task DownloadVerifiedAsync_deletes_unverified_file_on_hash_mismatch()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        byte[] tampered = Encoding.UTF8.GetBytes("tampered-binary");
        string wrongExpected = new('0', 64);

        using var http = new HttpClient(new StubHandler(tampered));
        string tempDir = Path.Combine(Path.GetTempPath(), "OpsDeskVerifyBad-" + Guid.NewGuid().ToString("N"));
        string dest = Path.Combine(tempDir, "OpsDesk-v1.3.0-win-x64.exe");

        try
        {
            await Assert.ThrowsAsync<InvalidDataException>(() =>
                UpdateChecker.DownloadVerifiedAsync(http, "https://example.com/dl/OpsDesk.exe", wrongExpected, dest, ct: ct));

            Assert.False(File.Exists(dest));
            Assert.Empty(Directory.GetFiles(tempDir, "*.part"));
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task DownloadVerifiedAsync_rejects_plain_http_urls()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        using var http = new HttpClient(new StubHandler([1, 2, 3]));
        await Assert.ThrowsAsync<ArgumentException>(() =>
            UpdateChecker.DownloadVerifiedAsync(http, "http://example.com/OpsDesk.exe", new string('a', 64), Path.GetTempFileName(), ct: ct));
    }

    [Fact]
    public void StageStandaloneSwap_swaps_user_directory_exe_and_preserves_staged_bin_flow()
    {
        string tempRoot = Path.Combine(Path.GetTempPath(), "OpsDeskSwap-" + Guid.NewGuid().ToString("N"));
        try
        {
            string fakeLocalAppData = Path.Combine(tempRoot, "LocalAppData");
            string stagedExe = Path.Combine(fakeLocalAppData, "OpsDesk", "bin", "abc-123", "OpsDesk.exe");
            Directory.CreateDirectory(Path.GetDirectoryName(stagedExe)!);
            File.WriteAllText(stagedExe, "old-staged");

            string verifiedDownload = Path.Combine(fakeLocalAppData, "OpsDesk", "updates", "OpsDesk-v1.3.0-win-x64.exe");
            Directory.CreateDirectory(Path.GetDirectoryName(verifiedDownload)!);
            File.WriteAllText(verifiedDownload, "new-verified");

            // Staged bin launches the downloaded exe directly so Program.Main creates a new versioned bin folder.
            Assert.Equal(verifiedDownload, UpdateChecker.StageStandaloneSwap(verifiedDownload, stagedExe, fakeLocalAppData));

            // User-chosen portable folder swaps OpsDesk.exe in-place and keeps .old for startup cleanup.
            string userDir = Path.Combine(tempRoot, "Tools");
            Directory.CreateDirectory(userDir);
            string userExe = Path.Combine(userDir, "OpsDesk.exe");
            File.WriteAllText(userExe, "old-portable");

            string swapped = UpdateChecker.StageStandaloneSwap(verifiedDownload, userExe, fakeLocalAppData);
            Assert.Equal(userExe, swapped);
            Assert.Equal("new-verified", File.ReadAllText(userExe));
            Assert.Equal("old-portable", File.ReadAllText(userExe + ".old"));
        }
        finally
        {
            if (Directory.Exists(tempRoot)) Directory.Delete(tempRoot, recursive: true);
        }
    }

    private static string tempRootOrDir(string d) => d;

    private sealed class SyncProgress(Action<double> callback) : IProgress<double>
    {
        public void Report(double value) => callback(value);
    }

    private sealed class StubHandler(byte[] payload) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var content = new ByteArrayContent(payload);
            content.Headers.ContentLength = payload.Length;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = content });
        }
    }
}
