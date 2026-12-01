using OpsDesk.Core.Connectors;
using OpsDesk.Core.Models;
using OpsDesk.Core.Secrets;
using OpsDesk.Core.Security;
using OpsDesk.Core.Transfers;
using Xunit;

namespace OpsDesk.Core.Tests;

public class HardeningReviewTests
{
    [Theory]
    [InlineData("https://user:pw@example.com/x")]
    [InlineData("http://admin@192.0.2.5:8080/")]
    public void SafeLauncher_RejectsUserInfoUrls(string url) =>
        Assert.False(SafeLauncher.TryValidateBrowserUri(url, out _));

    [Fact]
    public void SafeLauncher_AcceptsPlainHttps() =>
        Assert.True(SafeLauncher.TryValidateBrowserUri("https://example.com/path?q=1", out _));

    [Theory]
    [InlineData("-evil", "/srv/a/compose.yaml")]
    [InlineData("app", "-f/etc/passwd")]
    public void ComposeStackUpdate_RejectsLeadingDash(string name, string file) =>
        Assert.Throws<ArgumentException>(() => RemoteActionCommands.ComposeStackUpdate(new DockerComposeProjectInfo(name, "running", file), recreate: true));

    [Fact]
    public void SafeConfigEdit_ReassertsSymlinkCheckBeforeInstall()
    {
        string script = SafeConfigEdit.BuildInstallScript("/tmp/stage", "/etc/app.conf");
        int install = script.IndexOf("install -b", StringComparison.Ordinal);
        int lastCheck = script.LastIndexOf("[ ! -L", StringComparison.Ordinal);
        Assert.True(lastCheck >= 0);
        Assert.True(script.LastIndexOf("[ ! -L", install, StringComparison.Ordinal) >= 0);
    }

    [Fact]
    public void AlertSettingsStore_FlagsUndecryptableUrl()
    {
        string path = Path.Combine(Path.GetTempPath(), "opsdesk-alert-" + Guid.NewGuid().ToString("N") + ".json");
        try
        {
            File.WriteAllText(path, "{\"webhookUrl\":\"enc:AAAA\"}");
            var store = new OpsDesk.Core.Alerts.AlertSettingsStore(path, new NullProtector());
            var loaded = store.Load();
            Assert.True(store.HasUnreadableSecrets);
            Assert.Equal(string.Empty, loaded.WebhookUrl);
        }
        finally { File.Delete(path); }
    }

    private sealed class NullProtector : OpsDesk.Core.Abstractions.ISecretProtector
    {
        public string? Protect(string? plaintext) => plaintext;
        public string? Unprotect(string? ciphertext) => null;
    }

    [Fact]
    public void SecretBuffer_RevealsThenZeroes()
    {
        var b = SecretBuffer.From("hunter2");
        Assert.Equal("hunter2", b.Reveal());
        b.Dispose();
        Assert.Equal(string.Empty, b.Reveal());
    }

    [Fact]
    public void SudoPasswordCache_RoundTripsAndClears()
    {
        var cache = new SudoPasswordCache();
        Guid id = Guid.NewGuid();
        cache.Set(id, "pw1", "scope");
        Assert.Equal("pw1", cache.Get(id, "scope"));
        Assert.Null(cache.Get(id, "other-scope"));
        cache.Set(id, "pw2", "scope");
        Assert.Equal("pw2", cache.Get(id, "scope"));
        cache.ClearAll();
        Assert.Null(cache.Get(id, "scope"));
    }
}
