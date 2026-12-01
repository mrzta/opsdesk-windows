using OpsDesk.Core.Connectors;
using OpsDesk.Core.Docker;
using OpsDesk.Core.Models;
using OpsDesk.Core.Security;
using Xunit;

namespace OpsDesk.Core.Tests;

[Collection("AppLogStatics")]
public sealed class SecurityHardeningTests : IDisposable
{
    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), "opsdesk-sec-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        try { if (Directory.Exists(_tempDir)) Directory.Delete(_tempDir, recursive: true); } catch { }
    }

    [Theory]
    [InlineData("web;rm -rf /")]
    [InlineData("$(id)")]
    [InlineData("a`b`")]
    [InlineData("--privileged")]
    public void Container_and_unit_commands_reject_shell_metacharacters(string name)
    {
        Assert.Throws<ArgumentException>(() => RemoteActionCommands.DockerLogs(name));
        Assert.Throws<ArgumentException>(() => RemoteActionCommands.DockerRestart(name));
        Assert.Throws<ArgumentException>(() => RemoteActionCommands.SystemdRestart(name));
    }

    [Fact]
    public void ComposeUpdateAll_shell_quotes_stack_names_and_ValidateToken_rejects_control_chars()
    {
        var malicious = new DockerComposeProjectInfo("evil\"$(id)`rm`'", "running", "/srv/evil/compose.yml");
        string script = RemoteActionCommands.ComposeUpdateAll([malicious]);

        Assert.DoesNotContain("|| failed=\"$failed evil", script);
        Assert.DoesNotContain("failed=\"$failed evil", script);
        Assert.Contains("failed=\"$failed \"$(printf", script);

        Assert.Throws<ArgumentException>(() => RemoteActionCommands.ValidateToken("bad\x1btoken", "Container"));
        Assert.Throws<ArgumentException>(() => RemoteActionCommands.ValidateToken("bad\x7ftoken", "Container"));
        Assert.Throws<ArgumentException>(() => RemoteActionCommands.ValidateStrictIdentifier("-bad", "Unit"));
        Assert.Throws<ArgumentException>(() => RemoteActionCommands.ValidateStrictIdentifier("a;b", "Unit"));
        Assert.Equal("nginx.service", RemoteActionCommands.ValidateStrictIdentifier("nginx.service", "Unit"));
    }

    [Fact]
    public void PrivilegeElevation_uses_non_interactive_doas_and_detects_doas_failures()
    {
        string cmd = PrivilegeElevation.Wrap("id", PrivilegeEscalationMode.Doas);
        Assert.Contains("doas -n bash -c", cmd);

        Assert.True(PrivilegeElevation.IsSudoAuthFailure(1, "doas: Authorization required"));
        Assert.True(PrivilegeElevation.IsSudoAuthFailure(1, "doas: Operation not permitted"));
    }

    [Fact]
    public async Task SshKeyManager_preserves_existing_keys_when_cancelled_and_cleans_up_temp_files()
    {
        Directory.CreateDirectory(_tempDir);
        string priv = Path.Combine(_tempDir, "id_ed25519_existing");
        string pub = priv + ".pub";
        await File.WriteAllTextAsync(priv, "EXISTING_KEY_MATERIAL", TestContext.Current.CancellationToken);
        await File.WriteAllTextAsync(pub, "ssh-ed25519 AAAAexisting existing@example.com", TestContext.Current.CancellationToken);

        using var cts = new CancellationTokenSource();
        cts.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            SshKeyManager.GenerateEd25519KeyAsync(
                _tempDir,
                "id_ed25519_existing",
                comment: "new",
                overwrite: true,
                ct: cts.Token));

        Assert.Equal("EXISTING_KEY_MATERIAL", await File.ReadAllTextAsync(priv, TestContext.Current.CancellationToken));
        Assert.StartsWith("ssh-ed25519 AAAAexisting", await File.ReadAllTextAsync(pub, TestContext.Current.CancellationToken));
        Assert.Empty(Directory.GetFiles(_tempDir, "*.opsdesk-tmp-*"));
    }

    [Fact]
    public async Task SshAgentClient_TryListIdentitiesAsync_handles_stalled_stream_timeout_cleanly()
    {
        using var gate = new ManualResetEventSlim(false);
        using var stalled = new BlockingReadStream(gate);

        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(250));
        IReadOnlyList<AgentIdentity> result = await SshAgentClient.TryListIdentitiesAsync(
            streamFactory: () => new BlockingReadStream(gate),
            ct: cts.Token);

        Assert.Empty(result);
    }

    [Theory]
    [InlineData("https://example.com/app", true)]
    [InlineData("http://127.0.0.1:8080/", true)]
    [InlineData("file:///C:/Windows/System32/calc.exe", false)]
    [InlineData("javascript:alert(1)", false)]
    [InlineData("ms-msdt:/id PCWDiagnostic", false)]
    [InlineData(@"\\192.0.2.1\share\evil.exe", false)]
    [InlineData("https://example.com/\nbad", false)]
    [InlineData("", false)]
    public void SafeLauncher_TryValidateBrowserUri_allows_only_http_and_https(string url, bool expected)
    {
        bool ok = SafeLauncher.TryValidateBrowserUri(url, out Uri? parsed);
        Assert.Equal(expected, ok);
        if (expected) Assert.NotNull(parsed);
        else Assert.Null(parsed);
    }

    [Fact]
    public void OpsDeskHttp_CreateClient_honors_requested_timeout_without_disposing_shared_handler()
    {
        using HttpClient c1 = OpsDeskHttp.CreateClient(TimeSpan.FromSeconds(12));
        Assert.Equal(TimeSpan.FromSeconds(12), c1.Timeout);
        c1.Dispose();

        using HttpClient c2 = OpsDeskHttp.CreateClient(TimeSpan.FromSeconds(45));
        Assert.Equal(TimeSpan.FromSeconds(45), c2.Timeout);
    }

    private sealed class BlockingReadStream(ManualResetEventSlim release) : Stream
    {
        private volatile bool _disposed;

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => 0;
        public override long Position { get => 0; set => throw new NotSupportedException(); }

        public override void Write(byte[] buffer, int offset, int count) { }
        public override void Flush() { }

        public override int Read(byte[] buffer, int offset, int count)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            release.Wait(TimeSpan.FromSeconds(10));
            return 0;
        }

        protected override void Dispose(bool disposing)
        {
            _disposed = true;
            base.Dispose(disposing);
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
    }
}
