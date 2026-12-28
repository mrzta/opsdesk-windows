using OpsDesk.Core.Connectors;
using OpsDesk.Core.Models;
using Xunit;

namespace OpsDesk.Core.Tests;

public class ReviewSshTests
{
    [Theory]
    [InlineData(PrivilegeEscalationMode.None)]
    [InlineData(PrivilegeEscalationMode.SudoNoPass)]
    [InlineData(PrivilegeEscalationMode.SudoPrompt)]
    [InlineData(PrivilegeEscalationMode.Doas)]
    public void WrapStaged_always_stages_secret_scripts(PrivilegeEscalationMode mode)
    {
        string staged = PrivilegeElevation.WrapStaged("echo secret-token\r\n", mode);
        Assert.True(PrivilegeElevation.IsStaged(staged));
        Assert.Equal("echo secret-token\n", PrivilegeElevation.StagedBody(staged));
    }

    [Fact]
    public void Staged_run_command_cleans_up_with_trap_and_carries_no_payload()
    {
        string run = PrivilegeElevation.BuildStagedRunCommand("/tmp/opsdesk.abc123", PrivilegeEscalationMode.None);
        Assert.Contains("trap ", run);
        Assert.Contains("EXIT", run);
        Assert.Contains("bash '/tmp/opsdesk.abc123'", run);
        Assert.DoesNotContain("sudo", run);
    }

    [Fact]
    public void SudoPrompt_elevated_script_drops_stdin_so_the_password_never_reaches_it()
    {
        string wrapped = PrivilegeElevation.Wrap("cat", PrivilegeEscalationMode.SudoPrompt);
        Assert.Contains("sudo -S -p '' bash -c", wrapped);
        Assert.Contains("exec 0</dev/null", wrapped);
        Assert.True(PrivilegeElevation.NeedsSudoStdin(wrapped, PrivilegeEscalationMode.SudoPrompt));
    }

    private static AgentIdentity Id(string comment, string fp) =>
        new([1, 2, 3, 4], "ssh-ed25519", comment, fp);

    [Fact]
    public void Agent_keys_are_capped_and_preferred_key_comes_first()
    {
        List<AgentIdentity> ids = Enumerable.Range(0, 9).Select(i => Id($"key{i}", $"SHA256:fp{i}")).ToList();

        IReadOnlyList<AgentIdentity> byFingerprint = SshAgentKeySource.SelectIdentities(ids, "SHA256:fp8", 5);
        Assert.Equal(5, byFingerprint.Count);
        Assert.Equal("key8", byFingerprint[0].Comment);

        IReadOnlyList<AgentIdentity> byFileName = SshAgentKeySource.SelectIdentities(ids, @"C:\Users\x\.ssh\key7", 5);
        Assert.Equal("key7", byFileName[0].Comment);

        Assert.Equal(5, SshAgentKeySource.SelectIdentities(ids, null, SshAgentKeySource.MaxOfferedKeys).Count);
        Assert.Equal("key0", SshAgentKeySource.SelectIdentities(ids, "nomatch", 5)[0].Comment);
    }

    [Fact]
    public void Handshake_timeout_grows_for_agent_and_host_key_prompt()
    {
        Assert.Equal(TimeSpan.FromSeconds(12), SshHostConnector.HandshakeTimeout(HostAuthMethod.PrivateKey, false));
        Assert.Equal(TimeSpan.FromSeconds(30), SshHostConnector.HandshakeTimeout(HostAuthMethod.SshAgent, false));
        Assert.True(SshHostConnector.HandshakeTimeout(HostAuthMethod.Password, true) >= TimeSpan.FromMinutes(3));
    }

    [Theory]
    [InlineData("pässword")]
    [InlineData("pass\nword")]
    public void Keygen_rejects_passphrases_the_cmd_askpass_would_corrupt(string passphrase)
    {
        Assert.Throws<ArgumentException>(() => SshKeyManager.ValidateKeygenPassphrase(passphrase));
    }

    [Fact]
    public void Keygen_accepts_empty_and_ascii_passphrases()
    {
        SshKeyManager.ValidateKeygenPassphrase(null);
        SshKeyManager.ValidateKeygenPassphrase("Correct horse 9!&%");
    }

    [Fact]
    public async Task Disposed_session_pool_refuses_work_and_double_dispose_is_safe()
    {
        SshSessionPool pool = new();
        pool.Dispose();
        pool.Dispose();
        await Assert.ThrowsAsync<ObjectDisposedException>(() =>
            pool.RunAsync(Guid.NewGuid(), "k", "192.0.2.1", 22, () => throw new InvalidOperationException(), _ => 1, TestContext.Current.CancellationToken));
    }
}
