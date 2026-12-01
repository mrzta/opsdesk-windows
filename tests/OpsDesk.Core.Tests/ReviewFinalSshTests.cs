using OpsDesk.Core.Ai;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.Models;
using Xunit;

namespace OpsDesk.Core.Tests;

public class ReviewFinalSshTests
{
    private static AgentIdentity Id(string type, string comment, string fp) => new([1, 2, 3], type, comment, fp);

    [Fact]
    public void Agent_probe_budget_counts_three_algorithms_per_rsa_key()
    {
        List<AgentIdentity> ids =
        [
            Id("ssh-rsa", "a", "SHA256:a"),
            Id("ssh-rsa", "b", "SHA256:b"),
            Id("ssh-ed25519", "c", "SHA256:c"),
            Id("ssh-ed25519", "d", "SHA256:d")
        ];

        IReadOnlyList<AgentIdentity> picked = SshAgentKeySource.SelectIdentities(ids, null, 5);

        Assert.Equal(["a", "c", "d"], picked.Select(i => i.Comment).ToArray());
        Assert.True(picked.Sum(SshAgentKeySource.ProbeCost) <= 5);
    }

    [Fact]
    public void Agent_preferred_fingerprint_matches_with_or_without_sha256_prefix()
    {
        List<AgentIdentity> ids = [Id("ssh-ed25519", "x", "SHA256:abc"), Id("ssh-ed25519", "y", "SHA256:def")];

        Assert.Equal("y", SshAgentKeySource.SelectIdentities(ids, "def", 5)[0].Comment);
        Assert.Equal("y", SshAgentKeySource.SelectIdentities(ids, "SHA256:def", 5)[0].Comment);
    }

    [Fact]
    public async Task Unreachable_endpoint_keeps_short_handshake_without_probe()
    {
        TimeSpan t = await SshHostConnector.ResolveHandshakeTimeoutAsync(
            HostAuthMethod.Password, "192.0.2.1", 22, probe: false, TestContext.Current.CancellationToken);

        Assert.Equal(TimeSpan.FromSeconds(12), t);
    }

    [Fact]
    public async Task Tunneled_hop_gets_prompt_capable_timeout_without_tcp_probe()
    {
        TimeSpan t = await SshHostConnector.ResolveHandshakeTimeoutAsync(
            HostAuthMethod.Password, "127.0.0.1", 1, probe: false, TestContext.Current.CancellationToken, tunneled: true);

        Assert.Equal(SshHostConnector.HandshakeTimeout(HostAuthMethod.Password), t);
    }

    [Fact]
    public void Hermes_failure_message_prefers_stderr_then_output_then_exit_code()
    {
        Assert.Equal("boom", HybridAiClient.HermesFailureMessage(1, " boom ", "out"));
        Assert.Equal("out", HybridAiClient.HermesFailureMessage(1, "", "out"));
        Assert.Contains("code 127", HybridAiClient.HermesFailureMessage(127, null, null));
    }

    [Fact]
    public async Task Pool_dispose_rejects_new_work()
    {
        SshSessionPool pool = new();
        pool.Dispose();

        await Assert.ThrowsAsync<ObjectDisposedException>(() => pool.RunAsync(
            Guid.NewGuid(), "k", _ => throw new InvalidOperationException("must not connect"), _ => 1, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Pool_failed_connect_raises_connecting_then_failed_in_order()
    {
        using SshSessionPool pool = new();
        List<SshSessionState> states = [];
        TaskCompletionSource done = new();
        pool.Changed += info =>
        {
            lock (states) states.Add(info.State);
            if (info.State == SshSessionState.Failed) done.TrySetResult();
        };

        await Assert.ThrowsAsync<InvalidOperationException>(() => pool.RunAsync(
            Guid.NewGuid(), "k", _ => throw new InvalidOperationException("nope"), _ => 1, TestContext.Current.CancellationToken));
        await done.Task.WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);

        lock (states) Assert.Equal([SshSessionState.Connecting, SshSessionState.Failed], states.ToArray());
    }
}
