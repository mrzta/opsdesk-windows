using OpsDesk.Core.Abstractions;
using OpsDesk.Core.Connectors;
using Xunit;

namespace OpsDesk.Core.Tests;

[CollectionDefinition("HostKeyGuardStatics", DisableParallelization = true)]
public sealed class HostKeyGuardStaticsCollection;

[Collection("HostKeyGuardStatics")]
public sealed class HostKeyPromptTests
{
    private sealed class FakeStore : IKnownHostsStore
    {
        public string StoragePath => "memory";
        public List<string> Pins { get; } = [];
        public HostKeyDecision Verify(string host, int port, string algorithm, string fingerprint) => HostKeyDecision.Mismatch;
        public string? GetFingerprint(string host, int port) => "old";
        public void Pin(string host, int port, string algorithm, string fingerprint) => Pins.Add(fingerprint);
        public bool Forget(string host, int port) => true;
    }

    private static (FakeStore Store, int Calls) Run(HostKeyPrompt answer, out bool trusted, string fingerprint, int attempts = 1)
    {
        var store = new FakeStore();
        int calls = 0;
        HostKeyGuard.Store = store;
        HostKeyGuard.ResetDeclined();
        HostKeyGuard.ConfirmChange = (_, _) => { calls++; return Task.FromResult(answer); };
        trusted = false;
        for (int i = 0; i < attempts; i++)
            trusted = HostKeyGuard.AskUser(new HostKeyChange("h.example.com", 22, "ssh-ed25519", "old", fingerprint));
        return (store, calls);
    }

    [Fact]
    public void Trusted_pins_the_new_key()
    {
        var (store, _) = Run(HostKeyPrompt.Trusted, out bool trusted, "fp-trusted");
        Assert.True(trusted);
        Assert.Equal(["fp-trusted"], store.Pins);
    }

    [Fact]
    public void Declined_refuses_and_is_remembered()
    {
        var (store, calls) = Run(HostKeyPrompt.Declined, out bool trusted, "fp-declined", attempts: 2);
        Assert.False(trusted);
        Assert.Empty(store.Pins);
        Assert.Equal(1, calls);
    }

    [Fact]
    public void Timeout_cancels_the_prompt_and_refuses()
    {
        var store = new FakeStore();
        HostKeyGuard.Store = store;
        HostKeyGuard.ResetDeclined();
        HostKeyGuard.PromptTimeout = TimeSpan.FromMilliseconds(100);
        bool cancelled = false;
        HostKeyGuard.ConfirmChange = async (_, ct) =>
        {
            try { await Task.Delay(Timeout.Infinite, ct); }
            catch (OperationCanceledException) { cancelled = true; throw; }
            return HostKeyPrompt.Trusted;
        };
        try
        {
            Assert.False(HostKeyGuard.AskUser(new HostKeyChange("h.example.com", 22, "ssh-ed25519", "old", "fp-timeout")));
        }
        finally { HostKeyGuard.PromptTimeout = TimeSpan.FromMinutes(3); }
        SpinWait.SpinUntil(() => cancelled, TimeSpan.FromSeconds(2));
        Assert.True(cancelled);
        Assert.Empty(store.Pins);
    }

    [Fact]
    public void Unavailable_refuses_without_pinning_and_backs_off_briefly()
    {
        var (store, calls) = Run(HostKeyPrompt.Unavailable, out bool trusted, "fp-unavailable", attempts: 2);
        Assert.False(trusted);
        Assert.Empty(store.Pins);
        Assert.Equal(1, calls); // second attempt is inside the backoff window

        int again = 0;
        HostKeyGuard.ConfirmChange = (_, _) => { again++; return Task.FromResult(HostKeyPrompt.Unavailable); };
        // Many times, because an answer that comes at once used to stay behind now and then.
        for (int i = 1; i <= 2000; i++)
        {
            HostKeyGuard.ResetDeclined();
            HostKeyGuard.AskUser(new HostKeyChange("h.example.com", 22, "ssh-ed25519", "old", "fp-unavailable"));
            Assert.Equal(i, again); // forgetting keys clears the backoff
        }
    }
}
