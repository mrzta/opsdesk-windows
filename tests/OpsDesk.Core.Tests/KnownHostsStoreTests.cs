using OpsDesk.Core.Abstractions;
using OpsDesk.Core.Storage;
using Xunit;

namespace OpsDesk.Core.Tests;

public sealed class KnownHostsStoreTests
{
    [Fact]
    public void Pin_replaces_a_mismatched_key_after_the_user_trusts_it()
    {
        string file = Path.Combine(Path.GetTempPath(), $"opsdesk-test-{Guid.NewGuid():N}", "known_hosts.json");
        try
        {
            JsonKnownHostsStore store = new(file);
            store.Verify("example.com", 22, "ssh-ed25519", "AAA");
            Assert.Equal("AAA", store.GetFingerprint("example.com", 22));
            Assert.Equal(HostKeyDecision.Mismatch, store.Verify("example.com", 22, "ssh-ed25519", "BBB"));

            store.Pin("example.com", 22, "ssh-ed25519", "BBB");

            Assert.Equal(HostKeyDecision.Trusted, new JsonKnownHostsStore(file).Verify("example.com", 22, "ssh-ed25519", "BBB"));
        }
        finally
        {
            Cleanup(file);
        }
    }

    [Fact]
    public void Verify_PinsOnFirstUseThenTrustsSameKey_AndRejectsChangedKey()
    {
        string file = Path.Combine(Path.GetTempPath(), $"opsdesk-test-{Guid.NewGuid():N}", "known_hosts.json");
        try
        {
            JsonKnownHostsStore store = new(file);

            Assert.Equal(HostKeyDecision.TrustedNewHost, store.Verify("Example.com", 22, "ssh-ed25519", "AAA"));
            Assert.Equal(HostKeyDecision.Trusted, store.Verify("example.com", 22, "ssh-ed25519", "AAA"));
            Assert.Equal(HostKeyDecision.Mismatch, store.Verify("example.com", 22, "ssh-ed25519", "BBB"));
            // A mismatch must not overwrite the pin.
            Assert.Equal(HostKeyDecision.Trusted, store.Verify("example.com", 22, "ssh-ed25519", "AAA"));
            // Same host on another port is a different pin.
            Assert.Equal(HostKeyDecision.TrustedNewHost, store.Verify("example.com", 2222, "ssh-ed25519", "BBB"));
        }
        finally
        {
            Cleanup(file);
        }
    }

    [Fact]
    public void Pins_SurviveReloadAndForgetRemovesThem()
    {
        string file = Path.Combine(Path.GetTempPath(), $"opsdesk-test-{Guid.NewGuid():N}", "known_hosts.json");
        try
        {
            new JsonKnownHostsStore(file).Verify("10.0.0.5", 22, "ssh-rsa", "KEY1");

            JsonKnownHostsStore reloaded = new(file);
            Assert.Equal(HostKeyDecision.Mismatch, reloaded.Verify("10.0.0.5", 22, "ssh-rsa", "KEY2"));

            Assert.True(reloaded.Forget("10.0.0.5", 22));
            Assert.False(reloaded.Forget("10.0.0.5", 22));
            Assert.Equal(HostKeyDecision.TrustedNewHost, reloaded.Verify("10.0.0.5", 22, "ssh-rsa", "KEY2"));
        }
        finally
        {
            Cleanup(file);
        }
    }

    [Fact]
    public void CorruptFile_FailsClosedInsteadOfRepinning()
    {
        string file = Path.Combine(Path.GetTempPath(), $"opsdesk-test-{Guid.NewGuid():N}", "known_hosts.json");
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(file)!);
            File.WriteAllText(file, "{ not json");

            JsonKnownHostsStore store = new(file);
            Assert.Throws<InvalidDataException>(() => store.Verify("host", 22, "ssh-ed25519", "AAA"));
        }
        finally
        {
            Cleanup(file);
        }
    }

    private static void Cleanup(string file)
    {
        string? dir = Path.GetDirectoryName(file);
        if (dir is not null && Directory.Exists(dir))
            Directory.Delete(dir, recursive: true);
    }
}
