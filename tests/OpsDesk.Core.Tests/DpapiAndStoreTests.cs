using OpsDesk.Core.Connectors;
using OpsDesk.Core.Models;
using OpsDesk.Core.Security;
using OpsDesk.Core.Storage;
using Xunit;

namespace OpsDesk.Core.Tests;

public sealed class DpapiAndStoreTests
{
    [Fact]
    public void DpapiSecretProtector_RoundTripsSecret()
    {
        if (!OperatingSystem.IsWindows())
        {
            Assert.Skip("DPAPI is Windows-only.");
        }

        DpapiSecretProtector protector = new();
        const string secret = "s3cr3t-infra-passphrase!";

        string? cipher = protector.Protect(secret);
        Assert.False(string.IsNullOrWhiteSpace(cipher));
        Assert.NotEqual(secret, cipher);

        string? roundTripped = protector.Unprotect(cipher);
        Assert.Equal(secret, roundTripped);
    }

    [Fact]
    public async Task JsonHostStore_SavesAndReloadsHosts()
    {
        string tempFile = Path.Combine(Path.GetTempPath(), $"opsdesk-test-{Guid.NewGuid():N}", "hosts.json");
        try
        {
            JsonHostStore store = new(tempFile);
            HostConfig host = new()
            {
                Name = "Homelab Proxmox",
                Group = "Homelab",
                Hostname = "10.0.0.10",
                Port = 22,
                Username = "opsadmin",
                AuthMethod = HostAuthMethod.PrivateKey,
                PrivateKeyPath = @"~/.ssh/id_ed25519",
                ConnectionMode = HostConnectionMode.Ssh
            };

            CancellationToken ct = TestContext.Current.CancellationToken;
            await store.SaveAsync([host], ct);
            List<HostConfig> loaded = await store.LoadAsync(ct);

            Assert.Single(loaded);
            Assert.Equal(host.Id, loaded[0].Id);
            Assert.Equal("Homelab Proxmox", loaded[0].Name);
            Assert.Equal("10.0.0.10", loaded[0].Hostname);
        }
        finally
        {
            string? dir = Path.GetDirectoryName(tempFile);
            if (dir is not null && Directory.Exists(dir))
                Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public async Task HostConnectorRegistry_RoutesAgentModeToPlaceholder()
    {
        HostConnectorRegistry registry = new([
            new SshHostConnector(new DpapiSecretProtector()),
            new AgentHostConnector()
        ]);

        HostConfig agentHost = new()
        {
            Name = "Future Agent Box",
            Hostname = "10.0.0.20",
            ConnectionMode = HostConnectionMode.Agent
        };

        HostMetrics metrics = await registry.CollectMetricsAsync(agentHost, TestContext.Current.CancellationToken);
        Assert.False(metrics.IsOnline);
        Assert.Contains("Agent", metrics.ErrorMessage, StringComparison.OrdinalIgnoreCase);
    }
}
