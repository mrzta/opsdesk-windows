using System.Buffers.Binary;
using System.IO.Pipes;
using System.Text;
using OpsDesk.Core.Backups;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.Discovery;
using OpsDesk.Core.Models;
using Xunit;

namespace OpsDesk.Core.Tests;

public class Week2SshAndElevationTests
{
    [Fact]
    public void PrivilegeElevation_wraps_scripts_cleanly_for_each_mode()
    {
        const string cmd = "systemctl restart nginx\r\necho done";

        string none = PrivilegeElevation.Wrap(cmd, PrivilegeEscalationMode.None);
        Assert.Equal("systemctl restart nginx\necho done", none);

        string sudoNp = PrivilegeElevation.Wrap(cmd, PrivilegeEscalationMode.SudoNoPass);
        Assert.Contains("if [ \"$(id -u)\" -eq 0 ]; then bash -c", sudoNp);
        Assert.Contains("else sudo -n bash -c", sudoNp);
        Assert.DoesNotContain('\r', sudoNp);

        string sudoPrompt = PrivilegeElevation.Wrap(cmd, PrivilegeEscalationMode.SudoPrompt);
        Assert.Contains("sudo -S -p '' bash -c", sudoPrompt);
        Assert.True(PrivilegeElevation.NeedsSudoStdin(sudoPrompt, PrivilegeEscalationMode.SudoPrompt));
        Assert.False(PrivilegeElevation.NeedsSudoStdin(sudoPrompt, PrivilegeEscalationMode.SudoNoPass));

        string doas = PrivilegeElevation.Wrap(cmd, PrivilegeEscalationMode.Doas);
        Assert.Contains("else doas -n bash -c", doas);
    }

    [Fact]
    public void PrivilegeElevation_is_wired_into_RemoteActionCommands_and_ResticBackupBuilder()
    {
        string upgrade = RemoteActionCommands.ServerUpgrade(PrivilegeEscalationMode.SudoNoPass);
        Assert.Contains("sudo -n bash -c", upgrade);
        Assert.Contains("apt-get", upgrade);

        string restart = RemoteActionCommands.SystemdRestart("caddy.service", PrivilegeEscalationMode.Doas);
        Assert.Contains("doas -n bash -c", restart);
        Assert.Contains("systemctl restart", restart);

        string fw = RemoteActionCommands.FirewallStatus(PrivilegeEscalationMode.SudoPrompt);
        Assert.Contains("sudo -S -p '' bash -c", fw);

        var plan = new BackupPlan
        {
            Name = "daily-lab",
            Kind = ResticRepoKind.Local,
            Location = "/srv/backups",
            RepoPassword = "test-only-password",
            Paths = ["/etc", "/srv/data"]
        };

        string install = ResticBackupBuilder.BuildInstallScript(plan, PrivilegeEscalationMode.SudoNoPass);
        Assert.True(PrivilegeElevation.IsStaged(install));
        Assert.DoesNotContain("sudo", install);

        // What actually runs under sudo (and lands in sudo's audit log) must not carry the payload.
        string stagedRun = PrivilegeElevation.BuildStagedRunCommand("/tmp/opsdesk.abc123", PrivilegeEscalationMode.SudoNoPass);
        Assert.Contains("sudo -n bash -c", stagedRun);
        Assert.DoesNotContain(Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes("test-only-password\n")), stagedRun);
        Assert.True(stagedRun.Length < 300);
        Assert.Contains("head -c 42", PrivilegeElevation.StageCommand(42));

        string inv = ResticBackupBuilder.GetTimerInventoryCommand(PrivilegeEscalationMode.Doas);
        Assert.Contains("doas -n bash -c", inv);

        string snaps = ResticBackupBuilder.SnapshotsForPlan("daily-lab", PrivilegeEscalationMode.SudoPrompt);
        Assert.Contains("sudo -S -p '' bash -c", snaps);

        string rm = ResticBackupBuilder.RemovePlan("daily-lab", PrivilegeEscalationMode.SudoNoPass);
        Assert.Contains("sudo -n bash -c", rm);

        Assert.True(PrivilegeElevation.IsSudoAuthFailure(1, "[sudo] password for ops: Sorry, try again."));
        Assert.False(PrivilegeElevation.IsSudoAuthFailure(0, "Sorry, try again."));
    }

    [Fact]
    public void SudoPasswordCache_respects_ttl_and_clear()
    {
        DateTimeOffset now = new(2026, 11, 26, 12, 0, 0, TimeSpan.Zero);
        var cache = new SudoPasswordCache(TimeSpan.FromMinutes(15), () => now);
        Guid hostA = Guid.NewGuid();

        cache.Set(hostA, "cache-entry-secret");
        Assert.Equal("cache-entry-secret", cache.Get(hostA));

        now = now.AddMinutes(10); // refreshes sliding 15m TTL
        Assert.Equal("cache-entry-secret", cache.Get(hostA));

        now = now.AddMinutes(14); // still valid (24m total, 14m since last read)
        Assert.Equal("cache-entry-secret", cache.Get(hostA));

        now = now.AddMinutes(16); // expired
        Assert.Null(cache.Get(hostA));

        cache.Set(hostA, "second-secret");
        cache.Clear(hostA);
        Assert.Null(cache.Get(hostA));
    }

    [Fact]
    public void SshAgentClient_and_KeySource_handle_identities_signing_and_rsa_sha2_flags()
    {
        byte[] edBlob = BuildSshStringBlob("ssh-ed25519", [1, 2, 3, 4, 5, 6, 7, 8]);
        byte[] rsaBlob = BuildSshStringBlob("ssh-rsa", [9, 10, 11, 12, 13, 14, 15, 16]);

        byte[] idReply = BuildIdentitiesAnswer((edBlob, "homelab-key"), (rsaBlob, "legacy-rsa"));
        IReadOnlyList<AgentIdentity> ids = SshAgentClient.ListIdentities(
            streamFactory: () => new MockAgentStream(expectedOpcode: 11, replyPayload: idReply));

        Assert.Equal(2, ids.Count);
        Assert.Equal("ssh-ed25519", ids[0].KeyType);
        Assert.Equal("homelab-key", ids[0].Comment);
        Assert.Equal("ssh-rsa", ids[1].KeyType);
        Assert.Equal("legacy-rsa", ids[1].Comment);

        var rsaSource = new SshAgentKeySource(ids[1], streamFactory: () =>
        {
            byte[] sigBlob = BuildSshStringBlob("rsa-sha2-512", [0xAA, 0xBB, 0xCC]);
            byte[] signReply = BuildSignResponse(sigBlob);
            return new MockAgentStream(expectedOpcode: 13, replyPayload: signReply, captureRequest: req =>
            {
                // Wire layout: [uint32 len][byte 13][string keyBlob][string data][uint32 flags]
                uint flags = BinaryPrimitives.ReadUInt32BigEndian(req.AsSpan(req.Length - 4, 4));
                Assert.Equal(4u, flags); // rsa-sha2-512 MUST set SSH_AGENT_RSA_SHA2_512 = 4
            });
        });

        Assert.Equal(["rsa-sha2-512", "rsa-sha2-256", "ssh-rsa"], rsaSource.HostKeyAlgorithms.Select(a => a.Name));
        byte[] signature = rsaSource.HostKeyAlgorithms.First().Sign([1, 2, 3]);
        Assert.NotEmpty(signature);

        Assert.Throws<InvalidOperationException>(() => SshAgentClient.ListIdentities(
            streamFactory: () => new MockAgentStream(expectedOpcode: 11, replyPayload: [5])));
    }

    [Fact]
    public void SshJumpChain_parses_single_and_multihop_bastion_specs()
    {
        List<JumpHop> hops = SshJumpChain.ParseHops(
            "bastion.example.com, ops@jump2.example.com:2222, netadmin@[2001:db8::5]:2200",
            defaultUser: "deploy");

        Assert.Equal(3, hops.Count);
        Assert.Equal(new JumpHop("bastion.example.com", 22, "deploy"), hops[0]);
        Assert.False(hops[0].PortExplicit);
        Assert.False(hops[0].UserExplicit);
        Assert.Equal(new JumpHop("jump2.example.com", 2222, "ops") { PortExplicit = true, UserExplicit = true }, hops[1]);
        Assert.Equal(new JumpHop("2001:db8::5", 2200, "netadmin") { PortExplicit = true, UserExplicit = true }, hops[2]);

        Assert.Empty(SshJumpChain.ParseHops(null, "root"));
        Assert.Empty(SshJumpChain.ParseHops("none", "root"));
        Assert.Throws<FormatException>(() => SshJumpChain.ParseHops("@bad.example.com", "root"));
        Assert.Throws<FormatException>(() => SshJumpChain.ParseHops("hop1.example.com:99999", "root"));
        Assert.Throws<FormatException>(() => SshJumpChain.ParseHops("hop1.example.com,,hop2.example.com", "root"));
    }

    [Fact]
    public void SudoPasswordCache_is_scoped_to_endpoint()
    {
        var cache = new SudoPasswordCache();
        Guid id = Guid.NewGuid();
        var host = new HostConfig { Id = id, Hostname = "a.example.com", Port = 22, Username = "ops" };
        string scope = SudoPasswordCache.ScopeOf(host);
        cache.Set(id, "pw", scope);
        Assert.Equal("pw", cache.Get(id, scope));

        host.Hostname = "b.example.com";
        Assert.Null(cache.Get(id, SudoPasswordCache.ScopeOf(host)));
        Assert.Null(cache.Get(id, scope)); // dropped on mismatch
    }

    [Fact]
    public void FtpProfile_carries_ProxyJump_from_host()
    {
        var host = new HostConfig { Name = "app", Hostname = "192.0.2.50", Username = "ops", ProxyJump = "bastion.example.com" };
        var profile = OpsDesk.Core.Transfers.FtpProfile.FromHostConfig(host);
        Assert.Equal("bastion.example.com", profile.ProxyJump);
        Assert.Equal("bastion.example.com", profile.Clone().ProxyJump);
    }

    [Fact]
    public void SshConfigImporter_and_HostsTransfer_preserve_ProxyJump_and_ElevationMode()
    {
        const string cfg = """
            Host app-internal
              HostName 192.0.2.50
              User ops
              ProxyJump admin@bastion.example.com:2222
              IdentityFile ~/.ssh/internal_ed25519
            """;

        List<DiscoveredHost> parsed = SshConfigImporter.ParseConfig(cfg);
        Assert.Single(parsed);
        Assert.Equal("admin@bastion.example.com:2222", parsed[0].ProxyJump);

        HostConfig host = parsed[0].ToHostConfig("DMZ");
        host.ElevationMode = PrivilegeEscalationMode.SudoNoPass;
        host.AuthMethod = HostAuthMethod.SshAgent;
        host.ProtectedSecret = "TOP_SECRET_MUST_NOT_EXPORT";

        string exported = HostsTransfer.Export([host]);
        Assert.DoesNotContain("TOP_SECRET_MUST_NOT_EXPORT", exported);

        ImportResult imported = HostsTransfer.Import(exported, []);
        Assert.Equal(1, imported.Added);
        HostConfig rehydrated = imported.Merged[0];
        Assert.Equal("admin@bastion.example.com:2222", rehydrated.ProxyJump);
        Assert.Equal(PrivilegeEscalationMode.SudoNoPass, rehydrated.ElevationMode);
        Assert.Equal(HostAuthMethod.SshAgent, rehydrated.AuthMethod);
    }

    [Fact]
    public async Task SshKeyManager_validates_builds_safe_copy_script_and_generates_ed25519()
    {
        Assert.Throws<ArgumentException>(() => SshKeyManager.ValidateKeyName("../evil"));
        Assert.Throws<ArgumentException>(() => SshKeyManager.ValidateKeyName("my_key.pub"));
        Assert.Throws<ArgumentException>(() => SshKeyManager.ValidateKeyName("known_hosts"));
        Assert.Equal("id_ed25519_lab", SshKeyManager.ValidateKeyName("id_ed25519_lab"));

        const string samplePub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK0yVGVzdEtleU1hdGVyaWFsRm9yT3BzRGVzaw== opsdesk-test";
        string script = SshKeyManager.BuildInstallPublicKeyScript(samplePub);
        Assert.Contains("umask 077", script);
        Assert.Contains("chmod 600 ~/.ssh/authorized_keys", script);
        Assert.Contains("grep -qxF", script);
        Assert.DoesNotContain('\r', script);

        Assert.Throws<ArgumentException>(() => SshKeyManager.BuildInstallPublicKeyScript("ssh-ed25519 AAAA\nrm -rf /"));
        Assert.Throws<ArgumentException>(() => SshKeyManager.BuildInstallPublicKeyScript("unknown-alg AAAA"));

        // Verify ssh-keygen invocation when ssh-keygen is installed on the host.
        string keygen = SshKeyManager.FindSshKeygenPath();
        if (!File.Exists(keygen) && !OperatingSystem.IsLinux())
            return;

        string tempDir = Path.Combine(Path.GetTempPath(), "OpsDeskKeygen-" + Guid.NewGuid().ToString("N"));
        try
        {
            GeneratedSshKey generated = await SshKeyManager.GenerateEd25519KeyAsync(
                tempDir,
                "id_ed25519_test",
                comment: "opsdesk-unit-test",
                passphrase: null,
                ct: TestContext.Current.CancellationToken);

            Assert.True(File.Exists(generated.PrivateKeyPath));
            Assert.True(File.Exists(generated.PublicKeyPath));
            Assert.StartsWith("ssh-ed25519 ", generated.PublicKeyLine);
            Assert.EndsWith("opsdesk-unit-test", generated.PublicKeyLine);

            List<LocalSshKey> scanned = SshKeyScanner.ScanDirectory(tempDir);
            Assert.Single(scanned);
            Assert.Equal("ed25519", scanned[0].KeyType);
            Assert.False(scanned[0].IsEncrypted);
            Assert.Equal("opsdesk-unit-test", scanned[0].Comment);
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }

    private static byte[] BuildSshStringBlob(string type, byte[] tail)
    {
        byte[] t = Encoding.ASCII.GetBytes(type);
        byte[] blob = new byte[4 + t.Length + tail.Length];
        BinaryPrimitives.WriteUInt32BigEndian(blob.AsSpan(0, 4), (uint)t.Length);
        Buffer.BlockCopy(t, 0, blob, 4, t.Length);
        Buffer.BlockCopy(tail, 0, blob, 4 + t.Length, tail.Length);
        return blob;
    }

    private static byte[] BuildIdentitiesAnswer(params (byte[] Blob, string Comment)[] entries)
    {
        using var ms = new MemoryStream();
        ms.WriteByte(12); // SSH_AGENT_IDENTITIES_ANSWER
        Span<byte> u32 = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(u32, (uint)entries.Length);
        ms.Write(u32);
        foreach ((byte[] blob, string comment) in entries)
        {
            BinaryPrimitives.WriteUInt32BigEndian(u32, (uint)blob.Length);
            ms.Write(u32);
            ms.Write(blob);
            byte[] c = Encoding.UTF8.GetBytes(comment);
            BinaryPrimitives.WriteUInt32BigEndian(u32, (uint)c.Length);
            ms.Write(u32);
            ms.Write(c);
        }
        return ms.ToArray();
    }

    private static byte[] BuildSignResponse(byte[] sigBlob)
    {
        byte[] body = new byte[1 + 4 + sigBlob.Length];
        body[0] = 14; // SSH_AGENT_SIGN_RESPONSE
        BinaryPrimitives.WriteUInt32BigEndian(body.AsSpan(1, 4), (uint)sigBlob.Length);
        Buffer.BlockCopy(sigBlob, 0, body, 5, sigBlob.Length);
        return body;
    }

    private sealed class MockAgentStream(
        byte expectedOpcode,
        byte[] replyPayload,
        Action<byte[]>? captureRequest = null) : Stream
    {
        private readonly MemoryStream _written = new();
        private MemoryStream? _reply;

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => _reply?.Length ?? 0;
        public override long Position { get => _reply?.Position ?? 0; set => throw new NotSupportedException(); }

        public override void Write(byte[] buffer, int offset, int count) => _written.Write(buffer, offset, count);

        public override void Flush()
        {
            byte[] req = _written.ToArray();
            if (req.Length >= 5)
            {
                Assert.Equal(expectedOpcode, req[4]);
                captureRequest?.Invoke(req);
            }

            if (_reply is null)
            {
                byte[] framed = new byte[4 + replyPayload.Length];
                BinaryPrimitives.WriteUInt32BigEndian(framed.AsSpan(0, 4), (uint)replyPayload.Length);
                Buffer.BlockCopy(replyPayload, 0, framed, 4, replyPayload.Length);
                _reply = new MemoryStream(framed);
            }
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            Flush();
            return _reply!.Read(buffer, offset, count);
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
    }
}
