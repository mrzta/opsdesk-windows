using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.Discovery;
using Renci.SshNet;
using Xunit;

namespace OpsDesk.Core.Tests;

public class SshMultiKeyTests
{
    [Fact]
    public void ScanDirectory_discovers_keys_reads_pub_metadata_skips_noise_and_sorts_preferred_first()
    {
        string tempSsh = Path.Combine(Path.GetTempPath(), "OpsDeskKeys-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempSsh);
        try
        {
            // Unencrypted synthetic OpenSSH header + .pub with comment
            File.WriteAllText(Path.Combine(tempSsh, "id_ed25519"), BuildSyntheticOpenSshPem("none"));
            File.WriteAllText(Path.Combine(tempSsh, "id_ed25519.pub"), "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyMaterial homelab-admin\n");

            // Encrypted synthetic OpenSSH header + .pub
            File.WriteAllText(Path.Combine(tempSsh, "vps_prod"), BuildSyntheticOpenSshPem("aes256-ctr"));
            File.WriteAllText(Path.Combine(tempSsh, "vps_prod.pub"), "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOtherKeyMaterial cloud-vps\n");

            // Real unencrypted RSA PEM key without .pub
            using RSA rsa = RSA.Create(2048);
            File.WriteAllText(Path.Combine(tempSsh, "id_rsa"), rsa.ExportRSAPrivateKeyPem());

            // Non-key files that must be ignored
            File.WriteAllText(Path.Combine(tempSsh, "config"), "Host *\n  User ops\n");
            File.WriteAllText(Path.Combine(tempSsh, "known_hosts"), "example.com ssh-ed25519 AAAA\n");
            File.WriteAllText(Path.Combine(tempSsh, "authorized_keys"), "ssh-ed25519 AAAA\n");
            File.WriteAllText(Path.Combine(tempSsh, "notes.txt"), "not a key");

            List<LocalSshKey> keys = SshKeyScanner.ScanDirectory(tempSsh);

            Assert.Equal(["id_ed25519", "id_rsa", "vps_prod"], keys.Select(k => k.FileName));

            Assert.Equal("ed25519", keys[0].KeyType);
            Assert.Equal("homelab-admin", keys[0].Comment);
            Assert.False(keys[0].IsEncrypted);
            Assert.Contains("ed25519 · homelab-admin", keys[0].SummaryLabel);

            Assert.Equal("rsa", keys[1].KeyType);
            Assert.False(keys[1].IsEncrypted);

            Assert.Equal("ed25519", keys[2].KeyType);
            Assert.Equal("cloud-vps", keys[2].Comment);
            Assert.True(keys[2].IsEncrypted);
            Assert.Contains("passphrase", keys[2].SummaryLabel);
        }
        finally
        {
            if (Directory.Exists(tempSsh)) Directory.Delete(tempSsh, recursive: true);
        }
    }

    [Fact]
    public void SshConfigImporter_collects_multiple_identity_files_and_ToHostConfig_resolves_fallbacks()
    {
        const string cfg = """
            Host multi
              HostName 192.0.2.25
              User ops
              IdentityFile ~/.ssh/vps_primary
              IdentityFile ~/.ssh/id_ed25519
            """;

        List<DiscoveredHost> parsed = SshConfigImporter.ParseConfig(cfg);
        Assert.Single(parsed);
        Assert.Equal("~/.ssh/vps_primary;~/.ssh/id_ed25519", parsed[0].KeyPath);
        Assert.Equal("~/.ssh/vps_primary;~/.ssh/id_ed25519", parsed[0].ToHostConfig("Lab").PrivateKeyPath);

        var lanHost = new DiscoveredHost("nas", "192.0.2.30", 22, "root", null, DiscoverySource.LanScan);
        Assert.Equal(SshKeyScanner.AutoTryPath, lanHost.ToHostConfig("Lab").PrivateKeyPath);
        Assert.Equal("~/.ssh/nas_key", lanHost.ToHostConfig("Lab", fallbackKeyPath: "~/.ssh/nas_key").PrivateKeyPath);
    }

    [Fact]
    public void BuildPrivateKeyAuth_auto_mode_loads_multiple_unencrypted_keys_and_skips_encrypted()
    {
        string tempSsh = Path.Combine(Path.GetTempPath(), "OpsDeskAutoAuth-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempSsh);
        try
        {
            using RSA rsa1 = RSA.Create(2048);
            using RSA rsa2 = RSA.Create(2048);
            File.WriteAllText(Path.Combine(tempSsh, "id_rsa"), rsa1.ExportRSAPrivateKeyPem());
            File.WriteAllText(Path.Combine(tempSsh, "lab_second"), rsa2.ExportRSAPrivateKeyPem());
            File.WriteAllText(Path.Combine(tempSsh, "locked_key"), BuildSyntheticOpenSshPem("aes256-ctr"));

            PrivateKeyAuthenticationMethod auth = SshHostConnector.BuildPrivateKeyAuth(
                "ops",
                SshKeyScanner.AutoTryPath,
                passphrase: null,
                sshDirectoryOverride: tempSsh);

            Assert.Equal(2, auth.KeyFiles.Count);
        }
        finally
        {
            if (Directory.Exists(tempSsh)) Directory.Delete(tempSsh, recursive: true);
        }
    }

    [Fact]
    public void BuildPrivateKeyAuth_semicolon_list_loads_all_present_keys()
    {
        string tempSsh = Path.Combine(Path.GetTempPath(), "OpsDeskMultiList-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempSsh);
        try
        {
            using RSA rsa1 = RSA.Create(2048);
            using RSA rsa2 = RSA.Create(2048);
            string k1 = Path.Combine(tempSsh, "key_one");
            string k2 = Path.Combine(tempSsh, "key_two");
            string missing = Path.Combine(tempSsh, "missing_key");
            File.WriteAllText(k1, rsa1.ExportRSAPrivateKeyPem());
            File.WriteAllText(k2, rsa2.ExportRSAPrivateKeyPem());

            PrivateKeyAuthenticationMethod auth = SshHostConnector.BuildPrivateKeyAuth(
                "ops",
                $"{k1};{missing};{k2}",
                passphrase: null);

            Assert.Equal(2, auth.KeyFiles.Count);
        }
        finally
        {
            if (Directory.Exists(tempSsh)) Directory.Delete(tempSsh, recursive: true);
        }
    }

    [Fact]
    public void BuildPrivateKeyAuth_auto_mode_reports_encrypted_only_directory_clearly()
    {
        string tempSsh = Path.Combine(Path.GetTempPath(), "OpsDeskEncOnly-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempSsh);
        try
        {
            File.WriteAllText(Path.Combine(tempSsh, "only_encrypted"), BuildSyntheticOpenSshPem("aes256-ctr"));

            InvalidOperationException ex = Assert.Throws<InvalidOperationException>(() =>
                SshHostConnector.BuildPrivateKeyAuth("ops", SshKeyScanner.AutoTryPath, passphrase: null, sshDirectoryOverride: tempSsh));

            Assert.Contains("passphrase-protected", ex.Message, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            if (Directory.Exists(tempSsh)) Directory.Delete(tempSsh, recursive: true);
        }
    }

    private static string BuildSyntheticOpenSshPem(string cipherName)
    {
        byte[] magic = "openssh-key-v1\0"u8.ToArray();
        byte[] cipherBytes = Encoding.ASCII.GetBytes(cipherName);
        byte[] payload = new byte[magic.Length + 4 + cipherBytes.Length + 64];
        Buffer.BlockCopy(magic, 0, payload, 0, magic.Length);
        BinaryPrimitives.WriteUInt32BigEndian(payload.AsSpan(magic.Length, 4), (uint)cipherBytes.Length);
        Buffer.BlockCopy(cipherBytes, 0, payload, magic.Length + 4, cipherBytes.Length);

        string b64 = Convert.ToBase64String(payload);
        // Header constructed via concatenation so source scanners never mistake synthetic test data for a real key.
        string begin = "-----BEGIN " + "OPENSSH PRIVATE KEY-----";
        string end = "-----END " + "OPENSSH PRIVATE KEY-----";
        return $"{begin}\n{b64}\n{end}\n";
    }
}
