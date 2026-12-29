using OpsDesk.Core.Storage;
using Xunit;

namespace OpsDesk.Core.Tests;

public class DataVaultTests
{
    private static string TempDir()
    {
        string dir = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        return dir;
    }

    [Fact]
    public void Round_trip_encrypted_and_plaintext_upgrade()
    {
        if (!DataVault.EncryptionAvailable) return; // DPAPI needs Windows
        string dir = TempDir();
        try
        {
            string path = Path.Combine(dir, "hosts.json");
            File.WriteAllText(path, """{"a":1}""");
            Assert.Equal("""{"a":1}""", DataVault.ReadAllText(path)); // transparent plaintext load
            DataVault.WriteAllText(path, """{"a":2}""");
            string raw = File.ReadAllText(path);
            Assert.True(DataVault.LooksEncrypted(raw));
            Assert.DoesNotContain("\"a\"", raw); // payload is ciphertext, never JSON
            Assert.Equal("""{"a":2}""", DataVault.ReadAllText(path));
        }
        finally { try { Directory.Delete(dir, true); } catch { } DataVault.ResetForTests(); }
    }

    private static string[] Kept(string dir) => Directory.GetFiles(dir, "*.corrupt");

    [Theory]
    [InlineData("{\"half\": tru")]
    [InlineData("T1BTREVTS3Yxbm90IHJlYWxseSBhIHZhdWx0IGZpbGU=")]
    public void A_damaged_file_is_kept_before_it_is_replaced(string damaged)
    {
        string dir = TempDir();
        try
        {
            string path = Path.Combine(dir, "hosts.json");
            File.WriteAllText(path, damaged);
            DataVault.WriteAllText(path, "[]");
            Assert.Equal(damaged, File.ReadAllText(Assert.Single(Kept(dir))));
            DataVault.WriteAllText(path, "[1]");
            Assert.Single(Kept(dir));
        }
        finally { try { Directory.Delete(dir, true); } catch { } DataVault.ResetForTests(); }
    }

    [Fact]
    public void A_file_that_was_locked_while_reading_is_kept()
    {
        string dir = TempDir();
        try
        {
            string path = Path.Combine(dir, "backup-sets.json");
            File.WriteAllText(path, """[{"name":"nightly"}]""");
            using (File.Open(path, FileMode.Open, FileAccess.Read, FileShare.None))
                Assert.ThrowsAny<IOException>(() => DataVault.ReadAllText(path));
            // The store goes on with nothing and saves: the healthy file must survive.
            DataVault.WriteAllText(path, "[]");
            Assert.Contains("nightly", File.ReadAllText(Assert.Single(Kept(dir))));
        }
        finally { try { Directory.Delete(dir, true); } catch { } DataVault.ResetForTests(); }
    }

    [Fact]
    public async Task A_server_list_from_a_newer_version_is_kept()
    {
        string dir = TempDir();
        try
        {
            string path = Path.Combine(dir, "hosts.json");
            File.WriteAllText(path, """[{"name":"web","authMethod":"SomethingNew"}]""");
            var store = new JsonHostStore(path);
            await Assert.ThrowsAnyAsync<System.Text.Json.JsonException>(() => store.LoadAsync(TestContext.Current.CancellationToken));
            await store.SaveAsync([], TestContext.Current.CancellationToken);
            Assert.Contains("SomethingNew", File.ReadAllText(Assert.Single(Kept(dir))));
        }
        finally { try { Directory.Delete(dir, true); } catch { } DataVault.ResetForTests(); }
    }

    [Fact]
    public void A_healthy_file_leaves_no_copies()
    {
        string dir = TempDir();
        try
        {
            string path = Path.Combine(dir, "ui-settings.json");
            DataVault.WriteAllText(path, "{}");
            DataVault.ResetForTests();
            Assert.Equal("{}", DataVault.ReadAllText(path));
            DataVault.WriteAllText(path, """{"theme":"Dark"}""");
            Assert.Empty(Kept(dir));
        }
        finally { try { Directory.Delete(dir, true); } catch { } DataVault.ResetForTests(); }
    }

    [Fact]
    public void Tampered_envelope_fails_closed()
    {
        if (!DataVault.EncryptionAvailable) return;
        string dir = TempDir();
        try
        {
            string path = Path.Combine(dir, "s.json");
            DataVault.WriteAllText(path, "secret");
            string raw = File.ReadAllText(path).Trim();
            char[] chars = raw.ToCharArray();
            chars[raw.Length - 5] = chars[raw.Length - 5] == 'A' ? 'B' : 'A';
            File.WriteAllText(path, new string(chars));
            Assert.ThrowsAny<Exception>(() => DataVault.ReadAllText(path));
        }
        finally { try { Directory.Delete(dir, true); } catch { } DataVault.ResetForTests(); }
    }

    [Fact]
    public void Vault_key_survives_reload_and_wrong_context_fails()
    {
        if (!DataVault.EncryptionAvailable) return;
        string dir = TempDir();
        try
        {
            string path = Path.Combine(dir, "a.json");
            DataVault.WriteAllText(path, "hello", context: "a");
            DataVault.ResetForTests(); // force re-read of vault.key from disk
            Assert.Equal("hello", DataVault.ReadAllText(path, context: "a"));
            Assert.ThrowsAny<Exception>(() => DataVault.ReadAllText(path, context: "b"));
        }
        finally { try { Directory.Delete(dir, true); } catch { } DataVault.ResetForTests(); }
    }

    [Fact]
    public void UiSettings_survives_encrypted_round_trip()
    {
        if (!DataVault.EncryptionAvailable) return;
        string dir = TempDir();
        try
        {
            var store = new UiSettingsStore(Path.Combine(dir, "ui.json"));
            store.Settings.Theme = "Dark";
            store.Settings.TerminalFontSize = 15;
            store.Save();
            Assert.True(DataVault.LooksEncrypted(File.ReadAllText(Path.Combine(dir, "ui.json"))));
            var reloaded = new UiSettingsStore(Path.Combine(dir, "ui.json"));
            Assert.Equal("Dark", reloaded.Settings.Theme);
            Assert.Equal(15, reloaded.Settings.TerminalFontSize);
        }
        finally { try { Directory.Delete(dir, true); } catch { } DataVault.ResetForTests(); }
    }
}
