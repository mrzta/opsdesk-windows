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
