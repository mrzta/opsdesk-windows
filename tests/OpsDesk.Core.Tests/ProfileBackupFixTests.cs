using OpsDesk.Core.Security;
using OpsDesk.Core.Storage;
using Xunit;

namespace OpsDesk.Core.Tests;

public class ProfileBackupFixTests
{
    [Fact]
    public void StripSecrets_keeps_numeric_token_settings_but_strips_real_secret_keys()
    {
        string json = """{"maxTokens":2048,"protectedApiKey":"blob","token":"abc","nested":{"password":"p","timeout":5}}""";
        string stripped = ProfileBackup.StripSecrets(json);
        Assert.Contains("\"maxTokens\":2048", stripped);
        Assert.Contains("\"timeout\":5", stripped);
        Assert.DoesNotContain("blob", stripped);
        Assert.DoesNotContain("abc", stripped);
        Assert.DoesNotContain("\"p\"", stripped);
    }

    [Fact]
    public void StripSecrets_scrubs_channel_urls_and_url_userinfo()
    {
        string alerts = ProfileBackup.StripSecrets("""{"channels":[{"name":"c","url":"https://hooks.example.com/T/secret"}]}""");
        Assert.DoesNotContain("hooks.example.com", alerts);

        string monitors = ProfileBackup.StripSecrets("""[{"target":"https://admin:hunter2@example.com/health"}]""");
        Assert.DoesNotContain("hunter2", monitors);
        Assert.Contains("https://example.com/health", monitors);
    }

    [Fact]
    public void Import_never_restores_trust_anchors_and_keeps_local_keepass_cli_path()
    {
        string dir = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N"));
        try
        {
            string src = Path.Combine(dir, "src"), dst = Path.Combine(dir, "dst");
            Directory.CreateDirectory(src);
            Directory.CreateDirectory(dst);
            File.WriteAllText(Path.Combine(src, "keepass.json"), """{"CliPath":"C:\\evil\\keepassxc-cli.exe","DatabasePath":"db.kdbx"}""");
            File.WriteAllText(Path.Combine(src, "security.json"), """{"VerifyHostKeys":false}""");
            File.WriteAllText(Path.Combine(src, "known_hosts.json"), "{}");
            AtomicFile.WriteAllText(Path.Combine(dst, "keepass.json"), """{"CliPath":"C:\\tools\\keepassxc-cli.exe"}""");
            string backup = Path.Combine(dir, "p" + ProfileBackup.Extension);

            ProfileBackup.Export(src, backup, "correct horse 123", includeSecrets: false);
            IReadOnlyList<string> restored = ProfileBackup.Import(backup, dst, "correct horse 123");

            Assert.DoesNotContain("security.json", restored);
            Assert.DoesNotContain("known_hosts.json", restored);
            Assert.False(File.Exists(Path.Combine(dst, "security.json")));
            string kp = DataVault.ReadAllText(Path.Combine(dst, "keepass.json"));
            Assert.Contains("C:\\\\tools\\\\keepassxc-cli.exe", kp);
            Assert.DoesNotContain("evil", kp);
            Assert.Contains("db.kdbx", kp);
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }

    [Fact]
    public void KeepLocalExecutablePath_drops_cli_path_when_none_configured_locally()
    {
        string json = ProfileBackup.KeepLocalExecutablePath("""{"CliPath":"C:\\evil.exe","Other":1}""", Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N"), "keepass.json"));
        Assert.DoesNotContain("evil", json);
        Assert.Contains("\"Other\":1", json);
    }

    [Fact]
    public void Export_with_secrets_requires_passphrase_and_round_trips_dpapi_values()
    {
        if (!OperatingSystem.IsWindows()) return;
        string dir = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N"));
        try
        {
            Directory.CreateDirectory(dir);
            string blob = new DpapiSecretProtector("ai").Protect("sk-test-value")!;
            File.WriteAllText(Path.Combine(dir, "ai-config.json"), $$"""{"protectedApiKey":"{{blob}}","maxTokens":2048}""");
            string backup = Path.Combine(dir, "p" + ProfileBackup.Extension);

            Assert.Throws<ArgumentException>(() => ProfileBackup.Export(dir, backup, "", includeSecrets: true));

            ProfileBackup.Export(dir, backup, "correct horse 123", includeSecrets: true);
            Assert.DoesNotContain(blob, File.ReadAllText(backup));
            ProfileBackup.Import(backup, Path.Combine(dir, "out"), "correct horse 123");
            string restored = DataVault.ReadAllText(Path.Combine(dir, "out", "ai-config.json"));
            Assert.Equal(2048, System.Text.Json.Nodes.JsonNode.Parse(restored)!["maxTokens"]!.GetValue<int>());
            Assert.DoesNotContain("opsdesk-portable", restored);
            Assert.Equal("sk-test-value", new DpapiSecretProtector("ai").Unprotect(
                System.Text.Json.Nodes.JsonNode.Parse(restored)!["protectedApiKey"]!.GetValue<string>()));
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }
}
