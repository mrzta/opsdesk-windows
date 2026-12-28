using System.Text.Json.Nodes;
using OpsDesk.Core.Security;
using OpsDesk.Core.Storage;
using Xunit;

namespace OpsDesk.Core.Tests;

public class ProfileBackupTransactionTests : IDisposable
{
    private const string Pass = "correct horse 123";
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "opsdesk-pbt-" + Guid.NewGuid().ToString("N"));

    public ProfileBackupTransactionTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        ProfileBackup.CommitHook = null;
        try { Directory.Delete(_dir, true); } catch (IOException) { }
        GC.SuppressFinalize(this);
    }

    private string Dir(string name)
    {
        string p = Path.Combine(_dir, name);
        Directory.CreateDirectory(p);
        return p;
    }

    private string MakeBackup(Dictionary<string, string> files, bool secrets = false)
    {
        string src = Dir("src-" + Guid.NewGuid().ToString("N")[..6]);
        foreach (var (n, t) in files) AtomicFile.WriteAllText(Path.Combine(src, n), t);
        string backup = Path.Combine(_dir, Guid.NewGuid().ToString("N")[..6] + ProfileBackup.Extension);
        ProfileBackup.Export(src, backup, Pass, secrets);
        return backup;
    }

    [Fact]
    public void Failure_midway_through_publish_rolls_back_every_file_and_leaves_no_temp_files()
    {
        string backup = MakeBackup(new() { ["hosts.json"] = "[]", ["monitors.json"] = """{"new":1}""", ["tunnels.json"] = """{"new":2}""" });
        string dst = Dir("dst");
        AtomicFile.WriteAllText(Path.Combine(dst, "hosts.json"), """[]""");
        AtomicFile.WriteAllText(Path.Combine(dst, "monitors.json"), """{"old":1}""");

        int seen = 0;
        ProfileBackup.CommitHook = _ => { if (++seen == 3) throw new IOException("disk full"); };

        Assert.Throws<IOException>(() => ProfileBackup.Import(backup, dst, Pass));

        Assert.Equal("""{"old":1}""", DataVault.ReadAllText(Path.Combine(dst, "monitors.json")));
        Assert.False(File.Exists(Path.Combine(dst, "tunnels.json")));
        Assert.Empty(Directory.GetFiles(dst, "*.restore-*"));
        Assert.Empty(Directory.GetFiles(dst, "*.rollback-*"));
        Assert.False(ProfileBackup.RestartRequired && ProfileBackup.IsRestoredPath(Path.Combine(dst, "monitors.json")));
    }

    [Fact]
    public void Cancelled_import_changes_nothing()
    {
        string backup = MakeBackup(new() { ["monitors.json"] = """{"new":1}""" });
        string dst = Dir("dst");
        AtomicFile.WriteAllText(Path.Combine(dst, "monitors.json"), """{"old":1}""");
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        Assert.Throws<OperationCanceledException>(() => ProfileBackup.Import(backup, dst, Pass, cts.Token));
        Assert.Equal("""{"old":1}""", DataVault.ReadAllText(Path.Combine(dst, "monitors.json")));
    }

    [Fact]
    public void Cancelled_export_writes_no_file()
    {
        string src = Dir("src");
        AtomicFile.WriteAllText(Path.Combine(src, "hosts.json"), "[]");
        string output = Path.Combine(_dir, "out" + ProfileBackup.Extension);
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        Assert.Throws<OperationCanceledException>(() => ProfileBackup.Export(src, output, Pass, false, cts.Token));
        Assert.False(File.Exists(output));
    }

    [Fact]
    public void Wrong_passphrase_is_distinguished_and_damaged_files_become_InvalidData()
    {
        string backup = MakeBackup(new() { ["monitors.json"] = "{}" });
        string dst = Dir("dst");
        Assert.Throws<BackupPassphraseException>(() => ProfileBackup.Import(backup, dst, "another passphrase"));

        string bad = Path.Combine(_dir, "bad" + ProfileBackup.Extension);
        var env = JsonNode.Parse(File.ReadAllText(backup))!.AsObject();
        env["salt"] = "***not base64***";
        File.WriteAllText(bad, env.ToJsonString());
        Assert.Throws<InvalidDataException>(() => ProfileBackup.Import(bad, dst, Pass));

        env = JsonNode.Parse(File.ReadAllText(backup))!.AsObject();
        env["iterations"] = "many";
        File.WriteAllText(bad, env.ToJsonString());
        Assert.Throws<InvalidDataException>(() => ProfileBackup.Import(bad, dst, Pass));

        File.WriteAllText(bad, "[1,2,3]");
        Assert.Throws<InvalidDataException>(() => ProfileBackup.Import(bad, dst, Pass));
    }

    [Fact]
    public void Oversized_backup_is_rejected_before_it_is_read()
    {
        string big = Path.Combine(_dir, "big" + ProfileBackup.Extension);
        using (var fs = File.Create(big)) fs.SetLength(ProfileBackup.MaxBackupBytes + 1);
        Assert.Throws<InvalidDataException>(() => ProfileBackup.Import(big, Dir("dst"), Pass));
    }

    [Fact]
    public void Without_secrets_omits_free_form_commands_and_scrubs_urls()
    {
        string snippets = ProfileBackup.StripSecrets("""[{"Name":"deploy","CommandTemplate":"curl -u admin:pw https://x"}]""");
        Assert.DoesNotContain("curl", snippets);
        Assert.Contains("deploy", snippets);

        string fleet = ProfileBackup.StripSecrets("""{"CustomCommand":"echo SECRET"}""");
        Assert.DoesNotContain("SECRET", fleet);

        Assert.Equal("https://example.com/hook?room=1", ProfileBackup.SanitizeUrl("https://u:p@example.com/hook?room=1&token=abc&api_key=zzz#frag"));
        Assert.Equal("https://example.com/a", ProfileBackup.SanitizeUrl("https://example.com/a?sig=1"));
        Assert.Equal("not a url?token=1", ProfileBackup.SanitizeUrl("not a url?token=1"));
    }

    [Fact]
    public void Ui_settings_roam_with_the_profile()
    {
        string backup = MakeBackup(new() { ["ui-settings.json"] = """{"theme":"Dark"}""" });
        string dst = Dir("dst");

        IReadOnlyList<string> restored = ProfileBackup.Import(backup, dst, Pass);

        Assert.Contains("ui-settings.json", restored);
        Assert.Contains("Dark", DataVault.ReadAllText(Path.Combine(dst, "ui-settings.json")));
    }

    [Fact]
    public void Notification_urls_round_trip_for_the_importing_account_when_secrets_are_included()
    {
        if (!OperatingSystem.IsWindows()) return;
        string enc = "enc:" + new DpapiSecretProtector("alerts").Protect("https://hooks.example.com/T/secret")!;
        string backup = MakeBackup(new() { ["alerts.json"] = $$"""{"channels":[{"name":"c","url":"{{enc}}"}]}""" }, secrets: true);
        Assert.DoesNotContain("hooks.example.com", File.ReadAllText(backup));
        string dst = Dir("dst");

        ProfileBackup.Import(backup, dst, Pass);

        string url = JsonNode.Parse(DataVault.ReadAllText(Path.Combine(dst, "alerts.json")))!["channels"]![0]!["url"]!.GetValue<string>();
        Assert.StartsWith("enc:", url);
        Assert.DoesNotContain("opsdesk-portable", url);
        Assert.Equal("https://hooks.example.com/T/secret", new DpapiSecretProtector("alerts").Unprotect(url["enc:".Length..]));
    }

    [Fact]
    public void Without_secrets_drops_encrypted_notification_urls()
    {
        string stripped = ProfileBackup.StripSecrets("""{"webhook":"enc:AAAA","other":"enc:v1:keep"}""");
        Assert.DoesNotContain("AAAA", stripped);
        Assert.Contains("enc:v1:keep", stripped);
    }

    [Fact]
    public void Stale_saves_of_restored_files_are_ignored_until_restart()
    {
        string backup = MakeBackup(new() { ["monitors.json"] = """{"restored":true}""" });
        string dst = Dir("dst");
        ProfileBackup.Import(backup, dst, Pass);
        Assert.True(ProfileBackup.RestartRequired);

        AtomicFile.WriteAllText(Path.Combine(dst, "monitors.json"), """{"stale":true}""");
        AtomicFile.WriteAllText(Path.Combine(dst, "other.json"), """{"ok":true}""");

        Assert.Contains("restored", DataVault.ReadAllText(Path.Combine(dst, "monitors.json")));
        Assert.Contains("ok", DataVault.ReadAllText(Path.Combine(dst, "other.json")));
    }
}
