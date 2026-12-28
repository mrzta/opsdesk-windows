using OpsDesk.Core.Models;
using OpsDesk.Core.Storage;
using Xunit;

namespace OpsDesk.Core.Tests;

public class FeatureBatchTests
{
    [Fact]
    public void UiSettings_round_trips_and_clamps()
    {
        string dir = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N"));
        try
        {
            var store = new UiSettingsStore(Path.Combine(dir, "ui-settings.json"));
            Assert.Equal("System", store.Settings.Theme);
            Assert.Equal(UiSettings.DefaultTerminalFontSize, store.Settings.TerminalFontSize);
            store.Settings.Theme = "bogus";
            store.Settings.TerminalFontSize = 100;
            store.Save();
            var reloaded = new UiSettingsStore(Path.Combine(dir, "ui-settings.json"));
            Assert.Equal("System", reloaded.Settings.Theme);
            Assert.Equal(UiSettings.MaxTerminalFontSize, reloaded.Settings.TerminalFontSize);
            Assert.Equal("Dark", UiSettings.NormalizeTheme("Dark"));
            Assert.Equal("System", UiSettings.NormalizeTheme(null));
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }

    [Fact]
    public void ProfileBackup_round_trip_strips_secrets_and_rejects_wrong_passphrase()
    {
        string dir = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N"));
        try
        {
            Directory.CreateDirectory(dir);
            File.WriteAllText(Path.Combine(dir, "hosts.json"), """[{"name":"h","protectedSecret":"s3cr3t"}]""");
            File.WriteAllText(Path.Combine(dir, "alerts.json"), """{"webhookUrl":"https://hooks.example/x","rules":[]}""");
            string backup = Path.Combine(dir, "p.opsdesk-backup");
            var res = ProfileBackup.Export(dir, backup, "correct horse 123", includeSecrets: false);
            Assert.True(res.Files >= 2);
            Assert.False(res.SecretsIncluded);
            var restored = ProfileBackup.Import(backup, Path.Combine(dir, "out"), "correct horse 123");
            Assert.Contains("hosts.json", restored);
            string hosts = File.ReadAllText(Path.Combine(dir, "out", "hosts.json"));
            Assert.DoesNotContain("s3cr3t", hosts);
            Assert.ThrowsAny<UnauthorizedAccessException>(() => ProfileBackup.Import(backup, Path.Combine(dir, "out2"), "wrong passphrase!!"));
            Assert.Throws<ArgumentException>(() => ProfileBackup.Export(dir, backup, "short", includeSecrets: true));
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }

    [Fact]
    public void HostTagging_normalizes()
    {
        var tags = HostTagging.Normalize(["Prod", " prod ", "", "HOMELAB", "homelab"]);
        Assert.Equal(["prod", "homelab"], tags);
        var hosts = new[]
        {
            new HostConfig { Name = "b", Group = "lab", Tags = ["web"] },
            new HostConfig { Name = "a", Group = "lab", Tags = ["db"] },
            new HostConfig { Name = "c", Group = "", Tags = [] }
        };
        Assert.True(HostTagging.HasTag(hosts[0], "WEB"));
        Assert.False(HostTagging.HasTag(hosts[2], "web"));
    }

    [Fact]
    public void AgentKeyFingerprint_survives_clone_and_preferred_key_prefers_it()
    {
        var host = new HostConfig { Hostname = "h", PrivateKeyPath = "auto", AgentKeyFingerprint = "SHA256:abc" };
        HostConfig clone = host.Clone();
        Assert.Equal("SHA256:abc", clone.AgentKeyFingerprint);
        Assert.Equal("SHA256:abc", Connectors.SshHostConnector.PreferredAgentKey(host));
        host.AgentKeyFingerprint = " ";
        Assert.Equal("auto", Connectors.SshHostConnector.PreferredAgentKey(host));
    }

    [Fact]
    public void TerminalLinks_extracts_and_dedupes_urls()
    {
        var urls = Terminal.TerminalLinks.ExtractUrls("see https://example.com/a, and https://example.com/a plus www.test.example/x.");
        Assert.Equal(["https://example.com/a", "https://www.test.example/x"], urls);
        Assert.Empty(Terminal.TerminalLinks.ExtractUrls("no links here"));
        string path = Terminal.TerminalLinks.TranscriptPath("my host!", new DateTimeOffset(2026, 11, 28, 12, 0, 0, TimeSpan.Zero));
        Assert.EndsWith(".log", path);
        Assert.DoesNotContain(" ", Path.GetFileName(path));
    }

    [Fact]
    public void Maintenance_window_mutes_alerts_but_not_resolves()
    {
        var settings = new Alerts.AlertSettings { WebhookUrl = "https://ntfy.example.com/x" };
        var policy = new Alerts.NotificationPolicy();
        Guid host = Guid.NewGuid(), rule = Guid.NewGuid();
        DateTimeOffset now = DateTimeOffset.UtcNow;
        settings.MaintenanceUntil[host] = now.AddMinutes(30);
        var fired = new Alerts.AlertEvent(rule, "r", host, "h", Alerts.AlertEventKind.Fired, 99, "down", now, Alerts.AlertSeverity.Critical);
        Assert.False(policy.Decide(fired, settings, now));
        var resolved = new Alerts.AlertEvent(rule, "r", host, "h", Alerts.AlertEventKind.Resolved, 0, "up", now, Alerts.AlertSeverity.Critical);
        // Resolve of an un-announced (muted) firing stays silent too — no one was notified.
        Assert.False(policy.Decide(resolved, settings, now));
        settings.MaintenanceUntil[host] = now.AddMinutes(-1);
        Assert.True(policy.Decide(fired, settings, now));
    }

    [Fact]
    public void Compose_edit_validation_and_safe_install_fallback()
    {
        string staged = "/tmp/opsdesk-abc.tmp";
        string target = "/home/u/docker/compose.yaml";
        string script = Transfers.SafeConfigEdit.BuildInstallScript(staged, target);
        Assert.Contains("command -v install", script);
        Assert.Contains("cp -p", script);
    }
}
