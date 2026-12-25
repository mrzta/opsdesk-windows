using System.Diagnostics;
using OpsDesk.Core.Backups;
using OpsDesk.Core.Databases;
using OpsDesk.Core.Monitoring;
using OpsDesk.Core.Onboarding;
using OpsDesk.Core.Proxmox;
using OpsDesk.Core.Security;
using OpsDesk.Core.Snippets;
using Xunit;

namespace OpsDesk.Core.Tests;

public class AuditScriptsTests
{
    private static string? FindBash()
    {
        string[] candidates =
        [
            @"C:\Program Files\Git\bin\bash.exe",
            @"C:\Program Files\Git\usr\bin\bash.exe",
            "bash", // after Git's: on Windows this can be the Linux subsystem, which knows no C:\ paths
            "/bin/bash"
        ];
        foreach (string c in candidates)
        {
            try
            {
                using Process? p = Process.Start(new ProcessStartInfo(c, "-c \"exit 0\"") { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true });
                if (p is null) continue;
                p.WaitForExit(5000);
                if (p.ExitCode == 0) return c;
            }
            catch (Exception) { }
        }

        return null;
    }

    private static async Task<(bool Ok, string Error)> BashSyntaxAsync(string bash, string script)
    {
        string dir = Path.Combine(AppContext.BaseDirectory, "bash-syntax");
        Directory.CreateDirectory(dir);
        string file = Path.Combine(dir, Guid.NewGuid().ToString("N") + ".sh");
        await File.WriteAllTextAsync(file, script.Replace("\r\n", "\n"), TestContext.Current.CancellationToken);
        try
        {
            var psi = new ProcessStartInfo(bash) { RedirectStandardError = true, RedirectStandardOutput = true, UseShellExecute = false, CreateNoWindow = true };
            psi.ArgumentList.Add("-n");
            psi.ArgumentList.Add(file.Replace('\\', '/'));
            using Process p = Process.Start(psi)!;
            string err = await p.StandardError.ReadToEndAsync(TestContext.Current.CancellationToken);
            await p.WaitForExitAsync(TestContext.Current.CancellationToken);
            return (p.ExitCode == 0, err);
        }
        finally
        {
            File.Delete(file);
        }
    }

    [Fact]
    public async Task GeneratedScripts_PassBashSyntaxCheck()
    {
        string? bash = FindBash();
        if (bash is null) return;

        var scripts = new Dictionary<string, string>
        {
            ["probe"] = SecurityProbe.Command,
            ["auto-pacman"] = Fixes.InstallAutoUpdates(PackageManager.Pacman).Script,
            ["auto-apk"] = Fixes.InstallAutoUpdates(PackageManager.Apk).Script,
            ["auto-dnf"] = Fixes.InstallAutoUpdates(PackageManager.Dnf).Script,
            ["apply-apt"] = Fixes.ApplySecurityUpdates().Script,
            ["sshd"] = Fixes.SshdSetting("PermitRootLogin", "no", "t").Script,
            ["sqlite-dump"] = DbProbe.DumpCommand(DbKind.Sqlite, "/var/lib/x.db", "/tmp/x.bak"),
            ["maria-dump"] = DbProbe.DumpCommand(DbKind.MariaDb, "app", "/tmp/x.sql.gz"),
            ["pg-health"] = DbProbe.PostgresHealth("app"),
            ["redis-health"] = DbProbe.RedisHealth("redis"),
        };

        foreach ((string name, string script) in scripts)
        {
            (bool ok, string err) = await BashSyntaxAsync(bash, script);
            Assert.True(ok, $"{name}: {err}");
        }
    }

    [Fact]
    public void AutoUpdateScripts_HaveBalancedHeredocs()
    {
        foreach (PackageManager pm in new[] { PackageManager.Pacman, PackageManager.Apk })
        {
            string[] lines = Fixes.InstallAutoUpdates(pm).Script.Replace("\r\n", "\n").Split('\n');
            int open = 0;
            foreach (string line in lines)
            {
                if (line.Contains("<<'EOF'")) { Assert.Equal(0, open); open++; }
                else if (line == "EOF") { Assert.Equal(1, open); open--; }
            }

            Assert.Equal(0, open);
        }
    }

    [Fact]
    public void ValidateOutPath_RejectsShellMetacharacters()
    {
        foreach (string bad in new[] { "/tmp/a$b", "/tmp/a`b", "/tmp/a\\b", "/tmp/a'b", "/tmp/a\nb" })
            Assert.Throws<ArgumentException>(() => DbProbe.ValidateOutPath(bad));
    }

    [Fact]
    public void Validators_RejectTrailingNewline()
    {
        Assert.Throws<ArgumentException>(() => DbProbe.ValidateDbName("app\nx"));
        Assert.Throws<ArgumentException>(() => BackupRestoreCommands.ValidatePlanName("plan\nx"));
        Assert.Throws<ArgumentException>(() => ProxmoxCommands.ValidateSnapshotName("snap\n"));
    }

    [Fact]
    public void ProxmoxParsers_TolerateErrorOutputAndOddElements()
    {
        Assert.Empty(ProxmoxParser.ParseInventory("{\"errors\":\"x\"}").Guests);
        Assert.Empty(ProxmoxParser.ParseTasks("permission denied"));
        Assert.Empty(ProxmoxParser.ParseSnapshots("[1,2,\"x\"]"));
        Assert.Single(ProxmoxParser.ParseInventory("warning: [odd] text\n[{\"type\":\"qemu\",\"vmid\":100,\"name\":\"a\",\"node\":\"n\",\"status\":\"running\"}]").Guests);
    }

    [Fact]
    public async Task MonitorDescribe_StripsCredentials_AndEmptyKeywordFails()
    {
        var def = new MonitorDefinition { Kind = MonitorKind.Http, Target = "https://user:secret@example.com/path" };
        Assert.DoesNotContain("secret", def.Describe());
        Assert.Contains("example.com/path", def.Describe());

        var kw = new MonitorDefinition { Kind = MonitorKind.Keyword, Target = "https://example.com", Keyword = " " };
        CheckResult r = await MonitorChecker.RunAsync(kw, TestContext.Current.CancellationToken);
        Assert.False(r.Success);
    }

    [Fact]
    public void Snippets_DestructiveCommandsAreEffectivelyMutating()
    {
        Assert.True(SnippetTemplate.LooksDestructive("rm -rf /var/lib/foo"));
        Assert.True(SnippetTemplate.LooksDestructive("dd if=/dev/zero of=/dev/sda"));
        Assert.True(SnippetTemplate.LooksDestructive("systemctl stop nginx"));
        Assert.True(SnippetTemplate.LooksDestructive("docker system prune -af"));
        Assert.False(SnippetTemplate.LooksDestructive("docker ps --format 'table {{.Names}}\\t{{.Status}}'"));
        Assert.False(SnippetTemplate.LooksDestructive("du -xhd 1 -- /var 2>/dev/null | sort -hr | head -n 20"));
        Assert.True(new CommandSnippet { IsMutating = false, CommandTemplate = "shutdown -h now" }.EffectiveMutating);
    }

    [Fact]
    public void UrlInput_HttpDefaultsToPort80()
    {
        Assert.True(UrlInput.TryParseHostPort("http://example.com", out string host, out int port));
        Assert.Equal("example.com", host);
        Assert.Equal(80, port);
        Assert.True(UrlInput.TryParseHostPort("https://example.com", out _, out port));
        Assert.Equal(443, port);
    }
}
