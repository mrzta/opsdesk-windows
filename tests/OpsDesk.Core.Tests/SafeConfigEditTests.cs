using OpsDesk.Core.Connectors;
using OpsDesk.Core.Models;
using OpsDesk.Core.Transfers;
using Xunit;

namespace OpsDesk.Core.Tests;

public class SafeConfigEditTests
{
    [Theory]
    [InlineData("/etc/nginx/nginx.conf", true)]
    [InlineData("/root/.bashrc", true)]
    [InlineData("/home/me/notes.txt", false)]
    [InlineData("/tmp/etc/x", false)]
    public void ProtectedPaths(string path, bool expected) =>
        Assert.Equal(expected, SafeConfigEdit.IsProtectedPath(path));

    [Fact]
    public void Diff_IsEmptyWhenEqual() =>
        Assert.Equal(string.Empty, SafeConfigEdit.UnifiedDiff("a\nb\n", "a\r\nb\r\n"));

    [Fact]
    public void Diff_ShowsChangedLineWithContext()
    {
        string old = string.Join('\n', Enumerable.Range(1, 20).Select(i => $"line{i}")) + "\n";
        string neu = old.Replace("line10\n", "CHANGED\n");
        string diff = SafeConfigEdit.UnifiedDiff(old, neu, "/etc/x.conf");

        Assert.Contains("--- /etc/x.conf.bak", diff);
        Assert.Contains("@@ -7,7 +7,7 @@", diff);
        Assert.Contains("-line10\n+CHANGED\n", diff);
        Assert.DoesNotContain(" line1\n", diff);
    }

    [Fact]
    public void Diff_HandlesAddAndRemoveAtEnds()
    {
        string diff = SafeConfigEdit.UnifiedDiff("b\nc\n", "a\nb\nc\nd\n");
        Assert.Contains("+a\n", diff);
        Assert.Contains("+d\n", diff);
        Assert.DoesNotContain("\n-", diff.Replace("--- ", ""));
    }

    [Fact]
    public void InstallScript_ContainsPathsOnlyAndKeepsBackup()
    {
        string script = SafeConfigEdit.BuildInstallScript("/tmp/opsdesk-edit-abc.tmp", "/etc/my conf's.conf");
        Assert.Contains("install -b -S .bak", script);
        Assert.Contains("trap 'rm -f ", script);
        Assert.Contains("EXIT", script);
        Assert.Contains(RemoteActionCommands.ShellQuote("/etc/my conf's.conf"), script);
    }

    [Fact]
    public void InstallScript_ValidatesSudoersAndSshdBeforeInstalling()
    {
        string sudoers = SafeConfigEdit.BuildInstallScript("/tmp/s", "/etc/sudoers.d/ops");
        string sshd = SafeConfigEdit.BuildInstallScript("/tmp/s", "/etc/ssh/sshd_config");
        string plain = SafeConfigEdit.BuildInstallScript("/tmp/s", "/etc/hosts");
        Assert.True(sudoers.IndexOf("visudo -cf", StringComparison.Ordinal) < sudoers.IndexOf("install -b", StringComparison.Ordinal));
        Assert.Contains("sshd -t -f", sshd);
        Assert.DoesNotContain("visudo", plain);
    }

    [Fact]
    public void ElevatedInstall_NeverCarriesFileContent()
    {
        string wrapped = RemoteActionCommands.Elevate(SafeConfigEdit.BuildInstallScript("/tmp/s", "/etc/app.conf"), PrivilegeEscalationMode.SudoPrompt);
        Assert.Contains("sudo -S", wrapped);
        Assert.DoesNotContain("password", wrapped, StringComparison.OrdinalIgnoreCase);
    }
}
