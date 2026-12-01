using System.Text;
using OpsDesk.Core.Backups;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.Docker;
using OpsDesk.Core.Kubernetes;
using OpsDesk.Core.Models;
using OpsDesk.Core.Storage;
using OpsDesk.Core.Terminal;
using OpsDesk.Core.Transfers;
using Xunit;

namespace OpsDesk.Core.Tests;

public class CoreMiscFixTests
{
    [Fact]
    public void InstallScript_TrapUsesVariableInsteadOfNestedQuotes()
    {
        string script = SafeConfigEdit.BuildInstallScript("/tmp/it's here.tmp", "/etc/example.conf");
        string[] lines = script.Split('\n');
        Assert.Contains("trap 'rm -f -- \"$stage\"' EXIT", lines);
        string trap = lines.Single(l => l.StartsWith("trap ", StringComparison.Ordinal));
        Assert.DoesNotContain("here", trap);
        Assert.StartsWith("stage=", lines.Single(l => l.StartsWith("stage=", StringComparison.Ordinal)));
    }

    [Fact]
    public void Kubectl_SudoPrompt_KeepsStdinForSudoAndMatchesStdinDetection()
    {
        string ktl = Kubectl.Ktl(PrivilegeEscalationMode.SudoPrompt);
        Assert.Contains("$SUDO k3s kubectl \"$@\"; elif", ktl);
        Assert.Contains("$SUDO microk8s kubectl \"$@\"; elif", ktl);
        Assert.DoesNotContain("k3s kubectl \"$@\" </dev/null", ktl);
        Assert.DoesNotContain("microk8s kubectl \"$@\" </dev/null", ktl);

        Assert.True(PrivilegeElevation.NeedsSudoStdin(Kubectl.Nodes(PrivilegeEscalationMode.SudoPrompt), PrivilegeEscalationMode.SudoPrompt));
        Assert.False(PrivilegeElevation.NeedsSudoStdin(Kubectl.Nodes(PrivilegeEscalationMode.SudoNoPass), PrivilegeEscalationMode.SudoPrompt));
        Assert.False(PrivilegeElevation.NeedsSudoStdin(Kubectl.Nodes(PrivilegeEscalationMode.SudoPrompt), PrivilegeEscalationMode.SudoNoPass));
    }

    [Fact]
    public void DataVault_EmptyStringRoundTrips()
    {
        if (!DataVault.EncryptionAvailable) return;
        string dir = TempDir();
        try
        {
            string path = Path.Combine(dir, "empty.json");
            DataVault.WriteAllText(path, string.Empty);
            Assert.True(DataVault.LooksEncrypted(File.ReadAllText(path)));
            Assert.Equal(string.Empty, DataVault.ReadAllText(path));
        }
        finally { try { Directory.Delete(dir, true); } catch { } DataVault.ResetForTests(); }
    }

    [Fact]
    public void DataVault_TransientLockIsNotQuarantined()
    {
        if (!DataVault.EncryptionAvailable) return;
        string dir = TempDir();
        try
        {
            string path = Path.Combine(dir, "locked.json");
            DataVault.WriteAllText(path, "{\"a\":1}");
            using (new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
                Assert.ThrowsAny<IOException>(() => DataVault.ReadAllText(path));

            Assert.True(File.Exists(path));
            Assert.Empty(Directory.GetFiles(dir, "*.corrupt"));
            Assert.Equal("{\"a\":1}", DataVault.ReadAllText(path));
        }
        finally { try { Directory.Delete(dir, true); } catch { } DataVault.ResetForTests(); }
    }

    [Fact]
    public void EncodePaste_StripsEscapeSequencesAndControls()
    {
        string text = Encoding.UTF8.GetString(PtySession.EncodePaste("a\x1b[200~b\x1b[201~c\x1b]0;title\u0007d\u0003e\tf\ng", bracketed: true));
        Assert.Equal("\x1b[200~abcde\tf\rg\x1b[201~", text);
        Assert.Equal(1, text.Split("\x1b[201~").Length - 1);
    }

    [Theory]
    [InlineData("/data/../etc/passwd")]
    [InlineData("/data/..")]
    [InlineData("/data\\..\\etc")]
    [InlineData("/data/%2e%2e/etc")]
    [InlineData("/data/%2E%2E%2Fetc")]
    [InlineData("/data/%252e%252e/etc")]
    public void BackupRestore_RejectsTraversal(string path)
    {
        Assert.Throws<ArgumentException>(() => BackupRestoreCommands.ListFiles("plan", "latest", path));
        Assert.Throws<ArgumentException>(() => BackupRestoreCommands.RestoreFile("plan", "latest", path, "/tmp/out"));
        Assert.Throws<ArgumentException>(() => BackupRestoreCommands.RestoreFile("plan", "latest", "/data/file", path));
    }

    [Fact]
    public void BackupRestore_AllowsDotsInsideNames()
    {
        string cmd = BackupRestoreCommands.ListFiles("plan", "latest", "/data/a..b/..hidden");
        Assert.Contains("/data/a..b/..hidden", cmd);
    }

    [Theory]
    [InlineData("null")]
    [InlineData("[null]")]
    [InlineData("{\"items\":[null,1,\"x\"]}")]
    [InlineData("{\"items\":[{\"metadata\":null,\"status\":null}]}")]
    [InlineData("{\"items\":[{\"metadata\":{\"name\":\"a\"},\"status\":null}]}")]
    [InlineData("{\"items\":[{\"metadata\":{\"name\":\"a\"},\"status\":\"x\",\"involvedObject\":3}]}")]
    public void K8sParser_ToleratesNullAndUnexpectedJson(string json)
    {
        Exception? ex = Record.Exception(() =>
        {
            K8sParser.ParsePods(json);
            K8sParser.ParseNodes(json);
            K8sParser.ParseEvents(json, warningsOnly: false);
            K8sParser.ParseReleases(json);
        });
        Assert.Null(ex);
    }

    [Theory]
    [InlineData("null")]
    [InlineData("[null]")]
    [InlineData("[1]")]
    [InlineData("[{\"State\":null}]")]
    [InlineData("[{\"State\":{\"Health\":null,\"ExitCode\":null,\"OOMKilled\":null}}]")]
    [InlineData("[{\"State\":{\"Health\":{\"Log\":[null,1,{\"Output\":null}]}}}]")]
    public void DockerForensics_ToleratesNullAndUnexpectedJson(string json)
    {
        Exception? ex = Record.Exception(() => DockerForensics.ParseInspect("c1", json));
        Assert.Null(ex);
    }

    private static string TempDir()
    {
        string dir = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        return dir;
    }
}
