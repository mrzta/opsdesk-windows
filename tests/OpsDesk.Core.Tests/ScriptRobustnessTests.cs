using System.Diagnostics;
using OpsDesk.Core.Databases;
using OpsDesk.Core.Kubernetes;
using OpsDesk.Core.Models;
using Xunit;

namespace OpsDesk.Core.Tests;

public class ScriptRobustnessTests
{
    private static void AssertBashSyntax(string script)
    {
        const string bash = @"C:\Program Files\Git\usr\bin\bash.exe";
        if (!File.Exists(bash)) return;
        string tmp = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".sh");
        File.WriteAllText(tmp, script.Replace("\r\n", "\n"));
        try
        {
            using Process p = Process.Start(new ProcessStartInfo(bash, $"-n \"{tmp.Replace('\\', '/')}\"") { RedirectStandardError = true, UseShellExecute = false })!;
            string err = p.StandardError.ReadToEnd();
            p.WaitForExit();
            Assert.True(p.ExitCode == 0, err);
        }
        finally { File.Delete(tmp); }
    }

    [Fact]
    public void PostgresDumpRunsAsPostgresUserAndWritesAsCaller()
    {
        string cmd = DbProbe.DumpCommand(DbKind.Postgres, "web", "/tmp/web.dump");
        Assert.Contains("runuser -u postgres --", cmd);
        Assert.Contains("$PGU pg_dump -Fc 'web' > '/tmp/web.dump'", cmd);
        Assert.DoesNotContain("pg_dump -Fc -f", cmd);
        AssertBashSyntax(cmd);
        AssertBashSyntax(DbProbe.PostgresHealth("web"));
    }

    [Fact]
    public void PostgresHealthUsesPostgresUserWhenRoot()
    {
        string cmd = DbProbe.PostgresHealth("web");
        Assert.Contains("$PGU psql -tAX", cmd);
    }

    [Fact]
    public void MariaDbDumpChecksDumpStatusAndAvoidsPipefail()
    {
        string cmd = DbProbe.DumpCommand(DbKind.MariaDb, "wp", "/tmp/wp.sql");
        Assert.DoesNotContain("pipefail", cmd);
        Assert.DoesNotContain("| gzip", cmd);
        Assert.Contains("Refusing to overwrite", cmd);
        Assert.Contains("rm -f \"$T\"", cmd);
        AssertBashSyntax(cmd);
    }

    [Theory]
    [InlineData(PrivilegeEscalationMode.None)]
    [InlineData(PrivilegeEscalationMode.SudoNoPass)]
    [InlineData(PrivilegeEscalationMode.SudoPrompt)]
    public void KubectlPrefersK3sWhenNoUserKubeconfig(PrivilegeEscalationMode mode)
    {
        string ktl = Kubectl.Ktl(mode);
        Assert.Contains("[ -r \"$HOME/.kube/config\" ]", ktl);
        Assert.Contains("! command -v k3s", ktl);
        AssertBashSyntax(ktl);
    }
}
