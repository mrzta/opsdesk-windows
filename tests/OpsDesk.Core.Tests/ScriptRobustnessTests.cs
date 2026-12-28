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
