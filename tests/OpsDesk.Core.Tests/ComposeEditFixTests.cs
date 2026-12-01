using OpsDesk.Core.Docker;
using Xunit;

namespace OpsDesk.Core.Tests;

public class ComposeEditFixTests
{
    [Fact]
    public void ExceedsEditLimit_UsesUtf8ByteCount()
    {
        Assert.False(ComposeEditSafety.ExceedsEditLimit(new string('a', ComposeEditSafety.MaxEditBytes)));
        Assert.True(ComposeEditSafety.ExceedsEditLimit(new string('a', ComposeEditSafety.MaxEditBytes + 1)));
        Assert.True(ComposeEditSafety.ExceedsEditLimit(new string('é', ComposeEditSafety.MaxEditBytes / 2 + 1)));
    }

    [Fact]
    public void InstallPrivateFile_QuotesPathsAndSetsMode600()
    {
        string cmd = ComposeEditSafety.InstallPrivateFile("/tmp/stage'x", "/srv/app/.env");
        Assert.Contains("chmod 600", cmd);
        Assert.Contains("'/tmp/stage'\\''x'", cmd);
        Assert.Contains("'/srv/app/.env'", cmd);
    }

    [Fact]
    public void MaskEnv_HidesValuesButKeepsKeysAndComments()
    {
        string masked = ComposeEditSafety.MaskEnv("# db\nDB_PASS=s3cr=et\n\nexport TOKEN=abc\nbare\r\nEMPTY=");
        Assert.DoesNotContain("s3cr", masked);
        Assert.DoesNotContain("abc", masked);
        Assert.Contains("# db", masked);
        Assert.Contains($"DB_PASS={ComposeEditSafety.MaskText}", masked);
        Assert.Contains($"export TOKEN={ComposeEditSafety.MaskText}", masked);
        Assert.Contains("bare", masked);
        Assert.Equal(string.Empty, ComposeEditSafety.MaskEnv(null));
    }

    [Fact]
    public void PullAndRecreate_RunsUpOnlyAfterSuccessfulPull()
    {
        string cmd = DockerComposeCommands.PullAndRecreate("web", "/srv/app/compose.yaml");
        string flags = DockerComposeCommands.Flags("web", "/srv/app/compose.yaml");
        Assert.Equal($"docker compose {flags} pull 2>&1 && docker compose {flags} up -d --remove-orphans 2>&1", cmd);
        Assert.Throws<ArgumentException>(() => DockerComposeCommands.PullAndRecreate("-x", "/srv/app/compose.yaml"));
    }

    [Fact]
    public void RollbackScript_SwapsBackupsAndFailsWhenNoneExist()
    {
        const string bash = @"C:\Program Files\Git\usr\bin\bash.exe";
        if (!File.Exists(bash)) return;
        string dir = Path.Combine(Path.GetTempPath(), "opsdesk-rb-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(dir);
        try
        {
            string compose = (dir + "/compose it.yaml").Replace('\\', '/');
            string env = (dir + "/.env").Replace('\\', '/');
            string script = Path.Combine(dir, "rb.sh");
            File.WriteAllText(script, ComposeEditSafety.RollbackScript(compose, env) + "\n");

            (int none, _) = Run(bash, script);
            Assert.NotEqual(0, none);

            File.WriteAllText(compose, "new");
            File.WriteAllText(compose + ".bak", "old");
            (int code, string output) = Run(bash, script);
            Assert.True(code == 0, output);
            Assert.Contains("Rolled back", output);
            Assert.Equal("old", File.ReadAllText(compose));
            Assert.Equal("new", File.ReadAllText(compose + ".bak"));
            Assert.Empty(Directory.GetFiles(dir, "*.swap.*"));
        }
        finally { Directory.Delete(dir, true); }

        static (int, string) Run(string bash, string script)
        {
            var psi = new System.Diagnostics.ProcessStartInfo(bash, $"\"{script.Replace('\\', '/')}\"") { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
            psi.Environment["PATH"] = Path.GetDirectoryName(bash) + ";" + Environment.GetEnvironmentVariable("PATH");
            using var p = System.Diagnostics.Process.Start(psi)!;
            string o = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
            p.WaitForExit();
            return (p.ExitCode, o);
        }
    }
}
