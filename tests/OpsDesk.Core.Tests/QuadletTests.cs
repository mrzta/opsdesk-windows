using OpsDesk.Core.Docker;
using Xunit;

namespace OpsDesk.Core.Tests;

public class QuadletTests
{
    private static QuadletSpec Spec(bool rootless = false, string name = "web", string image = "docker.io/library/nginx:1.27") =>
        new(name, image, rootless, ["8080:80", "127.0.0.1:8443:443/tcp"], ["/srv/web:/usr/share/nginx/html:ro,Z", "webdata:/data"], [("MODE", "a \"b\" \\c")]);

    [Fact]
    public void Render_RootfulAndRootless_UseRightInstallTarget()
    {
        string root = QuadletBuilder.Render(Spec());
        Assert.Contains("WantedBy=multi-user.target", root);
        Assert.Contains("PublishPort=8080:80", root);
        Assert.Contains("Environment=\"MODE=a \\\"b\\\" \\\\c\"", root);
        Assert.Contains("AutoUpdate=registry", root);
        Assert.Contains("WantedBy=default.target", QuadletBuilder.Render(Spec(true)));
        Assert.Equal("/etc/containers/systemd/web.container", QuadletBuilder.FilePath(Spec()));
        Assert.StartsWith("$HOME/.config/containers/systemd/", QuadletBuilder.FilePath(Spec(true)));
    }

    [Theory]
    [InlineData("Web")]
    [InlineData("a b")]
    [InlineData("x;rm")]
    [InlineData("")]
    public void Validate_RejectsBadNames(string name) =>
        Assert.Throws<ArgumentException>(() => QuadletBuilder.Render(Spec(name: name)));

    [Fact]
    public void Validate_BlocksDirectiveInjection()
    {
        Assert.Throws<ArgumentException>(() => QuadletBuilder.Render(Spec(image: "nginx\nExec=/bin/sh")));
        Assert.Throws<ArgumentException>(() => QuadletBuilder.Render(Spec() with { Env = [("A", "x\nPodmanArgs=--privileged")] }));
        Assert.Throws<ArgumentException>(() => QuadletBuilder.Render(Spec() with { Env = [("A B", "x")] }));
        Assert.Throws<ArgumentException>(() => QuadletBuilder.Render(Spec() with { Env = [("A", "100%")] }));
        Assert.Throws<ArgumentException>(() => QuadletBuilder.Render(Spec() with { Env = [("A", "$HOME")] }));
        Assert.Throws<ArgumentException>(() => QuadletBuilder.Render(Spec() with { Ports = ["80:80\nPod=x"] }));
        Assert.Throws<ArgumentException>(() => QuadletBuilder.Render(Spec() with { Volumes = ["/srv/../etc:/x"] }));
    }

    [Fact]
    public void Commands_AreQuotedAndRestricted()
    {
        Assert.Throws<ArgumentException>(() => QuadletCommands.Action("web.service", "rm", false));
        Assert.Throws<ArgumentException>(() => QuadletCommands.Action("web.service; reboot", "start", false));
        Assert.Contains("--user", QuadletCommands.Action("web.service", "restart", true));
        Assert.Contains("XDG_RUNTIME_DIR", QuadletCommands.Logs("web.service", true));
        string install = QuadletCommands.Install("/tmp/s", Spec(true), true);
        Assert.Contains("refusing to overwrite", install);
        Assert.Contains("daemon-reload", install);
        Assert.Contains("-dryrun -user", QuadletCommands.Validate("/tmp/s", "web", true));
    }

    [Fact]
    public void Scripts_HaveValidBashSyntax()
    {
        const string bash = @"C:\Program Files\Git\usr\bin\bash.exe";
        if (!File.Exists(bash)) return;
        foreach (string script in new[] { QuadletCommands.Install("/tmp/s", Spec(), true), QuadletCommands.Install("/tmp/s", Spec(true), false), QuadletCommands.Validate("/tmp/s", "web", false), DockerTopologyCommands.Scan })
        {
            string f = Path.Combine(Path.GetTempPath(), "qt-" + Guid.NewGuid().ToString("N")[..8] + ".sh");
            File.WriteAllText(f, script.Replace("\r\n", "\n"));
            try
            {
                var psi = new System.Diagnostics.ProcessStartInfo(bash, $"-n \"{f.Replace('\\', '/')}\"") { RedirectStandardError = true, UseShellExecute = false };
                psi.Environment["PATH"] = Path.GetDirectoryName(bash) + ";" + Environment.GetEnvironmentVariable("PATH");
                using var p = System.Diagnostics.Process.Start(psi)!;
                string err = p.StandardError.ReadToEnd();
                p.WaitForExit();
                Assert.True(p.ExitCode == 0, err + "\n" + script);
            }
            finally { File.Delete(f); }
        }
    }
}
