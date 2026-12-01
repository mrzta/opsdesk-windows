using OpsDesk.Core.Docker;
using Xunit;

namespace OpsDesk.Core.Tests;

public sealed class ComposeLifecycleTests
{
    [Fact]
    public void Flags_RejectsEmptyName()
    {
        Assert.Throws<ArgumentException>(() => DockerComposeCommands.Flags("", "/srv/app/compose.yaml"));
        Assert.Throws<ArgumentException>(() => DockerComposeCommands.Flags("  ", "/srv/app/compose.yaml"));
    }

    [Fact]
    public void Flags_RejectsLeadingDashConfig()
    {
        Assert.Throws<ArgumentException>(() => DockerComposeCommands.Flags("web", "--evil"));
        Assert.Throws<ArgumentException>(() => DockerComposeCommands.Flags("web", "/srv/app/a.yaml,-f"));
    }

    [Fact]
    public void Flags_MultiFileEmitsOneDashFPerFile()
    {
        string flags = DockerComposeCommands.Flags("web", "/srv/app/compose.yaml, /srv/app/override.yaml");
        Assert.Equal(2, flags.Split("-f ", StringSplitOptions.None).Length - 1);
        Assert.Contains("-p 'web'", flags);
        Assert.Contains("--project-directory '/srv/app'", flags);
        Assert.Contains("-f '/srv/app/compose.yaml'", flags);
        Assert.Contains("-f '/srv/app/override.yaml'", flags);
    }

    [Fact]
    public void CommandStrings_ContainExpectedVerbs()
    {
        string flags = DockerComposeCommands.Flags("web", "/srv/app/compose.yaml");
        Assert.Contains($"docker compose {flags} up -d --remove-orphans", DockerComposeCommands.Up("web", "/srv/app/compose.yaml"));
        Assert.Contains($"docker compose {flags} down --remove-orphans", DockerComposeCommands.Down("web", "/srv/app/compose.yaml"));
        Assert.Contains("restart", DockerComposeCommands.Restart("web", "/srv/app/compose.yaml"));
        Assert.Contains("restart 'api'", DockerComposeCommands.Restart("web", "/srv/app/compose.yaml", "api"));
        Assert.Contains("pull", DockerComposeCommands.Pull("web", "/srv/app/compose.yaml"));
        Assert.Contains("logs --tail 200", DockerComposeCommands.Logs("web", "/srv/app/compose.yaml"));
        Assert.Contains("logs --tail 50 'api'", DockerComposeCommands.Logs("web", "/srv/app/compose.yaml", "api", 50));
        Assert.Contains("ps --services", DockerComposeCommands.Services("web", "/srv/app/compose.yaml"));
        Assert.All(
            [
                DockerComposeCommands.Up("web", "/srv/app/compose.yaml"),
                DockerComposeCommands.Down("web", "/srv/app/compose.yaml"),
                DockerComposeCommands.Restart("web", "/srv/app/compose.yaml"),
                DockerComposeCommands.Pull("web", "/srv/app/compose.yaml"),
                DockerComposeCommands.Logs("web", "/srv/app/compose.yaml"),
                DockerComposeCommands.Services("web", "/srv/app/compose.yaml"),
            ],
            c => Assert.EndsWith("2>&1", c));
    }

    [Fact]
    public void Logs_ClampsTailTo1Through2000()
    {
        Assert.Contains("--tail 1", DockerComposeCommands.Logs("web", "/srv/app/compose.yaml", tail: 0));
        Assert.Contains("--tail 2000", DockerComposeCommands.Logs("web", "/srv/app/compose.yaml", tail: 99999));
    }

    [Fact]
    public void Restart_RejectsEmptyService()
    {
        Assert.Throws<ArgumentException>(() => DockerComposeCommands.Restart("web", "/srv/app/compose.yaml", ""));
    }

    [Fact]
    public void ConfigCheck_UsesStagedDirByDefault()
    {
        string cmd = DockerComposeCommands.ConfigCheck("/srv/app/compose.yaml.staged");
        Assert.Contains("--project-directory '/srv/app'", cmd);
        Assert.Contains("-f '/srv/app/compose.yaml.staged'", cmd);
        Assert.Contains("config -q", cmd);
    }

    [Fact]
    public void ConfigCheck_FallsBackToTmpWithoutSlash()
    {
        Assert.Contains("--project-directory '/tmp'", DockerComposeCommands.ConfigCheck("compose.yaml"));
    }

    [Fact]
    public void ConfigCheck_HonoursExplicitProjectDir()
    {
        Assert.Contains("--project-directory '/srv/app'", DockerComposeCommands.ConfigCheck("/tmp/staged.yaml", "/srv/app"));
    }

    [Fact]
    public void ContainerCommands_QuoteAndRejectDashes()
    {
        Assert.Equal("docker inspect 'web' 2>&1", DockerComposeCommands.ContainerInspect("web"));
        Assert.Equal("docker inspect 'web' 2>&1", DockerComposeCommands.ContainerHealth("web"));
        string env = DockerComposeCommands.ContainerEnv("web");
        Assert.Contains("docker inspect --format '{{range .Config.Env}}{{println .}}{{end}}' -- 'web'", env);
        Assert.Throws<ArgumentException>(() => DockerComposeCommands.ContainerInspect("--evil"));
        Assert.Throws<ArgumentException>(() => DockerComposeCommands.ContainerEnv(""));
    }

    private const string InspectFixture = """
        [{
          "Name": "/web",
          "State": {
            "Status": "exited",
            "Running": false,
            "OOMKilled": true,
            "ExitCode": 137,
            "Error": "",
            "FinishedAt": "2026-05-01T12:34:56.789Z",
            "Health": {
              "Status": "unhealthy",
              "Log": [
                {"Output": "log1"}, {"Output": "log2"}, {"Output": "log3"},
                {"Output": "log4"}, {"Output": "log5"}, {"Output": "log6"}, {"Output": "log7"}
              ]
            }
          }
        }]
        """;

    [Fact]
    public void ParseInspect_ReadsFixtureJson()
    {
        ContainerHealthReport? r = DockerForensics.ParseInspect("web", InspectFixture);
        Assert.NotNull(r);
        Assert.Equal("web", r.Name);
        Assert.Equal(137, r.ExitCode);
        Assert.True(r.OOMKilled);
        Assert.Equal("2026-05-01T12:34:56.789Z", r.FinishedAt);
        Assert.Equal("unhealthy", r.HealthStatus);
        Assert.Equal(["log3", "log4", "log5", "log6", "log7"], r.HealthLog);
    }

    [Fact]
    public void ParseInspect_ReturnsNullOnInvalidJson()
    {
        Assert.Null(DockerForensics.ParseInspect("web", "not json{{{"));
        Assert.Null(DockerForensics.ParseInspect("web", ""));
        Assert.Null(DockerForensics.ParseInspect("web", "{}"));
        Assert.Null(DockerForensics.ParseInspect("web", "[]"));
    }

    [Fact]
    public void CrashSummary_CoversBranches()
    {
        ContainerHealthReport oom = new("web", 137, true, "", "2026-05-01T12:34:56Z", "", []);
        string oomMsg = DockerForensics.CrashSummary(oom);
        Assert.Contains("OOMKilled", oomMsg);
        Assert.Contains("2026-05-01", oomMsg);

        Assert.Contains("137", DockerForensics.CrashSummary(new ContainerHealthReport("web", 137, false, "", "", "", [])));
        Assert.Contains("SIGKILL", DockerForensics.CrashSummary(new ContainerHealthReport("web", 137, false, "", "", "", [])));

        string term = DockerForensics.CrashSummary(new ContainerHealthReport("web", 143, false, "", "", "", []));
        Assert.Contains("143", term);
        Assert.Contains("SIGTERM", term);

        string one = DockerForensics.CrashSummary(new ContainerHealthReport("web", 1, false, "", "", "unhealthy", []));
        Assert.Contains("Exit 1", one);
        Assert.Contains("check logs", one);
        Assert.Contains("unhealthy", one);

        Assert.Contains("code 0", DockerForensics.CrashSummary(new ContainerHealthReport("web", 0, false, "", "", "", [])));
        Assert.Contains("not found", DockerForensics.CrashSummary(new ContainerHealthReport("web", 127, false, "", "", "", [])));
        Assert.Contains("SIGSEGV", DockerForensics.CrashSummary(new ContainerHealthReport("web", 139, false, "", "", "", [])));
        Assert.Contains("signal 2", DockerForensics.CrashSummary(new ContainerHealthReport("web", 130, false, "", "", "", [])));
    }

    [Fact]
    public void ParseEnvMasked_HidesValuesKeepsNames()
    {
        var vars = DockerForensics.ParseEnvMasked("DB_PASSWORD=s3cret\nAPP_MODE=prod\nEMPTY=\nFLAG\n\n");
        Assert.Equal(4, vars.Count);
        Assert.Equal(("DB_PASSWORD", "***"), vars[0]);
        Assert.Equal(("APP_MODE", "***"), vars[1]);
        Assert.Equal(("EMPTY", ""), vars[2]);
        Assert.Equal(("FLAG", ""), vars[3]);
        Assert.DoesNotContain("s3cret", string.Join("\n", vars.Select(v => v.Value)));
    }

    [Fact]
    public void ParseServices_SkipsBlankLines()
    {
        var services = DockerForensics.ParseServices("web\n\n  api \r\n\nworker\n");
        Assert.Equal(["web", "api", "worker"], services);
    }
}
