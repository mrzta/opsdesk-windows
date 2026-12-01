using OpsDesk.Core.Abstractions;
using OpsDesk.Core.Ai;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.Models;
using Xunit;

namespace OpsDesk.Core.Tests;

public sealed class ShellSafetyTests
{
    [Theory]
    [InlineData("/etc/crontab")]
    [InlineData("user:root")]
    public void CronJobDetails_never_lets_the_command_reach_the_shell_unquoted(string source)
    {
        string script = RemoteActionCommands.CronJobDetails(new CronJobInfo(source, "* * * * *", "root", "echo $(touch /tmp/pwn) `id` \"x\""));

        Assert.DoesNotContain("echo \"Command:", script);
        Assert.Contains("printf '%s\\n' 'Command: echo $(touch /tmp/pwn) `id` \"x\"'", script);
    }

    [Fact]
    public void Hermes_safe_mode_is_passed_even_with_the_default_model()
    {
        var config = new AiConfig { HermesSafeMode = true, Model = "(Hermes default model)" };

        Assert.Contains("--safe-mode", HybridAiClient.BuildHermesCommand(config, "hi"));
        Assert.DoesNotContain("--safe-mode", HybridAiClient.BuildHermesCommand(new AiConfig { HermesSafeMode = false }, "hi"));
    }
}
