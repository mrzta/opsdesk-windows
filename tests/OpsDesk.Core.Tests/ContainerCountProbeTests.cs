using OpsDesk.Core.Docker;
using OpsDesk.Core.Models;
using Xunit;

namespace OpsDesk.Core.Tests;

public class ContainerCountProbeTests
{
    [Fact]
    public void Parse_CountsRunningAndStopped()
    {
        ContainerCounts? counts = ContainerCountProbe.Parse("@@engine docker\nrunning\nrunning\nexited\ncreated\nrunning\n");
        Assert.NotNull(counts);
        Assert.True(counts!.EngineFound);
        Assert.Equal(3, counts.Running);
        Assert.Equal(2, counts.Stopped);
        Assert.Equal(5, counts.Total);
    }

    [Fact]
    public void Parse_NoEngine_IsFoundFalse()
    {
        ContainerCounts? counts = ContainerCountProbe.Parse("@@engine none\r\n");
        Assert.NotNull(counts);
        Assert.False(counts!.EngineFound);
        Assert.Equal(0, counts.Total);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("permission denied")]
    public void Parse_WithoutMarker_ReturnsNull(string? output) =>
        Assert.Null(ContainerCountProbe.Parse(output));

    [Fact]
    public void Parse_PermissionError_FlagsNeedsElevationInsteadOfZero()
    {
        ContainerCounts? counts = ContainerCountProbe.Parse(
            "@@engine docker\n@@error permission denied while trying to connect to the Docker daemon socket\n");
        Assert.NotNull(counts);
        Assert.True(counts!.EngineFound);
        Assert.True(counts.NeedsElevation);
    }

    [Fact]
    public void Parse_OtherEngineError_IsNotAnElevationProblem()
    {
        ContainerCounts? counts = ContainerCountProbe.Parse("@@engine docker\n@@error Cannot connect to the Docker daemon. Is the daemon running?\n");
        Assert.NotNull(counts);
        Assert.False(counts!.NeedsElevation);
        Assert.NotNull(counts.Error);
    }

    [Fact]
    public void Command_Script_IsLfOnlyAndReportsErrors()
    {
        string cmd = ContainerCountProbe.Command(PrivilegeEscalationMode.None);
        Assert.Contains("@@error", cmd);
        Assert.DoesNotContain("\r", cmd);
    }

    [Fact]
    public void Command_NeverPromptsForSudoPassword()
    {
        Assert.DoesNotContain("sudo", ContainerCountProbe.Command(PrivilegeEscalationMode.SudoPrompt));
        Assert.Contains("sudo -n", ContainerCountProbe.Command(PrivilegeEscalationMode.SudoNoPass));
        Assert.DoesNotContain("\r", ContainerCountProbe.Command(PrivilegeEscalationMode.None));
    }
}
