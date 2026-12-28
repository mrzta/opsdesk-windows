using OpsDesk.Core.Docker;
using Xunit;

namespace OpsDesk.Core.Tests;

public class DockerDepthTests
{
    private const string Sample = """
        @@DF|Images|33|23|28.04GB|10.77GB (38%)
        @@DF|Local Volumes|11|0|22.49GB|22.49GB (100%)
        @@STAT|mailserver|1.50%|300MiB / 8GiB|3.66%|1kB / 2kB|0B / 0B
        @@STAT|authentik_server|12.25%|700MiB / 8GiB|8.5%|1kB / 2kB|0B / 0B
        @@VOL|keep|local
        @@VOL|orphan|local
        @@DANGLING|orphan
        @@IMG|ghcr.io/x/y|latest|abc123|1GB|2 weeks ago
        @@IMG|<none>|<none>|def456|200MB|3 weeks ago
        noise line
        """;

    [Fact]
    public void ParsesOverviewAndSortsStatsByCpu()
    {
        DockerDepthSnapshot s = DockerDepthParser.ParseOverview(Sample);
        Assert.Equal(2, s.Usage.Count);
        Assert.Equal("authentik_server", s.Stats[0].Name);
        Assert.Equal(12.25, s.Stats[0].CpuPercent);
        Assert.False(s.Volumes.Single(v => v.Name == "keep").Dangling);
        Assert.True(s.Volumes.Single(v => v.Name == "orphan").Dangling);
        Assert.True(s.Images[1].IsDangling);
        Assert.Equal("ghcr.io/x/y:latest", s.Images[0].Display);
    }

    [Fact]
    public void ParsesUpdateStates()
    {
        var u = DockerDepthParser.ParseUpdates("@@UPD|a|img:1|current\n@@UPD|b|img:2|update\n@@UPD|c|local|unknown\n@@UPD|bad");
        Assert.Equal(3, u.Count);
        Assert.Equal(ImageUpdateState.UpdateAvailable, u[1].State);
        Assert.Equal(ImageUpdateState.Unknown, u[2].State);
    }

    [Fact]
    public void ScriptsUseLfLineEndings()
    {
        Assert.DoesNotContain('\r', DockerDepthCommands.Overview);
        Assert.DoesNotContain('\r', DockerDepthCommands.ImageUpdateCheck);
    }

    [Fact]
    public void PullRejectsOptionLikeImages() => Assert.Throws<ArgumentException>(() => DockerDepthCommands.PullImage("--all-tags"));

    [Fact]
    public void PullQuotesImage() => Assert.Equal("docker pull 'a/b:1' 2>&1", DockerDepthCommands.PullImage("a/b:1"));
}
