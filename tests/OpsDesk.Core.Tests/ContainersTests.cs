using OpsDesk.Core.Containers;
using Xunit;

namespace OpsDesk.Core.Tests;

public class ContainersTests
{
    private static readonly DateTimeOffset Now = new(2025, 1, 1, 12, 0, 0, TimeSpan.Zero);

    private static string C(string id, string name, string state = "running", string health = "", int exit = 0, string oom = "false", int restarts = 0,
        string policy = "unless-stopped", string project = "", string service = "", string ports = "", string mem = "0", string image = "nginx:1.27") =>
        $"@@C|{id}|/{name}|{image}|sha256:img{id}|{state}|{health}|{exit}|{oom}|{restarts}|2025-01-01T10:00:00.123456789Z|0001-01-01T00:00:00Z|{policy}|{project}|{service}|/srv/{project}||{ports}|net1,|volume~used~/d,|{mem}";

    private static ContainerInventory Inv(params string[] lines) =>
        ContainerProbe.Parse("@@ENGINE|docker|root|0\n@@HOST|8|33000000000\n" + string.Join('\n', lines), "", Now);

    [Fact]
    public void ParsesContainersPortsAndStacks()
    {
        var inv = Inv(C("aaa", "web", project: "site", service: "web", ports: "0.0.0.0~8080~80/tcp,::~8080~80/tcp,", mem: "536870912"),
                      C("bbb", "solo"));
        Assert.Equal(2, inv.Containers.Count);
        ContainerInfo web = inv.Containers[0];
        Assert.Equal("site", web.Project);
        Assert.Single(web.Ports);
        Assert.Equal("8080→80/tcp", web.Ports[0].Display);
        Assert.Equal(536870912, web.MemLimitBytes);
        Assert.NotNull(web.StartedAt);
        Assert.Null(web.FinishedAt);
        Assert.Equal(2, ContainerGrouping.Stacks(inv.Containers).Count);
        Assert.True(ContainerGrouping.Stacks(inv.Containers)[^1].IsUngrouped);
    }

    [Fact]
    public void ParsesPodmanEngineAndNoRuntime()
    {
        Assert.Equal(ContainerRuntime.Podman, ContainerProbe.Parse("@@ENGINE|podman|alice|1000\n", "", Now).Runtime);
        var none = ContainerProbe.Parse("@@ENGINE|none|alice|1000\n", "", Now);
        Assert.Equal(InventoryError.NotInstalled, none.Error);
    }

    [Theory]
    [InlineData("permission denied while trying to connect", InventoryError.NeedsElevation)]
    [InlineData("Cannot connect to the Docker daemon at unix:///var/run/docker.sock", InventoryError.DaemonDown)]
    [InlineData("weird", InventoryError.Other)]
    public void ClassifiesEngineErrors(string text, InventoryError expected)
    {
        var inv = ContainerProbe.Parse($"@@ENGINE|docker|bob|1001\n@@ERR|{text}\n", "", Now);
        Assert.Equal(expected, inv.Error);
    }

    [Fact]
    public void ImageCountIsUniqueIdsEverywhere()
    {
        string i(string id, string tags) => $"@@I|sha256:{id}|1000|2025-01-01T00:00:00Z|{tags}|";
        var inv = Inv(i("a", "x:1,x:latest"), i("a", "x:1,x:latest"), i("b", ""));
        Assert.Equal(2, inv.ImageCount);
        Assert.Equal(1, inv.UntaggedImageCount);
        Assert.Equal("2 images (1 untagged)", inv.ImageCountLabel);
    }

    [Fact]
    public void StatsMatchByIdPrefixAndUseDecimalUnits()
    {
        var inv = Inv(C("abc123", "web"), "@@S|abc123|43.1%|236.9MiB / 31.02GiB|1kB / 2kB|0B / 0B|5");
        ContainerStat? s = inv.StatFor(inv.Containers[0]);
        Assert.NotNull(s);
        Assert.Equal(43.1, s!.CpuPercent, 1);
        Assert.Equal("248.4 MB", ContainerFormat.Bytes(s.MemBytes));
    }

    [Theory]
    [InlineData(0, "0 B")]
    [InlineData(999, "999 B")]
    [InlineData(1_500_000, "1.5 MB")]
    [InlineData(31_000_000_000, "31.0 GB")]
    public void FormatsDecimalBytes(long b, string expected) => Assert.Equal(expected, ContainerFormat.Bytes(b));

    [Fact]
    public void CpuBasisIsShareOfHost()
    {
        Assert.Equal(43.1 / 8, ContainerMath.CpuOfHost(43.1, 8), 3);
        Assert.Equal("5% of 8 cores ≈ 0.4 cores", ContainerMath.CpuTooltip(43, 8));
        Assert.Equal(ContainerMath.Level.Amber, ContainerMath.CpuLevel(60));
        Assert.Equal(ContainerMath.Level.Red, ContainerMath.CpuLevel(90));
        Assert.Equal(ContainerMath.Level.Normal, ContainerMath.MemLevel(900, 0));
        Assert.Equal(ContainerMath.Level.Amber, ContainerMath.MemLevel(85, 100));
        Assert.Equal("236.9 MB", ContainerMath.MemText(236_900_000, 0));
        Assert.Equal("236.9 MB / 512.0 MB (46%)", ContainerMath.MemText(236_900_000, 512_000_000));
    }

    [Fact]
    public void RestartLoopNeedsThreeRestartsInTenMinutes()
    {
        var t = new ContainerTracker();
        var c0 = Inv(C("a", "web", restarts: 4)).Containers[0];
        t.Record(Inv(C("a", "web", restarts: 4)), Now);
        Assert.False(t.IsRestartLoop(c0, Now));
        var c1 = Inv(C("a", "web", restarts: 7)).Containers[0];
        Assert.True(t.IsRestartLoop(c1, Now.AddMinutes(5)));
        Assert.False(t.IsRestartLoop(c1, Now.AddMinutes(30)));
    }

    [Fact]
    public void IoHistoryRecordsSamplesAndDropsOldOnes()
    {
        var inv = Inv(C("a", "web"), "@@S|a|10%|1MB / 2GB|1kB / 2kB|0B / 0B|5");
        var t = new ContainerTracker();
        t.Record(inv, Now);
        t.Record(inv, Now.AddMinutes(1));
        Assert.Equal(2, t.IoHistory("web").Count);
        Assert.Equal(2, t.SampleTimes("web").Count);
        t.Record(inv, Now.AddMinutes(45));
        Assert.Single(t.IoHistory("web"));
    }

    [Fact]
    public void AttentionMapping()
    {
        var t = new ContainerTracker();
        var inv = Inv(
            C("a", "oomer", oom: "true"),
            C("b", "dead", state: "exited", exit: 1),
            C("c", "oneshot", state: "exited", exit: 1, policy: "no"),
            C("d", "stopped", state: "exited", exit: 137),
            C("e", "sick", health: "unhealthy"),
            C("f", "fine"));
        t.Record(inv, Now);
        var issues = ContainerAssessment.Assess(inv, t, Now);
        Assert.Contains(issues, i => i.ContainerName == "oomer" && i.Severity == ContainerSeverity.Critical);
        Assert.Contains(issues, i => i.ContainerName == "dead" && i.Severity == ContainerSeverity.Critical);
        Assert.Contains(issues, i => i.ContainerName == "oneshot" && i.Severity == ContainerSeverity.Warning);
        Assert.DoesNotContain(issues, i => i.ContainerName is "stopped" or "fine");
        Assert.Contains(issues, i => i.ContainerName == "sick" && i.Severity == ContainerSeverity.Warning);
        Assert.Contains(ContainerAssessment.Assess(inv, t, Now.AddMinutes(11)), i => i.ContainerName == "sick" && i.Severity == ContainerSeverity.Critical);
    }

    [Fact]
    public void NeedsElevationIsAWarning()
    {
        var inv = ContainerProbe.Parse("@@ENGINE|docker|bob|1001\n@@ERR|permission denied\n", "", Now);
        var issue = Assert.Single(ContainerAssessment.Assess(inv, new ContainerTracker(), Now));
        Assert.Equal("needs-elevation", issue.Kind);
        Assert.Equal(ContainerSeverity.Warning, issue.Severity);
    }

    [Fact]
    public void UpdateCompare()
    {
        Assert.Equal(UpdateStatus.UpToDate, ImageUpdateChecker.Compare("sha256:abc", ["nginx@sha256:abc"]));
        Assert.Equal(UpdateStatus.Available, ImageUpdateChecker.Compare("sha256:new", ["nginx@sha256:abc"]));
        Assert.Equal(UpdateStatus.Unknown, ImageUpdateChecker.Compare("", ["nginx@sha256:abc"]));
        Assert.Equal(UpdateStatus.Unknown, ImageUpdateChecker.Compare("sha256:new", []));
    }

    [Fact]
    public void CleanupNeverPrunesVolumesAndRequiresTypedPhrase()
    {
        var inv = Inv(C("a", "web"), "@@V|used|local|/v/used", "@@V|idle|local|/v/idle", "@@I|sha256:z|5000000|2025-01-01T00:00:00Z||");
        var plan = CleanupPlanner.Plan(inv, DiskUsageScan.Empty);
        CleanupItem vol = plan.Single(p => p.Kind == CleanupKind.UnusedVolumes);
        Assert.False(vol.DefaultChecked);
        Assert.True(vol.RequiresTypedConfirm);
        Assert.DoesNotContain("prune", vol.Command);
        Assert.Contains("volume rm -- 'idle'", vol.Command);
        Assert.DoesNotContain("'used'", vol.Command);
        Assert.Equal(1, plan.Count(p => p.DefaultChecked));
        string script = CleanupPlanner.Script(plan.Where(p => p.DefaultChecked), ContainerRuntime.Docker);
        Assert.DoesNotContain("volume", script.Replace("system df", ""));
        Assert.False(CleanupPlanner.ConfirmationValid([vol], "yes"));
        Assert.True(CleanupPlanner.ConfirmationValid([vol], "delete volumes"));
        Assert.Equal(2_000_000, CleanupPlanner.FreedBytes("@@SIZES|5MB 1MB |3MB 1MB "));
    }

    [Fact]
    public void StackUpdateStatesPartialFailureAndRetry()
    {
        string output = "@@STACK|a|start\n@@OLD|a|nginx:1|abc\n@@STACK|a|ok\n@@STACK|b|start\npull access denied for foo\nerror x\n@@STACK|b|fail|1\nFAILED stacks: b\n";
        var s = StackUpdatePlanner.Parse(output, ["a", "b", "c"]);
        Assert.Equal(StackUpdateOutcome.Partial, s.Outcome);
        Assert.Equal(StackUpdateState.Updated, s.Stacks[0].State);
        Assert.Equal(StackUpdateState.Failed, s.Stacks[1].State);
        Assert.Contains("pull access denied", s.Stacks[1].Error);
        Assert.Equal(StackUpdateState.NotRun, s.Stacks[2].State);
        Assert.Equal(["b", "c"], StackUpdatePlanner.RetrySet(s));
        Assert.Equal("nginx:1", s.Stacks[0].OldImages[0].Image);
        Assert.Equal(StackUpdateOutcome.Failed, StackUpdatePlanner.Parse("@@STACK|a|fail|1\n", ["a"]).Outcome);
        Assert.Equal(StackUpdateOutcome.Success, StackUpdatePlanner.Parse("@@STACK|a|ok\n", ["a"]).Outcome);
    }

    [Fact]
    public void StackScriptIsSequentialAndLf()
    {
        var targets = new[] { new StackUpdatePlanner.StackTarget("a", "/srv/a", ""), new StackUpdatePlanner.StackTarget("b", "/srv/b", "") };
        string stop = StackUpdatePlanner.Script(targets);
        string cont = StackUpdatePlanner.Script(targets, false);
        Assert.DoesNotContain('\r', stop);
        Assert.Contains("--ignore-buildable", stop);
        Assert.Contains("stop=1", stop);
        Assert.DoesNotContain("stop=1\n", cont.Replace("stop=0", ""));
    }
}
