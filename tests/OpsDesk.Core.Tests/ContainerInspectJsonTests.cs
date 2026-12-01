using OpsDesk.Core.Containers;
using Xunit;

namespace OpsDesk.Core.Tests;

/// <summary>
/// Container inventory from raw inspect JSON. Fixtures/docker29-inspect.json is a real Docker 29.1 host (27 containers),
/// reduced to the fields the parser reads, with env, commands, health logs, domains and paths removed or replaced.
/// Fixtures/docker29-stats.txt holds that host's stats lines from the same capture.
/// </summary>
public class ContainerInspectJsonTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 1, 12, 0, 0, TimeSpan.Zero);

    private static string Fixture(string name) => File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Fixtures", name));

    private static ContainerInventory RealHost() =>
        ContainerProbe.Parse(
            "@@ENGINE|docker|root|0\n@@HOST|8|33300000000\n@@JSON-BEGIN\n" + Fixture("docker29-inspect.json") + "\n@@JSON-END\n" + Fixture("docker29-stats.txt"),
            "", Now);

    private static ContainerInfo Get(ContainerInventory inv, string name) => Assert.Single(inv.Containers, c => c.Name == name);

    [Fact]
    public void RealHost_AllContainersParsed()
    {
        ContainerInventory inv = RealHost();
        Assert.True(inv.Ok);
        // The old Go template kept only the 4 containers that had a healthcheck and no bind mounts.
        Assert.Equal(27, inv.Containers.Count);
        Assert.Equal(27, inv.Running);
        Assert.Contains(inv.Containers, c => c.Name == "nextcloud");
        Assert.Contains(inv.Containers, c => c.Name == "immich_machine_learning");
        Assert.Contains(inv.Containers, c => c.Name == "caddy");
    }

    [Fact]
    public void RealHost_GroupsByComposeProject()
    {
        IReadOnlyList<ContainerStack> stacks = ContainerGrouping.Stacks(RealHost().Containers);
        int Count(string name) => stacks.Single(s => s.Name == name).Members.Count;
        Assert.Equal(4, Count("immich"));
        Assert.Equal(4, Count("nextcloud"));
        Assert.Equal(4, Count("authentik"));
        Assert.Equal(2, Count("mail"));
        Assert.Equal(2, Count("umami"));
        // The one container without a compose project lands in Ungrouped, last.
        ContainerStack loose = stacks[^1];
        Assert.True(loose.IsUngrouped);
        Assert.Equal("opsdesk-site", Assert.Single(loose.Members).Name);
    }

    [Fact]
    public void RealHost_NameAndSecondaryLine()
    {
        ContainerInventory inv = RealHost();
        ContainerInfo redis = Get(inv, "immich_redis");
        Assert.Equal("immich_redis", ContainerDisplay.Primary(redis));
        Assert.Equal("service: redis · stack: immich", ContainerDisplay.Secondary(redis));
        Assert.Equal("immich_redis", redis.Label);
        Assert.Equal("", ContainerDisplay.Secondary(Get(inv, "opsdesk-site")));
    }

    [Fact]
    public void RealHost_MissingLabelsAreEmptyNotPlaceholder()
    {
        ContainerInfo site = Get(RealHost(), "opsdesk-site");
        Assert.Equal("", site.Project);
        Assert.Equal("", site.Service);
        Assert.Equal("", site.WorkingDir);
        Assert.False(site.HasStack);
    }

    [Fact]
    public void RealHost_PublishedPorts()
    {
        ContainerInventory inv = RealHost();
        ContainerInfo caddy = Get(inv, "caddy");
        // 80/tcp, 443/tcp and 443/udp, each published on 0.0.0.0 and :: (shown once).
        Assert.Equal(3, caddy.Ports.Count);
        Assert.Equal(["host.example.com:80", "host.example.com:443", "host.example.com:443/udp"], ContainerDisplay.Ports(caddy, "host.example.com"));
        ContainerInfo mail = Get(inv, "mailserver");
        Assert.Equal([25, 465, 587, 993], mail.Ports.Select(p => p.HostPort));
        ContainerInfo gitea = Get(inv, "gitea");
        PortMapping ssh = Assert.Single(gitea.Ports);
        Assert.Equal((22, 2222), (ssh.HostPort, ssh.ContainerPort));
        Assert.Equal("Host port 22 → container port 2222/tcp", ContainerDisplay.PortTooltip(ssh));
        Assert.Equal(["—"], ContainerDisplay.Ports(Get(inv, "nextcloud"), "host.example.com"));
    }

    [Fact]
    public void RealHost_HealthOnlyWhenHealthcheckExists()
    {
        ContainerInventory inv = RealHost();
        Assert.Equal("Running · healthy", ContainerDisplay.Status(Get(inv, "nextcloud")));
        Assert.Equal(ContainerHealth.None, Get(inv, "caddy").Health);
        Assert.Equal("Running", ContainerDisplay.Status(Get(inv, "caddy")));
    }

    [Fact]
    public void RealHost_StatsMapToTheRightContainer()
    {
        ContainerInventory inv = RealHost();
        string[] stats = Fixture("docker29-stats.txt").Split('\n', StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal(27, stats.Length);
        foreach (ContainerInfo c in inv.Containers)
        {
            ContainerStat s = Assert.IsType<ContainerStat>(inv.StatFor(c));
            Assert.Equal(c.Id, s.Id);
        }

        // nextcloud idles at 0.01% in this capture; the old prefix match could pick another container's numbers.
        Assert.Equal(0.01, inv.StatFor(Get(inv, "nextcloud"))!.CpuPercent, 3);
    }

    [Fact]
    public void RealHost_MountsIncludeBindsWithoutNames()
    {
        ContainerInventory inv = RealHost();
        ContainerInfo caddy = Get(inv, "caddy");
        Assert.NotEmpty(caddy.Mounts);
        Assert.All(caddy.Mounts, m => Assert.Equal("bind", m.Type));
        Assert.Contains(Get(inv, "opsdesk-test").Mounts, m => m.IsVolume);
    }

    [Fact]
    public void NoRenderedFieldContainsGoPlaceholder()
    {
        List<ContainerInfo> all = [.. RealHost().Containers, .. ContainerInspectJson.Parse(Synthetic), .. ContainerInspectJson.Parse(Podman, PodNames)];
        // Old template output for a non-compose container, through the legacy line parser.
        all.AddRange(ContainerProbe.Parse(
            "@@ENGINE|docker|root|0\n@@C|abc123|/solo|nginx:1.27|sha256:x|running||0|false|0|2026-11-29T19:59:26Z|0001-01-01T00:00:00Z|unless-stopped|<no value><no value>|<no value><no value>|<no value>|<no value>||net,||0",
            "", Now).Containers);
        Assert.Equal(32, all.Count);
        foreach (ContainerInfo c in all)
            foreach (string field in ContainerDisplay.RenderedFields(c, "host.example.com"))
                Assert.DoesNotContain("<no value>", field, StringComparison.Ordinal);
        foreach (ContainerStack s in ContainerGrouping.Stacks(all))
            Assert.DoesNotContain("<no value>", ContainerDisplay.StackLine(s, 1.5, 1_000_000), StringComparison.Ordinal);
    }

    // Labels null, a stopped container whose ports exist only in HostConfig.PortBindings, a loopback-only port.
    private const string Synthetic = """
        [
          {
            "Id": "1111111111111111111111111111111111111111111111111111111111111111",
            "Name": "/nolabels",
            "Image": "sha256:aaaa",
            "RestartCount": 0,
            "State": { "Status": "exited", "ExitCode": 137, "OOMKilled": true, "StartedAt": "2026-11-30T10:00:00Z", "FinishedAt": "2026-11-30T11:00:00Z" },
            "Config": { "Image": "registry.example.com/team/tools/app:site-08c7e50", "Labels": null },
            "HostConfig": { "RestartPolicy": { "Name": "always" }, "Memory": 536870912,
                            "PortBindings": { "8080/tcp": [ { "HostIp": "", "HostPort": "8080" } ], "9000/tcp": [ { "HostIp": "127.0.0.1", "HostPort": "9000" } ], "7000/tcp": [ { "HostIp": "", "HostPort": "" } ] } },
            "NetworkSettings": { "Ports": {}, "Networks": { "bridge": {} } },
            "Mounts": null
          }
        ]
        [
          {
            "Id": "2222222222222222222222222222222222222222222222222222222222222222",
            "Name": "/second-batch",
            "Image": "sha256:bbbb",
            "State": { "Status": "running", "Health": { "Status": "starting" } },
            "Config": { "Image": "nginx", "Labels": { "com.docker.compose.project": "web" } },
            "HostConfig": {},
            "NetworkSettings": { "Ports": { "80/tcp": null } }
          }
        ]
        """;

    [Fact]
    public void Synthetic_NullLabelsStoppedPortsAndSecondArray()
    {
        List<ContainerInfo> cs = ContainerInspectJson.Parse(Synthetic);
        Assert.Equal(2, cs.Count);
        ContainerInfo c = cs[0];
        Assert.Equal("", c.Project);
        Assert.True(c.OomKilled);
        Assert.Equal(536870912, c.MemLimitBytes);
        Assert.Equal("Exited (137) · OOM", ContainerDisplay.Status(c));
        Assert.Equal([8080, 9000], c.Ports.Select(p => p.HostPort));
        Assert.True(c.Ports[1].IsLoopbackOnly);
        Assert.Equal("127.0.0.1:9000", ContainerDisplay.PortText(c.Ports[1], "h"));
        Assert.Empty(c.Mounts);
        Assert.Equal("registry.example.com/…/app:site-08c7e50", ContainerDisplay.Image(c, 40));

        ContainerInfo second = cs[1];
        Assert.Equal("Running · starting", ContainerDisplay.Status(second));
        Assert.Equal("stack: web", ContainerDisplay.Secondary(second));
        Assert.Equal("nginx:latest", second.ImageTag);
        Assert.Empty(second.Ports);
    }

    private static readonly Dictionary<string, string> PodNames = new() { ["podabc"] = "blog" };

    // podman inspect: no leading slash on Name, Healthcheck on older versions, Pod id, ImageName, empty HostIp.
    private const string Podman = """
        [
          {
            "Id": "3333333333333333333333333333333333333333333333333333333333333333",
            "Name": "blog-web",
            "Image": "4444",
            "ImageName": "docker.io/library/ghost:5",
            "Pod": "podabc",
            "RestartCount": 2,
            "State": { "Status": "running", "Healthcheck": { "Status": "unhealthy" }, "StartedAt": "2026-11-30T10:00:00.123456789+00:00" },
            "Config": { "Labels": { "io.podman.compose.service": "web" } },
            "HostConfig": { "RestartPolicy": { "Name": "unless-stopped" }, "PortBindings": {} },
            "NetworkSettings": { "Ports": { "2368/tcp": [ { "HostIp": "", "HostPort": "2368" } ] }, "Networks": { "podman": {} } },
            "Mounts": [ { "Type": "volume", "Name": "ghost_content", "Source": "/home/u/.local/share/containers/storage/volumes/ghost_content/_data", "Destination": "/var/lib/ghost/content" } ]
          },
          {
            "Id": "5555555555555555555555555555555555555555555555555555555555555555",
            "Name": "app-db",
            "Image": "6666",
            "ImageName": "docker.io/library/postgres:17",
            "State": { "Status": "configured" },
            "Config": { "Labels": { "io.podman.compose.project": "app", "io.podman.compose.service": "db" } },
            "NetworkSettings": { "Ports": {} }
          }
        ]
        """;

    [Fact]
    public void Podman_PodsComposeLabelsAndHealthcheck()
    {
        List<ContainerInfo> cs = ContainerInspectJson.Parse(Podman, PodNames);
        Assert.Equal(2, cs.Count);
        ContainerInfo web = cs[0];
        Assert.Equal("blog-web", web.Name);
        Assert.Equal("blog", web.Project);
        Assert.Equal("service: web · stack: blog", ContainerDisplay.Secondary(web));
        Assert.Equal(ContainerHealth.Unhealthy, web.Health);
        Assert.Equal("docker.io/library/ghost:5", web.Image);
        Assert.Equal("h:2368", ContainerDisplay.PortText(Assert.Single(web.Ports), "h"));
        Assert.Equal("ghost_content", Assert.Single(web.Mounts).Source);
        Assert.NotNull(web.StartedAt);

        ContainerInfo db = cs[1];
        Assert.Equal("app", db.Project);
        Assert.Equal(ContainerRunState.Created, db.State);

        Assert.Equal(["app", "blog"], ContainerGrouping.Stacks(cs).Select(s => s.Name));
    }

    [Fact]
    public void ProbeOutput_PodLinesFeedProjectNames()
    {
        ContainerInventory inv = ContainerProbe.Parse("@@ENGINE|podman|u|1000\n@@HOST|4|8000000000\n@@JSON-BEGIN\n" + Podman + "\n@@JSON-END\n@@POD|podabc|blog\n", "", Now);
        Assert.Equal(ContainerRuntime.Podman, inv.Runtime);
        Assert.Equal("blog", inv.Containers.Single(c => c.Name == "blog-web").Project);
    }

    [Fact]
    public void ProbeOutput_TruncatedJsonKeepsWhatParsed()
    {
        string json = Fixture("docker29-inspect.json");
        ContainerInventory inv = ContainerProbe.Parse("@@ENGINE|docker|root|0\n@@JSON-BEGIN\n" + json[..(json.Length / 2)], "", Now);
        Assert.True(inv.Ok);
        Assert.Empty(inv.Containers);
    }

    [Theory]
    [InlineData("registry.example.com/team/opsdesk:site", 36, "registry.example.com/…/opsdesk:site")]
    [InlineData("nginx:1.27", 30, "nginx:1.27")]
    public void MiddleTruncate_KeepsRegistryAndTag(string input, int max, string expected)
    {
        Assert.Equal(expected, ContainerFormat.MiddleTruncate(input, max));
    }

    [Fact]
    public void MiddleTruncate_LongNameWithoutSlashes()
    {
        string got = ContainerFormat.MiddleTruncate("averyveryverylongimagenamewithoutslashes:tag", 20);
        Assert.Equal(20, got.Length);
        Assert.StartsWith("averyvery", got);
        Assert.EndsWith("hes:tag", got);
        Assert.Contains("…", got);
    }

    [Fact]
    public void Clean_RemovesPlaceholder()
    {
        Assert.Equal("", ContainerFormat.Clean("<no value><no value>"));
        Assert.Equal("umami", ContainerFormat.Clean("umami<no value>"));
        Assert.Equal("", ContainerFormat.Clean(null));
    }
}
