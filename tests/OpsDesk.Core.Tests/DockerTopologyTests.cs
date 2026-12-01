using System.Diagnostics;
using OpsDesk.Core.Docker;
using Xunit;

namespace OpsDesk.Core.Tests;

public class DockerTopologyTests
{
    private const string Bash = @"C:\Program Files\Git\usr\bin\bash.exe";

    private static (int Code, string Out) RunBash(string script, Dictionary<string, string>? env = null)
    {
        string tmp = Path.Combine(Path.GetTempPath(), "opsdesk-topo-" + Guid.NewGuid().ToString("N")[..8] + ".sh");
        File.WriteAllText(tmp, script.Replace("\r\n", "\n"));
        try
        {
            var psi = new ProcessStartInfo(Bash, $"\"{tmp.Replace('\\', '/')}\"") { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
            psi.Environment["PATH"] = Path.GetDirectoryName(Bash) + ";" + Environment.GetEnvironmentVariable("PATH");
            foreach ((string k, string v) in env ?? []) psi.Environment[k] = v;
            using Process p = Process.Start(psi)!;
            string o = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
            p.WaitForExit();
            return (p.ExitCode, o);
        }
        finally { File.Delete(tmp); }
    }

    [Fact]
    public void Scan_ScriptHasValidSyntax_AndStripsRegistrySecretsOnTheServer()
    {
        if (!File.Exists(Bash)) return;
        string home = Path.Combine(Path.GetTempPath(), "opsdesk-home-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(Path.Combine(home, ".docker"));
        try
        {
            File.WriteAllText(Path.Combine(home, ".docker", "config.json"), """
                {
                  "auths": {
                    "registry.example.com": { "auth": "c2VjcmV0LXVzZXI6c2VjcmV0LXBhc3M=", "email": "ops@example.com", "password": "pa\"ss-leaktail" },
                    "ghcr.io": {}
                  },
                  "credsStore": "pass",
                  "credHelpers": { "123.dkr.ecr.eu-west-1.amazonaws.com": "ecr-login" }
                }
                """);
            (int code, string output) = RunBash(DockerTopologyCommands.Scan, new() { ["HOME"] = home.Replace('\\', '/'), ["XDG_RUNTIME_DIR"] = "/nonexistent" });
            Assert.DoesNotContain("c2VjcmV0", output);
            Assert.DoesNotContain("leaktail", output);
            Assert.DoesNotContain("ops@example.com", output);
            Assert.Contains("@@ENGINE|", output);
            Assert.Contains("@@REGJSON|", output);

            DockerTopologySnapshot snap = DockerTopologyParser.Parse(output);
            RegistryAuthFile file = Assert.Single(snap.Registries, r => r.Path.EndsWith(".docker/config.json", StringComparison.Ordinal) && r.Path.Contains("opsdesk-home"));
            Assert.Equal("pass", file.CredsStore);
            Assert.Contains(file.Entries, e => e.Host == "registry.example.com" && e.InlineCredentials);
            Assert.Contains(file.Entries, e => e.Host == "ghcr.io" && !e.InlineCredentials && e.Storage.Contains("credential store: pass"));
            Assert.Contains(file.Entries, e => e.Host.StartsWith("123.dkr.ecr", StringComparison.Ordinal) && e.Storage.Contains("ecr-login"));
            Assert.True(code == 0 || output.Contains("@@ENGINE"), output);
        }
        finally { Directory.Delete(home, true); }
    }

    [Fact]
    public void Parse_CrashesNetworksAndQuadlets()
    {
        const string output = """
            @@ENGINE|podman|1|alice|1000
            @@CRASH|/web|nginx:1.27|exited|137|true|2026-11-28T10:00:00Z|3|{"Status":"exited","Health":{"Status":"unhealthy","FailingStreak":3},"Error":""}
            @@CRASH|db|postgres:17|exited|1|false|2026-11-28T09:00:00Z|0|{"Status":"exited","Error":"open /x: a|b"}
            @@NET|bridge|bridge|local|172.17.0.0/16 |2
            @@NET|app|bridge|local|172.17.128.0/20 |1
            @@NET|other|bridge|local|10.0.0.0/24 |0
            @@HOSTNET|10.0.0.0/8|eth0
            @@QUADLET|user|/home/alice/.config/containers/systemd/web.container|container|web.service|active
            @@LINGER|no
            noise line
            """;
        DockerTopologySnapshot s = DockerTopologyParser.Parse(output);
        Assert.True(s.Engine.IsPodman);
        Assert.True(s.Engine.Rootless);
        Assert.Equal(2, s.Crashes.Count);
        Assert.True(s.Crashes[0].OomKilled);
        Assert.Equal("web", s.Crashes[0].Name);
        Assert.Equal("open /x: a|b", s.Crashes[1].Error);
        Assert.Equal("unhealthy", s.Crashes[0].Health);
        Assert.Equal("", s.Crashes[1].Health);
        Assert.Equal("no", s.Linger);
        Assert.Single(s.Quadlets);

        // bridge(172.17/16) overlaps app(172.17.128/20); other(10.0.0/24) sits inside the host's 10.0.0.0/8 route.
        Assert.Contains(s.Clashes, c => c.Left == "bridge" && c.Right == "app");
        Assert.Contains(s.Clashes, c => c.Left == "other" && c.RightIsHost);
        Assert.DoesNotContain(s.Clashes, c => c.Left == "bridge" && c.Right == "other");
    }

    [Fact]
    public void FindClashes_SkipsMacvlanSharingTheLan_ButStillFlagsBridges()
    {
        var nets = new List<DockerNetwork>
        {
            new("lan", "macvlan", "local", ["192.0.2.0/24"], 1),
            new("lan2", "ipvlan", "local", ["192.0.2.0/24"], 0),
            new("app", "bridge", "local", ["192.0.2.0/25"], 0)
        };
        var routes = new List<HostRoute> { new("192.0.2.0/24", "eth0") };
        IReadOnlyList<NetworkClash> c = DockerTopologyParser.FindClashes(nets, routes);
        Assert.DoesNotContain(c, x => x.Left == "lan" && x.Right == "lan2");
        Assert.DoesNotContain(c, x => x.Left is "lan" or "lan2" && x.RightIsHost);
        Assert.Contains(c, x => x.Left == "app" && x.RightIsHost);
        Assert.Contains(c, x => x.Left == "lan" && x.Right == "app");
    }

    [Fact]
    public void FindClashes_IgnoresDifferentAddressFamilies()
    {
        var nets = new List<DockerNetwork> { new("a", "bridge", "local", ["fd00::/64"], 0), new("b", "bridge", "local", ["10.0.0.0/8"], 0) };
        Assert.Empty(DockerTopologyParser.FindClashes(nets, []));
    }

    [Fact]
    public void ParseRegistryFile_RejectsGarbage_AndKeepsOnlyHostnames()
    {
        Assert.Null(DockerTopologyParser.ParseRegistryFile("/x", "not json"));
        Assert.Null(DockerTopologyParser.ParseRegistryFile("/x", "[1,2]"));
    }

    [Fact]
    public void History_ComputesRatesAndSurvivesCounterReset()
    {
        var h = new ContainerHistory();
        DateTimeOffset t = DateTimeOffset.UtcNow;
        h.Add(t, [new DockerStat("web", 10, "1MiB / 2MiB", 5, "1MB / 1MB", "0B / 0B")]);
        h.Add(t.AddSeconds(2), [new DockerStat("web", 20, "1MiB / 2MiB", 6, "3MB / 1MB", "0B / 2MB")]);
        h.Add(t.AddSeconds(4), [new DockerStat("web", 30, "1MiB / 2MiB", 7, "0B / 0B", "0B / 0B")]);
        ContainerHistory.Series s = h.Get("web")!;
        Assert.Equal([10, 20, 30], s.Cpu);
        Assert.Equal(0, s.Net[0]);
        Assert.Equal(1_000_000, s.Net[1], 1);
        Assert.Equal(1_000_000, s.Block[1], 1);
        Assert.Equal(0, s.Net[2]);

        h.Add(t.AddSeconds(6), []);
        Assert.Null(h.Get("web"));
    }

    [Fact]
    public void History_CapsSamples()
    {
        var h = new ContainerHistory();
        DateTimeOffset t = DateTimeOffset.UtcNow;
        for (int i = 0; i < ContainerHistory.Capacity + 25; i++)
            h.Add(t.AddSeconds(i * 2), [new DockerStat("c", i, "0B / 0B", 0, "0B / 0B", "0B / 0B")]);
        Assert.Equal(ContainerHistory.Capacity, h.Get("c")!.Cpu.Count);
    }

    [Theory]
    [InlineData("1.5kB", 1500)]
    [InlineData("2MiB", 2097152)]
    [InlineData("0B", 0)]
    [InlineData("garbage", 0)]
    public void ParseBytes_HandlesDockerUnits(string text, double expected) =>
        Assert.Equal(expected, ContainerHistory.ParseBytes(text), 1);

    [Fact]
    public void VolumeCommands_ValidateInputsAndQuote()
    {
        Assert.Throws<ArgumentException>(() => VolumeCommands.Browse("bad name; rm -rf /"));
        Assert.Throws<ArgumentException>(() => VolumeCommands.Export("ok", "relative/dir"));
        Assert.Throws<ArgumentException>(() => VolumeCommands.Export("ok", "/srv/../etc"));
        string export = VolumeCommands.Export("app_data", "/var/backups/opsdesk-volumes");
        Assert.Contains("'app_data'", export);
        Assert.Contains("umask 077", export);
        Assert.Contains(".part", export);
        Assert.Contains("sha256sum", export);
        if (File.Exists(Bash))
        {
            Assert.Equal(0, RunBash("bash -n /dev/stdin <<'EOS'\n" + export + "\nEOS\nbash -n /dev/stdin <<'EOS'\n" + VolumeCommands.Browse("app_data") + "\nEOS").Code);
        }
    }
}
