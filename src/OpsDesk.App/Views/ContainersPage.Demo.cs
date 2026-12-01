#if DEBUG
using OpsDesk.Core.Containers;

namespace OpsDesk.App.Views;

/// <summary>DEBUG-only synthetic container states (no SSH). Set OPSDESK_DEBUG_CONTAINERS=scenario to apply one to the first host.</summary>
public sealed partial class ContainersPage
{
    internal static readonly string[] DemoScenarios =
        ["mixed", "unhealthy", "restartloop", "oom", "exited", "updates", "stackfail", "elevation", "podman", "noruntime"];

    private static void ApplyDemoFromEnvironment()
    {
        string? s = Environment.GetEnvironmentVariable("OPSDESK_DEBUG_CONTAINERS");
        if (string.IsNullOrWhiteSpace(s) || App.ViewModel.AllHosts.FirstOrDefault() is not { } h) return;
        ApplyDemo(h.Id, s.Trim().ToLowerInvariant());
    }

    internal static void ApplyDemo(Guid hostId, string scenario)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        ContainerRuntime rt = scenario == "podman" ? ContainerRuntime.Podman : ContainerRuntime.Docker;
        var host = new HostResources(8, 32L * 1000 * 1000 * 1000);

        ContainerInventory Inv(IReadOnlyList<ContainerInfo> cs, IReadOnlyList<ContainerStat> st, InventoryError err = InventoryError.None, ContainerRuntime r = ContainerRuntime.Docker) =>
            new(r, "demo", false, err, err == InventoryError.None ? "" : "demo", host, cs, st, DemoImages(cs), [new VolumeInfo("demo_data", "local", "/var/lib/docker/volumes/demo_data/_data", 2_400_000_000), new VolumeInfo("orphan_vol", "local", "/var/lib/docker/volumes/orphan_vol/_data", 800_000_000)],
                [new NetworkInfo("bridge", "bridge", "local", ["172.17.0.0/16"]), new NetworkInfo("demo_default", "bridge", "local", ["172.20.0.0/16"])], now); // allowlist: Docker default subnets (demo data)

        ContainerInfo C(string name, string project, string service, ContainerRunState state = ContainerRunState.Running, ContainerHealth health = ContainerHealth.None,
            int exit = 0, bool oom = false, int restarts = 0, string policy = "unless-stopped", string image = "example.com/demo/app:1.0", long limit = 0, int port = 0) =>
            new(name + "0123456789ab", name, image, "sha256:" + name.PadRight(12, 'a'), state, health, exit, oom, restarts, now.AddHours(-5), state == ContainerRunState.Running ? null : now.AddMinutes(-4),
                policy, project, service, project.Length > 0 ? "/opt/" + project : "", project.Length > 0 ? "/opt/" + project + "/compose.yaml" : "",
                port > 0 ? [new PortMapping("0.0.0.0", port, 80, "tcp")] : [], project.Length > 0 ? [project + "_default"] : ["bridge"], [], limit);

        ContainerStat S(ContainerInfo c, double cpu, long mem) => new(c.Id, cpu, mem, 1_200_000, 800_000, 300_000, 100_000, 12);

        var web = C("web-1", "demo", "web", health: ContainerHealth.Healthy, port: 8080);
        var db = C("db-1", "demo", "db", image: "example.com/demo/postgres:16", limit: 512L * 1000 * 1000);
        var cache = C("cache-1", "demo", "cache", image: "example.com/demo/redis:7");
        var tool = C("standalone-tool", "", "");
        List<ContainerInfo> cs = [web, db, cache, tool];
        List<ContainerStat> st = [S(web, 120, 236_900_000), S(db, 340, 300_000_000), S(cache, 8, 20_000_000), S(tool, 1, 12_000_000)];
        IEnumerable<string>? upd = null;
        string label = "Demo fleet · " + scenario;

        switch (scenario)
        {
            case "unhealthy": cs[0] = C("web-1", "demo", "web", health: ContainerHealth.Unhealthy, port: 8080); break;
            case "restartloop": cs[0] = C("web-1", "demo", "web", ContainerRunState.Restarting, restarts: 7, port: 8080); break;
            case "oom": cs[1] = C("db-1", "demo", "db", ContainerRunState.Exited, exit: 137, oom: true, restarts: 1, image: "example.com/demo/postgres:16", limit: 512L * 1000 * 1000); break;
            case "exited": cs[2] = C("cache-1", "demo", "cache", ContainerRunState.Exited, exit: 1, image: "example.com/demo/redis:7"); break;
            case "updates":
            case "stackfail": upd = ["example.com/demo/app:1.0", "example.com/demo/redis:7"]; break;
        }

        ContainerInventory inv = scenario switch
        {
            "elevation" => Inv([], [], InventoryError.NeedsElevation),
            "noruntime" => Inv([], [], InventoryError.NotInstalled, ContainerRuntime.None),
            "podman" => Inv(cs, st, r: ContainerRuntime.Podman),
            _ => Inv(cs, st)
        };

        App.Containers.SetDemo(hostId, label, inv, upd);
    }

    private static IReadOnlyList<ImageInfo> DemoImages(IReadOnlyList<ContainerInfo> cs) =>
        cs.Select(c => c.Image).Distinct().Select(i => new ImageInfo("sha256:" + i.GetHashCode().ToString("x8").PadRight(12, '0'), 150_000_000, DateTimeOffset.UtcNow.AddDays(-20), [i], []))
            .Append(new ImageInfo("sha256:dangling00000", 90_000_000, DateTimeOffset.UtcNow.AddDays(-40), [], [])).ToList();
}
#endif
