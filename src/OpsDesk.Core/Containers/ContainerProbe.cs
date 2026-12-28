using System.Globalization;
using System.Text.RegularExpressions;
using System.Text.Json;
using OpsDesk.Core.NativeInterop;

namespace OpsDesk.Core.Containers;

/// <summary>
/// One batched, read-only script per host: engine, host size, every container (inspect), stats, images, volumes and networks.
/// Every line is tagged (@@) except the container inspect JSON, which sits between @@JSON-BEGIN and @@JSON-END. Works for docker and podman (rootless or rootful).
/// </summary>
public static partial class ContainerProbe
{
    public static readonly string Inventory = RustCore.ContainerInventoryScript;

    /// <summary>Slower than the inventory (walks every volume), so it runs on demand: disk usage per category and per-volume sizes.</summary>
    public static readonly string DiskScan = RustCore.ContainerDiskScript;

    private static string Lf(string s) => s.Replace("\r\n", "\n");

    public static ContainerInventory Parse(string? output, string? stdErr, DateTimeOffset now)
    {
        string native = RustCore.ContainerParseInventory(output ?? "", stdErr);
        using JsonDocument doc = JsonDocument.Parse(native);
        JsonElement r = doc.RootElement;
        ContainerRuntime runtime = r.GetProperty("runtime").GetString() switch
        {
            "docker" => ContainerRuntime.Docker,
            "podman" => ContainerRuntime.Podman,
            _ => ContainerRuntime.None
        };
        var hostJson = r.GetProperty("host");
        var host = new HostResources(hostJson.GetProperty("cores").GetInt32(), hostJson.GetProperty("mem_total_bytes").GetInt64());
        InventoryError error = r.GetProperty("error").GetString() switch
        {
            "not_installed" => InventoryError.NotInstalled,
            "needs_elevation" => InventoryError.NeedsElevation,
            "daemon_down" => InventoryError.DaemonDown,
            "other" => InventoryError.Other,
            _ => InventoryError.None
        };
        var containers = r.GetProperty("containers").EnumerateArray().Select(ParseNativeContainer).ToList();
        var stats = r.GetProperty("stats").EnumerateArray().Select(i => new ContainerStat(
            i.GetProperty("id").GetString() ?? "", i.GetProperty("cpu_percent").GetDouble(),
            i.GetProperty("mem_bytes").GetInt64(), i.GetProperty("net_rx_bytes").GetInt64(),
            i.GetProperty("net_tx_bytes").GetInt64(), i.GetProperty("block_read_bytes").GetInt64(),
            i.GetProperty("block_write_bytes").GetInt64(), i.GetProperty("pids").GetInt32())).ToList();
        var images = r.GetProperty("images").EnumerateArray().Select(i => new ImageInfo(
            i.GetProperty("id").GetString() ?? "", i.GetProperty("size_bytes").GetInt64(),
            Time(i.GetProperty("created").GetString() ?? ""),
            i.GetProperty("tags").EnumerateArray().Select(t => t.GetString() ?? "").ToList(),
            i.GetProperty("digests").EnumerateArray().Select(d => d.GetString() ?? "").ToList())).ToList();
        var volumes = r.GetProperty("volumes").EnumerateArray().Select(i => new VolumeInfo(
            i.GetProperty("name").GetString() ?? "", i.GetProperty("driver").GetString() ?? "",
            i.GetProperty("mountpoint").GetString() ?? "")).ToList();
        var networks = r.GetProperty("networks").EnumerateArray().Select(i => new NetworkInfo(
            i.GetProperty("name").GetString() ?? "", i.GetProperty("driver").GetString() ?? "",
            i.GetProperty("scope").GetString() ?? "",
            i.GetProperty("subnets").EnumerateArray().Select(s => s.GetString() ?? "").ToList())).ToList();
        return new ContainerInventory(runtime, r.GetProperty("user").GetString() ?? "",
            r.GetProperty("root").GetBoolean(), error, r.GetProperty("error_text").GetString() ?? "",
            host, containers, stats, images, volumes, networks, now);
    }

    private static ContainerInfo ParseNativeContainer(JsonElement i)
    {
        var ports = i.GetProperty("ports").EnumerateArray().Select(p => new PortMapping(
            p.GetProperty("host_ip").GetString() ?? "0.0.0.0",
            p.GetProperty("host_port").GetInt32(),
            p.GetProperty("container_port").GetInt32(),
            p.GetProperty("proto").GetString() ?? "tcp")).ToList();
        var networks = i.GetProperty("networks").EnumerateArray().Select(n => n.GetString() ?? "").ToList();
        var mounts = i.GetProperty("mounts").EnumerateArray().Select(m => new MountInfo(
            m.GetProperty("type").GetString() ?? "bind",
            m.GetProperty("source").GetString() ?? "",
            m.GetProperty("destination").GetString() ?? "")).ToList();
        return new ContainerInfo(
            i.GetProperty("id").GetString() ?? "",
            i.GetProperty("name").GetString() ?? "",
            i.GetProperty("image").GetString() ?? "",
            i.GetProperty("image_id").GetString() ?? "",
            State(i.GetProperty("state").GetString() ?? ""),
            i.GetProperty("health").GetString() switch
            {
                "healthy" => ContainerHealth.Healthy,
                "unhealthy" => ContainerHealth.Unhealthy,
                "starting" => ContainerHealth.Starting,
                _ => ContainerHealth.None
            },
            i.GetProperty("exit_code").GetInt32(),
            i.GetProperty("oom_killed").GetBoolean(),
            i.GetProperty("restart_count").GetInt32(),
            Time(i.GetProperty("started_at").GetString() ?? ""),
            Time(i.GetProperty("finished_at").GetString() ?? ""),
            i.GetProperty("restart_policy").GetString() ?? "",
            i.GetProperty("project").GetString() ?? "",
            i.GetProperty("service").GetString() ?? "",
            i.GetProperty("working_dir").GetString() ?? "",
            i.GetProperty("config_files").GetString() ?? "",
            ports, networks, mounts,
            i.GetProperty("mem_limit_bytes").GetInt64());
    }

    public static InventoryError Classify(string error)
    {
        string e = error.ToLowerInvariant();
        if (e.Contains("permission denied") || e.Contains("got permission") || e.Contains("a password is required") || e.Contains("not in the sudoers"))
            return InventoryError.NeedsElevation;
        if (e.Contains("cannot connect to the docker daemon") || e.Contains("is the docker daemon running") || e.Contains("connection refused")
            || e.Contains("no such file or directory") && e.Contains(".sock") || e.Contains("cannot connect to podman"))
            return InventoryError.DaemonDown;
        return InventoryError.Other;
    }

    public static DiskUsageScan ParseDisk(string? output)
    {
        string native = RustCore.ContainerParseDisk(output ?? "");
        using JsonDocument doc = JsonDocument.Parse(native);
        JsonElement r = doc.RootElement;
        var cats = r.GetProperty("categories").EnumerateArray().Select(i => new DiskCategory(
            i.GetProperty("type").GetString() ?? "", i.GetProperty("total").GetInt32(),
            i.GetProperty("active").GetInt32(), i.GetProperty("size_bytes").GetInt64(),
            i.GetProperty("reclaimable_bytes").GetInt64())).ToList();
        var vols = r.GetProperty("volumes").EnumerateArray().Select(i => new VolumeInfo(
            i.GetProperty("name").GetString() ?? "", "", "",
            i.GetProperty("size_bytes").GetInt64(), i.GetProperty("links").GetInt32())).ToList();
        return new DiskUsageScan(cats, vols);
    }

    // "1.2GB (99%)" → "1.2GB"
    private static string ReclaimableToken(string s) => s.Trim().Split(' ', 2)[0];

    private static ContainerInfo? ParseContainer(string[] f)
    {
        string name = f[2].TrimStart('/');
        if (name.Length == 0) return null;
        return new ContainerInfo(
            f[1], name, f[3], ContainerFormat.StripSha(f[4]), State(f[5]), Health(f[6]), Int(f[7], 0), f[8] == "true", Int(f[9], 0),
            Time(f[10]), Time(f[11]), ContainerFormat.Clean(f[12]), ContainerFormat.Clean(f[13]), ContainerFormat.Clean(f[14]), ContainerFormat.Clean(f[15]), ContainerFormat.Clean(f[16]), Ports(f[17]),
            SplitList(f[18]), Mounts(f[19]), Math.Max(0, Long(f[20])));
    }

    private static ContainerStat ParseStat(string[] f)
    {
        (long used, _) = Pair(f[3]);
        (long rx, long tx) = Pair(f[4]);
        (long br, long bw) = Pair(f[5]);
        double cpu = double.TryParse(f[2].Trim().TrimEnd('%'), NumberStyles.Float, CultureInfo.InvariantCulture, out double c) ? c : 0;
        return new ContainerStat(f[1], cpu, used, rx, tx, br, bw, Int(f[6], 0));
    }

    private static (long A, long B) Pair(string s)
    {
        string[] p = s.Split('/');
        return (ContainerFormat.ParseBytes(p[0]), p.Length > 1 ? ContainerFormat.ParseBytes(p[1]) : 0);
    }

    public static ContainerRunState State(string s)
    {
        string state = RustCore.ContainerState(s) ?? "unknown";
        return state switch
        {
            "running" => ContainerRunState.Running,
            "exited" => ContainerRunState.Exited,
            "restarting" => ContainerRunState.Restarting,
            "paused" => ContainerRunState.Paused,
            "created" => ContainerRunState.Created,
            "dead" => ContainerRunState.Dead,
            _ => ContainerRunState.Unknown
        };
    }

    private static ContainerHealth Health(string s)
    {
        string health = RustCore.ContainerHealth(s) ?? "none";
        return health switch
        {
            "healthy" => ContainerHealth.Healthy,
            "unhealthy" => ContainerHealth.Unhealthy,
            "starting" => ContainerHealth.Starting,
            _ => ContainerHealth.None
        };
    }

    private static List<PortMapping> Ports(string s)
    {
        var list = new List<PortMapping>();
        foreach (string item in SplitList(s))
        {
            string[] p = item.Split('~');
            if (p.Length < 3 || !int.TryParse(p[1], NumberStyles.Integer, CultureInfo.InvariantCulture, out int hostPort) || hostPort <= 0) continue;
            string[] cp = p[2].Split('/');
            if (!int.TryParse(cp[0], NumberStyles.Integer, CultureInfo.InvariantCulture, out int containerPort)) continue;
            var m = new PortMapping(p[0], hostPort, containerPort, cp.Length > 1 ? cp[1] : "tcp");
            // 0.0.0.0 and :: publish the same port twice; show one.
            if (!list.Any(x => x.HostPort == m.HostPort && x.ContainerPort == m.ContainerPort && x.Proto == m.Proto)) list.Add(m);
        }

        return list.OrderBy(x => x.HostPort).ToList();
    }

    private static List<MountInfo> Mounts(string s)
    {
        var list = new List<MountInfo>();
        foreach (string item in SplitList(s))
        {
            string[] p = item.Split('~');
            if (p.Length >= 3) list.Add(new MountInfo(p[0], p[1], p[2]));
        }

        return list;
    }

    private static List<string> SplitList(string s) =>
        s.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();

    [GeneratedRegex(@"(\.\d{7})\d+")]
    private static partial Regex ExtraFraction();

    /// <summary>Parses docker's nanosecond timestamps; the zero time becomes null.</summary>
    public static DateTimeOffset? Time(string s)
    {
        string t = s.Trim();
        if (t.Length == 0 || t.StartsWith("0001-01-01", StringComparison.Ordinal)) return null;
        t = ExtraFraction().Replace(t, "$1");
        return DateTimeOffset.TryParse(t, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out DateTimeOffset d) ? d : null;
    }

    private static int Int(string s, int fallback) => int.TryParse(s.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int v) ? v : fallback;

    private static long Long(string s) => long.TryParse(s.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out long v) ? v : 0;
}
