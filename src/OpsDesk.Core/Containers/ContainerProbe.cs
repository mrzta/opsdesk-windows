using System.Globalization;
using System.Text.RegularExpressions;

namespace OpsDesk.Core.Containers;

/// <summary>
/// One batched, read-only script per host: engine, host size, every container (inspect), stats, images, volumes and networks.
/// Every line is tagged (@@) except the container inspect JSON, which sits between @@JSON-BEGIN and @@JSON-END. Works for docker and podman (rootless or rootful).
/// </summary>
public static partial class ContainerProbe
{
    public static readonly string Inventory = Lf("""
        E=docker
        if ! command -v docker >/dev/null 2>&1; then
          if command -v podman >/dev/null 2>&1; then E=podman; else echo "@@ENGINE|none|$(id -un)|$(id -u)"; exit 0; fi
        fi
        echo "@@ENGINE|$E|$(id -un)|$(id -u)"
        echo "@@HOST|$(nproc 2>/dev/null || echo 1)|$(awk '/^MemTotal/{print $2*1024}' /proc/meminfo 2>/dev/null)"
        ids=$($E ps -aq --no-trunc 2>&1 </dev/null); rc=$?
        if [ $rc -ne 0 ]; then printf '@@ERR|%s\n' "$(printf '%s' "$ids" | tr '\n|' '  ' | cut -c1-300)"; exit 0; fi
        if [ -n "$ids" ]; then
          # Raw JSON, not --format: Docker 29 templates fail a whole container on any missing field (no healthcheck, bind mounts).
          echo "@@JSON-BEGIN"
          printf '%s\n' "$ids" | xargs $E inspect 2>/dev/null
          echo "@@JSON-END"
          [ "$E" = podman ] && $E ps -a --no-trunc --format '@@POD|{{.ID}}|{{.PodName}}' 2>/dev/null </dev/null
        fi
        $E stats --no-stream --no-trunc --format '@@S|{{.ID}}|{{.CPUPerc}}|{{.MemUsage}}|{{.NetIO}}|{{.BlockIO}}|{{.PIDs}}' 2>/dev/null </dev/null
        $E image ls -q --no-trunc 2>/dev/null </dev/null | sort -u | xargs -r $E image inspect --format '@@I|{{.Id}}|{{.Size}}|{{.Created}}|{{join .RepoTags ","}}|{{join .RepoDigests ","}}' 2>/dev/null
        $E volume ls -q 2>/dev/null </dev/null | xargs -r $E volume inspect --format '@@V|{{.Name}}|{{.Driver}}|{{.Mountpoint}}' 2>/dev/null
        if [ "$E" = podman ]; then
          nfmt='@@N|{{.Name}}|{{.Driver}}||{{range .Subnets}}{{.Subnet}} {{end}}'
        else
          nfmt='@@N|{{.Name}}|{{.Driver}}|{{.Scope}}|{{range .IPAM.Config}}{{.Subnet}} {{end}}'
        fi
        $E network ls -q 2>/dev/null </dev/null | xargs -r $E network inspect --format "$nfmt" 2>/dev/null
        """);

    /// <summary>Slower than the inventory (walks every volume), so it runs on demand: disk usage per category and per-volume sizes.</summary>
    public static readonly string DiskScan = Lf("""
        E=docker
        command -v docker >/dev/null 2>&1 || { command -v podman >/dev/null 2>&1 && E=podman; }
        $E system df --format '@@DF|{{.Type}}|{{.TotalCount}}|{{.Active}}|{{.Size}}|{{.Reclaimable}}' 2>/dev/null </dev/null
        $E system df -v 2>/dev/null </dev/null | awk '/^Local Volumes space usage/{f=1;next} f&&/^$/{f=0} f&&NF>=3&&$1!="VOLUME"{print "@@VS|"$1"|"$2"|"$3}'
        """);

    private static string Lf(string s) => s.Replace("\r\n", "\n");

    public static ContainerInventory Parse(string? output, string? stdErr, DateTimeOffset now)
    {
        string text = output ?? "";
        if (text.Length > 16_000_000) text = text[..16_000_000];
        string json = "";
        int jb = text.IndexOf("@@JSON-BEGIN", StringComparison.Ordinal);
        if (jb >= 0)
        {
            int start = text.IndexOf('\n', jb);
            int je = text.IndexOf("@@JSON-END", jb, StringComparison.Ordinal);
            if (start >= 0)
            {
                int end = je >= 0 ? je : text.Length;
                if (end > start) json = text[start..end];
                text = text[..jb] + (je >= 0 ? text[je..] : "");
            }
        }

        var pods = new Dictionary<string, string>(StringComparer.Ordinal);
        var runtime = ContainerRuntime.None;
        string user = "";
        bool root = false;
        var host = new HostResources(1, 0);
        string? err = null;
        bool sawEngine = false;
        var containers = new List<ContainerInfo>();
        var stats = new List<ContainerStat>();
        var images = new List<ImageInfo>();
        var volumes = new List<VolumeInfo>();
        var networks = new List<NetworkInfo>();

        foreach (string raw in text.Split('\n').Take(60_000))
        {
            string line = raw.TrimEnd('\r');
            if (!line.StartsWith("@@", StringComparison.Ordinal)) continue;
            string[] f = line.Split('|');
            switch (f[0])
            {
                case "@@ENGINE" when f.Length >= 4:
                    sawEngine = true;
                    runtime = f[1] switch { "docker" => ContainerRuntime.Docker, "podman" => ContainerRuntime.Podman, _ => ContainerRuntime.None };
                    user = f[2];
                    root = f[3] == "0";
                    break;
                case "@@HOST" when f.Length >= 3:
                    host = new HostResources(Math.Max(1, Int(f[1], 1)), Math.Max(0, Long(f[2])));
                    break;
                case "@@ERR":
                    err = f.Length > 1 ? string.Join('|', f.Skip(1)) : "engine query failed";
                    break;
                case "@@C" when f.Length >= 21 && ParseContainer(f) is { } c:
                    containers.Add(c);
                    break;
                case "@@POD" when f.Length >= 3 && f[1].Length > 0:
                    pods[f[1]] = ContainerFormat.Clean(f[2]);
                    break;
                case "@@S" when f.Length >= 7:
                    stats.Add(ParseStat(f));
                    break;
                case "@@I" when f.Length >= 6:
                    images.Add(new ImageInfo(ContainerFormat.StripSha(f[1]), Long(f[2]), Time(f[3]), SplitList(f[4]), SplitList(f[5])));
                    break;
                case "@@V" when f.Length >= 4:
                    volumes.Add(new VolumeInfo(f[1], f[2], f[3]));
                    break;
                case "@@N" when f.Length >= 5:
                    networks.Add(new NetworkInfo(f[1], f[2], f[3], f[4].Split(' ', StringSplitOptions.RemoveEmptyEntries)));
                    break;
            }
        }

        if (!sawEngine)
            return ContainerInventory.Empty with
            {
                Error = InventoryError.Other,
                ErrorText = string.IsNullOrWhiteSpace(stdErr) ? "No answer from the host." : stdErr.Trim(),
                CapturedAt = now
            };

        if (runtime == ContainerRuntime.None)
            return ContainerInventory.Empty with { Error = InventoryError.NotInstalled, ErrorText = "Docker or Podman is not installed.", User = user, CapturedAt = now };

        if (err is not null)
            return new ContainerInventory(runtime, user, root, Classify(err), err, host, [], [], [], [], [], now);

        if (json.Length > 0)
        {
            var seen = new HashSet<string>(containers.Select(c => c.Id), StringComparer.Ordinal);
            foreach (ContainerInfo c in ContainerInspectJson.Parse(json, pods))
                if (seen.Add(c.Id)) containers.Add(c);
        }

        // Images are keyed by ID, so one image with many tags counts once.
        List<ImageInfo> unique = images.GroupBy(i => i.Id).Select(g => g.First()).ToList();
        return new ContainerInventory(runtime, user, root, InventoryError.None, "", host, containers, stats, unique, volumes, networks, now);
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
        var cats = new List<DiskCategory>();
        var vols = new List<VolumeInfo>();
        foreach (string raw in (output ?? "").Split('\n'))
        {
            string[] f = raw.TrimEnd('\r').Split('|');
            if (f[0] == "@@DF" && f.Length >= 6)
                cats.Add(new DiskCategory(f[1], Int(f[2], 0), Int(f[3], 0), ContainerFormat.ParseBytes(f[4]), ContainerFormat.ParseBytes(ReclaimableToken(f[5]))));
            else if (f[0] == "@@VS" && f.Length >= 4)
                vols.Add(new VolumeInfo(f[1], "", "", ContainerFormat.ParseBytes(f[3]), Int(f[2], 0)));
        }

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

    public static ContainerRunState State(string s) => s.Trim().ToLowerInvariant() switch
    {
        "running" => ContainerRunState.Running,
        "exited" or "stopped" => ContainerRunState.Exited,
        "restarting" => ContainerRunState.Restarting,
        "paused" => ContainerRunState.Paused,
        "created" or "configured" => ContainerRunState.Created,
        "dead" or "removing" => ContainerRunState.Dead,
        _ => ContainerRunState.Unknown
    };

    private static ContainerHealth Health(string s) => s.Trim().ToLowerInvariant() switch
    {
        "healthy" => ContainerHealth.Healthy,
        "unhealthy" => ContainerHealth.Unhealthy,
        "starting" => ContainerHealth.Starting,
        _ => ContainerHealth.None
    };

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
