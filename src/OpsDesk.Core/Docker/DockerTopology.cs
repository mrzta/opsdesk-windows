using System.Globalization;
using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using OpsDesk.Core.Connectors;

namespace OpsDesk.Core.Docker;

public sealed record EngineInfo(string Engine, bool PodmanInstalled, string User, int Uid)
{
    public bool IsPodman => Engine == "podman";
    public bool Rootless => Uid != 0;
}

public sealed record ContainerCrash(string Name, string Image, string State, int ExitCode, bool OomKilled, string FinishedAt, int Restarts, string Health, string Error);

public sealed record DockerNetwork(string Name, string Driver, string Scope, IReadOnlyList<string> Subnets, int Containers);

public sealed record HostRoute(string Subnet, string Device);

public sealed record NetworkClash(string Left, string Right, string LeftSubnet, string RightSubnet, bool RightIsHost);

public sealed record RegistryEntry(string Host, string Storage, bool InlineCredentials);

public sealed record RegistryAuthFile(string Path, string CredsStore, IReadOnlyList<RegistryEntry> Entries);

public sealed record QuadletUnit(string Scope, string File, string Kind, string Unit, string State);

public sealed record DockerTopologySnapshot(
    EngineInfo Engine,
    IReadOnlyList<ContainerCrash> Crashes,
    IReadOnlyList<DockerNetwork> Networks,
    IReadOnlyList<NetworkClash> Clashes,
    IReadOnlyList<RegistryAuthFile> Registries,
    IReadOnlyList<QuadletUnit> Quadlets,
    string Linger);

public static class DockerTopologyCommands
{
    // Makes every `docker ...` call in a script work on Podman-only hosts; OPSDESK_ENGINE tells scripts which engine they got.
    public const string EngineShim =
        "OPSDESK_ENGINE=docker; if ! command -v docker >/dev/null 2>&1 && command -v podman >/dev/null 2>&1; then docker() { podman \"$@\"; }; OPSDESK_ENGINE=podman; fi; ";

    // One round trip. Registry auth files are redacted ON THE SERVER, so credentials never reach this machine.
    public static readonly string Scan = EngineShim + """
        p=0; command -v podman >/dev/null 2>&1 && p=1
        echo "@@ENGINE|${OPSDESK_ENGINE:-docker}|$p|$(id -un)|$(id -u)"
        if command -v docker >/dev/null 2>&1; then
          docker ps -a -q --filter status=exited --filter status=dead --filter status=restarting 2>/dev/null | head -n 60 | while read -r id; do
            docker inspect --format '@@CRASH|{{.Name}}|{{.Config.Image}}|{{.State.Status}}|{{.State.ExitCode}}|{{.State.OOMKilled}}|{{.State.FinishedAt}}|{{.RestartCount}}|{{json .State}}' "$id" 2>/dev/null </dev/null
          done
          if [ "${OPSDESK_ENGINE:-docker}" = podman ]; then
            nfmt='@@NET|{{.Name}}|{{.Driver}}||{{range .Subnets}}{{.Subnet}} {{end}}|0'
          else
            nfmt='@@NET|{{.Name}}|{{.Driver}}|{{.Scope}}|{{range .IPAM.Config}}{{.Subnet}} {{end}}|{{len .Containers}}'
          fi
          docker network ls -q 2>/dev/null | while read -r id; do
            docker network inspect --format "$nfmt" "$id" 2>/dev/null </dev/null
          done
        fi
        ip -o -4 route show 2>/dev/null | awk '$1 ~ "/" && $3 !~ /^(docker|br-|veth|cni|podman)/ {print "@@HOSTNET|"$1"|"$3}'
        seen=""
        for f in "$HOME/.docker/config.json" /root/.docker/config.json "${XDG_RUNTIME_DIR:-/nonexistent}/containers/auth.json" "$HOME/.config/containers/auth.json" /run/containers/0/auth.json; do
          [ -r "$f" ] || continue
          case " $seen " in *" $f "*) continue;; esac
          seen="$seen $f"
          echo "@@REGFILE|$f"
          tr -d '\n\r' < "$f" | sed -E 's/("(auth|Auth|identitytoken|registrytoken|password|Password|username|Username|email|Email)"[[:space:]]*:[[:space:]]*)"([^"\\]|\\.)*"/\1"x"/g' | sed 's/^/@@REGJSON|/'
          echo
        done
        q_scan() {
          [ -d "$2" ] || return 0
          find "$2" -maxdepth 2 -type f \( -name '*.container' -o -name '*.volume' -o -name '*.network' -o -name '*.pod' -o -name '*.kube' \) 2>/dev/null | head -n 80 | while read -r f; do
            b=$(basename "$f"); n="${b%.*}"; e="${b##*.}"
            case "$e" in volume) u="$n-volume.service";; network) u="$n-network.service";; pod) u="$n-pod.service";; *) u="$n.service";; esac
            if [ "$1" = user ]; then s=$(systemctl --user is-active "$u" 2>/dev/null </dev/null); else s=$(systemctl is-active "$u" 2>/dev/null </dev/null); fi
            echo "@@QUADLET|$1|$f|$e|$u|${s:-unknown}"
          done
        }
        q_scan system /etc/containers/systemd
        [ "$(id -u)" = 0 ] || q_scan user "$HOME/.config/containers/systemd"
        echo "@@LINGER|$(loginctl show-user "$(id -un)" -p Linger --value 2>/dev/null || echo unknown)"
        """.Replace("\r\n", "\n");
}

public static class DockerTopologyParser
{
    public static DockerTopologySnapshot Parse(string output)
    {
        EngineInfo engine = new("docker", false, "", -1);
        var crashes = new List<ContainerCrash>();
        var nets = new List<DockerNetwork>();
        var routes = new List<HostRoute>();
        var regs = new List<RegistryAuthFile>();
        var quadlets = new List<QuadletUnit>();
        string linger = "unknown";
        string? regPath = null;

        foreach (string raw in Tagged(output))
        {
            string[] f = raw.Split('|');
            switch (f[0])
            {
                case "@@ENGINE" when f.Length >= 5:
                    engine = new EngineInfo(f[1] == "podman" ? "podman" : "docker", f[2] == "1", f[3], Int(f[4], -1));
                    break;
                case "@@CRASH" when f.Length >= 9:
                {
                    // Health and error come from {{json .State}}: Docker 29 templates fail on a missing .State.Health.
                    (string health, string error) = Containers.ContainerInspectJson.StateSummary(string.Join('|', f.Skip(8)));
                    crashes.Add(new ContainerCrash(f[1].TrimStart('/'), f[2], f[3], Int(f[4], 0), f[5].Equals("true", StringComparison.OrdinalIgnoreCase),
                        f[6], Int(f[7], 0), health, error));
                    break;
                }
                case "@@NET" when f.Length >= 6:
                    nets.Add(new DockerNetwork(f[1], f[2], f[3], f[4].Split(' ', StringSplitOptions.RemoveEmptyEntries), Int(f[5], 0)));
                    break;
                case "@@HOSTNET" when f.Length >= 3:
                    routes.Add(new HostRoute(f[1], f[2]));
                    break;
                case "@@REGFILE" when f.Length >= 2:
                    regPath = string.Join('|', f.Skip(1));
                    break;
                case "@@REGJSON" when regPath is not null:
                    RegistryAuthFile? parsed = ParseRegistryFile(regPath, raw["@@REGJSON|".Length..]);
                    if (parsed is not null) regs.Add(parsed);
                    regPath = null;
                    break;
                case "@@QUADLET" when f.Length >= 6:
                    quadlets.Add(new QuadletUnit(f[1], f[2], f[3], f[4], f[5]));
                    break;
                case "@@LINGER" when f.Length >= 2:
                    linger = f[1].Trim().ToLowerInvariant();
                    break;
            }
        }

        return new DockerTopologySnapshot(engine, crashes, nets, FindClashes(nets, routes), regs, quadlets, linger);
    }

    /// <summary>Parses a (server-redacted) docker/podman auth file; only registry hostnames and how they are stored are kept.</summary>
    public static RegistryAuthFile? ParseRegistryFile(string path, string json)
    {
        try
        {
            using JsonDocument doc = JsonDocument.Parse(json);
            if (doc.RootElement.ValueKind != JsonValueKind.Object) return null;
            JsonElement root = doc.RootElement;
            string store = root.TryGetProperty("credsStore", out JsonElement cs) && cs.ValueKind == JsonValueKind.String ? cs.GetString() ?? "" : "";
            var helpers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            if (root.TryGetProperty("credHelpers", out JsonElement ch) && ch.ValueKind == JsonValueKind.Object)
                foreach (JsonProperty p in ch.EnumerateObject())
                    if (p.Value.ValueKind == JsonValueKind.String) helpers[p.Name] = p.Value.GetString() ?? "";

            var entries = new List<RegistryEntry>();
            var hosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (root.TryGetProperty("auths", out JsonElement auths) && auths.ValueKind == JsonValueKind.Object)
            {
                foreach (JsonProperty p in auths.EnumerateObject())
                {
                    hosts.Add(p.Name);
                    bool inline = p.Value.ValueKind == JsonValueKind.Object
                        && (p.Value.TryGetProperty("auth", out _) || p.Value.TryGetProperty("identitytoken", out _) || p.Value.TryGetProperty("registrytoken", out _));
                    string storage = inline ? "credentials stored in the file (base64, not encrypted)"
                        : helpers.TryGetValue(p.Name, out string? h) ? $"credential helper: {h}"
                        : store.Length > 0 ? $"credential store: {store}" : "no stored credentials";
                    entries.Add(new RegistryEntry(p.Name, storage, inline));
                }
            }

            foreach ((string host, string helper) in helpers)
                if (hosts.Add(host)) entries.Add(new RegistryEntry(host, $"credential helper: {helper}", false));
            return new RegistryAuthFile(path, store, entries.OrderBy(e => e.Host, StringComparer.OrdinalIgnoreCase).ToList());
        }
        catch (JsonException) { return null; }
    }

    // macvlan/ipvlan networks deliberately reuse the LAN subnet, so they are not clashes with host routes or each other.
    private static bool SharesLan(DockerNetwork n) => n.Driver is "macvlan" or "ipvlan";

    public static IReadOnlyList<NetworkClash> FindClashes(IReadOnlyList<DockerNetwork> nets, IReadOnlyList<HostRoute> routes)
    {
        var clashes = new List<NetworkClash>();
        for (int i = 0; i < nets.Count; i++)
        {
            foreach (string a in nets[i].Subnets)
            {
                if (!IPNetwork.TryParse(a, out IPNetwork na)) continue;
                for (int j = i + 1; j < nets.Count; j++)
                {
                    if (SharesLan(nets[i]) && SharesLan(nets[j])) continue;
                    foreach (string b in nets[j].Subnets)
                        if (IPNetwork.TryParse(b, out IPNetwork nb) && Overlaps(na, nb))
                            clashes.Add(new NetworkClash(nets[i].Name, nets[j].Name, a, b, false));
                }

                if (SharesLan(nets[i])) continue;
                foreach (HostRoute r in routes)
                    if (IPNetwork.TryParse(r.Subnet, out IPNetwork nr) && Overlaps(na, nr))
                        clashes.Add(new NetworkClash(nets[i].Name, $"host route via {r.Device}", a, r.Subnet, true));
            }
        }

        return clashes;
    }

    private static bool Overlaps(IPNetwork a, IPNetwork b) =>
        a.BaseAddress.AddressFamily == b.BaseAddress.AddressFamily && (a.Contains(b.BaseAddress) || b.Contains(a.BaseAddress));

    private static int Int(string s, int fallback) => int.TryParse(s.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int v) ? v : fallback;

    private static IEnumerable<string> Tagged(string output) =>
        (output.Length > 4_000_000 ? output[..4_000_000] : output)
            .Split('\n').Select(l => l.TrimEnd('\r')).Where(l => l.StartsWith("@@", StringComparison.Ordinal)).Take(20_000);
}

/// <summary>Per-container CPU / memory / network / block-I/O history for sparklines, fed by repeated `docker stats` samples.</summary>
public sealed class ContainerHistory
{
    public const int Capacity = 60;

    public sealed record Series(List<double> Cpu, List<double> Mem, List<double> Net, List<double> Block);

    private readonly Dictionary<string, Series> _series = new(StringComparer.Ordinal);
    private readonly Dictionary<string, (double Net, double Block, DateTimeOffset At)> _last = new(StringComparer.Ordinal);

    public Series? Get(string name) => _series.GetValueOrDefault(name);

    public void Clear() { _series.Clear(); _last.Clear(); }

    public void Add(DateTimeOffset at, IEnumerable<DockerStat> stats)
    {
        var present = new HashSet<string>(StringComparer.Ordinal);
        foreach (DockerStat s in stats)
        {
            present.Add(s.Name);
            if (!_series.TryGetValue(s.Name, out Series? ser))
                _series[s.Name] = ser = new Series([], [], [], []);
            double net = SumBytes(s.NetIo), blk = SumBytes(s.BlockIo);
            double netRate = 0, blkRate = 0;
            if (_last.TryGetValue(s.Name, out var prev) && (at - prev.At).TotalSeconds > 0.5)
            {
                double dt = (at - prev.At).TotalSeconds;
                netRate = Math.Max(0, net - prev.Net) / dt; // a counter reset (container restart) reads as 0, not negative
                blkRate = Math.Max(0, blk - prev.Block) / dt;
            }

            _last[s.Name] = (net, blk, at);
            Push(ser.Cpu, s.CpuPercent);
            Push(ser.Mem, s.MemPercent);
            Push(ser.Net, netRate);
            Push(ser.Block, blkRate);
        }

        foreach (string gone in _series.Keys.Where(k => !present.Contains(k)).ToList())
        {
            _series.Remove(gone);
            _last.Remove(gone);
        }
    }

    private static void Push(List<double> list, double v)
    {
        list.Add(v);
        if (list.Count > Capacity) list.RemoveAt(0);
    }

    /// <summary>Sum of both sides of "1.2MB / 3.4kB".</summary>
    public static double SumBytes(string pair) =>
        (pair ?? string.Empty).Split('/').Sum(p => ParseBytes(p.Trim()));

    public static double ParseBytes(string s)
    {
        Match m = Regex.Match(s ?? string.Empty, @"^\s*([0-9]*\.?[0-9]+)\s*([a-zA-Z]*)\s*$");
        if (!m.Success || !double.TryParse(m.Groups[1].Value, NumberStyles.Float, CultureInfo.InvariantCulture, out double v)) return 0;
        double mult = m.Groups[2].Value.ToLowerInvariant() switch
        {
            "" or "b" => 1,
            "kb" => 1000,
            "kib" => 1024,
            "mb" => 1e6,
            "mib" => 1024.0 * 1024,
            "gb" => 1e9,
            "gib" => 1024.0 * 1024 * 1024,
            "tb" => 1e12,
            "tib" => 1024.0 * 1024 * 1024 * 1024,
            _ => 1
        };
        return v * mult;
    }
}

public static class VolumeCommands
{
    public const string DefaultExportDir = "/var/backups/opsdesk-volumes";

    private static readonly Regex NameRx = new(@"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$", RegexOptions.Compiled);

    public static string ValidateName(string name)
    {
        if (!NameRx.IsMatch(name ?? string.Empty)) throw new ArgumentException("Volume name has unsupported characters.", nameof(name));
        return name!;
    }

    public static string ValidateDir(string dir)
    {
        string d = RemoteActionCommands.ValidateToken(dir, "Export folder");
        if (!d.StartsWith('/') || d.Contains("..", StringComparison.Ordinal)) throw new ArgumentException("Export folder must be an absolute path without '..'.", nameof(dir));
        return d;
    }

    // Local-driver volumes only: the listing reads the volume's mountpoint on the host (needs root for /var/lib/docker).
    public static string Browse(string name)
    {
        string q = RemoteActionCommands.ShellQuote(ValidateName(name));
        return $"mp=$(docker volume inspect --format '{{{{.Mountpoint}}}}' -- {q} 2>/dev/null); " +
               "if [ -z \"$mp\" ] || [ ! -d \"$mp\" ]; then echo 'This volume has no local mountpoint (non-local driver or no access).' >&2; exit 1; fi; " +
               "echo \"Mountpoint: $mp\"; timeout 20 du -sh -- \"$mp\" 2>/dev/null | cut -f1 | sed 's/^/Total size: /'; echo; " +
               "if find \"$mp\" -maxdepth 0 -printf '' 2>/dev/null; then " +
               "find \"$mp\" -mindepth 1 -maxdepth 3 -printf '%y %M %u:%g %10s %TY-%Tm-%Td %TH:%TM  %P\\n' 2>/dev/null | head -n 500; " +
               "else ls -lAR -- \"$mp\" 2>/dev/null | head -n 500; fi; " +
               "echo; echo '(first 500 entries, 3 levels deep)'";
    }

    // Writes <dir>/<volume>-<timestamp>.tar.zst (tar.gz when zstd is missing) with mode 0600, via a .part file, and prints its SHA-256.
    public static string Export(string name, string destDir)
    {
        string vol = ValidateName(name);
        string q = RemoteActionCommands.ShellQuote(vol);
        string dir = RemoteActionCommands.ShellQuote(ValidateDir(destDir));
        return "umask 077; " +
               $"mp=$(docker volume inspect --format '{{{{.Mountpoint}}}}' -- {q} 2>/dev/null); " +
               "if [ -z \"$mp\" ] || [ ! -d \"$mp\" ]; then echo 'This volume has no local mountpoint (non-local driver or no access).' >&2; exit 1; fi; " +
               $"dest={dir}; mkdir -p -- \"$dest\" || exit 1; ts=$(date +%Y%m%d-%H%M%S); " +
               $"if command -v zstd >/dev/null 2>&1; then out=\"$dest/{vol}-$ts.tar.zst\"; tar -C \"$mp\" --zstd -cf \"$out.part\" . ; else out=\"$dest/{vol}-$ts.tar.gz\"; tar -C \"$mp\" -czf \"$out.part\" . ; fi; " +
               "rc=$?; if [ $rc -ne 0 ]; then rm -f -- \"$out.part\"; echo \"Export failed (tar exit $rc)\" >&2; exit $rc; fi; " +
               "mv -- \"$out.part\" \"$out\" || exit 1; ls -lh -- \"$out\"; sha256sum -- \"$out\"";
    }
}
