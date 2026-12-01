using System.Globalization;

namespace OpsDesk.Core.Docker;

public sealed record DockerDiskUsage(string Type, int Total, int Active, string Size, string Reclaimable);

public sealed record DockerStat(string Name, double CpuPercent, string MemUsage, double MemPercent, string NetIo, string BlockIo);

public sealed record DockerVolume(string Name, string Driver, bool Dangling);

public sealed record DockerImage(string Repository, string Tag, string Id, string Size, string Age)
{
    public bool IsDangling => Repository == "<none>" || Tag == "<none>";
    public string Display => IsDangling ? Id : $"{Repository}:{Tag}";
}

public enum ImageUpdateState { Current, UpdateAvailable, Unknown }

public sealed record ImageUpdate(string Container, string Image, ImageUpdateState State);

public sealed record DockerDepthSnapshot(
    IReadOnlyList<DockerDiskUsage> Usage,
    IReadOnlyList<DockerStat> Stats,
    IReadOnlyList<DockerVolume> Volumes,
    IReadOnlyList<DockerImage> Images);

public enum DockerPruneKind { DanglingImages, StoppedContainers, BuildCache, UnusedVolumes }

public static class DockerDepthCommands
{
    // One round trip for the whole overview. Every line is tagged so parsing is independent of docker's table layout.
    public static readonly string Overview = Lf("""
        docker system df --format '@@DF|{{.Type}}|{{.TotalCount}}|{{.Active}}|{{.Size}}|{{.Reclaimable}}' 2>/dev/null
        docker stats --no-stream --format '@@STAT|{{.Name}}|{{.CPUPerc}}|{{.MemUsage}}|{{.MemPerc}}|{{.NetIO}}|{{.BlockIO}}' 2>/dev/null
        docker volume ls --format '@@VOL|{{.Name}}|{{.Driver}}' 2>/dev/null
        docker volume ls -q -f dangling=true 2>/dev/null | sed 's/^/@@DANGLING|/'
        docker images --format '@@IMG|{{.Repository}}|{{.Tag}}|{{.ID}}|{{.Size}}|{{.CreatedSince}}' 2>/dev/null
        """);

    // Live refresh only needs the sample, not disk usage or image lists.
    public static readonly string StatsOnly = Lf("""
        docker stats --no-stream --format '@@STAT|{{.Name}}|{{.CPUPerc}}|{{.MemUsage}}|{{.MemPerc}}|{{.NetIO}}|{{.BlockIO}}' 2>/dev/null
        """);

    // Compares the local index digest with the registry's without pulling anything.
    public static readonly string ImageUpdateCheck = Lf("""
        command -v docker >/dev/null || exit 0
        docker ps --format '{{.Names}}|{{.Image}}' | while IFS='|' read -r n i; do
          local_d=$(docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$i" 2>/dev/null </dev/null | sed 's/.*@//')
          if [ -z "$local_d" ]; then echo "@@UPD|$n|$i|unknown"; continue; fi
          remote_d=$(timeout 25 docker buildx imagetools inspect "$i" --format '{{.Manifest.Digest}}' 2>/dev/null </dev/null)
          if [ -z "$remote_d" ]; then echo "@@UPD|$n|$i|unknown"
          elif printf '%s\n' "$local_d" | grep -qx "$remote_d"; then echo "@@UPD|$n|$i|current"
          else echo "@@UPD|$n|$i|update"; fi
        done
        """);

    private static string Lf(string s) => s.Replace("\r\n", "\n");

    public static string Prune(DockerPruneKind kind) => kind switch
    {
        DockerPruneKind.DanglingImages => "docker image prune -f 2>&1",
        DockerPruneKind.StoppedContainers => "docker container prune -f 2>&1",
        DockerPruneKind.BuildCache => "docker builder prune -f 2>&1",
        DockerPruneKind.UnusedVolumes => "docker volume prune -f 2>&1",
        _ => throw new ArgumentOutOfRangeException(nameof(kind))
    };

    public static string PruneDescription(DockerPruneKind kind) => kind switch
    {
        DockerPruneKind.DanglingImages => "Removes untagged images that no container uses.",
        DockerPruneKind.StoppedContainers => "Removes every stopped container (their writable layers are lost).",
        DockerPruneKind.BuildCache => "Removes unused build cache. Safe, but the next build is slower.",
        DockerPruneKind.UnusedVolumes => "Permanently DELETES every volume not attached to a container, including data of stopped stacks. This cannot be undone.",
        _ => ""
    };

    public static string PullImage(string image)
    {
        string safe = Connectors.RemoteActionCommands.ValidateToken(image, "Image");
        if (safe.StartsWith('-')) throw new ArgumentException("Image cannot start with '-'.", nameof(image));
        return $"docker pull {Connectors.RemoteActionCommands.ShellQuote(safe)} 2>&1";
    }

    public static string VolumeInspect(string name)
    {
        string safe = Connectors.RemoteActionCommands.ValidateToken(name, "Volume name");
        if (safe.StartsWith('-')) throw new ArgumentException("Volume name cannot start with '-'.", nameof(name));
        string q = Connectors.RemoteActionCommands.ShellQuote(safe);
        return $"docker volume inspect -- {q} 2>&1; echo; docker ps -a --filter volume={q} --format 'used by: {{{{.Names}}}} ({{{{.Status}}}})'";
    }
}

public static class DockerDepthParser
{
    public static DockerDepthSnapshot ParseOverview(string output)
    {
        var usage = new List<DockerDiskUsage>();
        var stats = new List<DockerStat>();
        var volumes = new List<(string Name, string Driver)>();
        var dangling = new HashSet<string>(StringComparer.Ordinal);
        var images = new List<DockerImage>();

        foreach (string raw in Lines(output))
        {
            string[] f = raw.Split('|');
            switch (f[0])
            {
                case "@@DF" when f.Length >= 6:
                    usage.Add(new DockerDiskUsage(f[1], Int(f[2]), Int(f[3]), f[4], f[5]));
                    break;
                case "@@STAT" when f.Length >= 7:
                    stats.Add(new DockerStat(f[1], Percent(f[2]), f[3], Percent(f[4]), f[5], f[6]));
                    break;
                case "@@VOL" when f.Length >= 3:
                    volumes.Add((f[1], f[2]));
                    break;
                case "@@DANGLING" when f.Length >= 2:
                    dangling.Add(f[1]);
                    break;
                case "@@IMG" when f.Length >= 6:
                    images.Add(new DockerImage(f[1], f[2], f[3], f[4], f[5]));
                    break;
            }
        }

        return new DockerDepthSnapshot(
            usage,
            stats.OrderByDescending(s => s.CpuPercent).ToList(),
            volumes.Select(v => new DockerVolume(v.Name, v.Driver, dangling.Contains(v.Name))).ToList(),
            images);
    }

    public static IReadOnlyList<ImageUpdate> ParseUpdates(string output)
    {
        var list = new List<ImageUpdate>();
        foreach (string raw in Lines(output))
        {
            string[] f = raw.Split('|');
            if (f.Length < 4 || f[0] != "@@UPD") continue;
            ImageUpdateState state = f[3] switch
            {
                "current" => ImageUpdateState.Current,
                "update" => ImageUpdateState.UpdateAvailable,
                _ => ImageUpdateState.Unknown
            };
            list.Add(new ImageUpdate(f[1], f[2], state));
        }

        return list;
    }

    public static double Percent(string s) =>
        double.TryParse(s.Trim().TrimEnd('%'), NumberStyles.Float, CultureInfo.InvariantCulture, out double v) ? v : 0;

    private static int Int(string s) => int.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out int v) ? v : 0;

    private static IEnumerable<string> Lines(string output) =>
        (output.Length > 4_000_000 ? output[..4_000_000] : output)
            .Split('\n').Select(l => l.TrimEnd('\r')).Where(l => l.StartsWith("@@", StringComparison.Ordinal)).Take(20_000);
}

public static class DockerComposeCommands
{
    public static string Flags(string stackName, string configFile)
    {
        string name = Connectors.RemoteActionCommands.ValidateToken(stackName, "Stack name");
        if (name.StartsWith('-')) throw new ArgumentException("Stack name cannot start with '-'.", nameof(stackName));
        string[] files = Connectors.RemoteActionCommands.ValidateToken(configFile, "Compose file")
            .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (files.Length == 0)
            throw new ArgumentException("Compose file cannot be empty.", nameof(configFile));
        foreach (string f in files)
            if (f.StartsWith('-'))
                throw new ArgumentException("Compose file cannot start with '-'.", nameof(configFile));

        string dir = files[0].Contains('/') ? files[0][..files[0].LastIndexOf('/')] : ".";
        if (dir.Length == 0) dir = "/";
        string fileArgs = string.Join(' ', files.Select(f => "-f " + Connectors.RemoteActionCommands.ShellQuote(f)));
        return $"-p {Connectors.RemoteActionCommands.ShellQuote(name)} --project-directory {Connectors.RemoteActionCommands.ShellQuote(dir)} {fileArgs}";
    }

    public static string Up(string stackName, string configFile) =>
        $"docker compose {Flags(stackName, configFile)} up -d --remove-orphans 2>&1";

    public static string Down(string stackName, string configFile) =>
        $"docker compose {Flags(stackName, configFile)} down --remove-orphans 2>&1";

    public static string Restart(string stackName, string configFile, string? service = null)
    {
        string svc = service is null
            ? ""
            : " " + Connectors.RemoteActionCommands.ShellQuote(Connectors.RemoteActionCommands.ValidateToken(service, "Service name"));
        return $"docker compose {Flags(stackName, configFile)} restart{svc} 2>&1";
    }

    public static string Pull(string stackName, string configFile) =>
        $"docker compose {Flags(stackName, configFile)} pull 2>&1";

    /// <summary>Pulls new images and recreates only containers whose image or config changed; stops before recreating if the pull fails.</summary>
    public static string PullAndRecreate(string stackName, string configFile) =>
        $"docker compose {Flags(stackName, configFile)} pull 2>&1 && docker compose {Flags(stackName, configFile)} up -d --remove-orphans 2>&1";

    public static string Logs(string stackName, string configFile, string? service = null, int tail = 200)
    {
        int n = Math.Clamp(tail, 1, 2000);
        string svc = service is null
            ? ""
            : " " + Connectors.RemoteActionCommands.ShellQuote(Connectors.RemoteActionCommands.ValidateToken(service, "Service name"));
        return $"docker compose {Flags(stackName, configFile)} logs --tail {n}{svc} 2>&1";
    }

    public static string Services(string stackName, string configFile) =>
        $"docker compose {Flags(stackName, configFile)} ps --services 2>&1";

    public static string ConfigCheck(string stagedComposeFile, string? projectDir = null)
    {
        string staged = Connectors.RemoteActionCommands.ValidateToken(stagedComposeFile, "Compose file");
        if (staged.StartsWith('-')) throw new ArgumentException("Compose file cannot start with '-'.", nameof(stagedComposeFile));
        string dir;
        if (string.IsNullOrWhiteSpace(projectDir))
        {
            dir = staged.Contains('/') ? staged[..staged.LastIndexOf('/')] : "/tmp";
            if (dir.Length == 0) dir = "/";
        }
        else
        {
            dir = Connectors.RemoteActionCommands.ValidateToken(projectDir, "Project directory");
            if (dir.StartsWith('-')) throw new ArgumentException("Project directory cannot start with '-'.", nameof(projectDir));
        }

        return $"docker compose --project-directory {Connectors.RemoteActionCommands.ShellQuote(dir)} -f {Connectors.RemoteActionCommands.ShellQuote(staged)} config -q 2>&1";
    }

    private static string ValidateContainer(string container)
    {
        string safe = Connectors.RemoteActionCommands.ValidateToken(container, "Container name");
        if (safe.StartsWith('-')) throw new ArgumentException("Container name cannot start with '-'.", nameof(container));
        return safe;
    }

    public static string ContainerInspect(string container) =>
        $"docker inspect {Connectors.RemoteActionCommands.ShellQuote(ValidateContainer(container))} 2>&1";

    public static string ContainerEnv(string container) =>
        $"docker inspect --format '{{{{range .Config.Env}}}}{{{{println .}}}}{{{{end}}}}' -- {Connectors.RemoteActionCommands.ShellQuote(ValidateContainer(container))} 2>&1";

    public static string ContainerHealth(string container) => ContainerInspect(container);
}

public sealed record ContainerHealthReport(
    string Name,
    int ExitCode,
    bool OOMKilled,
    string Error,
    string FinishedAt,
    string HealthStatus,
    IReadOnlyList<string> HealthLog);

public static class DockerForensics
{
    public static ContainerHealthReport? ParseInspect(string container, string json)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(json) || json.Length > 8_000_000) return null;
            using System.Text.Json.JsonDocument doc = System.Text.Json.JsonDocument.Parse(json);
            if (doc.RootElement.ValueKind != System.Text.Json.JsonValueKind.Array || doc.RootElement.GetArrayLength() == 0)
                return null;
            System.Text.Json.JsonElement el = doc.RootElement[0];
            if (el.ValueKind != System.Text.Json.JsonValueKind.Object
                || !el.TryGetProperty("State", out System.Text.Json.JsonElement state)
                || state.ValueKind != System.Text.Json.JsonValueKind.Object)
                return null;

            int exit = 0;
            if (state.TryGetProperty("ExitCode", out System.Text.Json.JsonElement exitEl))
            {
                if (exitEl.ValueKind == System.Text.Json.JsonValueKind.Number) exitEl.TryGetInt32(out exit);
                else if (exitEl.ValueKind == System.Text.Json.JsonValueKind.String && !int.TryParse(exitEl.GetString(), out exit)) exit = 0;
            }

            bool oom = state.TryGetProperty("OOMKilled", out System.Text.Json.JsonElement oomEl)
                && oomEl.ValueKind is System.Text.Json.JsonValueKind.True or System.Text.Json.JsonValueKind.False
                && oomEl.GetBoolean();

            string error = state.TryGetProperty("Error", out System.Text.Json.JsonElement errEl)
                && errEl.ValueKind == System.Text.Json.JsonValueKind.String ? errEl.GetString() ?? "" : "";
            string finished = state.TryGetProperty("FinishedAt", out System.Text.Json.JsonElement finEl)
                && finEl.ValueKind == System.Text.Json.JsonValueKind.String ? finEl.GetString() ?? "" : "";

            string healthStatus = "";
            var log = new List<string>();
            if (state.TryGetProperty("Health", out System.Text.Json.JsonElement health)
                && health.ValueKind == System.Text.Json.JsonValueKind.Object)
            {
                if (health.TryGetProperty("Status", out System.Text.Json.JsonElement statusEl)
                    && statusEl.ValueKind == System.Text.Json.JsonValueKind.String)
                    healthStatus = statusEl.GetString() ?? "";
                if (health.TryGetProperty("Log", out System.Text.Json.JsonElement logEl)
                    && logEl.ValueKind == System.Text.Json.JsonValueKind.Array)
                {
                    foreach (System.Text.Json.JsonElement entry in logEl.EnumerateArray())
                    {
                        if (entry.ValueKind == System.Text.Json.JsonValueKind.Object
                            && entry.TryGetProperty("Output", out System.Text.Json.JsonElement outEl)
                            && outEl.ValueKind == System.Text.Json.JsonValueKind.String)
                            log.Add(Trunc(outEl.GetString() ?? "", 4000));
                    }
                }
            }

            IReadOnlyList<string> last5 = log.Skip(Math.Max(0, log.Count - 5)).ToList();
            return new ContainerHealthReport(container, exit, oom, error, finished, healthStatus, last5);
        }
        catch (Exception ex) when (ex is System.Text.Json.JsonException or InvalidOperationException)
        {
            return null;
        }
    }

    private static string Trunc(string s, int max) => s.Length > max ? s[..max] : s;

    public static string CrashSummary(ContainerHealthReport r)
    {
        ArgumentNullException.ThrowIfNull(r);
        string suffix = "";
        if (!string.IsNullOrWhiteSpace(r.HealthStatus)) suffix += $" Health: {r.HealthStatus}.";
        if (!string.IsNullOrWhiteSpace(r.FinishedAt) && !r.FinishedAt.StartsWith("0001-01-01", StringComparison.Ordinal))
            suffix += $" Finished at {r.FinishedAt}.";
        string baseMsg = r.OOMKilled
            ? $"Killed by out-of-memory (OOMKilled, exit {r.ExitCode}). The container exceeded its memory limit — raise the limit or fix the leak."
            : r.ExitCode switch
            {
                137 => "Exit 137: SIGKILL (often OOM or docker kill — check host dmesg for the OOM-killer).",
                143 => "Exit 143: SIGTERM (orderly stop — redeploy, scale-down, or docker stop).",
                1 => "Exit 1: app error — check logs (docker logs) for the exception.",
                0 => "Exited cleanly (code 0).",
                125 => "Exit 125: the container engine itself failed (bad run option, port clash or missing image).",
                126 => "Exit 126: command found but not executable (permissions or wrong architecture).",
                127 => "Exit 127: command not found (wrong entrypoint/CMD or missing binary in the image).",
                134 => "Exit 134: SIGABRT (abort/assertion failure in the app or a native library).",
                139 => "Exit 139: SIGSEGV (segmentation fault — native crash, often a bad library or architecture).",
                255 => "Exit 255: exit status out of range, usually a fatal error in the entrypoint script.",
                > 128 and < 160 => $"Exit {r.ExitCode}: terminated by signal {r.ExitCode - 128}.",
                _ => $"Exit {r.ExitCode}: abnormal termination — check logs and health status."
            };
        return baseMsg + suffix;
    }

    public static IReadOnlyList<(string Name, string Value)> ParseEnvMasked(string output)
    {
        var list = new List<(string Name, string Value)>();
        foreach (string raw in output.Split('\n'))
        {
            string line = raw.TrimEnd('\r').Trim();
            if (line.Length == 0) continue;
            int eq = line.IndexOf('=');
            if (eq < 0)
            {
                list.Add((line, ""));
                continue;
            }

            string name = line[..eq].Trim();
            if (name.Length == 0) continue;
            string val = line[(eq + 1)..];
            list.Add((name, val.Length == 0 ? "" : "***"));
        }

        return list;
    }

    public static IReadOnlyList<string> ParseServices(string output) =>
        output.Split('\n').Select(l => l.TrimEnd('\r').Trim()).Where(l => l.Length > 0).ToList();
}
