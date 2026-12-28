using System.Globalization;
using System.Text.Json;
using OpsDesk.Core.NativeInterop;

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
    public static readonly string Overview = RustCore.DockerDepthOverview;

    // Live refresh only needs the sample, not disk usage or image lists.
    public static readonly string StatsOnly = RustCore.DockerStatsOnly;

    // Compares the local index digest with the registry's without pulling anything.
    public static readonly string ImageUpdateCheck = RustCore.DockerImageUpdateCheck;

    public static string Prune(DockerPruneKind kind) => RustCore.DockerPrune((int)kind);
    public static string PruneDescription(DockerPruneKind kind) => RustCore.DockerPruneDescription((int)kind);

    public static string PullImage(string image)
        => RustCore.DockerPullImage(image) ?? throw new ArgumentException("Image is invalid.", nameof(image));

    public static string VolumeInspect(string name)
        => RustCore.DockerVolumeInspect(name) ?? throw new ArgumentException("Volume name is invalid.", nameof(name));
}

public static class DockerDepthParser
{
    public static DockerDepthSnapshot ParseOverview(string output)
    {
        string json = RustCore.DockerParseOverview(output);
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;
        var usage = root.GetProperty("usage").EnumerateArray().Select(i => new DockerDiskUsage(
            i.GetProperty("type").GetString() ?? "", i.GetProperty("total").GetInt32(), i.GetProperty("active").GetInt32(),
            i.GetProperty("size").GetString() ?? "", i.GetProperty("reclaimable").GetString() ?? "")).ToList();
        var stats = root.GetProperty("stats").EnumerateArray().Select(i => new DockerStat(
            i.GetProperty("name").GetString() ?? "", i.GetProperty("cpu_percent").GetDouble(),
            i.GetProperty("mem_usage").GetString() ?? "", i.GetProperty("mem_percent").GetDouble(),
            i.GetProperty("net_io").GetString() ?? "", i.GetProperty("block_io").GetString() ?? "")).ToList();
        var volumes = root.GetProperty("volumes").EnumerateArray().Select(i => new DockerVolume(
            i.GetProperty("name").GetString() ?? "", i.GetProperty("driver").GetString() ?? "",
            i.GetProperty("dangling").GetBoolean())).ToList();
        var images = root.GetProperty("images").EnumerateArray().Select(i => new DockerImage(
            i.GetProperty("repository").GetString() ?? "", i.GetProperty("tag").GetString() ?? "",
            i.GetProperty("id").GetString() ?? "", i.GetProperty("size").GetString() ?? "",
            i.GetProperty("age").GetString() ?? "")).ToList();
        return new DockerDepthSnapshot(usage, stats, volumes, images);
    }

    public static IReadOnlyList<ImageUpdate> ParseUpdates(string output)
    {
        string json = RustCore.DockerParseUpdates(output);
        using JsonDocument doc = JsonDocument.Parse(json);
        return doc.RootElement.EnumerateArray().Select(i => new ImageUpdate(
            i.GetProperty("container").GetString() ?? "", i.GetProperty("image").GetString() ?? "",
            i.GetProperty("state").GetString() switch
            {
                "current" => ImageUpdateState.Current,
                "update" => ImageUpdateState.UpdateAvailable,
                _ => ImageUpdateState.Unknown
            })).ToList();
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
    public static string Flags(string stackName, string configFile) =>
        RustCore.DockerComposeFlags(stackName, configFile) ?? throw new ArgumentException("Compose arguments are invalid.", nameof(stackName));
    public static string Up(string stackName, string configFile) =>
        RustCore.DockerComposeUp(stackName, configFile) ?? throw new ArgumentException("Compose arguments are invalid.", nameof(stackName));
    public static string Down(string stackName, string configFile) =>
        RustCore.DockerComposeDown(stackName, configFile) ?? throw new ArgumentException("Compose arguments are invalid.", nameof(stackName));

    public static string Restart(string stackName, string configFile, string? service = null)
    {
        return RustCore.DockerComposeRestart(stackName, configFile, service) ?? throw new ArgumentException("Compose service is invalid.", nameof(service));
    }

    public static string Pull(string stackName, string configFile) =>
        RustCore.DockerComposePull(stackName, configFile) ?? throw new ArgumentException("Compose arguments are invalid.", nameof(stackName));

    /// <summary>Pulls new images and recreates only containers whose image or config changed; stops before recreating if the pull fails.</summary>
    public static string PullAndRecreate(string stackName, string configFile) =>
        RustCore.DockerComposePullRecreate(stackName, configFile) ?? throw new ArgumentException("Compose arguments are invalid.", nameof(stackName));

    public static string Logs(string stackName, string configFile, string? service = null, int tail = 200)
    {
        return RustCore.DockerComposeLogs(stackName, configFile, service, tail) ?? throw new ArgumentException("Compose arguments are invalid.", nameof(service));
    }

    public static string Services(string stackName, string configFile) =>
        RustCore.DockerComposeServices(stackName, configFile) ?? throw new ArgumentException("Compose arguments are invalid.", nameof(stackName));

    public static string ConfigCheck(string stagedComposeFile, string? projectDir = null)
    {
        return RustCore.DockerComposeConfigCheck(stagedComposeFile, projectDir) ?? throw new ArgumentException("Compose file is invalid.", nameof(stagedComposeFile));
    }

    private static string ValidateContainer(string container)
    {
        string safe = Connectors.RemoteActionCommands.ValidateToken(container, "Container name");
        if (safe.StartsWith('-')) throw new ArgumentException("Container name cannot start with '-'.", nameof(container));
        return safe;
    }

    public static string ContainerInspect(string container) =>
        RustCore.DockerContainerInspect(ValidateContainer(container)) ?? throw new ArgumentException("Container name is invalid.", nameof(container));

    public static string ContainerEnv(string container) =>
        RustCore.DockerContainerEnv(ValidateContainer(container)) ?? throw new ArgumentException("Container name is invalid.", nameof(container));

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
        string? native = RustCore.DockerForensicsInspect(container, json);
        if (native is null) return null;
        try
        {
            using JsonDocument doc = JsonDocument.Parse(native);
            JsonElement r = doc.RootElement;
            var log = r.GetProperty("health_log").EnumerateArray().Select(i => i.GetString() ?? "").ToList();
            return new ContainerHealthReport(
                r.GetProperty("name").GetString() ?? container,
                r.GetProperty("exit_code").GetInt32(),
                r.GetProperty("oom_killed").GetBoolean(),
                r.GetProperty("error").GetString() ?? "",
                r.GetProperty("finished_at").GetString() ?? "",
                r.GetProperty("health_status").GetString() ?? "",
                log);
        }
        catch (JsonException) { return null; }
    }

    private static string Trunc(string s, int max) => s.Length > max ? s[..max] : s;

    public static string CrashSummary(ContainerHealthReport r)
    {
        ArgumentNullException.ThrowIfNull(r);
        string report = JsonSerializer.Serialize(new
        {
            exit_code = r.ExitCode,
            oom_killed = r.OOMKilled,
            health_status = r.HealthStatus,
            finished_at = r.FinishedAt
        });
        return RustCore.DockerCrashSummary(report) ?? "";
    }

    public static IReadOnlyList<(string Name, string Value)> ParseEnvMasked(string output)
    {
        string json = RustCore.DockerForensicsEnvMasked(output);
        using JsonDocument doc = JsonDocument.Parse(json);
        return doc.RootElement.EnumerateArray().Select(i =>
            (i.GetProperty("name").GetString() ?? "", i.GetProperty("value").GetString() ?? "")).ToList();
    }

    public static IReadOnlyList<string> ParseServices(string output)
    {
        string json = RustCore.DockerForensicsServices(output);
        using JsonDocument doc = JsonDocument.Parse(json);
        return doc.RootElement.EnumerateArray().Select(i => i.GetString() ?? "").ToList();
    }
}
