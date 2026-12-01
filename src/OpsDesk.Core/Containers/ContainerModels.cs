namespace OpsDesk.Core.Containers;

public enum ContainerRuntime { None, Docker, Podman }

public enum ContainerRunState { Running, Exited, Restarting, Paused, Created, Dead, Unknown }

public enum ContainerHealth { None, Starting, Healthy, Unhealthy }

public enum InventoryError { None, NotInstalled, NeedsElevation, DaemonDown, Other }

public sealed record PortMapping(string HostIp, int HostPort, int ContainerPort, string Proto)
{
    /// <summary>"8080→80/tcp"; a link target only for ports bound beyond loopback.</summary>
    public string Display => $"{HostPort}→{ContainerPort}/{Proto}";

    public bool IsLoopbackOnly => HostIp is "127.0.0.1" or "::1";
}

public sealed record MountInfo(string Type, string Source, string Destination)
{
    public bool IsVolume => Type.Equals("volume", StringComparison.OrdinalIgnoreCase);
}

public sealed record ContainerInfo(
    string Id,
    string Name,
    string Image,
    string ImageId,
    ContainerRunState State,
    ContainerHealth Health,
    int ExitCode,
    bool OomKilled,
    int RestartCount,
    DateTimeOffset? StartedAt,
    DateTimeOffset? FinishedAt,
    string RestartPolicy,
    string Project,
    string Service,
    string WorkingDir,
    string ConfigFiles,
    IReadOnlyList<PortMapping> Ports,
    IReadOnlyList<string> Networks,
    IReadOnlyList<MountInfo> Mounts,
    long MemLimitBytes)
{
    public bool IsRunning => State is ContainerRunState.Running or ContainerRunState.Paused or ContainerRunState.Restarting;

    public bool HasStack => Project.Length > 0;

    /// <summary>Service name inside a stack, otherwise the container name.</summary>
    public string Label => Name;

    /// <summary>Image name and tag without registry digest noise; untagged references read ":latest".</summary>
    public string ImageTag => ContainerFormat.ImageTag(Image);

    public bool ExpectsToRun => RestartPolicy is "always" or "unless-stopped" or "on-failure";
}

public sealed record ContainerStat(
    string Id,
    double CpuPercent,
    long MemBytes,
    long NetRxBytes,
    long NetTxBytes,
    long BlockReadBytes,
    long BlockWriteBytes,
    int Pids);

public sealed record ImageInfo(string Id, long SizeBytes, DateTimeOffset? Created, IReadOnlyList<string> Tags, IReadOnlyList<string> Digests)
{
    public bool IsDangling => Tags.Count == 0 || Tags.All(t => t.StartsWith("<none>", StringComparison.Ordinal));

    public string Display => IsDangling ? "<untagged " + ContainerFormat.ShortId(Id) + ">" : Tags[0];
}

public sealed record VolumeInfo(string Name, string Driver, string Mountpoint, long? SizeBytes = null, int? Links = null);

public sealed record NetworkInfo(string Name, string Driver, string Scope, IReadOnlyList<string> Subnets);

public sealed record DiskCategory(string Type, int Total, int Active, long SizeBytes, long ReclaimableBytes);

public sealed record HostResources(int Cores, long MemTotalBytes);

public sealed record ContainerInventory(
    ContainerRuntime Runtime,
    string User,
    bool IsRoot,
    InventoryError Error,
    string ErrorText,
    HostResources Host,
    IReadOnlyList<ContainerInfo> Containers,
    IReadOnlyList<ContainerStat> Stats,
    IReadOnlyList<ImageInfo> Images,
    IReadOnlyList<VolumeInfo> Volumes,
    IReadOnlyList<NetworkInfo> Networks,
    DateTimeOffset CapturedAt)
{
    public static ContainerInventory Empty { get; } = new(ContainerRuntime.None, "", false, InventoryError.None, "", new HostResources(1, 0),
        [], [], [], [], [], DateTimeOffset.MinValue);

    public bool Ok => Error == InventoryError.None && Runtime != ContainerRuntime.None;

    public int Running => Containers.Count(c => c.State is ContainerRunState.Running or ContainerRunState.Paused or ContainerRunState.Restarting);

    public int Stopped => Containers.Count - Running;

    /// <summary>The single image count used everywhere: unique image IDs, tagged and untagged.</summary>
    public int ImageCount => Images.Count;

    public int UntaggedImageCount => Images.Count(i => i.IsDangling);

    public string ImageCountLabel => UntaggedImageCount == 0
        ? $"{ImageCount} images"
        : $"{ImageCount} images ({UntaggedImageCount} untagged)";

    public ContainerStat? StatFor(ContainerInfo c) =>
        Stats.FirstOrDefault(s => s.Id.Length > 0 && (c.Id.StartsWith(s.Id, StringComparison.Ordinal) || s.Id.StartsWith(c.Id, StringComparison.Ordinal)));
}

public sealed record DiskUsageScan(IReadOnlyList<DiskCategory> Categories, IReadOnlyList<VolumeInfo> VolumeSizes)
{
    public static DiskUsageScan Empty { get; } = new([], []);

    public long TotalBytes => Categories.Sum(c => c.SizeBytes);

    public long ReclaimableBytes => Categories.Sum(c => c.ReclaimableBytes);

    public DiskCategory? Get(string type) =>
        Categories.FirstOrDefault(c => c.Type.StartsWith(type, StringComparison.OrdinalIgnoreCase));
}
