using OpsDesk.Core.Models;
using OpsDesk.Core.NativeInterop;

namespace OpsDesk.Core.Backups;

public enum SnapshotNodeKind
{
    Struct,
    File,
    Symlink
}

public sealed record SnapshotNode(
    SnapshotNodeKind Kind,
    string Path,
    long Size,
    DateTimeOffset? Mtime)
{
}

public sealed record SnapshotTreeResult(
    IReadOnlyList<SnapshotNode> Nodes,
    bool Truncated,
    long FileBytes,
    long InputBytes,
    int IgnoredLines)
{
    public int Count => Nodes.Count;
}

public sealed record SnapshotTreeLimits
{
    public int MaxNodes { get; init; } = 10_000;
    public long MaxInputBytes { get; init; } = 8L * 1024 * 1024;
    public long MaxFileBytes { get; init; } = 64L * 1024 * 1024 * 1024;
}
