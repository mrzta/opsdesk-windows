using System.Text;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.NativeInterop;
using System.Text.Json;

namespace OpsDesk.Core.Containers;

public enum CleanupKind { DanglingImages, UnusedImages, BuildCache, StoppedContainers, UnusedVolumes }

public sealed record CleanupItem(CleanupKind Kind, string Title, string Command, long EstimatedBytes, bool DefaultChecked, bool RequiresTypedConfirm, IReadOnlyList<string> Targets);

/// <summary>Clean-up plan with exact commands. Volumes are never pruned wholesale: only volumes listed and chosen are removed by name.</summary>
public static class CleanupPlanner
{
    public const string VolumePhrase = "delete volumes";

    public static IReadOnlyList<CleanupItem> Plan(ContainerInventory inv, DiskUsageScan disk)
    {
        string e = inv.Runtime == ContainerRuntime.Podman ? "podman" : "docker";
        var usedImageIds = inv.Containers.Select(c => c.ImageId).ToHashSet();
        var usedVolumes = inv.Containers.SelectMany(c => c.Mounts).Where(m => m.IsVolume).Select(m => m.Source).ToHashSet();

        List<ImageInfo> dangling = inv.Images.Where(i => i.IsDangling && !usedImageIds.Contains(i.Id)).ToList();
        List<ImageInfo> unused = inv.Images.Where(i => !i.IsDangling && !usedImageIds.Contains(i.Id)).ToList();
        List<ContainerInfo> stopped = inv.Containers.Where(c => !c.IsRunning).ToList();
        List<VolumeInfo> idle = inv.Volumes.Where(v => !usedVolumes.Contains(v.Name)).ToList();

        long volBytes = idle.Sum(v => disk.VolumeSizes.FirstOrDefault(s => s.Name == v.Name)?.SizeBytes ?? 0);
        return
        [
            new(CleanupKind.DanglingImages, "Dangling images", $"{e} image prune -f", dangling.Sum(i => i.SizeBytes), true, false, dangling.Select(i => i.Display).ToList()),
            new(CleanupKind.UnusedImages, "Unused images", $"{e} image prune -a -f", unused.Sum(i => i.SizeBytes), false, false, unused.Select(i => i.Display).ToList()),
            new(CleanupKind.BuildCache, "Build cache", e == "docker" ? "docker builder prune -f" : "podman system prune --build -f", disk.Get("Build")?.ReclaimableBytes ?? 0, false, false, []),
            new(CleanupKind.StoppedContainers, "Stopped containers", $"{e} container prune -f", 0, false, false, stopped.Select(c => c.Name).ToList()),
            new(CleanupKind.UnusedVolumes, "Unused volumes (may contain data)", VolumeRemoveCommand(e, idle.Select(v => v.Name)), volBytes, false, true,
                idle.Select(v => disk.VolumeSizes.FirstOrDefault(s => s.Name == v.Name)?.SizeBytes is { } b ? $"{v.Name} ({ContainerFormat.Bytes(b)})" : v.Name).ToList())
        ];
    }

    /// <summary>Explicit per-name removal; there is no prune form for volumes.</summary>
    public static string VolumeRemoveCommand(string engine, IEnumerable<string> names)
    {
        return RustCore.ContainerVolumeRemove(engine, JsonSerializer.Serialize(names.ToArray())) ?? "";
    }

    /// <summary>One script for the selected items; prints @@FREED markers measured by before/after df so the wizard can show actual space freed.</summary>
    public static string Script(IEnumerable<CleanupItem> selected, ContainerRuntime runtime, ISet<string>? volumeNames = null)
    {
        string selectedJson = JsonSerializer.Serialize(selected.Select(i => new
        {
            kind = (int)i.Kind,
            title = i.Title,
            command = i.Command,
            volumes = i.Kind == CleanupKind.UnusedVolumes ? i.Targets.Select(t => t.Split(' ')[0]).Distinct() : []
        }).ToArray());
        return RustCore.ContainerCleanupScript(selectedJson,
            runtime == ContainerRuntime.Podman ? 1 : 0,
            JsonSerializer.Serialize(volumeNames))
            ?? throw new ArgumentException("Clean-up selection is invalid.", nameof(selected));
    }

    public static bool ConfirmationValid(IEnumerable<CleanupItem> selected, string typed) =>
        !selected.Any(i => i.RequiresTypedConfirm) || string.Equals(typed.Trim(), VolumePhrase, StringComparison.Ordinal);

    /// <summary>Parses @@SIZES and returns bytes freed (never negative).</summary>
    public static long FreedBytes(string output)
        => RustCore.ContainerCleanupFreed(output);
}
