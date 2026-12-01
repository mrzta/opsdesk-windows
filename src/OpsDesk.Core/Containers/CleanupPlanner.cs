using System.Text;
using OpsDesk.Core.Connectors;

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
        List<string> list = names.Where(n => n.Length > 0 && !n.Any(char.IsControl) && !n.Contains(' ')).ToList();
        return list.Count == 0 ? "" : $"{engine} volume rm -- {string.Join(' ', list.Select(RemoteActionCommands.ShellQuote))}";
    }

    /// <summary>One script for the selected items; prints @@FREED markers measured by before/after df so the wizard can show actual space freed.</summary>
    public static string Script(IEnumerable<CleanupItem> selected, ContainerRuntime runtime, ISet<string>? volumeNames = null)
    {
        string e = runtime == ContainerRuntime.Podman ? "podman" : "docker";
        var sb = new StringBuilder();
        sb.Append("set +e\n");
        sb.Append($"before=$({e} system df --format '{{{{.Size}}}}' 2>/dev/null | tr '\\n' ' ')\n");
        foreach (CleanupItem it in selected)
        {
            string cmd = it.Command;
            if (it.Kind == CleanupKind.UnusedVolumes)
            {
                IEnumerable<string> names = volumeNames ?? it.Targets.Select(t => t.Split(' ')[0]).ToHashSet();
                cmd = VolumeRemoveCommand(e, names);
                if (cmd.Length == 0) continue;
            }

            sb.Append($"echo '== {it.Title}'\necho '$ {cmd.Replace("'", "'\\''")}'\n{cmd} 2>&1 </dev/null\n");
        }

        sb.Append($"after=$({e} system df --format '{{{{.Size}}}}' 2>/dev/null | tr '\\n' ' ')\n");
        sb.Append("echo \"@@SIZES|$before|$after\"\n");
        return sb.ToString();
    }

    public static bool ConfirmationValid(IEnumerable<CleanupItem> selected, string typed) =>
        !selected.Any(i => i.RequiresTypedConfirm) || string.Equals(typed.Trim(), VolumePhrase, StringComparison.Ordinal);

    /// <summary>Parses @@SIZES and returns bytes freed (never negative).</summary>
    public static long FreedBytes(string output)
    {
        string? line = output.Split('\n').LastOrDefault(l => l.StartsWith("@@SIZES|", StringComparison.Ordinal));
        string[] f = line?.TrimEnd('\r').Split('|') ?? [];
        if (f.Length < 3) return 0;
        long Sum(string s) => s.Split(' ', StringSplitOptions.RemoveEmptyEntries).Sum(ContainerFormat.ParseBytes);
        return Math.Max(0, Sum(f[1]) - Sum(f[2]));
    }
}
