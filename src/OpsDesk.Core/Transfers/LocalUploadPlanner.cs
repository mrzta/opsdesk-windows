namespace OpsDesk.Core.Transfers;

public sealed record PlannedUploadFile(
    string LocalFilePath,
    string RelativeUnixPath,
    long SizeBytes);

public sealed record LocalUploadPlan(
    IReadOnlyList<PlannedUploadFile> Files,
    IReadOnlyList<string> RelativeDirectories,
    long TotalBytes,
    int RootFolderCount,
    int RootFileCount);

/// <summary>
/// Walks picked/dropped files and folders into a normalized top-down plan of directories and files
/// preserving relative folder structure for SFTP, FTP/FTPS, and S3 uploads.
/// </summary>
public static class LocalUploadPlanner
{
    public static LocalUploadPlan BuildPlan(IEnumerable<string> localPaths)
    {
        ArgumentNullException.ThrowIfNull(localPaths);

        List<PlannedUploadFile> files = [];
        List<string> dirs = [];
        HashSet<string> seenInputPaths = new(StringComparer.OrdinalIgnoreCase);
        HashSet<string> seenRelFiles = new(StringComparer.Ordinal);
        HashSet<string> seenRelDirs = new(StringComparer.Ordinal);
        long totalBytes = 0;
        int rootFolderCount = 0;
        int rootFileCount = 0;

        foreach (string rawPath in localPaths)
        {
            if (string.IsNullOrWhiteSpace(rawPath)) continue;
            string fullPath;
            try
            {
                fullPath = Path.GetFullPath(rawPath.Trim());
            }
            catch (Exception)
            {
                continue;
            }

            if (!seenInputPaths.Add(fullPath)) continue;

            if (File.Exists(fullPath))
            {
                FileInfo fi;
                long fileLength;
                try
                {
                    fi = new FileInfo(fullPath);
                    if (fi.LinkTarget is not null) continue;
                    fileLength = fi.Length;
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    continue;
                }

                string rel = fi.Name;
                if (seenRelFiles.Add(rel))
                {
                    files.Add(new PlannedUploadFile(fi.FullName, rel, fileLength));
                    totalBytes += fileLength;
                    rootFileCount++;
                }
            }
            else if (Directory.Exists(fullPath))
            {
                var rootInfo = new DirectoryInfo(fullPath);
                string rootName = rootInfo.Parent is null ? string.Empty : rootInfo.Name.TrimEnd('\\', '/', ':');
                if (rootName.Length == 0)
                {
                    // Drive root such as C:\ has no folder name: use the drive letter instead.
                    rootName = new string((Path.GetPathRoot(fullPath) ?? string.Empty).Where(char.IsLetterOrDigit).ToArray());
                    if (rootName.Length == 0) rootName = "root";
                }

                rootFolderCount++;
                Queue<(DirectoryInfo Dir, string RelPath)> queue = new();
                queue.Enqueue((rootInfo, rootName));

                while (queue.Count > 0)
                {
                    (DirectoryInfo currentDir, string relDir) = queue.Dequeue();
                    if (seenRelDirs.Add(relDir))
                        dirs.Add(relDir);

                    FileInfo[] dirFiles;
                    try
                    {
                        dirFiles = currentDir.GetFiles();
                    }
                    catch (UnauthorizedAccessException)
                    {
                        continue;
                    }
                    catch (IOException)
                    {
                        continue;
                    }

                    foreach (FileInfo f in dirFiles.OrderBy(x => x.Name, StringComparer.OrdinalIgnoreCase))
                    {
                        long length;
                        try
                        {
                            // Skip symlinks (including broken ones, whose Length throws).
                            if (f.LinkTarget is not null) continue;
                            length = f.Length;
                        }
                        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                        {
                            continue;
                        }

                        string relFile = $"{relDir}/{f.Name}";
                        if (seenRelFiles.Add(relFile))
                        {
                            files.Add(new PlannedUploadFile(f.FullName, relFile, length));
                            totalBytes += length;
                        }
                    }

                    DirectoryInfo[] subDirs;
                    try
                    {
                        subDirs = currentDir.GetDirectories();
                    }
                    catch (UnauthorizedAccessException)
                    {
                        continue;
                    }
                    catch (IOException)
                    {
                        continue;
                    }

                    foreach (DirectoryInfo sub in subDirs.OrderBy(x => x.Name, StringComparer.OrdinalIgnoreCase))
                    {
                        if ((sub.Attributes & FileAttributes.ReparsePoint) != 0)
                            continue;
                        queue.Enqueue((sub, $"{relDir}/{sub.Name}"));
                    }
                }
            }
        }

        return new LocalUploadPlan(files, dirs, totalBytes, rootFolderCount, rootFileCount);
    }

    public static IReadOnlyList<string> FindLeafEmptyDirectories(LocalUploadPlan plan)
    {
        ArgumentNullException.ThrowIfNull(plan);
        if (plan.RelativeDirectories.Count == 0) return [];

        List<string> emptyLeaves = [];
        foreach (string dir in plan.RelativeDirectories)
        {
            string prefix = dir + "/";
            bool hasFiles = plan.Files.Any(f => f.RelativeUnixPath.StartsWith(prefix, StringComparison.Ordinal));
            if (hasFiles) continue;

            bool hasChildDirs = plan.RelativeDirectories.Any(d =>
                !string.Equals(d, dir, StringComparison.Ordinal)
                && d.StartsWith(prefix, StringComparison.Ordinal));
            if (!hasChildDirs)
                emptyLeaves.Add(dir);
        }

        return emptyLeaves;
    }
}
