using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Text;
using FluentFTP;
using OpsDesk.Core.Abstractions;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.Logging;
using OpsDesk.Core.Models;
using OpsDesk.Core.Secrets;
using Renci.SshNet;
using Renci.SshNet.Sftp;

namespace OpsDesk.Core.Transfers;

public sealed record DirectoryListingResult(string ResolvedPath, IReadOnlyList<RemoteFileEntry> Entries);

public sealed record FolderSizeResult(long Bytes, int Files, int Folders, bool Truncated);

/// <summary>
/// Connection-pooled SFTP / FTP / FTPS service with automatic keep-alive, reconnect,
/// chroot home-directory resolution, keyboard-interactive SSH auth, and byte-level progress.
/// </summary>
public sealed partial class UnifiedFileTransferService(ISecretProtector secretProtector) : IDisposable
{
    private sealed class PooledSftpSession : IDisposable
    {
        public SemaphoreSlim Gate { get; } = new(1, 1);
        public SftpClient? Client { get; set; }
        public SshJumpChain? Chain { get; set; }
        public string ConfigFingerprint { get; set; } = string.Empty;

        public void Reset()
        {
            try { if (Client?.IsConnected == true) Client.Disconnect(); } catch { }
            try { Client?.Dispose(); } catch { }
            try { Chain?.Dispose(); } catch { }
            Client = null;
            Chain = null;
        }

        public void Dispose()
        {
            Reset();
        }
    }

    private sealed class SftpLease(SftpClient client, SshJumpChain? chain) : IDisposable
    {
        public SftpClient Client { get; } = client;
        public SshJumpChain? Chain { get; } = chain;
        private bool _transferred;

        /// <summary>Transfers client/chain ownership to the caller; Dispose becomes a no-op.</summary>
        public void Transfer() => _transferred = true;

        public void Dispose()
        {
            if (_transferred) return;
            try { if (Client.IsConnected) Client.Disconnect(); } catch { }
            try { Client.Dispose(); } catch { }
            try { Chain?.Dispose(); } catch { }
        }
    }

    /// <summary>Builds connection info for a bastion hop; required to open SFTP through ProxyJump.</summary>
    public Func<HostConfig, CancellationToken, Task<ConnectionInfo>>? BuildJumpConnectionInfo { get; set; }
    public Func<string, HostConfig?>? ResolveJumpHost { get; set; }

    private sealed class PooledFtpSession : IDisposable
    {
        public SemaphoreSlim Gate { get; } = new(1, 1);
        public AsyncFtpClient? Client { get; set; }
        public string ConfigFingerprint { get; set; } = string.Empty;

        public void Dispose()
        {
            try { Client?.Dispose(); } catch { }
        }
    }

    private readonly ConcurrentDictionary<Guid, PooledSftpSession> _sftpPool = new();
    private readonly ConcurrentDictionary<Guid, PooledFtpSession> _ftpPool = new();

    public void InvalidateProfile(Guid profileId)
    {
        // Wait for any in-flight operation on the session before closing it; the gate itself is never disposed.
        // The continuation is observed so a faulted wait can't surface as unobserved or leak the client.
        if (_sftpPool.TryRemove(profileId, out PooledSftpSession? sftp))
            _ = Task.Run(async () =>
            {
                await sftp.Gate.WaitAsync();
                try { sftp.Dispose(); } finally { sftp.Gate.Release(); }
            }).ContinueWith(
                t => AppLog.Warn("Transfer", LogEvents.ActionFailed, "SFTP session teardown failed: " + t.Exception?.GetBaseException().Message),
                TaskContinuationOptions.OnlyOnFaulted);
        if (_ftpPool.TryRemove(profileId, out PooledFtpSession? ftp))
            _ = Task.Run(async () =>
            {
                await ftp.Gate.WaitAsync();
                try { ftp.Dispose(); } finally { ftp.Gate.Release(); }
            }).ContinueWith(
                t => AppLog.Warn("Transfer", LogEvents.ActionFailed, "FTP session teardown failed: " + t.Exception?.GetBaseException().Message),
                TaskContinuationOptions.OnlyOnFaulted);
    }

    public void Dispose()
    {
        foreach (PooledSftpSession s in _sftpPool.Values) s.Dispose();
        foreach (PooledFtpSession f in _ftpPool.Values) f.Dispose();
        _sftpPool.Clear();
        _ftpPool.Clear();
    }

    public async Task<DirectoryListingResult> ListDirectoryDetailedAsync(FtpProfile profile, string? path, CancellationToken ct = default)
    {
        if (profile.Protocol == FileTransferProtocol.Sftp)
        {
            return await WithSftpAsync(profile, async client =>
            {
                string target = ResolveRemoteTarget(path, client.WorkingDirectory);
                List<RemoteFileEntry> entries = [];
                await foreach (ISftpFile item in client.ListDirectoryAsync(target, ct))
                {
                    if (item.Name is "." or "..") continue;
                    string full = NormalizeEntryPath(target, item.Name, item.FullName);
                    bool isDir = item.IsDirectory;
                    long length = item.IsDirectory ? 0 : Math.Max(0, item.Length);
                    if (item.IsSymbolicLink)
                    {
                        // Follow the link so a symlink to a folder opens as a folder; a dangling link stays a file.
                        try
                        {
                            SftpFileAttributes resolved = await client.GetAttributesAsync(full, ct);
                            isDir = resolved.IsDirectory;
                            length = isDir ? 0 : Math.Max(0, resolved.Size);
                        }
                        catch (Exception ex) when (ex is not OperationCanceledException) { }
                    }

                    entries.Add(new RemoteFileEntry(
                        item.Name,
                        full,
                        isDir,
                        length,
                        new DateTimeOffset(DateTime.SpecifyKind(item.LastWriteTimeUtc, DateTimeKind.Utc)),
                        FormatUnixPerms(item),
                        item.IsSymbolicLink));
                }

                return new DirectoryListingResult(target, SortEntries(entries));
            }, ct);
        }

        return await WithFtpAsync(profile, async ftp =>
        {
            string wd = await ftp.GetWorkingDirectory(ct);
            string target = ResolveRemoteTarget(path, wd);
            FtpListItem[] items = await ftp.GetListing(target, FtpListOption.AllFiles, ct);

            List<RemoteFileEntry> entries = items
                .Where(i => i.Name is not ("." or "..") && !string.IsNullOrWhiteSpace(i.Name))
                .Select(i => new RemoteFileEntry(
                    i.Name,
                    NormalizeEntryPath(target, i.Name, i.FullName),
                    i.Type == FtpObjectType.Directory,
                    i.Type == FtpObjectType.Directory ? 0 : Math.Max(0, i.Size),
                    i.Modified == default ? default : new DateTimeOffset(DateTime.SpecifyKind(i.Modified, DateTimeKind.Utc)),
                    i.RawPermissions ?? string.Empty))
                .ToList();

            return new DirectoryListingResult(target, SortEntries(entries));
        }, ct);
    }

    public async Task<IReadOnlyList<RemoteFileEntry>> ListDirectoryAsync(FtpProfile profile, string path, CancellationToken ct = default)
    {
        DirectoryListingResult res = await ListDirectoryDetailedAsync(profile, path, ct);
        return res.Entries;
    }

    public async Task<FileTextPreviewResult> ReadTextPreviewResultAsync(
        FtpProfile profile,
        string remotePath,
        int maxBytes = 262144,
        CancellationToken ct = default)
    {
        byte[] raw;
        long totalBytes = -1;

        if (profile.Protocol == FileTransferProtocol.Sftp)
        {
            (raw, totalBytes) = await WithSftpAsync(profile, async client =>
            {
                using MemoryStream ms = new();
                long length = -1;
                await using (SftpFileStream stream = await client.OpenAsync(remotePath, FileMode.Open, FileAccess.Read, ct))
                {
                    try { if (stream.CanSeek) length = stream.Length; } catch { }
                    byte[] chunk = new byte[32768];
                    int remaining = maxBytes + 1;
                    while (remaining > 0)
                    {
                        int read = await stream.ReadAsync(chunk.AsMemory(0, Math.Min(chunk.Length, remaining)), ct);
                        if (read <= 0) break;
                        ms.Write(chunk, 0, read);
                        remaining -= read;
                    }
                }
                return (ms.ToArray(), length);
            }, ct);
        }
        else
        {
            raw = await WithFtpAsync(profile, async ftp =>
            {
                using MemoryStream ms = new();
                bool ok = await ftp.DownloadStream(ms, remotePath, restartPosition: 0, progress: null, token: ct, stopPosition: maxBytes + 1);
                if (!ok && ms.Length == 0)
                    throw new IOException("The FTP server did not return any data for this file.");
                return ms.ToArray();
            }, ct);
            if (raw.Length <= maxBytes) totalBytes = raw.Length;
        }

        return TextPreviewHelper.Decode(
            raw,
            totalBytes,
            maxBytes,
            fileName: Path.GetFileName(remotePath));
    }

    public async Task<(string Content, bool IsBinary, bool IsTruncated)> ReadTextPreviewDetailedAsync(
        FtpProfile profile,
        string remotePath,
        int maxBytes = 262144,
        CancellationToken ct = default)
    {
        FileTextPreviewResult res = await ReadTextPreviewResultAsync(profile, remotePath, maxBytes, ct);
        string text = res.IsTruncated && !res.IsBinary
            ? res.Text + $"\n\n--- [Preview truncated at {DiskMetric.FormatBytes(maxBytes)} — editing disabled to prevent partial overwrite] ---"
            : res.Text;
        return (text, res.IsBinary, res.IsTruncated);
    }

    public async Task<string> ReadTextPreviewAsync(FtpProfile profile, string remotePath, int maxBytes = 262144, CancellationToken ct = default)
    {
        (string content, _, _) = await ReadTextPreviewDetailedAsync(profile, remotePath, maxBytes, ct);
        return content;
    }

    public async Task WriteTextFileAsync(FtpProfile profile, string remotePath, string content, CancellationToken ct = default)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(content.Replace("\r\n", "\n"));
        if (profile.Protocol == FileTransferProtocol.Sftp)
        {
            await WithSftpAsync(profile, async client =>
            {
                using MemoryStream ms = new(bytes);
                await Task.Run(() => client.UploadFile(ms, remotePath, canOverride: true), ct);
                return true;
            }, ct);
            return;
        }

        await WithFtpAsync(profile, async ftp =>
        {
            FtpStatus status = await ftp.UploadBytes(bytes, remotePath, FtpRemoteExists.Overwrite, createRemoteDir: false, progress: null, token: ct);
            if (status != FtpStatus.Success)
                throw new IOException($"FTP save returned '{status}'.");
            return true;
        }, ct);
    }

    /// <summary>Uploads <paramref name="content"/> to a new private (0600) temp file and returns its path. The file is created empty and locked down before any content is written.</summary>
    public async Task<string> StageTextAsync(FtpProfile profile, string content, CancellationToken ct = default)
    {
        RequireSftp(profile, "Staging a safe save");
        byte[] bytes = Encoding.UTF8.GetBytes(content.Replace("\r\n", "\n"));
        string path = SafeConfigEdit.NewStagePath();
        return await WithSftpAsync(profile, async client =>
        {
            await Task.Run(() =>
            {
                using (client.Create(path)) { }
                client.ChangePermissions(path, SftpPermissions.ToSshNetMode(0x180));
                using MemoryStream ms = new(bytes);
                client.UploadFile(ms, path, canOverride: true);
            }, ct);
            return path;
        }, ct);
    }

    public async Task RenameAsync(FtpProfile profile, string oldRemotePath, string newRemotePath, CancellationToken ct = default)
    {
        if (profile.Protocol == FileTransferProtocol.Sftp)
        {
            await WithSftpAsync(profile, async client =>
            {
                await client.RenameFileAsync(oldRemotePath, newRemotePath, ct);
                return true;
            }, ct);
            return;
        }

        await WithFtpAsync(profile, async ftp =>
        {
            await ftp.Rename(oldRemotePath, newRemotePath, ct);
            return true;
        }, ct);
    }

    /// <summary>Sets Unix permissions over SFTP. For a folder with <paramref name="recursive"/>, folders get <paramref name="mode"/> and files get <paramref name="fileMode"/> (left alone when null). Symlinks are never followed.</summary>
    public async Task<int> ChmodAsync(FtpProfile profile, string path, bool isDirectory, int mode, bool recursive, int? fileMode, CancellationToken ct = default)
    {
        RequireSftp(profile, "Changing permissions");
        return await WithSftpAsync(profile, async client =>
        {
            int changed = 0;

            async Task ApplyAsync(string p, int m)
            {
                // Callers pass a Unix bitmask (e.g. 0x1A4 for 0644); SSH.NET wants
                // decimal-coded octal (e.g. 644). Convert via the octal digits.
                short sshMode = SftpPermissions.ToSshNetMode(m);
                await Task.Run(() => client.ChangePermissions(p, sshMode), ct);
                changed++;
            }

            async Task WalkAsync(string dir)
            {
                List<ISftpFile> children = [];
                await foreach (ISftpFile c in client.ListDirectoryAsync(dir, ct))
                    if (c.Name is not ("." or "..") && !c.IsSymbolicLink) children.Add(c);

                foreach (ISftpFile c in children)
                {
                    string cp = NormalizeEntryPath(dir, c.Name, c.FullName);
                    if (c.IsDirectory)
                    {
                        await ApplyAsync(cp, mode);
                        await WalkAsync(cp);
                    }
                    else if (fileMode is { } fm)
                    {
                        await ApplyAsync(cp, fm);
                    }
                }
            }

            await ApplyAsync(path, mode);
            if (recursive && isDirectory) await WalkAsync(path);
            return changed;
        }, ct);
    }

    /// <summary>Streams the remote file and hashes it locally, so no shell or remote tooling is needed.</summary>
    public async Task<string> Sha256Async(FtpProfile profile, string path, IProgress<long>? progress = null, CancellationToken ct = default)
    {
        RequireSftp(profile, "Checksum verification");
        return await WithSftpAsync(profile, async client =>
        {
            using Stream stream = await Task.Run(() => client.OpenRead(path), ct);
            using var sha = System.Security.Cryptography.IncrementalHash.CreateHash(System.Security.Cryptography.HashAlgorithmName.SHA256);
            byte[] buffer = new byte[128 * 1024];
            long total = 0;
            int read;
            while ((read = await stream.ReadAsync(buffer, ct)) > 0)
            {
                sha.AppendData(buffer, 0, read);
                total += read;
                progress?.Report(total);
            }
            return Convert.ToHexStringLower(sha.GetHashAndReset());
        }, ct);
    }

    /// <summary>Walks a folder and totals file sizes. Stops at <paramref name="maxEntries"/> and reports the result as partial.</summary>
    public async Task<FolderSizeResult> DirectorySizeAsync(FtpProfile profile, string path, int maxEntries = 200_000, IProgress<long>? progress = null, CancellationToken ct = default)
    {
        RequireSftp(profile, "Folder size");
        return await WithSftpAsync(profile, async client =>
        {
            long bytes = 0;
            int files = 0, dirs = 0;
            bool truncated = false;
            var pending = new Stack<string>();
            pending.Push(path);
            while (pending.Count > 0 && !truncated)
            {
                string dir = pending.Pop();
                await foreach (ISftpFile c in client.ListDirectoryAsync(dir, ct))
                {
                    if (c.Name is "." or ".." || c.IsSymbolicLink) continue;
                    if (c.IsDirectory)
                    {
                        dirs++;
                        pending.Push(NormalizeEntryPath(dir, c.Name, c.FullName));
                    }
                    else
                    {
                        files++;
                        bytes += c.Length;
                    }

                    if (files + dirs >= maxEntries) { truncated = true; break; }
                }
                progress?.Report(bytes);
            }
            return new FolderSizeResult(bytes, files, dirs, truncated);
        }, ct);
    }

    private static void RequireSftp(FtpProfile profile, string what)
    {
        if (profile.Protocol != FileTransferProtocol.Sftp)
            throw new NotSupportedException($"{what} is only available over SFTP.");
    }

    public async Task CreateDirectoryAsync(FtpProfile profile, string remoteDirectoryPath, CancellationToken ct = default)
    {
        if (profile.Protocol == FileTransferProtocol.Sftp)
        {
            await WithSftpAsync(profile, async client =>
            {
                await client.CreateDirectoryAsync(remoteDirectoryPath, ct);
                return true;
            }, ct);
            return;
        }

        await WithFtpAsync(profile, async ftp =>
        {
            await ftp.CreateDirectory(remoteDirectoryPath, ct);
            return true;
        }, ct);
    }

    public async Task DeleteAsync(FtpProfile profile, RemoteFileEntry entry, CancellationToken ct = default)
    {
        if (profile.Protocol == FileTransferProtocol.Sftp)
        {
            await WithSftpAsync(profile, async client =>
            {
                if (entry.IsSymbolicLink)
                {
                    // Never recurse through a link: remove the link itself.
                    await client.DeleteFileAsync(entry.FullPath, ct);
                }
                else if (entry.IsDirectory)
                {
                    SftpFileAttributes attrs = await client.GetAttributesAsync(entry.FullPath, ct);
                    if (attrs.IsSymbolicLink)
                        await client.DeleteFileAsync(entry.FullPath, ct);
                    else
                        await DeleteSftpDirectoryRecursiveAsync(client, entry.FullPath, ct);
                }
                else
                {
                    await client.DeleteFileAsync(entry.FullPath, ct);
                }
                return true;
            }, ct);
            return;
        }

        await WithFtpAsync(profile, async ftp =>
        {
            if (entry.IsDirectory)
                await ftp.DeleteDirectory(entry.FullPath, FtpListOption.AllFiles, ct);
            else
                await ftp.DeleteFile(entry.FullPath, ct);
            return true;
        }, ct);
    }

    public async Task DownloadFileAsync(
        FtpProfile profile,
        string remotePath,
        string localFilePath,
        IProgress<TransferProgressInfo>? progress = null,
        CancellationToken ct = default)
    {
        if (TransferPaths.IsReservedDeviceName(Path.GetFileName(localFilePath)))
            throw new IOException("Refusing to write to a reserved Windows device name: " + Path.GetFileName(localFilePath));
        // Use a dedicated bulk transfer connection so large downloads never block quick directory browsing
        string fileName = Path.GetFileName(remotePath);
        Stopwatch sw = Stopwatch.StartNew();

        if (profile.Protocol == FileTransferProtocol.Sftp)
        {
            using SftpLease lease = await CreateSftpClientAsync(profile, ct, isBulkTransfer: true);
            SftpClient client = lease.Client;
            await client.ConnectAsync(ct);
            try
            {
                long totalBytes = 0;
                try { totalBytes = (await client.GetAttributesAsync(remotePath, ct)).Size; } catch { }
                progress?.Report(new TransferProgressInfo("Downloading", fileName, 0, totalBytes, 0));

                // Download to a temp file and move it into place so a cancel or dropped connection never truncates an existing local file.
                string tmp = localFilePath + ".opsdesk-tmp";
                try
                {
                    await using (FileStream fs = new(tmp, FileMode.Create, FileAccess.Write, FileShare.None))
                    {
                        using CancellationTokenRegistration reg = ct.Register(() =>
                        {
                            try { if (client.IsConnected) client.Disconnect(); } catch { }
                        });

                        long lastMs = 0;
                        await Task.Run(() =>
                        {
                            client.DownloadFile(remotePath, fs, downloaded =>
                            {
                                ct.ThrowIfCancellationRequested();
                                long ms = sw.ElapsedMilliseconds;
                                if (ms - lastMs >= 80 || (totalBytes > 0 && (long)downloaded >= totalBytes))
                                {
                                    lastMs = ms;
                                    double bps = ms > 0 ? downloaded * 1000.0 / ms : 0;
                                    progress?.Report(new TransferProgressInfo("Downloading", fileName, (long)downloaded, totalBytes, bps));
                                }
                            });
                        }, ct);
                    }

                    long written = new FileInfo(tmp).Length;
                    if (totalBytes > 0 && written != totalBytes)
                        throw new IOException($"Size check failed: expected {totalBytes:N0} bytes, got {written:N0}.");
                    File.Move(tmp, localFilePath, overwrite: true);
                }
                catch
                {
                    try { File.Delete(tmp); } catch { }
                    throw;
                }

                long finalBytes = totalBytes > 0 ? totalBytes : new FileInfo(localFilePath).Length;
                progress?.Report(new TransferProgressInfo("Downloading", fileName, finalBytes, finalBytes, sw.Elapsed.TotalSeconds > 0 ? finalBytes / sw.Elapsed.TotalSeconds : 0));
            }
            finally
            {
                try { if (client.IsConnected) client.Disconnect(); } catch { }
            }
            return;
        }

        await using AsyncFtpClient ftp = await CreateFtpClientAsync(profile, ct);
        await ftp.AutoConnect(ct);
        long ftpTotal = 0;
        try { ftpTotal = Math.Max(0, await ftp.GetFileSize(remotePath, 0, ct)); } catch { }
        progress?.Report(new TransferProgressInfo("Downloading", fileName, 0, ftpTotal, 0));

        Progress<FtpProgress> ftpProgress = new(p =>
        {
            double bps = p.TransferSpeed > 0 ? p.TransferSpeed : (sw.Elapsed.TotalSeconds > 0 ? p.TransferredBytes / sw.Elapsed.TotalSeconds : 0);
            progress?.Report(new TransferProgressInfo("Downloading", fileName, p.TransferredBytes, ftpTotal, bps));
        });

        string ftpTmp = localFilePath + ".opsdesk-tmp";
        try
        {
            FtpStatus status = await ftp.DownloadFile(ftpTmp, remotePath, FtpLocalExists.Overwrite, progress: ftpProgress, token: ct);
            await ftp.Disconnect(ct);
            if (status != FtpStatus.Success)
                throw new IOException($"FTP download returned status '{status}'.");
            long ftpWritten = new FileInfo(ftpTmp).Length;
            if (ftpTotal > 0 && ftpWritten != ftpTotal)
                throw new IOException($"Size check failed: expected {ftpTotal:N0} bytes, got {ftpWritten:N0}.");
            File.Move(ftpTmp, localFilePath, overwrite: true);
        }
        catch
        {
            try { File.Delete(ftpTmp); } catch { }
            throw;
        }
    }

    public async Task UploadFileAsync(
        FtpProfile profile,
        string localFilePath,
        string remoteDirectory,
        IProgress<TransferProgressInfo>? progress = null,
        CancellationToken ct = default)
    {
        string fileName = Path.GetFileName(localFilePath);
        long totalBytes = new FileInfo(localFilePath).Length;
        Stopwatch sw = Stopwatch.StartNew();

        progress?.Report(new TransferProgressInfo("Uploading", fileName, 0, totalBytes, 0));

        if (profile.Protocol == FileTransferProtocol.Sftp)
        {
            using SftpLease lease = await CreateSftpClientAsync(profile, ct, isBulkTransfer: true);
            SftpClient client = lease.Client;
            await client.ConnectAsync(ct);
            try
            {
                string resolvedDir = ResolveRemoteTarget(remoteDirectory, client.WorkingDirectory);
                string remotePath = CombineRemotePath(resolvedDir, fileName);

                await using FileStream fs = File.OpenRead(localFilePath);
                using CancellationTokenRegistration reg = ct.Register(() =>
                {
                    try { if (client.IsConnected) client.Disconnect(); } catch { }
                });

                long lastMs = 0;
                await Task.Run(() =>
                {
                    client.UploadFile(fs, remotePath, canOverride: true, uploaded =>
                    {
                        ct.ThrowIfCancellationRequested();
                        long ms = sw.ElapsedMilliseconds;
                        if (ms - lastMs >= 80 || (long)uploaded >= totalBytes)
                        {
                            lastMs = ms;
                            double bps = ms > 0 ? uploaded * 1000.0 / ms : 0;
                            progress?.Report(new TransferProgressInfo("Uploading", fileName, (long)uploaded, totalBytes, bps));
                        }
                    });
                }, ct);

                progress?.Report(new TransferProgressInfo("Uploading", fileName, totalBytes, totalBytes, sw.Elapsed.TotalSeconds > 0 ? totalBytes / sw.Elapsed.TotalSeconds : 0));
            }
            finally
            {
                try { if (client.IsConnected) client.Disconnect(); } catch { }
            }
            return;
        }

        await using AsyncFtpClient ftp = await CreateFtpClientAsync(profile, ct);
        await ftp.AutoConnect(ct);
        string ftpWd = await ftp.GetWorkingDirectory(ct);
        string ftpDir = ResolveRemoteTarget(remoteDirectory, ftpWd);
        string ftpRemotePath = CombineRemotePath(ftpDir, fileName);

        Progress<FtpProgress> ftpProgress = new(p =>
        {
            double bps = p.TransferSpeed > 0 ? p.TransferSpeed : (sw.Elapsed.TotalSeconds > 0 ? p.TransferredBytes / sw.Elapsed.TotalSeconds : 0);
            progress?.Report(new TransferProgressInfo("Uploading", fileName, p.TransferredBytes, totalBytes, bps));
        });

        FtpStatus status = await ftp.UploadFile(localFilePath, ftpRemotePath, FtpRemoteExists.Overwrite, createRemoteDir: true, progress: ftpProgress, token: ct);
        await ftp.Disconnect(ct);
        if (status != FtpStatus.Success)
            throw new IOException($"FTP upload returned status '{status}'.");
    }

    public async Task<int> UploadPlanAsync(
        FtpProfile profile,
        LocalUploadPlan plan,
        string remoteDirectory,
        IProgress<TransferProgressInfo>? progress = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(plan);
        if (plan.Files.Count == 0 && plan.RelativeDirectories.Count == 0) return 0;

        int uploadedCount = 0;
        Stopwatch sw = Stopwatch.StartNew();

        if (profile.Protocol == FileTransferProtocol.Sftp)
        {
            using SftpLease lease = await CreateSftpClientAsync(profile, ct, isBulkTransfer: true);
            SftpClient client = lease.Client;
            await client.ConnectAsync(ct);
            try
            {
                string resolvedDir = ResolveRemoteTarget(remoteDirectory, client.WorkingDirectory);
                HashSet<string> createdDirs = new(StringComparer.Ordinal) { resolvedDir };

                foreach (string relDir in plan.RelativeDirectories)
                {
                    ct.ThrowIfCancellationRequested();
                    string remoteDir = CombineRemotePath(resolvedDir, relDir);
                    await EnsureSftpDirectoryRecursiveAsync(client, remoteDir, createdDirs, ct);
                }

                for (int i = 0; i < plan.Files.Count; i++)
                {
                    ct.ThrowIfCancellationRequested();
                    PlannedUploadFile file = plan.Files[i];
                    string remotePath = CombineRemotePath(resolvedDir, file.RelativeUnixPath);
                    string parentDir = GetParentPath(remotePath);
                    await EnsureSftpDirectoryRecursiveAsync(client, parentDir, createdDirs, ct);

                    string batchLabel = plan.Files.Count > 1 || plan.RootFolderCount > 0
                        ? $"[{i + 1}/{plan.Files.Count}] {file.RelativeUnixPath}"
                        : file.RelativeUnixPath;
                    progress?.Report(new TransferProgressInfo("Uploading", batchLabel, 0, file.SizeBytes, 0));

                    await using FileStream fs = File.OpenRead(file.LocalFilePath);
                    using CancellationTokenRegistration reg = ct.Register(() =>
                    {
                        try { if (client.IsConnected) client.Disconnect(); } catch { }
                    });

                    long lastMs = 0;
                    await Task.Run(() =>
                    {
                        client.UploadFile(fs, remotePath, canOverride: true, uploaded =>
                        {
                            ct.ThrowIfCancellationRequested();
                            long ms = sw.ElapsedMilliseconds;
                            if (ms - lastMs >= 80 || (long)uploaded >= file.SizeBytes)
                            {
                                lastMs = ms;
                                double bps = ms > 0 ? uploaded * 1000.0 / ms : 0;
                                progress?.Report(new TransferProgressInfo("Uploading", batchLabel, (long)uploaded, file.SizeBytes, bps));
                            }
                        });
                    }, ct);

                    uploadedCount++;
                    progress?.Report(new TransferProgressInfo("Uploading", batchLabel, file.SizeBytes, file.SizeBytes, sw.Elapsed.TotalSeconds > 0 ? file.SizeBytes / sw.Elapsed.TotalSeconds : 0));
                }
            }
            finally
            {
                try { if (client.IsConnected) client.Disconnect(); } catch { }
            }

            return uploadedCount;
        }

        await using AsyncFtpClient ftp = await CreateFtpClientAsync(profile, ct);
        await ftp.AutoConnect(ct);
        try
        {
            string ftpWd = await ftp.GetWorkingDirectory(ct);
            string ftpDir = ResolveRemoteTarget(remoteDirectory, ftpWd);

            foreach (string relDir in plan.RelativeDirectories)
            {
                ct.ThrowIfCancellationRequested();
                await ftp.CreateDirectory(CombineRemotePath(ftpDir, relDir), ct);
            }

            for (int i = 0; i < plan.Files.Count; i++)
            {
                ct.ThrowIfCancellationRequested();
                PlannedUploadFile file = plan.Files[i];
                string remotePath = CombineRemotePath(ftpDir, file.RelativeUnixPath);
                string batchLabel = plan.Files.Count > 1 || plan.RootFolderCount > 0
                    ? $"[{i + 1}/{plan.Files.Count}] {file.RelativeUnixPath}"
                    : file.RelativeUnixPath;
                progress?.Report(new TransferProgressInfo("Uploading", batchLabel, 0, file.SizeBytes, 0));

                Progress<FtpProgress> ftpProgress = new(p =>
                {
                    double bps = p.TransferSpeed > 0 ? p.TransferSpeed : (sw.Elapsed.TotalSeconds > 0 ? p.TransferredBytes / sw.Elapsed.TotalSeconds : 0);
                    progress?.Report(new TransferProgressInfo("Uploading", batchLabel, p.TransferredBytes, file.SizeBytes, bps));
                });

                FtpStatus status = await ftp.UploadFile(file.LocalFilePath, remotePath, FtpRemoteExists.Overwrite, createRemoteDir: true, progress: ftpProgress, token: ct);
                if (status != FtpStatus.Success)
                    throw new IOException($"FTP upload for '{file.RelativeUnixPath}' returned status '{status}'.");
                uploadedCount++;
            }
        }
        finally
        {
            try { await ftp.Disconnect(ct); } catch { }
        }

        return uploadedCount;
    }

    private static async Task EnsureSftpDirectoryRecursiveAsync(
        SftpClient client,
        string remoteDirPath,
        HashSet<string> createdDirs,
        CancellationToken ct)
    {
        string norm = NormalizePath(remoteDirPath);
        if (norm is "/" or "." || createdDirs.Contains(norm)) return;

        string parent = GetParentPath(norm);
        if (parent != norm && parent != "/")
            await EnsureSftpDirectoryRecursiveAsync(client, parent, createdDirs, ct);

        if (!await client.ExistsAsync(norm, ct))
        {
            try
            {
                await client.CreateDirectoryAsync(norm, ct);
            }
            catch (Renci.SshNet.Common.SftpPermissionDeniedException)
            {
                throw;
            }
            catch (Renci.SshNet.Common.SshException)
            {
                if (!await client.ExistsAsync(norm, ct)) throw;
            }
        }

        createdDirs.Add(norm);
    }

    public async Task<(bool Success, string Message)> TestConnectionAsync(FtpProfile profile, CancellationToken ct = default)
    {
        Stopwatch sw = Stopwatch.StartNew();
        try
        {
            InvalidateProfile(profile.Id);
            DirectoryListingResult res = await ListDirectoryDetailedAsync(profile, profile.InitialPath, ct);
            sw.Stop();
            return (true, $"Connected ({profile.Protocol}, {sw.ElapsedMilliseconds} ms) — {res.Entries.Count} item(s) in {res.ResolvedPath}");
        }
        catch (Exception ex)
        {
            sw.Stop();
            return (false, ex.Message);
        }
    }

    private async Task<T> WithSftpAsync<T>(FtpProfile profile, Func<SftpClient, Task<T>> action, CancellationToken ct)
    {
        PooledSftpSession session = _sftpPool.GetOrAdd(profile.Id, _ => new PooledSftpSession());
        // Fingerprint detects config changes without pinning the DPAPI ciphertext in a long-lived string.
        string fingerprint = $"{profile.Host}|{profile.Port}|{profile.Username}|{profile.SftpAuthMethod}|{profile.PrivateKeyPath}|{SecretFingerprint(profile.ProtectedSecret)}|{profile.KeePassEntry}|{profile.ProxyJump}";

        await session.Gate.WaitAsync(ct);
        try
        {
            for (int attempt = 0; attempt < 2; attempt++)
            {
                try
                {
                    if (session.Client is null || !session.Client.IsConnected || session.ConfigFingerprint != fingerprint)
                    {
                                session.Reset();
                                SftpLease lease = await CreateSftpClientAsync(profile, ct);
                                try
                                {
                                    await lease.Client.ConnectAsync(ct);
                                }
                                catch
                                {
                                    lease.Dispose();
                                    throw;
                                }
                                // Ownership transfers to the pooled session; the wrapper itself holds no resources.
                                session.Client = lease.Client;
                                session.Chain = lease.Chain;
                                lease.Transfer();
                        session.ConfigFingerprint = fingerprint;
                    }

                    return await action(session.Client);
                }
                catch (Exception ex) when (attempt == 0 && IsTransientDisconnect(ex) && !ct.IsCancellationRequested)
                {
                            session.Reset();
                        }
            }

            throw new IOException("SFTP connection failed after retry.");
        }
        finally
        {
            session.Gate.Release();
        }
    }

    private static string SecretFingerprint(string? protectedSecret)
    {
        if (string.IsNullOrEmpty(protectedSecret)) return "0";
        byte[] hash = System.Security.Cryptography.SHA256.HashData(Encoding.UTF8.GetBytes(protectedSecret));
        return $"{protectedSecret.Length}:{Convert.ToHexString(hash)}";
    }

    private async Task<T> WithFtpAsync<T>(FtpProfile profile, Func<AsyncFtpClient, Task<T>> action, CancellationToken ct)
    {
        PooledFtpSession session = _ftpPool.GetOrAdd(profile.Id, _ => new PooledFtpSession());
        string fingerprint = $"{profile.Protocol}|{profile.Host}|{profile.Port}|{profile.Username}|{SecretFingerprint(profile.ProtectedSecret)}|{profile.KeePassEntry}|{profile.AcceptAnyTlsCertificate}";

        await session.Gate.WaitAsync(ct);
        try
        {
            for (int attempt = 0; attempt < 2; attempt++)
            {
                try
                {
                    if (session.Client is null || !session.Client.IsConnected || session.ConfigFingerprint != fingerprint)
                    {
                        try { session.Client?.Dispose(); } catch { }
                        session.Client = await CreateFtpClientAsync(profile, ct);
                        session.ConfigFingerprint = fingerprint;
                        await session.Client.AutoConnect(ct);
                    }

                    return await action(session.Client);
                }
                catch (Exception ex) when (attempt == 0 && IsTransientDisconnect(ex) && !ct.IsCancellationRequested)
                {
                    try { session.Client?.Dispose(); } catch { }
                    session.Client = null;
                }
            }

            throw new IOException("FTP connection failed after retry.");
        }
        finally
        {
            session.Gate.Release();
        }
    }

    private static bool IsTransientDisconnect(Exception ex)
    {
        string msg = ex.Message;
        return ex is IOException or System.Net.Sockets.SocketException or Renci.SshNet.Common.SshConnectionException
            || msg.Contains("not connected", StringComparison.OrdinalIgnoreCase)
            || msg.Contains("timed out", StringComparison.OrdinalIgnoreCase)
            || msg.Contains("closed", StringComparison.OrdinalIgnoreCase)
            || msg.Contains("reset", StringComparison.OrdinalIgnoreCase)
            || msg.Contains("broken pipe", StringComparison.OrdinalIgnoreCase);
    }

    private static string ResolveRemoteTarget(string? requestedPath, string? workingDir)
    {
        string home = string.IsNullOrWhiteSpace(workingDir) ? "/" : NormalizePath(workingDir);
        if (string.IsNullOrWhiteSpace(requestedPath) || requestedPath.Trim() is "." or "~")
            return home;
        if (requestedPath.StartsWith("~/", StringComparison.Ordinal))
            return CombineRemotePath(home, requestedPath[2..]);
        return NormalizePath(requestedPath);
    }

    private static string NormalizeEntryPath(string directory, string name, string? reportedFullName)
    {
        if (!string.IsNullOrWhiteSpace(reportedFullName) && reportedFullName.StartsWith('/'))
            return NormalizePath(reportedFullName);
        return CombineRemotePath(directory, name);
    }

    public static string NormalizePath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return "/";
        string cleaned = path.Trim().Replace('\\', '/');
        if (cleaned is "." or "~") return ".";
        if (!cleaned.StartsWith('/')) cleaned = "/" + cleaned;
        return cleaned.Length > 1 ? cleaned.TrimEnd('/') : cleaned;
    }

    public static string GetParentPath(string path)
    {
        string norm = NormalizePath(path);
        if (norm is "/" or ".") return "/";
        int idx = norm.LastIndexOf('/');
        return idx <= 0 ? "/" : norm[..idx];
    }

    public static string CombineRemotePath(string dir, string name)
    {
        string norm = NormalizePath(dir);
        if (norm is "/" or ".") return "/" + name.TrimStart('/');
        return norm + "/" + name.TrimStart('/');
    }

    private static async Task DeleteSftpDirectoryRecursiveAsync(SftpClient client, string dirPath, CancellationToken ct)
    {
        List<ISftpFile> children = [];
        await foreach (ISftpFile child in client.ListDirectoryAsync(dirPath, ct))
        {
            if (child.Name is "." or "..") continue;
            children.Add(child);
        }

        foreach (ISftpFile child in children)
        {
            string childPath = NormalizeEntryPath(dirPath, child.Name, child.FullName);
            if (child.IsDirectory && !child.IsSymbolicLink)
                await DeleteSftpDirectoryRecursiveAsync(client, childPath, ct);
            else
                await client.DeleteFileAsync(childPath, ct);
        }

        await client.DeleteDirectoryAsync(dirPath, ct);
    }

    private async Task<SftpLease> CreateSftpClientAsync(FtpProfile profile, CancellationToken ct, bool isBulkTransfer = false)
    {
        string? secret = await ResolveSecretAsync(profile, ct);
        AuthenticationMethod[] authMethods = profile.SftpAuthMethod switch
        {
            HostAuthMethod.Password => SshHostConnector.BuildPasswordAndKeyboardAuth(profile.Username.Trim(), secret ?? string.Empty),
            HostAuthMethod.SshAgent => [new PrivateKeyAuthenticationMethod(profile.Username.Trim(), SshAgentKeySource.Connect(preferredKey: profile.PrivateKeyPath))],
            _ => [SshHostConnector.BuildPrivateKeyAuth(profile.Username.Trim(), profile.PrivateKeyPath, secret)]
        };

        int port = profile.Port > 0 ? profile.Port : 22;
        SshJumpChain? chain = null;
        string connectHost = profile.Host.Trim();
        int connectPort = port;
        if (!string.IsNullOrWhiteSpace(profile.ProxyJump))
        {
            if (BuildJumpConnectionInfo is null)
                throw new InvalidOperationException("ProxyJump is configured but no bastion connection builder is available.");

            chain = await SshJumpChain.ConnectAsync(
                new HostConfig
                {
                    Hostname = connectHost,
                    Port = port,
                    Username = profile.Username.Trim(),
                    ProxyJump = profile.ProxyJump,
                    AuthMethod = profile.SftpAuthMethod,
                    PrivateKeyPath = profile.PrivateKeyPath,
                    ProtectedSecret = profile.ProtectedSecret,
                    KeePassEntry = profile.KeePassEntry
                },
                BuildJumpConnectionInfo,
                ResolveJumpHost,
                ct);
            connectHost = chain.EffectiveHost;
            connectPort = chain.EffectivePort;
        }

        try
        {
            ConnectionInfo info = new(connectHost, connectPort, profile.Username.Trim(), authMethods)
            {
                Timeout = TimeSpan.FromSeconds(30)
            };

            SftpClient sftp = new(info)
            {
                KeepAliveInterval = TimeSpan.FromSeconds(15),
                OperationTimeout = isBulkTransfer ? Timeout.InfiniteTimeSpan : TimeSpan.FromMinutes(2),
                BufferSize = 128 * 1024
            };
            // Pin against the logical target, not the 127.0.0.1 tunnel endpoint.
            HostKeyGuard.Attach(sftp, profile.Host.Trim(), port);
            return new SftpLease(sftp, chain);
        }
        catch
        {
            chain?.Dispose();
            throw;
        }
    }

    public IKeePassLookup? KeePass { get; set; }

    private async Task<string?> ResolveSecretAsync(FtpProfile profile, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(profile.KeePassEntry) || KeePass is null)
            return secretProtector.Unprotect(profile.ProtectedSecret);

        if (KeePass.GetCached(profile.KeePassEntry) is { } cached) return cached;
        return await KeePass.GetPasswordAsync(profile.KeePassEntry, ct);
    }

    private async Task<AsyncFtpClient> CreateFtpClientAsync(FtpProfile profile, CancellationToken ct)
    {
        string password = await ResolveSecretAsync(profile, ct) ?? string.Empty;
        FtpConfig cfg = new()
        {
            ConnectTimeout = 30_000,
            DataConnectionConnectTimeout = 30_000,
            ReadTimeout = 120_000,
            DataConnectionReadTimeout = 120_000,
            DataConnectionType = FtpDataConnectionType.AutoPassive,
            SocketKeepAlive = true,
            Noop = true,
            NoopInterval = 15_000,
            RetryAttempts = 3,
            EncryptionMode = profile.Protocol switch
            {
                FileTransferProtocol.FtpsExplicit => FtpEncryptionMode.Explicit,
                FileTransferProtocol.FtpsImplicit => FtpEncryptionMode.Implicit,
                _ => FtpEncryptionMode.None
            },
            ValidateAnyCertificate = profile.AcceptAnyTlsCertificate
        };

        int port = profile.Port > 0 ? profile.Port : (profile.Protocol == FileTransferProtocol.FtpsImplicit ? 990 : 21);
        return new AsyncFtpClient(profile.Host.Trim(), profile.Username.Trim(), password, port, cfg);
    }

    private static IReadOnlyList<RemoteFileEntry> SortEntries(List<RemoteFileEntry> entries) =>
        entries
            .OrderByDescending(e => e.IsDirectory)
            .ThenBy(e => e.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();

    private static string FormatUnixPerms(ISftpFile file)
    {
        char d = file.IsSymbolicLink ? 'l' : (file.IsDirectory ? 'd' : '-');
        return $"{d}" +
               $"{(file.OwnerCanRead ? 'r' : '-')}{(file.OwnerCanWrite ? 'w' : '-')}{(file.OwnerCanExecute ? 'x' : '-')}" +
               $"{(file.GroupCanRead ? 'r' : '-')}{(file.GroupCanWrite ? 'w' : '-')}{(file.GroupCanExecute ? 'x' : '-')}" +
               $"{(file.OthersCanRead ? 'r' : '-')}{(file.OthersCanWrite ? 'w' : '-')}{(file.OthersCanExecute ? 'x' : '-')}";
    }
}
