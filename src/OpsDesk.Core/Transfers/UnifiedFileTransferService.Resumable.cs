using System.Diagnostics;
using Renci.SshNet;

namespace OpsDesk.Core.Transfers;

public sealed record FolderDownloadItem(string RemotePath, string LocalRelativePath, long SizeBytes);

/// <param name="Directories">Local relative directory paths to create (including the root, which is "").</param>
public sealed record FolderDownloadPlan(IReadOnlyList<string> Directories, IReadOnlyList<FolderDownloadItem> Files, int SkippedLinks);

public sealed partial class UnifiedFileTransferService
{
    private const int ResumeChunkSize = 256 * 1024;

    private const int ResumeSampleSize = 64 * 1024;

    /// <summary>
    /// Walks a remote folder and returns every file with a safe local relative path. Symbolic links are skipped
    /// (avoids loops and escaping the folder); names are sanitised so a server cannot write outside the target.
    /// </summary>
    public async Task<FolderDownloadPlan> PlanFolderDownloadAsync(FtpProfile profile, string remoteDir, int maxFiles = 200_000, CancellationToken ct = default)
    {
        List<string> dirs = [string.Empty];
        List<FolderDownloadItem> files = [];
        int skipped = 0;
        Queue<(string Remote, string Rel)> queue = new();
        queue.Enqueue((remoteDir, string.Empty));
        while (queue.Count > 0)
        {
            ct.ThrowIfCancellationRequested();
            (string remote, string rel) = queue.Dequeue();
            foreach (RemoteFileEntry e in await ListDirectoryAsync(profile, remote, ct))
            {
                if (e.Name is "." or ".." or "") continue;
                if (e.IsSymbolicLink) { skipped++; continue; }
                string childRel = Path.Combine(rel, TransferPaths.SafeLocalName(e.Name));
                if (e.IsDirectory)
                {
                    dirs.Add(childRel);
                    queue.Enqueue((e.FullPath, childRel));
                }
                else
                {
                    if (files.Count >= maxFiles) throw new IOException($"Folder has more than {maxFiles:N0} files; download it in smaller parts.");
                    files.Add(new FolderDownloadItem(e.FullPath, childRel, e.SizeBytes));
                }
            }
        }
        return new FolderDownloadPlan(dirs, files, skipped);
    }

    /// <summary>
    /// Cheap resume check: compares the head and tail blocks of the first <paramref name="length"/> bytes of both streams
    /// instead of re-reading the whole prefix, so resuming actually saves bandwidth.
    /// </summary>
    private const long FullCompareLimit = 16 * 1024 * 1024;

    internal static async Task<bool> PrefixMatchesAsync(Stream a, Stream b, long length, CancellationToken ct, bool full = false)
    {
        if (length <= 0) return true;
        if (!a.CanSeek || !b.CanSeek) return await FullPrefixMatchesAsync(a, b, length, ct);

        // Small prefixes (and finished files about to be renamed into place) are compared byte for byte.
        if (full || length <= FullCompareLimit)
        {
            a.Seek(0, SeekOrigin.Begin);
            b.Seek(0, SeekOrigin.Begin);
            return await FullPrefixMatchesAsync(a, b, length, ct);
        }

        // Large prefixes: head, tail and evenly spaced interior blocks.
        byte[] x = new byte[ResumeSampleSize], y = new byte[ResumeSampleSize];
        const int interior = 14;
        List<(long Offset, int Count)> blocks = [(0, ResumeSampleSize), (length - ResumeSampleSize, ResumeSampleSize)];
        for (int i = 1; i <= interior; i++)
            blocks.Add((Math.Min(length - ResumeSampleSize, length * i / (interior + 1)), ResumeSampleSize));

        foreach ((long offset, int count) in blocks)
        {
            a.Seek(offset, SeekOrigin.Begin);
            b.Seek(offset, SeekOrigin.Begin);
            if (await ReadFullAsync(a, x, count, ct) != count || await ReadFullAsync(b, y, count, ct) != count) return false;
            if (!x.AsSpan(0, count).SequenceEqual(y.AsSpan(0, count))) return false;
        }
        return true;
    }

    private static async Task<bool> FullPrefixMatchesAsync(Stream a, Stream b, long length, CancellationToken ct)
    {
        byte[] x = new byte[64 * 1024], y = new byte[64 * 1024];
        long left = length;
        while (left > 0)
        {
            int n = (int)Math.Min(x.Length, left);
            if (await ReadFullAsync(a, x, n, ct) != n || await ReadFullAsync(b, y, n, ct) != n) return false;
            if (!x.AsSpan(0, n).SequenceEqual(y.AsSpan(0, n))) return false;
            left -= n;
        }
        return true;
    }

    private static async Task<int> ReadFullAsync(Stream s, byte[] buf, int count, CancellationToken ct)
    {
        int got = 0;
        while (got < count)
        {
            int r = await s.ReadAsync(buf.AsMemory(got, count - got), ct);
            if (r <= 0) break;
            got += r;
        }
        return got;
    }

    /// <summary>
    /// Downloads to <c>&lt;local&gt;.part</c> (continuing a shorter partial file when one exists), checks the size and renames it
    /// over <paramref name="localFilePath"/>. The partial file is kept on failure or cancel so a retry resumes. FTP/FTPS restarts from zero.
    /// </summary>
    public async Task<ResumableTransferResult> DownloadResumableAsync(
        FtpProfile profile,
        string remotePath,
        string localFilePath,
        IProgress<TransferProgressInfo>? progress = null,
        CancellationToken ct = default)
    {
        string fileName = Path.GetFileName(remotePath);
        string part = ResumePlanner.PartPath(localFilePath);

        if (profile.Protocol != FileTransferProtocol.Sftp)
        {
            await DownloadFileAsync(profile, remotePath, part, progress, ct);
            File.Move(part, localFilePath, overwrite: true);
            return new ResumableTransferResult(localFilePath, ResumeAction.Start, 0, new FileInfo(localFilePath).Length);
        }

        using SftpLease lease = await CreateSftpClientAsync(profile, ct, isBulkTransfer: true);
        SftpClient client = lease.Client;
        await client.ConnectAsync(ct);
        using CancellationTokenRegistration cancelReg = ct.Register(() => { try { client.Disconnect(); } catch { } });
        try
        {
            long total = (await client.GetAttributesAsync(remotePath, ct)).Size;
            long? partSize = File.Exists(part) ? new FileInfo(part).Length : null;
            ResumePlan plan = ResumePlanner.Plan(total, partSize);
            if (plan.Action is ResumeAction.Resume or ResumeAction.Skip)
            {
                // Size alone does not prove the partial file belongs to this remote file: compare the bytes.
                await using Stream probe = client.OpenRead(remotePath);
                await using FileStream partRead = new(part, FileMode.Open, FileAccess.Read, FileShare.Read, ResumeChunkSize, useAsync: true);
                if (!await PrefixMatchesAsync(partRead, probe, plan.Offset, ct, full: plan.Action == ResumeAction.Skip))
                    plan = new ResumePlan(ResumeAction.Restart, 0);
            }
            string op = plan.Action == ResumeAction.Resume ? "Resuming download" : "Downloading";
            progress?.Report(new TransferProgressInfo(op, fileName, plan.Offset, total, 0));

            if (plan.Action != ResumeAction.Skip)
            {
                Stopwatch sw = Stopwatch.StartNew();
                long lastMs = 0, done = plan.Offset;
                await using Stream remote = client.OpenRead(remotePath);
                if (plan.Offset > 0) remote.Seek(plan.Offset, SeekOrigin.Begin);
                await using var fs = new FileStream(part, plan.Action == ResumeAction.Resume ? FileMode.Append : FileMode.Create,
                    FileAccess.Write, FileShare.None, ResumeChunkSize, useAsync: true);
                byte[] buffer = new byte[ResumeChunkSize];
                int read;
                while ((read = await remote.ReadAsync(buffer, ct)) > 0)
                {
                    await fs.WriteAsync(buffer.AsMemory(0, read), ct);
                    done += read;
                    long ms = sw.ElapsedMilliseconds;
                    if (ms - lastMs >= 80)
                    {
                        lastMs = ms;
                        progress?.Report(new TransferProgressInfo(op, fileName, done, total, ms > 0 ? (done - plan.Offset) * 1000.0 / ms : 0));
                    }
                }
                await fs.FlushAsync(ct);
            }

            long got = new FileInfo(part).Length;
            if (got != total)
                throw new IOException($"Size check failed: expected {total:N0} bytes, got {got:N0}. The partial file was kept so you can resume.");
            File.Move(part, localFilePath, overwrite: true);
            progress?.Report(new TransferProgressInfo(op, fileName, total, total, 0));
            return new ResumableTransferResult(localFilePath, plan.Action, plan.Offset, total);
        }
        finally
        {
            try { if (client.IsConnected) client.Disconnect(); } catch { }
        }
    }

    /// <summary>
    /// Uploads to <c>&lt;remote&gt;.part</c> (continuing a shorter partial file when one exists), checks the remote size and renames it
    /// into place. The partial file stays on the server on failure or cancel. FTP/FTPS uses the normal upload.
    /// </summary>
    public async Task<ResumableTransferResult> UploadResumableAsync(
        FtpProfile profile,
        string localFilePath,
        string remoteDirectory,
        IProgress<TransferProgressInfo>? progress = null,
        CancellationToken ct = default)
    {
        string fileName = Path.GetFileName(localFilePath);
        long total = new FileInfo(localFilePath).Length;

        if (profile.Protocol != FileTransferProtocol.Sftp)
        {
            await UploadFileAsync(profile, localFilePath, remoteDirectory, progress, ct);
            return new ResumableTransferResult(CombineRemotePath(remoteDirectory, fileName), ResumeAction.Start, 0, total);
        }

        using SftpLease lease = await CreateSftpClientAsync(profile, ct, isBulkTransfer: true);
        SftpClient client = lease.Client;
        await client.ConnectAsync(ct);
        using CancellationTokenRegistration cancelReg = ct.Register(() => { try { client.Disconnect(); } catch { } });
        try
        {
            string finalPath = CombineRemotePath(ResolveRemoteTarget(remoteDirectory, client.WorkingDirectory), fileName);
            string part = ResumePlanner.PartPath(finalPath);
            long? partSize = client.Exists(part) ? client.GetAttributes(part).Size : null;
            ResumePlan plan = ResumePlanner.Plan(total, partSize);
            if (plan.Action is ResumeAction.Resume or ResumeAction.Skip)
            {
                // Size alone does not prove the remote partial file came from this local file: compare the bytes.
                await using FileStream localProbe = File.OpenRead(localFilePath);
                await using Stream remoteProbe = client.OpenRead(part);
                if (!await PrefixMatchesAsync(localProbe, remoteProbe, plan.Offset, ct, full: plan.Action == ResumeAction.Skip))
                    plan = new ResumePlan(ResumeAction.Restart, 0);
            }
            string op = plan.Action == ResumeAction.Resume ? "Resuming upload" : "Uploading";
            progress?.Report(new TransferProgressInfo(op, fileName, plan.Offset, total, 0));

            if (plan.Action != ResumeAction.Skip)
            {
                Stopwatch sw = Stopwatch.StartNew();
                long lastMs = 0, done = plan.Offset;
                await using FileStream local = File.OpenRead(localFilePath);
                if (plan.Offset == 0)
                {
                    // SftpFileStream waits for a server reply per write (one round trip per chunk); UploadFile pipelines the writes.
                    await Task.Run(() => client.UploadFile(local, part, canOverride: true, uploaded =>
                    {
                        ct.ThrowIfCancellationRequested();
                        long ms = sw.ElapsedMilliseconds;
                        if (ms - lastMs >= 80)
                        {
                            lastMs = ms;
                            progress?.Report(new TransferProgressInfo(op, fileName, (long)uploaded, total, ms > 0 ? (long)uploaded * 1000.0 / ms : 0));
                        }
                    }), ct);
                }
                else
                {
                    local.Seek(plan.Offset, SeekOrigin.Begin);
                    await using Stream remote = client.Open(part, FileMode.Open, FileAccess.Write);
                    remote.Seek(plan.Offset, SeekOrigin.Begin);
                    byte[] buffer = new byte[ResumeChunkSize];
                    int read;
                    while ((read = await local.ReadAsync(buffer, ct)) > 0)
                    {
                        await remote.WriteAsync(buffer.AsMemory(0, read), ct);
                        done += read;
                        long ms = sw.ElapsedMilliseconds;
                        if (ms - lastMs >= 80)
                        {
                            lastMs = ms;
                            progress?.Report(new TransferProgressInfo(op, fileName, done, total, ms > 0 ? (done - plan.Offset) * 1000.0 / ms : 0));
                        }
                    }
                    await remote.FlushAsync(ct);
                }
            }

            long got = client.GetAttributes(part).Size;
            if (got != total)
                throw new IOException($"Size check failed: expected {total:N0} bytes on the server, found {got:N0}. The partial file {part} was kept so you can resume.");

            if (client.Exists(finalPath))
            {
                try { client.RenameFile(part, finalPath, true); }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    // Server without posix-rename: swap via a backup so a failure never loses the existing file.
                    string backup = finalPath + ".opsdesk-old";
                    if (client.Exists(backup)) client.DeleteFile(backup);
                    client.RenameFile(finalPath, backup);
                    try { client.RenameFile(part, finalPath); }
                    catch
                    {
                        try { client.RenameFile(backup, finalPath); } catch { }
                        throw;
                    }
                    try { client.DeleteFile(backup); } catch { }
                }
            }
            else
            {
                client.RenameFile(part, finalPath);
            }

            progress?.Report(new TransferProgressInfo(op, fileName, total, total, 0));
            return new ResumableTransferResult(finalPath, plan.Action, plan.Offset, total);
        }
        finally
        {
            try { if (client.IsConnected) client.Disconnect(); } catch { }
        }
    }
}
