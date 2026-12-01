using System.Diagnostics;
using System.Net;
using Amazon;
using Amazon.Runtime;
using Amazon.S3;
using Amazon.S3.Model;
using OpsDesk.Core.Abstractions;

namespace OpsDesk.Core.Transfers;

public sealed class AwsS3ClientService(ISecretProtector secretProtector) : IDisposable
{
    public async Task<IReadOnlyList<S3BucketItem>> ListBucketsAsync(S3Profile profile, CancellationToken ct = default)
    {
        using S3Lease lease = Lease(profile);
        AmazonS3Client client = lease.Client;
        ListBucketsResponse resp = await client.ListBucketsAsync(ct);
        List<S3BucketItem> buckets = (resp.Buckets ?? [])
            .Select(b => new S3BucketItem(
                b.BucketName,
                b.CreationDate.HasValue
                    ? new DateTimeOffset(DateTime.SpecifyKind(b.CreationDate.Value, DateTimeKind.Utc))
                    : default))
            .OrderBy(b => b.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();
        return buckets;
    }

    public async Task CreateBucketAsync(S3Profile profile, string bucketName, CancellationToken ct = default)
    {
        using S3Lease lease = Lease(profile);
        AmazonS3Client client = lease.Client;
        await client.PutBucketAsync(new PutBucketRequest { BucketName = bucketName.Trim() }, ct);
    }

    public async Task<IReadOnlyList<S3ObjectItem>> ListObjectsAsync(
        S3Profile profile,
        string bucket,
        string prefix = "",
        CancellationToken ct = default)
    {
        using S3Lease lease = Lease(profile);
        AmazonS3Client client = lease.Client;
        string normalizedPrefix = NormalizePrefix(prefix);

        List<S3ObjectItem> results = [];
        string? continuationToken = null;
        for (int page = 0; page < MaxListPages; page++)
        {
        ListObjectsV2Request req = new()
        {
            BucketName = bucket,
            Prefix = normalizedPrefix,
            Delimiter = "/",
            MaxKeys = 1000,
            ContinuationToken = continuationToken
        };

        ListObjectsV2Response resp = await client.ListObjectsV2Async(req, ct);

        if (resp.CommonPrefixes is not null)
        {
            foreach (string cp in resp.CommonPrefixes)
            {
                string display = cp[normalizedPrefix.Length..].TrimEnd('/');
                if (!string.IsNullOrEmpty(display))
                    results.Add(new S3ObjectItem(cp, display, IsFolder: true, 0, default, string.Empty));
            }
        }

        if (resp.S3Objects is not null)
        {
            foreach (S3Object obj in resp.S3Objects)
            {
                if (obj.Key == normalizedPrefix) continue;
                string display = obj.Key.StartsWith(normalizedPrefix, StringComparison.Ordinal)
                    ? obj.Key[normalizedPrefix.Length..]
                    : obj.Key;
                results.Add(new S3ObjectItem(
                    obj.Key,
                    display,
                    IsFolder: false,
                    obj.Size ?? 0,
                    obj.LastModified.HasValue
                        ? new DateTimeOffset(DateTime.SpecifyKind(obj.LastModified.Value, DateTimeKind.Utc))
                        : default,
                    obj.ETag?.Trim('"') ?? string.Empty));
            }
        }

        if (resp.IsTruncated != true || string.IsNullOrEmpty(resp.NextContinuationToken)) break;
        continuationToken = resp.NextContinuationToken;
        }

        return results
            .OrderByDescending(o => o.IsFolder)
            .ThenBy(o => o.DisplayName, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    public async Task UploadObjectAsync(
        S3Profile profile,
        string bucket,
        string key,
        string localFilePath,
        IProgress<TransferProgressInfo>? progress = null,
        CancellationToken ct = default)
    {
        string fileName = Path.GetFileName(localFilePath);
        long totalBytes = new FileInfo(localFilePath).Length;
        Stopwatch sw = Stopwatch.StartNew();

        progress?.Report(new TransferProgressInfo("Uploading", fileName, 0, totalBytes, 0));

        using S3Lease lease = Lease(profile, isBulkTransfer: true);
        AmazonS3Client client = lease.Client;
        PutObjectRequest req = new()
        {
            BucketName = bucket,
            Key = key.TrimStart('/'),
            FilePath = localFilePath
        };
        req.StreamTransferProgress += (_, args) =>
        {
            double bps = sw.Elapsed.TotalSeconds > 0 ? args.TransferredBytes / sw.Elapsed.TotalSeconds : 0;
            progress?.Report(new TransferProgressInfo("Uploading", fileName, args.TransferredBytes, args.TotalBytes, bps));
        };
        await client.PutObjectAsync(req, ct);
        progress?.Report(new TransferProgressInfo("Uploading", fileName, totalBytes, totalBytes, sw.Elapsed.TotalSeconds > 0 ? totalBytes / sw.Elapsed.TotalSeconds : 0));
    }

    public async Task<int> UploadPlanAsync(
        S3Profile profile,
        string bucket,
        string prefix,
        LocalUploadPlan plan,
        IProgress<TransferProgressInfo>? progress = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(plan);
        if (plan.Files.Count == 0 && plan.RelativeDirectories.Count == 0) return 0;

        string normalizedPrefix = NormalizePrefix(prefix);
        using S3Lease lease = Lease(profile, isBulkTransfer: true);
        AmazonS3Client client = lease.Client;
        int uploaded = 0;

        for (int i = 0; i < plan.Files.Count; i++)
        {
            ct.ThrowIfCancellationRequested();
            PlannedUploadFile file = plan.Files[i];
            string key = (normalizedPrefix + file.RelativeUnixPath).TrimStart('/');
            string label = plan.Files.Count > 1 || plan.RootFolderCount > 0
                ? $"[{i + 1}/{plan.Files.Count}] {file.RelativeUnixPath}"
                : file.RelativeUnixPath;

            Stopwatch sw = Stopwatch.StartNew();
            progress?.Report(new TransferProgressInfo("Uploading", label, 0, file.SizeBytes, 0));

            PutObjectRequest req = new()
            {
                BucketName = bucket,
                Key = key,
                FilePath = file.LocalFilePath
            };
            req.StreamTransferProgress += (_, args) =>
            {
                double bps = sw.Elapsed.TotalSeconds > 0 ? args.TransferredBytes / sw.Elapsed.TotalSeconds : 0;
                progress?.Report(new TransferProgressInfo("Uploading", label, args.TransferredBytes, args.TotalBytes, bps));
            };

            await client.PutObjectAsync(req, ct);
            uploaded++;
            progress?.Report(new TransferProgressInfo("Uploading", label, file.SizeBytes, file.SizeBytes, sw.Elapsed.TotalSeconds > 0 ? file.SizeBytes / sw.Elapsed.TotalSeconds : 0));
        }

        foreach (string emptyDir in LocalUploadPlanner.FindLeafEmptyDirectories(plan))
        {
            ct.ThrowIfCancellationRequested();
            string markerKey = (normalizedPrefix + emptyDir.TrimEnd('/') + "/").TrimStart('/');
            await client.PutObjectAsync(new PutObjectRequest
            {
                BucketName = bucket,
                Key = markerKey,
                InputStream = Stream.Null
            }, ct);
        }

        return uploaded;
    }

    public async Task DownloadObjectAsync(
        S3Profile profile,
        string bucket,
        string key,
        string localFilePath,
        IProgress<TransferProgressInfo>? progress = null,
        CancellationToken ct = default)
    {
        string fileName = Path.GetFileName(key);
        Stopwatch sw = Stopwatch.StartNew();

        using S3Lease lease = Lease(profile, isBulkTransfer: true);
        AmazonS3Client client = lease.Client;
        using GetObjectResponse resp = await client.GetObjectAsync(bucket, key, ct);
        long totalBytes = resp.ContentLength;
        progress?.Report(new TransferProgressInfo("Downloading", fileName, 0, totalBytes, 0));

        await using Stream src = resp.ResponseStream;
        string tmp = localFilePath + ".opsdesk-tmp";
        long transferred = 0;
        try
        {
            await using (FileStream dst = new(tmp, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                byte[] buffer = new byte[128 * 1024];
                long lastReportMs = 0;

                int read;
                while ((read = await src.ReadAsync(buffer, ct)) > 0)
                {
                    await dst.WriteAsync(buffer.AsMemory(0, read), ct);
                    transferred += read;
                    long ms = sw.ElapsedMilliseconds;
                    if (ms - lastReportMs >= 100 || (totalBytes > 0 && transferred >= totalBytes))
                    {
                        lastReportMs = ms;
                        double bps = ms > 0 ? transferred * 1000.0 / ms : 0;
                        progress?.Report(new TransferProgressInfo("Downloading", fileName, transferred, totalBytes, bps));
                    }
                }
            }
            if (totalBytes > 0 && transferred != totalBytes)
                throw new IOException($"Size check failed: expected {totalBytes:N0} bytes, got {transferred:N0}.");
            File.Move(tmp, localFilePath, overwrite: true);
        }
        catch
        {
            try { File.Delete(tmp); } catch { }
            throw;
        }

        progress?.Report(new TransferProgressInfo("Downloading", fileName, transferred, totalBytes > 0 ? totalBytes : transferred, sw.Elapsed.TotalSeconds > 0 ? transferred / sw.Elapsed.TotalSeconds : 0));
    }

    public async Task<FileTextPreviewResult> ReadTextPreviewDetailedAsync(
        S3Profile profile,
        string bucket,
        string key,
        int maxBytes = 262144,
        CancellationToken ct = default)
    {
        using S3Lease lease = Lease(profile);
        AmazonS3Client client = lease.Client;
        GetObjectResponse resp;
        try
        {
            resp = await client.GetObjectAsync(new GetObjectRequest
            {
                BucketName = bucket,
                Key = key,
                ByteRange = new ByteRange(0, maxBytes)
            }, ct);
        }
        catch (AmazonS3Exception ex) when (
            ex.StatusCode == HttpStatusCode.RequestedRangeNotSatisfiable
            || string.Equals(ex.ErrorCode, "InvalidRange", StringComparison.OrdinalIgnoreCase))
        {
            resp = await client.GetObjectAsync(bucket, key, ct);
        }

        using (resp)
        {
            await using Stream src = resp.ResponseStream;
            using MemoryStream ms = new();
            byte[] chunk = new byte[16384];
            int remaining = maxBytes + 1;
            while (remaining > 0)
            {
                int read = await src.ReadAsync(chunk.AsMemory(0, Math.Min(chunk.Length, remaining)), ct);
                if (read <= 0) break;
                ms.Write(chunk, 0, read);
                remaining -= read;
            }

            long rangeTotal = TextPreviewHelper.ParseTotalLengthFromContentRange(resp.ContentRange);
            long totalBytes = rangeTotal >= 0 ? rangeTotal : resp.ContentLength;
            return TextPreviewHelper.Decode(
                ms.ToArray(),
                totalBytes,
                maxBytes,
                fileName: Path.GetFileName(key),
                contentEncoding: resp.Headers.ContentEncoding);
        }
    }

    public async Task<string> ReadTextPreviewAsync(S3Profile profile, string bucket, string key, int maxBytes = 262144, CancellationToken ct = default)
    {
        FileTextPreviewResult res = await ReadTextPreviewDetailedAsync(profile, bucket, key, maxBytes, ct);
        if (res.IsBinary) return res.Text;
        return res.IsTruncated
            ? res.Text + $"\n\n--- [Preview truncated at {OpsDesk.Core.Models.DiskMetric.FormatBytes(maxBytes)}] ---"
            : res.Text;
    }

    public async Task DeleteObjectAsync(S3Profile profile, string bucket, string key, CancellationToken ct = default)
    {
        using S3Lease lease = Lease(profile);
        AmazonS3Client client = lease.Client;
        await client.DeleteObjectAsync(bucket, key, ct);
    }

    public string GeneratePresignedUrl(S3Profile profile, string bucket, string key, TimeSpan expiry)
    {
        using S3Lease lease = Lease(profile);
        AmazonS3Client client = lease.Client;
        GetPreSignedUrlRequest req = new()
        {
            BucketName = bucket,
            Key = key,
            Expires = DateTime.UtcNow.Add(expiry),
            Verb = HttpVerb.GET
        };
        return client.GetPreSignedURL(req);
    }

    public async Task<(bool Success, string Message)> TestConnectionAsync(S3Profile profile, CancellationToken ct = default)
    {
        try
        {
            IReadOnlyList<S3BucketItem> buckets = await ListBucketsAsync(profile, ct);
            return (true, $"Connected — {buckets.Count} bucket(s) accessible.");
        }
        catch (Exception ex)
        {
            return (false, ex.Message);
        }
    }

    public static string NormalizePrefix(string? prefix)
    {
        if (string.IsNullOrWhiteSpace(prefix)) return string.Empty;
        string p = prefix.Trim().TrimStart('/');
        return p.EndsWith('/') ? p : p + "/";
    }

    public static string GetParentPrefix(string? prefix)
    {
        string norm = NormalizePrefix(prefix).TrimEnd('/');
        if (string.IsNullOrEmpty(norm)) return string.Empty;
        int idx = norm.LastIndexOf('/');
        return idx < 0 ? string.Empty : norm[..(idx + 1)];
    }

    private const int MaxListPages = 100;

    private sealed class ClientEntry(string fingerprint, AmazonS3Client client)
    {
        public string Fingerprint { get; } = fingerprint;
        public AmazonS3Client Client { get; } = client;
        public int Leases;
        public bool Retired;
        public bool Disposed;
    }

    /// <summary>Keeps a cached client alive for one operation; a retired client is disposed when its last lease is released.</summary>
    private sealed class S3Lease : IDisposable
    {
        private readonly AwsS3ClientService _owner;
        private readonly ClientEntry _entry;
        private int _released;

        public S3Lease(AwsS3ClientService owner, ClientEntry entry) { _owner = owner; _entry = entry; }

        public AmazonS3Client Client => _entry.Client;

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _released, 1) == 0) _owner.Release(_entry);
        }
    }

    private readonly object _gate = new();
    private readonly Dictionary<(Guid Id, bool Bulk), ClientEntry> _clients = [];
    private bool _disposed;

    /// <summary>Standard AWS S3 (no custom endpoint, or an amazonaws.com one) needs virtual-hosted style; custom endpoints honour the profile setting.</summary>
    public static bool EffectiveForcePathStyle(S3Profile profile)
    {
        string endpoint = profile.EndpointUrl?.Trim() ?? string.Empty;
        if (endpoint.Length == 0) return false;
        if (Uri.TryCreate(endpoint, UriKind.Absolute, out Uri? uri)
            && (uri.Host.EndsWith(".amazonaws.com", StringComparison.OrdinalIgnoreCase)
                || uri.Host.EndsWith(".amazonaws.com.cn", StringComparison.OrdinalIgnoreCase)))
            return false;
        return profile.ForcePathStyle;
    }

    private S3Lease Lease(S3Profile profile, bool isBulkTransfer = false)
    {
        string fingerprint = $"{profile.EndpointUrl}|{profile.Region}|{profile.AccessKey}|{profile.ProtectedSecretKey}|{profile.ForcePathStyle}";
        (Guid, bool) key = (profile.Id, isBulkTransfer);
        ClientEntry? retired = null;
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            ClientEntry? old = null;
            if (_clients.TryGetValue(key, out ClientEntry? entry))
            {
                if (entry.Fingerprint == fingerprint)
                {
                    entry.Leases++;
                    return new S3Lease(this, entry);
                }
                old = entry;
            }
            var created = new ClientEntry(fingerprint, CreateClient(profile, isBulkTransfer)) { Leases = 1 };
            _clients[key] = created;
            if (old is not null) retired = Retire(old);
            DisposeClient(retired);
            return new S3Lease(this, created);
        }
    }

    /// <summary>Marks an entry retired; returns it when it has no leases and must be disposed now. Call under <c>_gate</c>.</summary>
    private static ClientEntry? Retire(ClientEntry entry)
    {
        entry.Retired = true;
        return entry.Leases == 0 ? entry : null;
    }

    private static void DisposeClient(ClientEntry? entry)
    {
        if (entry is null || entry.Disposed) return;
        entry.Disposed = true;
        try { entry.Client.Dispose(); } catch (Exception) { }
    }

    private void Release(ClientEntry entry)
    {
        lock (_gate)
        {
            entry.Leases--;
            if (entry.Retired && entry.Leases == 0) DisposeClient(entry);
        }
    }

    /// <summary>Drops the cached clients of a profile (call after it is edited or deleted); in-flight operations finish on the old client.</summary>
    public void InvalidateProfile(Guid profileId)
    {
        lock (_gate)
        {
            foreach (bool bulk in new[] { false, true })
            {
                if (_clients.Remove((profileId, bulk), out ClientEntry? entry))
                    DisposeClient(Retire(entry));
            }
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
            foreach (ClientEntry entry in _clients.Values)
                DisposeClient(Retire(entry));
            _clients.Clear();
        }
    }

    private AmazonS3Client CreateClient(S3Profile profile, bool isBulkTransfer = false)
    {
        string secret = secretProtector.Unprotect(profile.ProtectedSecretKey) ?? string.Empty;
        BasicAWSCredentials creds = new(profile.AccessKey.Trim(), secret);
        AmazonS3Config cfg = new()
        {
            ForcePathStyle = EffectiveForcePathStyle(profile),
            Timeout = isBulkTransfer ? TimeSpan.FromMinutes(30) : TimeSpan.FromSeconds(30)
        };

        if (!string.IsNullOrWhiteSpace(profile.EndpointUrl))
        {
            cfg.ServiceURL = profile.EndpointUrl.Trim();
            if (!Uri.TryCreate(cfg.ServiceURL, UriKind.Absolute, out Uri? endpointUri) || !TransferPaths.IsTransportAcceptable(endpointUri))
                throw new InvalidOperationException("S3 endpoint must use https:// (plain http:// is only allowed for loopback or private-LAN hosts).");
            cfg.AuthenticationRegion = string.IsNullOrWhiteSpace(profile.Region) ? "us-east-1" : profile.Region.Trim();
        }
        else
        {
            cfg.RegionEndpoint = RegionEndpoint.GetBySystemName(
                string.IsNullOrWhiteSpace(profile.Region) ? "us-east-1" : profile.Region.Trim());
        }

        return new AmazonS3Client(creds, cfg);
    }
}
