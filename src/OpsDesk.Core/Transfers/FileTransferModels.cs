using OpsDesk.Core.Models;

namespace OpsDesk.Core.Transfers;

public enum FileTransferProtocol
{
    Sftp = 0,
    Ftp = 1,
    FtpsExplicit = 2,
    FtpsImplicit = 3
}

public sealed class FtpProfile
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = string.Empty;
    public FileTransferProtocol Protocol { get; set; } = FileTransferProtocol.Sftp;
    public string Host { get; set; } = string.Empty;
    public int Port { get; set; } = 22;
    public string Username { get; set; } = "root";
    public HostAuthMethod SftpAuthMethod { get; set; } = HostAuthMethod.PrivateKey;
    public string PrivateKeyPath { get; set; } = @"~/.ssh/id_ed25519";
    public string? ProtectedSecret { get; set; }
    public string? KeePassEntry { get; set; }
    public string? ProxyJump { get; set; }
    public string InitialPath { get; set; } = ".";
    public bool AcceptAnyTlsCertificate { get; set; }
    public bool IsDerivedFromHost { get; set; }

    public string EndpointBadge => $"{Protocol.ToString().ToUpperInvariant()} · {Username}@{Host}:{Port}";

    public FtpProfile Clone() => new()
    {
        Id = Id,
        Name = Name,
        Protocol = Protocol,
        Host = Host,
        Port = Port,
        Username = Username,
        SftpAuthMethod = SftpAuthMethod,
        PrivateKeyPath = PrivateKeyPath,
        ProtectedSecret = ProtectedSecret,
        KeePassEntry = KeePassEntry,
        ProxyJump = ProxyJump,
        InitialPath = InitialPath,
        AcceptAnyTlsCertificate = AcceptAnyTlsCertificate,
        IsDerivedFromHost = IsDerivedFromHost
    };

    public static FtpProfile FromHostConfig(HostConfig host) => new()
    {
        Id = host.Id,
        Name = $"{host.Name} (SFTP)",
        Protocol = FileTransferProtocol.Sftp,
        Host = host.Hostname,
        Port = host.Port,
        Username = host.Username,
        SftpAuthMethod = host.AuthMethod,
        PrivateKeyPath = host.PrivateKeyPath,
        ProtectedSecret = host.ProtectedSecret,
        KeePassEntry = host.KeePassEntry,
        ProxyJump = host.ProxyJump,
        InitialPath = ".",
        IsDerivedFromHost = true
    };
}

public sealed record RemoteFileEntry(
    string Name,
    string FullPath,
    bool IsDirectory,
    long SizeBytes,
    DateTimeOffset ModifiedUtc,
    string Permissions,
    bool IsSymbolicLink = false)
{
    /// <summary>Screen readers read this for a row of the list.</summary>
    public override string ToString() => $"{Name}, {SizeDisplay}";
    public string SizeDisplay => IsDirectory ? "Folder" : DiskMetric.FormatBytes(SizeBytes);
    public string ModifiedDisplay => ModifiedUtc == default ? "—" : ModifiedUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm");
    public string DetailsDisplay => string.Join(" · ", new[] { Permissions, ModifiedDisplay }.Where(part => part is not (null or "" or "—")));
    public string IconGlyph => IsDirectory ? "\uE8B7" : "\uE8A5";
}

public sealed class S3Profile
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = string.Empty;
    public string EndpointUrl { get; set; } = string.Empty;
    public string Region { get; set; } = "us-east-1";
    public string AccessKey { get; set; } = string.Empty;
    public string? ProtectedSecretKey { get; set; }
    public bool ForcePathStyle { get; set; } = true;
    public string DefaultBucket { get; set; } = string.Empty;

    public string EndpointSummary => string.IsNullOrWhiteSpace(EndpointUrl)
        ? $"AWS S3 ({Region})"
        : $"{EndpointUrl} ({Region})";

    public S3Profile Clone() => new()
    {
        Id = Id,
        Name = Name,
        EndpointUrl = EndpointUrl,
        Region = Region,
        AccessKey = AccessKey,
        ProtectedSecretKey = ProtectedSecretKey,
        ForcePathStyle = ForcePathStyle,
        DefaultBucket = DefaultBucket
    };
}

public sealed record S3BucketItem(string Name, DateTimeOffset CreatedUtc)
{
}

public sealed record TransferProgressInfo(
    string Operation,
    string FileName,
    long BytesTransferred,
    long TotalBytes,
    double BytesPerSecond)
{
    public double Percent => TotalBytes > 0
        ? Math.Clamp(100.0 * BytesTransferred / TotalBytes, 0, 100)
        : 0;

    public bool IsIndeterminate => TotalBytes <= 0;

    public string Summary
    {
        get
        {
            string speed = BytesPerSecond > 0 ? $" · {FormatRate(BytesPerSecond)}" : string.Empty;
            if (TotalBytes > 0)
                return $"{Operation} {FileName} — {DiskMetric.FormatBytes(BytesTransferred)} / {DiskMetric.FormatBytes(TotalBytes)} ({Percent:F0}%){speed}";
            return $"{Operation} {FileName} — {DiskMetric.FormatBytes(BytesTransferred)}{speed}";
        }
    }

    private static string FormatRate(double bps)
    {
        if (bps < 1024) return $"{bps:F0} B/s";
        if (bps < 1024 * 1024) return $"{bps / 1024:F0} KB/s";
        return $"{bps / (1024 * 1024):F1} MB/s";
    }
}

public sealed record S3ObjectItem(
    string Key,
    string DisplayName,
    bool IsFolder,
    long SizeBytes,
    DateTimeOffset LastModifiedUtc,
    string ETag)
{
    /// <summary>Screen readers read this for a row of the list.</summary>
    public override string ToString() => $"{DisplayName}, {SizeDisplay}";
    public string SizeDisplay => IsFolder ? "Prefix" : DiskMetric.FormatBytes(SizeBytes);
    public string ModifiedDisplay => LastModifiedUtc == default ? "—" : LastModifiedUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm");
    public string IconGlyph => IsFolder ? "\uE8B7" : "\uE8A5";
}
