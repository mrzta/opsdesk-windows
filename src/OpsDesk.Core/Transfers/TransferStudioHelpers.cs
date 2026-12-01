using System.Text.RegularExpressions;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.Models;

namespace OpsDesk.Core.Transfers;

public enum ResumeAction
{
    /// <summary>No partial file: transfer from byte 0.</summary>
    Start,
    /// <summary>A shorter partial file exists: continue at <see cref="ResumePlan.Offset"/>.</summary>
    Resume,
    /// <summary>The partial file is longer than the source (stale): discard and start over.</summary>
    Restart,
    /// <summary>The partial file already has every byte: only verify and rename.</summary>
    Skip
}

public readonly record struct ResumePlan(ResumeAction Action, long Offset);

/// <summary>Decides how to continue an interrupted transfer that was written to a <c>.part</c> file.</summary>
public static class ResumePlanner
{
    public const string PartSuffix = ".part";

    public static string PartPath(string finalPath) => finalPath + PartSuffix;

    /// <param name="sourceSize">Size of the file being copied.</param>
    /// <param name="partSize">Size of the existing partial file, or null when there is none.</param>
    public static ResumePlan Plan(long sourceSize, long? partSize)
    {
        if (partSize is null or <= 0 || sourceSize < 0) return new ResumePlan(ResumeAction.Start, 0);
        long part = partSize.Value;
        if (part == sourceSize) return new ResumePlan(ResumeAction.Skip, part);
        if (part < sourceSize) return new ResumePlan(ResumeAction.Resume, part);
        return new ResumePlan(ResumeAction.Restart, 0);
    }
}

public sealed record ResumableTransferResult(string FinalPath, ResumeAction Action, long ResumedFrom, long TotalBytes);

/// <summary>Octal and checkbox-grid conversions for the permissions dialog.</summary>
public static class PermissionGrid
{
    public const int Owner = 0, Group = 1, Other = 2;
    public const int Read = 0, Write = 1, Execute = 2;

    private static int Mask(int who, int perm)
    {
        if (who is < 0 or > 2) throw new ArgumentOutOfRangeException(nameof(who));
        if (perm is < 0 or > 2) throw new ArgumentOutOfRangeException(nameof(perm));
        return 1 << (8 - (who * 3 + perm));
    }

    public static bool IsSet(int mode, int who, int perm) => (mode & Mask(who, perm)) != 0;

    public static int With(int mode, int who, int perm, bool on) => on ? mode | Mask(who, perm) : mode & ~Mask(who, perm);
}

/// <summary>Builds quoted chmod/chown/sha256sum commands. Values are validated, then ShellQuoted.</summary>
public static partial class RemoteFileCommands
{
    [GeneratedRegex("^[0-7]{3,4}$")]
    private static partial Regex ModeRegex();

    private const string Name = "[A-Za-z_][A-Za-z0-9_.-]{0,31}";

    [GeneratedRegex("^(?:" + Name + "|[0-9]{1,10})?(?::(?:" + Name + "|[0-9]{1,10}))?$")]
    private static partial Regex OwnerRegex();

    [GeneratedRegex("^[0-9a-fA-F]{64}$")]
    private static partial Regex HashRegex();

    public static bool TryNormalizeMode(string? text, out string mode)
    {
        mode = (text ?? string.Empty).Trim();
        if (ModeRegex().IsMatch(mode)) return true;
        mode = string.Empty;
        return false;
    }

    /// <summary>Accepts <c>user</c>, <c>user:group</c> or <c>:group</c> (names or numeric ids). Blank is not valid.</summary>
    public static bool TryNormalizeOwner(string? text, out string owner)
    {
        owner = (text ?? string.Empty).Trim();
        if (owner.Length > 0 && owner != ":" && OwnerRegex().IsMatch(owner)) return true;
        owner = string.Empty;
        return false;
    }

    private static string QuotePath(string path)
    {
        if (string.IsNullOrEmpty(path) || path.Any(char.IsControl))
            throw new ArgumentException("Path is empty or contains control characters.", nameof(path));
        return RemoteActionCommands.ShellQuote(path);
    }

    public static string BuildChmod(string mode, string path, bool recursive)
    {
        if (!TryNormalizeMode(mode, out string m)) throw new ArgumentException("Mode must be 3-4 octal digits.", nameof(mode));
        return $"chmod {(recursive ? "-R " : string.Empty)}{m} -- {QuotePath(path)}";
    }

    public static string BuildChown(string owner, string path, bool recursive)
    {
        if (!TryNormalizeOwner(owner, out string o)) throw new ArgumentException("Owner must look like user, user:group or :group.", nameof(owner));
        return $"chown -h {(recursive ? "-R " : string.Empty)}{RemoteActionCommands.ShellQuote(o)} -- {QuotePath(path)}";
    }

    public static string BuildSha256Sum(string path)
    {
        string q = QuotePath(path);
        return $"sha256sum -- {q} 2>/dev/null || shasum -a 256 -- {q}";
    }

    /// <summary>Reads the hash from <c>sha256sum</c> output ("&lt;hash&gt;  &lt;file&gt;"). Returns lowercase hex.</summary>
    public static bool TryParseSha256Sum(string? output, out string hash)
    {
        hash = string.Empty;
        if (string.IsNullOrWhiteSpace(output)) return false;
        string first = output.TrimStart().Split(new[] { ' ', '\t', '\r', '\n' }, 2)[0];
        if (!HashRegex().IsMatch(first)) return false;
        hash = first.ToLowerInvariant();
        return true;
    }

    /// <summary>Elevated variant used for chown, which normally needs root.</summary>
    public static string Elevated(string command, PrivilegeEscalationMode mode) => RemoteActionCommands.Elevate(command, mode);
}

/// <summary>A row of the local pane.</summary>
public sealed record LocalFileEntry(string Name, string FullPath, bool IsDirectory, long SizeBytes, DateTime ModifiedLocal)
{
    public string SizeDisplay => IsDirectory ? "Folder" : DiskMetric.FormatBytes(SizeBytes);
    public string ModifiedDisplay => ModifiedLocal == default ? "—" : ModifiedLocal.ToString("yyyy-MM-dd HH:mm");
    public string IconGlyph => IsDirectory ? "\uE8B7" : "\uE8A5";
}

public static class LocalFolderLister
{
    /// <summary>Folders first, then files, each sorted by name. Unreadable entries are skipped.</summary>
    public static IReadOnlyList<LocalFileEntry> List(string path)
    {
        var dir = new DirectoryInfo(path);
        List<LocalFileEntry> result = [];
        foreach (FileSystemInfo info in dir.EnumerateFileSystemInfos())
        {
            try
            {
                bool isDir = info is DirectoryInfo;
                result.Add(new LocalFileEntry(info.Name, info.FullName, isDir, isDir ? 0 : ((FileInfo)info).Length, info.LastWriteTime));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }
        return [.. result.OrderByDescending(e => e.IsDirectory).ThenBy(e => e.Name, StringComparer.OrdinalIgnoreCase)];
    }

    public static async Task<string> Sha256Async(string path, IProgress<long>? progress = null, CancellationToken ct = default)
    {
        await using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 128 * 1024, useAsync: true);
        using var sha = System.Security.Cryptography.IncrementalHash.CreateHash(System.Security.Cryptography.HashAlgorithmName.SHA256);
        byte[] buffer = new byte[128 * 1024];
        long total = 0;
        int read;
        while ((read = await fs.ReadAsync(buffer, ct)) > 0)
        {
            sha.AppendData(buffer, 0, read);
            total += read;
            progress?.Report(total);
        }
        return Convert.ToHexStringLower(sha.GetHashAndReset());
    }
}

public static class TransferPaths
{
    /// <summary>True for loopback, RFC1918, link-local, ULA or single-label (LAN) hosts, where plain http is acceptable.</summary>
    public static bool IsLocalOrPrivateHost(string host)
    {
        if (string.IsNullOrWhiteSpace(host)) return false;
        host = host.Trim().Trim('[', ']');
        if (host.Equals("localhost", StringComparison.OrdinalIgnoreCase) || host.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase)
            || host.EndsWith(".local", StringComparison.OrdinalIgnoreCase) || host.EndsWith(".lan", StringComparison.OrdinalIgnoreCase))
            return true;
        if (System.Net.IPAddress.TryParse(host, out System.Net.IPAddress? ip))
        {
            if (System.Net.IPAddress.IsLoopback(ip)) return true;
            if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
            byte[] b = ip.GetAddressBytes();
            if (b.Length == 4)
                return b[0] == 10 || (b[0] == 172 && b[1] is >= 16 and <= 31) || (b[0] == 192 && b[1] == 168) || (b[0] == 169 && b[1] == 254);
            return ip.IsIPv6LinkLocal || (b[0] & 0xFE) == 0xFC;
        }
        return !host.Contains('.');
    }

    /// <summary>True when <paramref name="url"/> is https, or http to a loopback/private-LAN host.</summary>
    public static bool IsTransportAcceptable(Uri uri) =>
        uri.Scheme == Uri.UriSchemeHttps || (uri.Scheme == Uri.UriSchemeHttp && IsLocalOrPrivateHost(uri.Host));

    /// <summary>Turns a server-supplied file name into a safe single local file name (no separators, no traversal).</summary>
    public static string SafeLocalName(string? remoteName)
    {
        string name = (remoteName ?? string.Empty).Replace('\\', '/');
        name = name[(name.LastIndexOf('/') + 1)..];
        char[] bad = Path.GetInvalidFileNameChars();
        name = new string(name.Select(c => bad.Contains(c) ? '_' : c).ToArray()).Trim().TrimEnd('.', ' ');
        if (name is "" or "." or "..") return "download";
        return IsReservedDeviceName(name) ? "_" + name : name;
    }

    /// <summary>True when the file name stem is a Windows reserved device name (CON, NUL, COM1, ...), with or without extension.</summary>
    public static bool IsReservedDeviceName(string fileName)
    {
        int dot = fileName.IndexOf('.');
        string stem = (dot >= 0 ? fileName[..dot] : fileName).TrimEnd(' ');
        return Regex.IsMatch(stem, @"^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    }

    /// <summary>Local destination for a downloaded remote file inside <paramref name="localFolder"/>.</summary>
    public static string LocalDestination(string localFolder, string remoteName) => Path.Combine(localFolder, SafeLocalName(remoteName));

    public static string RemotePartPath(string remoteFinalPath) => ResumePlanner.PartPath(remoteFinalPath);
}
