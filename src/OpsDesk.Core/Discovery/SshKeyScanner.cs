using System.Buffers.Binary;
using System.Text;

namespace OpsDesk.Core.Discovery;

public sealed record LocalSshKey(
    string FullPath,
    string DisplayPath,
    string FileName,
    string KeyType,
    string? Comment,
    bool IsEncrypted)
{
    public string SummaryLabel
    {
        get
        {
            var meta = new List<string>(3);
            if (!string.IsNullOrWhiteSpace(KeyType)) meta.Add(KeyType);
            if (!string.IsNullOrWhiteSpace(Comment)) meta.Add(Comment!);
            if (IsEncrypted) meta.Add("passphrase");
            return meta.Count == 0 ? DisplayPath : $"{DisplayPath} ({string.Join(" · ", meta)})";
        }
    }
}

/// <summary>
/// Discovers SSH private keys in ~/.ssh by inspecting file headers and companion .pub metadata only.
/// Private key material is never logged or persisted.
/// </summary>
public static class SshKeyScanner
{
    public const string AutoTryPath = "auto";

    private static readonly HashSet<string> IgnoredFileNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "config",
        "known_hosts",
        "known_hosts.old",
        "authorized_keys",
        "authorized_keys2",
        "environment",
        "rc",
        "agent"
    };

    private static readonly HashSet<string> IgnoredExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".pub", ".bak", ".old", ".tmp", ".json", ".txt", ".log", ".md",
        ".crt", ".cer", ".pfx", ".p12", ".kdbx", ".ps1", ".sh", ".cmd", ".bat"
    };

    private static readonly string[] PreferredOrder =
    [
        "id_ed25519",
        "id_ed25519_sk",
        "id_ecdsa",
        "id_ecdsa_sk",
        "id_rsa",
        "id_dsa"
    ];

    public static string DefaultSshDirectory =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".ssh");

    public static List<LocalSshKey> ScanDefaultDirectory() => ScanDirectory(DefaultSshDirectory);

    public static List<LocalSshKey> ScanDirectory(string sshDirectory)
    {
        var discovered = new List<LocalSshKey>();
        if (string.IsNullOrWhiteSpace(sshDirectory) || !Directory.Exists(sshDirectory))
            return discovered;

        string homeSsh = DefaultSshDirectory;
        bool isUserHomeSsh = string.Equals(
            Path.GetFullPath(sshDirectory).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar),
            Path.GetFullPath(homeSsh).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar),
            StringComparison.OrdinalIgnoreCase);

        IEnumerable<string> files;
        try { files = Directory.EnumerateFiles(sshDirectory); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return discovered; }

        foreach (string file in files)
        {
            string name = Path.GetFileName(file);
            if (string.IsNullOrWhiteSpace(name) || name.StartsWith('.')) continue;
            if (IgnoredFileNames.Contains(name)) continue;

            string ext = Path.GetExtension(name);
            if (!string.IsNullOrEmpty(ext) && IgnoredExtensions.Contains(ext)) continue;

            if (!TryInspectPrivateKey(file, out string headerKeyType, out bool isEncrypted))
                continue;

            (string? pubType, string? pubComment) = TryReadCompanionPub(file + ".pub");
            string keyType = pubType ?? headerKeyType;
            string displayPath = isUserHomeSsh ? $"~/.ssh/{name}" : file;

            discovered.Add(new LocalSshKey(file, displayPath, name, keyType, pubComment, isEncrypted));
        }

        return discovered
            .OrderBy(k =>
            {
                int idx = Array.FindIndex(PreferredOrder, p => p.Equals(k.FileName, StringComparison.OrdinalIgnoreCase));
                return idx >= 0 ? idx : PreferredOrder.Length;
            })
            .ThenBy(k => k.IsEncrypted ? 1 : 0)
            .ThenBy(k => k.FileName, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    public static bool TryInspectPrivateKey(string filePath, out string keyType, out bool isEncrypted)
    {
        keyType = string.Empty;
        isEncrypted = false;

        try
        {
            var info = new FileInfo(filePath);
            if (!info.Exists || info.Length is < 64 or > 64 * 1024)
                return false;
            if (info.LinkTarget is not null || info.Attributes.HasFlag(FileAttributes.ReparsePoint))
                return false;

            // Only the header is needed: the PEM marker, encryption headers and (OpenSSH) the cipher name field.
            byte[] buf = new byte[256];
            int read = 0;
            try
            {
                using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                int n;
                while (read < buf.Length && (n = fs.Read(buf, read, buf.Length - read)) > 0) read += n;
                if (read < 64) return false;
                string head = Encoding.ASCII.GetString(buf, 0, read);
                return InspectHeader(head, out keyType, out isEncrypted);
            }
            finally
            {
                Array.Clear(buf);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    private static bool InspectHeader(string text, out string keyType, out bool isEncrypted)
    {
        keyType = string.Empty;
        isEncrypted = false;
        {
            int nl = text.IndexOf('\n');
            string firstLine = (nl >= 0 ? text[..nl] : text).Trim();

            if (!firstLine.StartsWith("-----BEGIN ", StringComparison.Ordinal) ||
                !firstLine.EndsWith("PRIVATE KEY-----", StringComparison.Ordinal))
            {
                return false;
            }

            if (firstLine.Contains("OPENSSH PRIVATE KEY", StringComparison.Ordinal))
            {
                keyType = "openssh";
                isEncrypted = DetectOpenSshCipherEncrypted(text);
                return true;
            }

            if (firstLine.Contains("ENCRYPTED PRIVATE KEY", StringComparison.Ordinal))
            {
                keyType = "pkcs8";
                isEncrypted = true;
                return true;
            }

            keyType = firstLine.Contains("RSA ", StringComparison.Ordinal) ? "rsa"
                : firstLine.Contains("EC ", StringComparison.Ordinal) ? "ecdsa"
                : firstLine.Contains("DSA ", StringComparison.Ordinal) ? "dsa"
                : "pem";

            isEncrypted = text.Contains("Proc-Type: 4,ENCRYPTED", StringComparison.OrdinalIgnoreCase) ||
                          text.Contains("DEK-Info:", StringComparison.OrdinalIgnoreCase);
            return true;
        }
    }

    private static bool DetectOpenSshCipherEncrypted(string pemHead)
    {
        // Format: "openssh-key-v1\0" (15 bytes) + uint32 length + ciphername ("none" when unencrypted).
        int start = pemHead.IndexOf('\n');
        if (start < 0) return false;

        var b64 = new StringBuilder(256);
        foreach (ReadOnlySpan<char> raw in pemHead.AsSpan(start + 1).EnumerateLines())
        {
            ReadOnlySpan<char> line = raw.Trim();
            if (line.IsEmpty) continue;
            if (line.StartsWith("-----END ", StringComparison.Ordinal)) break;
            b64.Append(line);
            if (b64.Length >= 128) break;
        }

        int usableLen = (b64.Length / 4) * 4;
        if (usableLen < 32) return false;

        try
        {
            byte[] bytes = Convert.FromBase64String(b64.ToString(0, usableLen));
            ReadOnlySpan<byte> magic = "openssh-key-v1\0"u8;
            if (bytes.Length < magic.Length + 4 || !bytes.AsSpan(0, magic.Length).SequenceEqual(magic))
                return false;

            int cipherLen = (int)BinaryPrimitives.ReadUInt32BigEndian(bytes.AsSpan(magic.Length, 4));
            if (cipherLen <= 0 || cipherLen > 64 || bytes.Length < magic.Length + 4 + cipherLen)
                return false;

            string cipher = Encoding.ASCII.GetString(bytes, magic.Length + 4, cipherLen);
            return !string.Equals(cipher, "none", StringComparison.OrdinalIgnoreCase);
        }
        catch (FormatException)
        {
            return false;
        }
    }

    private static (string? KeyType, string? Comment) TryReadCompanionPub(string pubPath)
    {
        try
        {
            if (!File.Exists(pubPath)) return (null, null);
            using var reader = new StreamReader(pubPath, Encoding.UTF8);
            string? line = reader.ReadLine()?.Trim();
            if (string.IsNullOrWhiteSpace(line)) return (null, null);

            string[] parts = line.Split(' ', 3, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 2) return (null, null);

            string rawType = parts[0];
            string shortType = rawType switch
            {
                "ssh-ed25519" => "ed25519",
                "ssh-rsa" => "rsa",
                "ssh-dss" => "dsa",
                _ when rawType.StartsWith("sk-ssh-ed25519", StringComparison.Ordinal) => "sk-ed25519",
                _ when rawType.StartsWith("ecdsa-sha2-", StringComparison.Ordinal) => "ecdsa",
                _ when rawType.StartsWith("sk-ecdsa-", StringComparison.Ordinal) => "sk-ecdsa",
                _ => rawType
            };

            string? comment = parts.Length >= 3 && !string.IsNullOrWhiteSpace(parts[2]) ? parts[2].Trim() : null;
            return (shortType, comment);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return (null, null);
        }
    }
}
