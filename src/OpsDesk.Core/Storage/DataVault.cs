using System.Security.Cryptography;
using System.Text;
using OpsDesk.Core.Security;

namespace OpsDesk.Core.Storage;

/// <summary>
/// Zero-friction at-rest encryption for per-user JSON stores. A 256-bit master key is DPAPI-sealed
/// to the Windows account (<c>vault.key</c>); each file gets its own key via HKDF and AES-256-GCM.
/// Plaintext v2.0 files keep loading transparently and are upgraded on next save. Logs stay plaintext.
/// </summary>
public static class DataVault
{
    private static readonly byte[] Magic = "OPSDESKv1"u8.ToArray();
    private const int NonceBytes = 12;
    private const int TagBytes = 16;
    private const int MasterBytes = 32;
    private static readonly byte[] Aad = Encoding.UTF8.GetBytes("opsdesk-file-v1");

    private static readonly Lock Gate = new();
    private static readonly Dictionary<string, byte[]> Masters = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>False on non-Windows (DPAPI unavailable): files stay plaintext there.</summary>
    public static bool EncryptionAvailable => OperatingSystem.IsWindows();

    private static string KeyPath(string dataRoot) => Path.Combine(dataRoot, "vault.key");

    private static byte[] Master(string dataRoot)
    {
        dataRoot = Path.GetFullPath(dataRoot);
        lock (Gate)
        {
            if (Masters.TryGetValue(dataRoot, out byte[]? cached)) return (byte[])cached.Clone();
            string path = KeyPath(dataRoot);
            byte[] master;
            if (!File.Exists(path)) TryCreateKey(dataRoot, path);
            master = ReadKey(path);
            Masters[dataRoot] = (byte[])master.Clone();
            return master;
        }
    }

    // Owner-only ACL with inheritance cut, so a portable/USB data folder with permissive parent ACLs does not expose the sealed key.
    private static FileStream CreateOwnerOnly(string path)
    {
        if (!OperatingSystem.IsWindows())
            return new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);

        var security = new System.Security.AccessControl.FileSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        System.Security.Principal.SecurityIdentifier me = System.Security.Principal.WindowsIdentity.GetCurrent().User!;
        security.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(me, System.Security.AccessControl.FileSystemRights.FullControl, System.Security.AccessControl.AccessControlType.Allow));
        return System.IO.FileSystemAclExtensions.Create(new FileInfo(path), FileMode.CreateNew, System.Security.AccessControl.FileSystemRights.WriteData | System.Security.AccessControl.FileSystemRights.ReadData | System.Security.AccessControl.FileSystemRights.Delete,
            FileShare.None, 4096, FileOptions.None, security);
    }

    // Creates vault.key without ever overwriting: a concurrent winner's key is simply re-read afterwards.
    private static void TryCreateKey(string dataRoot, string path)
    {
        string tmp = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            byte[] fresh = RandomNumberGenerator.GetBytes(MasterBytes);
            string? sealedKey;
            try
            {
                Directory.CreateDirectory(dataRoot);
                sealedKey = new DpapiSecretProtector("datavault").Protect(Convert.ToBase64String(fresh));
            }
            finally { CryptographicOperations.ZeroMemory(fresh); }
            if (string.IsNullOrEmpty(sealedKey)) throw new PlatformNotSupportedException("DPAPI is unavailable.");
            using (FileStream fs = CreateOwnerOnly(tmp))
            {
                byte[] bytes = new UTF8Encoding(false).GetBytes(sealedKey);
                fs.Write(bytes, 0, bytes.Length);
                fs.Flush(true);
            }
            try { File.Move(tmp, path, overwrite: false); }
            catch (IOException) when (File.Exists(path)) { /* lost the race; ReadKey picks the winner */ }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or PlatformNotSupportedException)
        {
            throw new InvalidDataException($"Local vault key cannot be created in: {dataRoot}.", ex);
        }
        finally
        {
            try { if (File.Exists(tmp)) File.Delete(tmp); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }

    private static byte[] ReadKey(string path)
    {
        string sealedKey;
        try { sealedKey = File.ReadAllText(path, Encoding.UTF8); }
        catch (IOException ex)
        {
            // Transient lock: surfaces as IOException so stores keep the (healthy) files instead of quarantining them.
            throw new IOException($"Local vault key is temporarily unreadable: {path}.", ex);
        }
        catch (UnauthorizedAccessException ex)
        {
            throw new InvalidDataException($"Local vault key cannot be read: {path}.", ex);
        }
        string? unsealed = null;
        try { unsealed = new DpapiSecretProtector("datavault").Unprotect(sealedKey); }
        catch (Exception ex) when (ex is PlatformNotSupportedException or System.ComponentModel.Win32Exception or CryptographicException or FormatException)
        {
            // Falls through to the fail-closed InvalidDataException below.
        }
        if (string.IsNullOrEmpty(unsealed))
            throw new InvalidDataException($"Local vault key cannot be unlocked (different Windows account or corrupted): {path}. Delete it to start over (existing encrypted files will be unreadable).");
        byte[] master;
        try { master = Convert.FromBase64String(unsealed); }
        catch (FormatException ex) { throw new InvalidDataException($"Local vault key is corrupted: {path}.", ex); }
        if (master.Length != MasterBytes)
        {
            CryptographicOperations.ZeroMemory(master);
            throw new InvalidDataException($"Local vault key is corrupted: {path}.");
        }
        return master;
    }

    // Errors propagate when encryption is available so a failure never degrades to plaintext.
    private static bool TryFileKey(string dataRoot, string context, out byte[] key)
    {
        key = [];
        if (!EncryptionAvailable) return false;
        byte[] master = Master(dataRoot);
        try
        {
            key = HKDF.DeriveKey(HashAlgorithmName.SHA256, master, MasterBytes,
                info: Encoding.UTF8.GetBytes("opsdesk-file-v1|" + context));
            return true;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(master);
        }
    }

    public static bool LooksEncrypted(string text)
    {
        // Base64 of the "OPSDESKv1" magic always starts with "T1B".
        string t = text.TrimStart();
        return t.Length >= 16 && t.StartsWith("T1B", StringComparison.Ordinal);
    }

    internal static string Encode(byte[] envelope) => Convert.ToBase64String(envelope);

    internal static byte[] Decode(string text) => Convert.FromBase64String(text.Trim());

    /// <summary>Decrypts a vault envelope, or returns plaintext when the file predates encryption.</summary>
    /// <exception cref="UnauthorizedAccessException">Wrong Windows account or corrupted envelope.</exception>
    public static string ReadAllText(string path, string? context = null)
    {
        lock (AtomicFile.LockFor(path))
        {
            try
            {
                string text = ReadLocked(path, context);
                Unread.TryRemove(Path.GetFullPath(path), out _);
                return text;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException && File.Exists(path))
            {
                KeepBeforeOverwriting(path);
                throw;
            }
        }
    }

    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, bool> Unread = new(StringComparer.OrdinalIgnoreCase);
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, bool> Checked = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// For a store that could not use its file and goes on with nothing: the next save would replace everything in it. The file is
    /// copied first, so a locked or damaged file never costs the user their servers or settings.
    /// </summary>
    internal static void KeepBeforeOverwriting(string path) => Unread[Path.GetFullPath(path)] = true;

    private static void KeepUnreadable(string path, string? context)
    {
        string full = Path.GetFullPath(path);
        bool first = Checked.TryAdd(full, true), unread = Unread.TryRemove(full, out _);
        if (!first && !unread || !File.Exists(path) || new FileInfo(path).Length == 0) return;
        if (!unread)
        {
            try
            {
                string text = ReadLocked(path, context);
                if (path.EndsWith(".json", StringComparison.OrdinalIgnoreCase)) System.Text.Json.JsonDocument.Parse(text).Dispose();
                return;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException or System.Text.Json.JsonException) { }
        }

        string kept = $"{path}.{DateTime.UtcNow:yyyyMMddHHmmss}.corrupt";
        File.Copy(path, kept, overwrite: true);
        Logging.AppLog.Warn("Storage", Logging.LogEvents.ActionFailed, $"{Path.GetFileName(path)} could not be read before. A copy was kept as {Path.GetFileName(kept)}.");
    }

    private static string ReadLocked(string path, string? context)
    {
        string text = File.ReadAllText(path, Encoding.UTF8);
        string dataRoot = Path.GetDirectoryName(Path.GetFullPath(path)) ?? AppDataPaths.Root;
        return DecryptText(text, dataRoot, context ?? Path.GetFileName(path));
    }

    internal static string DecryptText(string text, string dataRoot, string context)
    {
        if (!LooksEncrypted(text)) return text;
        if (!EncryptionAvailable) throw new UnauthorizedAccessException("Encrypted file cannot be opened on this platform.");
        byte[] envelope;
        try { envelope = Decode(text); }
        catch (FormatException ex) { throw new InvalidDataException("Encrypted file is corrupted.", ex); }
        if (envelope.Length < Magic.Length + NonceBytes + TagBytes || !envelope.AsSpan(0, Magic.Length).SequenceEqual(Magic))
            throw new InvalidDataException("Encrypted file is corrupted.");
        if (!TryFileKey(dataRoot, context, out byte[] key))
            throw new UnauthorizedAccessException("Local vault key is unavailable.");
        try
        {
            byte[] nonce = envelope.AsSpan(Magic.Length, NonceBytes).ToArray();
            byte[] cipher = envelope.AsSpan(Magic.Length + NonceBytes, envelope.Length - Magic.Length - NonceBytes - TagBytes).ToArray();
            byte[] tag = envelope.AsSpan(envelope.Length - TagBytes, TagBytes).ToArray();
            byte[] plain = new byte[cipher.Length];
            try
            {
                using var gcm = new AesGcm(key, TagBytes);
                gcm.Decrypt(nonce, cipher, tag, plain, Aad);
                return Encoding.UTF8.GetString(plain);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plain);
            }
        }
        catch (CryptographicException ex)
        {
            throw new UnauthorizedAccessException("Encrypted file was written by a different Windows account or is corrupted.", ex);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>Atomically writes text, encrypted when the vault is available, else plaintext.</summary>
    public static void WriteAllText(string path, string text, string? context = null)
    {
        lock (AtomicFile.LockFor(path)) WriteLocked(path, text, context);
    }

    private static void WriteLocked(string path, string text, string? context)
    {
        string dataRoot = Path.GetDirectoryName(Path.GetFullPath(path)) ?? AppDataPaths.Root;
        string payload = text;
        if (TryFileKey(dataRoot, context ?? Path.GetFileName(path), out byte[] key))
        {
            try
            {
                byte[] plain = Encoding.UTF8.GetBytes(text);
                byte[] nonce = RandomNumberGenerator.GetBytes(NonceBytes);
                byte[] cipher = new byte[plain.Length];
                byte[] tag = new byte[TagBytes];
                try
                {
                    using var gcm = new AesGcm(key, TagBytes);
                    gcm.Encrypt(nonce, plain, cipher, tag, Aad);
                    byte[] envelope = new byte[Magic.Length + nonce.Length + cipher.Length + tag.Length];
                    Magic.CopyTo(envelope, 0);
                    nonce.CopyTo(envelope, Magic.Length);
                    cipher.CopyTo(envelope, Magic.Length + nonce.Length);
                    tag.CopyTo(envelope, Magic.Length + nonce.Length + cipher.Length);
                    payload = Encode(envelope);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(plain);
                    CryptographicOperations.ZeroMemory(cipher);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(key);
            }
        }
        else if (Interlocked.Exchange(ref _plaintextWarned, 1) == 0)
            Logging.AppLog.Warn("Security", Logging.LogEvents.ActionFailed, "At-rest encryption is unavailable on this platform; local data files are stored as plaintext. Rely on filesystem permissions.");
        KeepUnreadable(path, context);
        AtomicFile.WriteRaw(path, payload);
    }

    private static int _plaintextWarned;

    internal static void ResetForTests()
    {
        lock (Gate)
        {
            foreach (byte[] m in Masters.Values) CryptographicOperations.ZeroMemory(m);
            Masters.Clear();
        }
        Unread.Clear();
        Checked.Clear();
    }
}
