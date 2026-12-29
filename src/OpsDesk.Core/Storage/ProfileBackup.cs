using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace OpsDesk.Core.Storage;

/// <summary>Wrong passphrase or a tampered backup (as opposed to a local vault or file problem).</summary>
public sealed class BackupPassphraseException(string message, Exception? inner = null) : UnauthorizedAccessException(message, inner);

/// <summary>Single-file passphrase-encrypted profile export (<c>.opsdesk-backup</c>).</summary>
public static class ProfileBackup
{
    public const string Extension = ".opsdesk-backup";
    private const int Version = 1;
    private const int SaltBytes = 16;
    private const int NonceBytes = 12;
    private const int Pbkdf2Iterations = 600_000;
    private static readonly byte[] Aad = Encoding.UTF8.GetBytes("opsdesk-backup-v1");

    /// <summary>Profile files included in the export (machine-local history/logs excluded).</summary>
    public static readonly string[] ProfileFiles =
    [
        "hosts.json", "monitors.json", "alerts.json", "tunnels.json", "snippets.json",
        "file-bookmarks.json", "storage-profiles.json", "certs.json", "dns-providers.json",
        "domain-expiry.json", "ddns-watches.json", "dns-posture.json", "acme-health.json", "ai-config.json",
        "retention.json", "onboarding.json", "known_hosts.json", "security.json",
        "logging.json", "schedules.json", "security-summary.json", "keepass.json", "ui-settings.json",
        "sidebar.json", "detected-services.json", "backup-sets.json", "databases.json", "notifications.json"
    ];

    /// <summary>Largest backup file accepted on any path (export, upload, download, restore).</summary>
    public const long MaxBackupBytes = 4L * 1024 * 1024;

    // Free-form shell text cannot be scrubbed reliably, so "without secrets" omits it entirely.
    private static readonly HashSet<string> FreeFormCommandKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "commandtemplate", "customcommand", "command"
    };

    // Exact (case-insensitive) key names; substring matching would hit numeric settings such as "maxTokens".
    // Any key starting with "protected" (DPAPI blobs such as ProtectedSecret) is handled separately.
    private static readonly HashSet<string> SecretKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "webhookurl", "token", "accesstoken", "password", "passphrase", "secret", "secretkey",
        "apikey", "api_key", "customheaders", "headers", "authorization"
    };

    /// <summary>Files that are exported for reference but never overwritten on import (security trust anchors).</summary>
    internal static readonly string[] NeverRestore = ["security.json", "known_hosts.json"];

    /// <summary>
    /// Replaces the backup's KeePass CLI path with the one already configured on this machine (or removes it),
    /// so an imported backup can never point OpsDesk at an arbitrary executable that receives the master password.
    /// </summary>
    internal static string KeepLocalExecutablePath(string json, string existingPath)
    {
        JsonNode? node;
        try { node = JsonNode.Parse(json); } catch (JsonException) { return json; }
        if (node is not JsonObject obj) return json;

        string? local = null;
        try
        {
            if (File.Exists(existingPath) && JsonNode.Parse(DataVault.ReadAllText(existingPath)) is JsonObject cur)
                foreach (var kv in cur)
                    if (kv.Key.Equals("CliPath", StringComparison.OrdinalIgnoreCase)) { local = (string?)kv.Value; break; }
        }
        catch (Exception ex) when (ex is IOException or JsonException or InvalidCastException or InvalidOperationException or UnauthorizedAccessException) { }

        string? key = obj.Select(kv => kv.Key).FirstOrDefault(k => k.Equals("CliPath", StringComparison.OrdinalIgnoreCase));
        if (key is not null) obj.Remove(key);
        if (!string.IsNullOrWhiteSpace(local)) obj[key ?? "CliPath"] = local;
        return obj.ToJsonString();
    }

    // DPAPI blobs are bound to the exporting Windows account/machine and the per-store purpose string.
    // With includeSecrets they are unprotected and carried (inside the passphrase-encrypted payload) as
    // "opsdesk-portable:<purpose>:<plaintext>", then re-protected for the importing account.
    private const string PortablePrefix = "opsdesk-portable:";
    private static readonly string[] DpapiPurposes = ["hosts", "keepass", "ai", "certs", "alerts", "s3", "transfers", ""];

    private static readonly System.Text.RegularExpressions.Regex UrlUserInfo =
        new(@"(?<scheme>[A-Za-z][A-Za-z0-9+.\-]*://)[^/\s@?#]+@", System.Text.RegularExpressions.RegexOptions.Compiled);

    public sealed record ExportResult(string FileName, int Files, long EncryptedBytes, bool SecretsIncluded);

    /// <summary>Reads profile files from <paramref name="dataRoot"/>, strips secrets unless requested, encrypts.</summary>
    public static ExportResult Export(string dataRoot, string outputPath, string passphrase, bool includeSecrets, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(passphrase);
        if (passphrase.Length < 8) throw new ArgumentException("Passphrase must be at least 8 characters.", nameof(passphrase));
        var files = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (string name in ProfileFiles)
        {
            ct.ThrowIfCancellationRequested();
            string path = Path.Combine(dataRoot, name);
            if (!File.Exists(path)) continue;
            string text = DataVault.ReadAllText(path);
            text = includeSecrets ? MakeSecretsPortable(text) : StripSecrets(text);
            files[name] = text;
        }
        if (files.Count == 0) throw new InvalidOperationException("No profile files found to export.");

        byte[] plain = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(files));
        if (plain.LongLength + 1024 > MaxBackupBytes * 3 / 4)
            throw new InvalidOperationException("The profile is too large to back up (limit 4 MB encrypted).");
        ct.ThrowIfCancellationRequested();
        byte[] salt = RandomNumberGenerator.GetBytes(SaltBytes);
        byte[] nonce = RandomNumberGenerator.GetBytes(NonceBytes);
        byte[] key = Rfc2898DeriveBytes.Pbkdf2(passphrase, salt, Pbkdf2Iterations, HashAlgorithmName.SHA256, 32);
        byte[] cipher = new byte[plain.Length];
        byte[] tag = new byte[16];
        try
        {
            ct.ThrowIfCancellationRequested();
            using var gcm = new AesGcm(key, 16);
            gcm.Encrypt(nonce, plain, cipher, tag, Aad);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(plain);
        }
        var envelope = new JsonObject
        {
            ["version"] = Version,
            ["createdUtc"] = DateTimeOffset.UtcNow,
            ["iterations"] = Pbkdf2Iterations,
            ["salt"] = Convert.ToBase64String(salt),
            ["nonce"] = Convert.ToBase64String(nonce),
            ["tag"] = Convert.ToBase64String(tag),
            ["secretsIncluded"] = includeSecrets,
            ["data"] = Convert.ToBase64String(cipher)
        };
        ct.ThrowIfCancellationRequested();
        string fullOut = Path.GetFullPath(outputPath);
        Directory.CreateDirectory(Path.GetDirectoryName(fullOut)!);
        // Raw file IO: the backup carries its own passphrase envelope and must never be vault-wrapped.
        string tmpOut = fullOut + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            File.WriteAllText(tmpOut, envelope.ToJsonString(), Encoding.UTF8);
            File.Move(tmpOut, fullOut, overwrite: true);
        }
        finally
        {
            try { if (File.Exists(tmpOut)) File.Delete(tmpOut); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
        return new ExportResult(Path.GetFileName(outputPath), files.Count, new FileInfo(fullOut).Length, includeSecrets);
    }

    /// <summary>Test seam: invoked before each file is published during <see cref="Import"/>.</summary>
    [ThreadStatic] internal static Action<string>? CommitHook;

    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, byte> RestoredPaths = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>True after a restore: the app must restart so in-memory services reload the restored files.</summary>
    public static bool RestartRequired => !RestoredPaths.IsEmpty;

    /// <summary>
    /// After a restore, still-running services hold the old data in memory. Their later saves of a restored file are
    /// dropped (see <see cref="AtomicFile"/>) so a stale timer cannot overwrite what was just restored.
    /// </summary>
    internal static bool IsRestoredPath(string path)
    {
        if (RestoredPaths.IsEmpty) return false;
        string full = Path.GetFullPath(path);
        if (!RestoredPaths.TryGetValue(full, out byte warned)) return false;
        if (warned == 0 && RestoredPaths.TryUpdate(full, 1, 0))
            Logging.AppLog.Warn("Backup", Logging.LogEvents.ActionFailed, $"Ignoring later saves of {Path.GetFileName(full)}: a restored profile is waiting for a restart.");
        return true;
    }

    internal static void ClearRestoreStateForTests() => RestoredPaths.Clear();

    /// <summary>Decrypts a backup into <paramref name="dataRoot"/>; all files are staged and validated first, then published with rollback.</summary>
    /// <exception cref="BackupPassphraseException">Wrong passphrase or a tampered backup.</exception>
    /// <exception cref="InvalidDataException">Malformed, oversized or unsupported backup, or a local vault problem.</exception>
    public static IReadOnlyList<string> Import(string backupPath, string dataRoot, string passphrase, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(passphrase);
        ct.ThrowIfCancellationRequested();
        if (new FileInfo(backupPath).Length > MaxBackupBytes)
            throw new InvalidDataException("Backup file is larger than 4 MB and cannot be restored.");
        JsonObject env;
        byte[] salt, nonce, tag, cipher;
        int iters;
        try
        {
            JsonNode? root = JsonNode.Parse(File.ReadAllText(backupPath, Encoding.UTF8));
            if (root is not JsonObject o || (int?)o["version"] != Version)
                throw new InvalidDataException("Unsupported backup version.");
            env = o;
            salt = Convert.FromBase64String((string?)env["salt"] ?? throw new InvalidDataException("Backup is missing its salt."));
            nonce = Convert.FromBase64String((string?)env["nonce"] ?? throw new InvalidDataException("Backup is missing its nonce."));
            tag = Convert.FromBase64String((string?)env["tag"] ?? throw new InvalidDataException("Backup is missing its auth tag."));
            cipher = Convert.FromBase64String((string?)env["data"] ?? throw new InvalidDataException("Backup has no data."));
            iters = (int?)env["iterations"] ?? Pbkdf2Iterations;
        }
        catch (Exception ex) when (ex is JsonException or FormatException or InvalidOperationException or KeyNotFoundException or InvalidCastException)
        {
            throw new InvalidDataException("Backup file is damaged or not an OpsDesk backup.", ex);
        }
        if (iters < 100_000 || iters > 5_000_000)
            throw new InvalidDataException($"Backup uses an unsupported PBKDF2 iteration count ({iters}); expected 100000-5000000.");
        if (nonce.Length != NonceBytes || tag.Length != 16)
            throw new InvalidDataException("Backup file is damaged (bad nonce or tag length).");
        ct.ThrowIfCancellationRequested();
        byte[] key = Rfc2898DeriveBytes.Pbkdf2(passphrase, salt, iters, HashAlgorithmName.SHA256, 32);
        byte[] plain = new byte[cipher.Length];
        try
        {
            ct.ThrowIfCancellationRequested();
            using var gcm = new AesGcm(key, 16);
            gcm.Decrypt(nonce, cipher, tag, plain, Aad);
        }
        catch (CryptographicException ex)
        {
            throw new BackupPassphraseException("Wrong passphrase or a corrupted backup.", ex);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
        Dictionary<string, string>? files;
        try { files = JsonSerializer.Deserialize<Dictionary<string, string>>(plain); }
        catch (JsonException ex) { throw new InvalidDataException("Backup contents are damaged.", ex); }
        finally { CryptographicOperations.ZeroMemory(plain); }
        if (files is null || files.Count == 0) throw new InvalidDataException("Backup contains no files.");
        Directory.CreateDirectory(dataRoot);
        // Validate everything first so a bad entry never leaves a half-restored profile.
        var validated = new List<(string Name, string Text)>();
        foreach (var (name, rawText) in files)
        {
            ct.ThrowIfCancellationRequested();
            if (!ProfileFiles.Contains(name, StringComparer.OrdinalIgnoreCase)) continue;
            // Trust anchors are never taken from a backup: a crafted file could disable host-key checks or swap pinned keys.
            if (NeverRestore.Contains(name, StringComparer.OrdinalIgnoreCase)) continue;
            string text = rawText;
            if (DataVault.LooksEncrypted(text))
            {
                try { text = DataVault.DecryptText(text, dataRoot, name); }
                catch (Exception ex) when (ex is UnauthorizedAccessException or InvalidDataException)
                {
                    throw new InvalidDataException($"Backup entry {name} is vault-encrypted for another account and cannot be restored.", ex);
                }
            }
            text = RestoreProtectedSecrets(text);
            ValidateJson(name, text);
            if (name.Equals("keepass.json", StringComparison.OrdinalIgnoreCase))
                text = KeepLocalExecutablePath(text, Path.Combine(dataRoot, name));
            validated.Add((name, text));
        }
        if (validated.Count == 0) throw new InvalidDataException("Backup contains no restorable files.");

        string id = Guid.NewGuid().ToString("N")[..12];
        var staged = new List<(string Name, string Target, string Stage)>();
        var applied = new List<(string Target, string? Rollback)>();
        try
        {
            // Stage: write every file next to its target (vault-encrypted for the target's name) and read it back.
            foreach (var (name, text) in validated)
            {
                ct.ThrowIfCancellationRequested();
                string target = Path.Combine(dataRoot, name);
                string stage = target + ".restore-" + id + ".tmp";
                DataVault.WriteAllText(stage, text, name);
                ValidateJson(name, DataVault.ReadAllText(stage, name));
                staged.Add((name, target, stage));
            }

            // Point of no return: cancellation is no longer honoured so the profile is never left half-restored.
            ct.ThrowIfCancellationRequested();
            foreach (var (name, target, stage) in staged)
            {
                string? rollback = null;
                if (File.Exists(target))
                {
                    rollback = target + ".rollback-" + id;
                    File.Copy(target, rollback, overwrite: true);
                }
                CommitHook?.Invoke(name);
                File.Move(stage, target, overwrite: true);
                applied.Add((target, rollback));
            }
        }
        catch
        {
            for (int i = applied.Count - 1; i >= 0; i--)
            {
                var (target, rollback) = applied[i];
                try
                {
                    if (rollback is not null) File.Move(rollback, target, overwrite: true);
                    else File.Delete(target);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    Logging.AppLog.Error("Backup", Logging.LogEvents.ActionFailed, $"Restore rollback failed for {Path.GetFileName(target)}: {ex.Message}");
                }
            }
            throw;
        }
        finally
        {
            foreach (var (_, _, stage) in staged)
                try { if (File.Exists(stage)) File.Delete(stage); } catch (IOException) { } catch (UnauthorizedAccessException) { }
            foreach (var (_, rollback) in applied)
                try { if (rollback is not null && File.Exists(rollback)) File.Delete(rollback); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }

        var restored = new List<string>();
        foreach (var (name, target, _) in staged)
        {
            RestoredPaths[Path.GetFullPath(target)] = 0;
            restored.Add(name);
        }
        return restored;
    }

    private static void ValidateJson(string name, string text)
    {
        try
        {
            using var _ = JsonDocument.Parse(text);
            if (name.Equals("hosts.json", StringComparison.OrdinalIgnoreCase))
                JsonSerializer.Deserialize(text, OpsDeskJsonContext.Default.ListHostConfig);
            else if (name.Equals("known_hosts.json", StringComparison.OrdinalIgnoreCase))
                JsonSerializer.Deserialize(text, HostKeyJsonContext.Default.DictionaryStringKnownHostEntry);
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException($"Backup entry {name} is not valid JSON for its type.", ex);
        }
    }

    // JsonNode is used only for generic, type-agnostic secret stripping (no reflection over app types).
    internal static string StripSecrets(string json)
    {
        JsonNode? node;
        try { node = JsonNode.Parse(json); }
        catch (JsonException ex) { throw new InvalidDataException("Cannot strip secrets: file is not valid JSON.", ex); }
        if (node is null) return json;
        node = StripNode(node);
        return node.ToJsonString();
    }

    private static bool IsSecretKey(string key) =>
        SecretKeys.Contains(key) || key.StartsWith("protected", StringComparison.OrdinalIgnoreCase);

    private static JsonNode StripNode(JsonNode node)
    {
        if (node is JsonObject obj)
        {
            foreach (string key in obj.Select(kv => kv.Key).ToList())
            {
                JsonNode? value = obj[key];
                // Only string/container values are secrets; numbers and booleans are plain settings.
                if (IsSecretKey(key) && value is JsonArray or JsonObject
                    || IsSecretKey(key) && value is JsonValue v && v.TryGetValue<string>(out _)
                    || FreeFormCommandKeys.Contains(key) && value is JsonValue)
                {
                    obj[key] = value is JsonArray ? new JsonArray() : "";
                    continue;
                }
                if (key.Equals("channels", StringComparison.OrdinalIgnoreCase) && value is JsonArray channels)
                {
                    // Notification webhook URLs carry tokens in the path/query.
                    foreach (JsonNode? ch in channels)
                        if (ch is JsonObject co && co["url"] is JsonValue)
                            co["url"] = "";
                }
                if (obj[key] is { } child)
                {
                    JsonNode replaced = StripNode(child);
                    if (!ReferenceEquals(replaced, child)) obj[key] = replaced;
                }
            }
        }
        else if (node is JsonArray arr)
        {
            for (int i = 0; i < arr.Count; i++)
                if (arr[i] is { } child)
                {
                    JsonNode replaced = StripNode(child);
                    if (!ReferenceEquals(replaced, child)) arr[i] = replaced;
                }
        }
        else if (node is JsonValue val && val.TryGetValue<string>(out string? s) && s is not null)
        {
            // Encrypted notification URLs are bound to this Windows account and useless elsewhere.
            if (s.StartsWith(AlertEncPrefix, StringComparison.Ordinal) && !s.StartsWith("enc:v1:", StringComparison.Ordinal))
                return JsonValue.Create("")!;
            string cleaned = SanitizeUrl(s);
            if (cleaned != s) return JsonValue.Create(cleaned)!;
        }
        return node;
    }

    private static readonly System.Text.RegularExpressions.Regex UrlLike =
        new(@"^[A-Za-z][A-Za-z0-9+.\-]*://", System.Text.RegularExpressions.RegexOptions.Compiled);
    private static readonly System.Text.RegularExpressions.Regex SensitiveParam =
        new(@"token|key|secret|pass|pwd|auth|sig|credential|session|code|sas|bearer",
            System.Text.RegularExpressions.RegexOptions.Compiled | System.Text.RegularExpressions.RegexOptions.IgnoreCase);

    /// <summary>Removes user:pass@ credentials, fragments and sensitive query parameters from a URL string; other strings are returned unchanged.</summary>
    internal static string SanitizeUrl(string s)
    {
        if (!UrlLike.IsMatch(s)) return s;
        string cleaned = UrlUserInfo.Replace(s, "${scheme}");
        int hash = cleaned.IndexOf('#');
        if (hash >= 0) cleaned = cleaned[..hash];
        int q = cleaned.IndexOf('?');
        if (q >= 0)
        {
            string basePart = cleaned[..q];
            var kept = cleaned[(q + 1)..].Split('&', StringSplitOptions.RemoveEmptyEntries)
                .Where(p => !SensitiveParam.IsMatch(p.Split('=')[0])).ToList();
            cleaned = kept.Count > 0 ? basePart + "?" + string.Join('&', kept) : basePart;
        }
        return cleaned;
    }

    private static string MakeSecretsPortable(string json)
    {
        JsonNode? node;
        try { node = JsonNode.Parse(json); }
        catch (JsonException) { return json; }
        if (node is null) return json;
        PortableNode(node, toPortable: true);
        return node.ToJsonString();
    }

    private static string RestoreProtectedSecrets(string json)
    {
        if (!json.Contains(PortablePrefix, StringComparison.Ordinal) && !json.Contains(PortableAlertPrefix, StringComparison.Ordinal)) return json;
        JsonNode node = JsonNode.Parse(json)!;
        PortableNode(node, toPortable: false);
        return node.ToJsonString();
    }

    private static void PortableNode(JsonNode node, bool toPortable)
    {
        if (node is JsonObject obj)
        {
            foreach (string key in obj.Select(kv => kv.Key).ToList())
            {
                if (obj[key] is JsonValue v && v.TryGetValue<string>(out string? s) && !string.IsNullOrEmpty(s))
                {
                    if (toPortable && key.StartsWith("protected", StringComparison.OrdinalIgnoreCase))
                        obj[key] = ToPortable(s);
                    else if (toPortable && s.StartsWith(AlertEncPrefix, StringComparison.Ordinal) && !s.StartsWith("enc:v1:", StringComparison.Ordinal))
                        obj[key] = ToPortableAlertUrl(s);
                    else if (!toPortable && s.StartsWith(PortableAlertPrefix, StringComparison.Ordinal))
                        obj[key] = FromPortableAlertUrl(s);
                    else if (!toPortable && s.StartsWith(PortablePrefix, StringComparison.Ordinal))
                        obj[key] = FromPortable(s);
                }
                else if (obj[key] is { } child) PortableNode(child, toPortable);
            }
        }
        else if (node is JsonArray arr)
        {
            foreach (JsonNode? child in arr) if (child is not null) PortableNode(child, toPortable);
        }
    }

    private const string AlertEncPrefix = Alerts.AlertSettingsStore.EncryptedPrefix;
    private const string PortableAlertPrefix = "opsdesk-portable-alert:";

    // Notification channel URLs ("enc:" + DPAPI blob, purpose "alerts") are decrypted for the export and
    // re-encrypted with the importing account's key so they keep working after a restore.
    private static string ToPortableAlertUrl(string value)
    {
        if (!OperatingSystem.IsWindows()) return "";
        try
        {
            string? plain = new Security.DpapiSecretProtector("alerts").Unprotect(value[AlertEncPrefix.Length..]);
            return string.IsNullOrEmpty(plain) ? "" : PortableAlertPrefix + plain;
        }
        catch (Exception) { return ""; }
    }

    private static string FromPortableAlertUrl(string value)
    {
        try
        {
            string? cipher = new Security.DpapiSecretProtector("alerts").Protect(value[PortableAlertPrefix.Length..]);
            return string.IsNullOrEmpty(cipher) ? "" : AlertEncPrefix + cipher;
        }
        catch (PlatformNotSupportedException) { return ""; }
    }

    private static string ToPortable(string blob)
    {
        if (!OperatingSystem.IsWindows()) return "";
        foreach (string purpose in DpapiPurposes)
        {
            string? plain;
            try { plain = new Security.DpapiSecretProtector(purpose.Length == 0 ? null : purpose).Unprotect(blob); }
            catch (Exception) { plain = null; }
            if (plain is not null) return PortablePrefix + purpose + ":" + plain;
        }
        return ""; // foreign or corrupt blob: unusable anyway
    }

    private static string FromPortable(string value)
    {
        string rest = value[PortablePrefix.Length..];
        int sep = rest.IndexOf(':');
        if (sep < 0) return "";
        string purpose = rest[..sep];
        try { return new Security.DpapiSecretProtector(purpose.Length == 0 ? null : purpose).Protect(rest[(sep + 1)..]) ?? ""; }
        catch (PlatformNotSupportedException) { return ""; }
    }
}
