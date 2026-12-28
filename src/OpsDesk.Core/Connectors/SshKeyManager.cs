using System.Diagnostics;
using System.Text;
using System.Text.RegularExpressions;
using OpsDesk.Core.Discovery;

namespace OpsDesk.Core.Connectors;

public sealed record GeneratedSshKey(string PrivateKeyPath, string PublicKeyPath, string PublicKeyLine);

/// <summary>
/// Generates Ed25519 keypairs via OpenSSH ssh-keygen (never ShellExecute / raw command strings)
/// and builds idempotent ssh-copy-id scripts to deploy public keys onto Linux targets.
/// </summary>
public static class SshKeyManager
{
    private static readonly Regex KeyNameRx = new("^[A-Za-z0-9._-]{1,64}$", RegexOptions.Compiled);

    private static readonly HashSet<string> ReservedNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "config", "known_hosts", "known_hosts.old", "authorized_keys", "authorized_keys2", "environment", "rc", "agent"
    };

    public static string ValidateKeyName(string keyName)
    {
        if (string.IsNullOrWhiteSpace(keyName))
            throw new ArgumentException("Key filename cannot be empty.", nameof(keyName));
        string trimmed = keyName.Trim();
        if (trimmed.Contains("..") || trimmed.EndsWith(".pub", StringComparison.OrdinalIgnoreCase) || ReservedNames.Contains(trimmed))
            throw new ArgumentException("Invalid SSH key filename.", nameof(keyName));
        if (!KeyNameRx.IsMatch(trimmed))
            throw new ArgumentException("Key filename may only contain letters, digits, '.', '_' and '-'.", nameof(keyName));
        return trimmed;
    }

    public static string ValidatePublicKeyLine(string publicKeyLine)
    {
        if (string.IsNullOrWhiteSpace(publicKeyLine))
            throw new ArgumentException("Public key cannot be empty.", nameof(publicKeyLine));
        string trimmed = publicKeyLine.Trim();
        if (trimmed.Any(c => c is '\0' or '\r' or '\n'))
            throw new ArgumentException("Public key must be a single line.", nameof(publicKeyLine));

        string[] parts = trimmed.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 2)
            throw new ArgumentException("Invalid SSH public key format (expected '<type> <base64> [comment]').", nameof(publicKeyLine));

        string keyType = parts[0];
        bool validPrefix = keyType is "ssh-ed25519" or "ssh-rsa" or "ssh-dss"
            || keyType.StartsWith("ecdsa-sha2-", StringComparison.Ordinal)
            || keyType.StartsWith("sk-ssh-ed25519", StringComparison.Ordinal)
            || keyType.StartsWith("sk-ecdsa-", StringComparison.Ordinal);
        if (!validPrefix)
            throw new ArgumentException($"Unsupported SSH public key type '{keyType}'.", nameof(publicKeyLine));

        try
        {
            byte[] decoded = Convert.FromBase64String(parts[1]);
            if (decoded.Length < 16)
                throw new ArgumentException("SSH public key data is unexpectedly short.", nameof(publicKeyLine));
        }
        catch (FormatException ex)
        {
            throw new ArgumentException("SSH public key contains invalid Base64 data.", nameof(publicKeyLine), ex);
        }

        return trimmed;
    }

    public static string BuildInstallPublicKeyScript(string publicKeyLine)
    {
        string safeLine = RemoteActionCommands.ShellQuote(ValidatePublicKeyLine(publicKeyLine));
        return $$"""
            set -e
            umask 077
            mkdir -p ~/.ssh
            chmod 700 ~/.ssh
            touch ~/.ssh/authorized_keys
            chmod 600 ~/.ssh/authorized_keys
            PUB={{safeLine}}
            if grep -qxF "$PUB" ~/.ssh/authorized_keys; then
              echo "Public key is already installed in ~/.ssh/authorized_keys."
            else
              printf '%s\n' "$PUB" >> ~/.ssh/authorized_keys
              echo "Installed public key into ~/.ssh/authorized_keys."
            fi
            """.Replace("\r\n", "\n");
    }

    public static string FindSshKeygenPath()
    {
        string systemOpenSsh = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "OpenSSH", "ssh-keygen.exe");
        if (File.Exists(systemOpenSsh)) return systemOpenSsh;
        return OperatingSystem.IsWindows() ? "ssh-keygen.exe" : "ssh-keygen";
    }

    private static void RestoreOrRemove(string path, string? backup, bool movedNew)
    {
        try
        {
            if (backup is not null && File.Exists(backup))
                File.Move(backup, path, overwrite: true);
            else if (movedNew && File.Exists(path))
                File.Delete(path);
        }
        catch { /* best effort rollback */ }
    }

    /// <summary>The askpass helper is a .cmd run under the OEM code page, so anything but printable ASCII would silently change the passphrase.</summary>
    public static void ValidateKeygenPassphrase(string? passphrase)
    {
        if (string.IsNullOrEmpty(passphrase)) return;
        if (passphrase.Any(c => c < 0x20 || c > 0x7E))
            throw new ArgumentException("The key passphrase may only contain printable ASCII characters (no accents, emoji or control characters).", nameof(passphrase));
    }

    public static async Task<GeneratedSshKey> GenerateEd25519KeyAsync(
        string sshDirectory,
        string keyName,
        string? comment = null,
        string? passphrase = null,
        bool overwrite = false,
        CancellationToken ct = default)
    {
        string validName = ValidateKeyName(keyName);
        ValidateKeygenPassphrase(passphrase);
        if (string.IsNullOrWhiteSpace(sshDirectory))
            throw new ArgumentException("SSH directory is required.", nameof(sshDirectory));

        string dir = Path.GetFullPath(sshDirectory);
        Directory.CreateDirectory(dir);
        string privatePath = Path.Combine(dir, validName);
        string publicPath = privatePath + ".pub";

        if (!overwrite && (File.Exists(privatePath) || File.Exists(publicPath)))
            throw new IOException($"SSH key '{validName}' already exists in '{dir}'. Pick another name or enable overwrite.");

        string safeComment = string.IsNullOrWhiteSpace(comment)
            ? "opsdesk"
            : new string(comment.Where(c => !char.IsControl(c)).ToArray()).Trim();
        if (safeComment.Length == 0) safeComment = "opsdesk";

        // Generate into temp files first so existing keys are never deleted if ssh-keygen fails or is cancelled.
        string tempPrivate = Path.Combine(dir, $".{validName}.opsdesk-tmp-{Guid.NewGuid():N}");
        string tempPublic = tempPrivate + ".pub";

        var psi = new ProcessStartInfo(FindSshKeygenPath())
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        psi.ArgumentList.Add("-t");
        psi.ArgumentList.Add("ed25519");
        psi.ArgumentList.Add("-f");
        psi.ArgumentList.Add(tempPrivate);
        psi.ArgumentList.Add("-C");
        psi.ArgumentList.Add(safeComment);

        // A non-empty passphrase is handed over through SSH_ASKPASS + an environment variable so it never
        // appears on the ssh-keygen command line (visible to other local processes).
        string? askPassPath = null;
        if (string.IsNullOrEmpty(passphrase))
        {
            psi.ArgumentList.Add("-N");
            psi.ArgumentList.Add(string.Empty);
        }
        else
        {
            if (!OperatingSystem.IsWindows())
                throw new PlatformNotSupportedException("Passphrase-protected key generation is only supported on Windows.");
            askPassPath = Path.Combine(Path.GetTempPath(), $"opsdesk-askpass-{Guid.NewGuid():N}.cmd");
            await File.WriteAllTextAsync(askPassPath, "@echo off\r\nsetlocal EnableDelayedExpansion\r\necho(!OPSDESK_KEYGEN_PASS!\r\n", Encoding.ASCII, ct).ConfigureAwait(false);
            psi.Environment["SSH_ASKPASS"] = askPassPath;
            psi.Environment["SSH_ASKPASS_REQUIRE"] = "force";
            psi.Environment["OPSDESK_KEYGEN_PASS"] = passphrase;
        }

        string stdout, stderr;
        int exitCode;
        string? backupPrivate = null;
        string? backupPublic = null;
        try
        {
            using var proc = Process.Start(psi) ?? throw new InvalidOperationException("Failed to start ssh-keygen.");
            Task<string> outTask = proc.StandardOutput.ReadToEndAsync(ct);
            Task<string> errTask = proc.StandardError.ReadToEndAsync(ct);
            try
            {
                await proc.WaitForExitAsync(ct).ConfigureAwait(false);
            }
            catch
            {
                try { if (!proc.HasExited) proc.Kill(entireProcessTree: true); } catch { /* best effort on cancel/abort */ }
                throw;
            }
            stdout = await outTask.ConfigureAwait(false);
            stderr = await errTask.ConfigureAwait(false);
            exitCode = proc.ExitCode;

            if (exitCode != 0)
            {
                string msg = !string.IsNullOrWhiteSpace(stderr) ? stderr.Trim() : stdout.Trim();
                throw new InvalidOperationException($"ssh-keygen exited with {exitCode}: {msg}");
            }

            if (!File.Exists(tempPublic))
                throw new FileNotFoundException("ssh-keygen succeeded but public key file was not created.", tempPublic);

            string pubLine = ValidatePublicKeyLine((await File.ReadAllTextAsync(tempPublic, Encoding.UTF8, ct).ConfigureAwait(false)).Trim());

            bool movedPrivate = false, movedPublic = false;
            try
            {
                if (overwrite && File.Exists(privatePath))
                {
                    backupPrivate = privatePath + $".bak-{Guid.NewGuid():N}";
                    File.Move(privatePath, backupPrivate, overwrite: true);
                }

                if (overwrite && File.Exists(publicPath))
                {
                    backupPublic = publicPath + $".bak-{Guid.NewGuid():N}";
                    File.Move(publicPath, backupPublic, overwrite: true);
                }

                // Without overwrite the moves fail atomically if a file appeared meanwhile.
                File.Move(tempPrivate, privatePath, overwrite: overwrite);
                movedPrivate = true;
                File.Move(tempPublic, publicPath, overwrite: overwrite);
                movedPublic = true;
            }
            catch
            {
                // Restore the previous pair; never leave a half-installed new key behind.
                RestoreOrRemove(privatePath, backupPrivate, movedPrivate);
                RestoreOrRemove(publicPath, backupPublic, movedPublic);
                throw;
            }

            // Cleanup only after a fully successful install; a locked backup must never undo the new key.
            if (backupPrivate is not null) try { File.Delete(backupPrivate); } catch { /* best effort */ }
            if (backupPublic is not null) try { File.Delete(backupPublic); } catch { /* best effort */ }

            return new GeneratedSshKey(privatePath, publicPath, pubLine);
        }
        finally
        {
            if (askPassPath is not null)
            {
                try { File.Delete(askPassPath); } catch { /* best effort */ }
            }
            try { if (File.Exists(tempPrivate)) File.Delete(tempPrivate); } catch { /* best effort */ }
            try { if (File.Exists(tempPublic)) File.Delete(tempPublic); } catch { /* best effort */ }
        }
    }

    public static string? TryReadPublicKeyLine(LocalSshKey key)
    {
        try
        {
            string pubPath = key.FullPath + ".pub";
            if (!File.Exists(pubPath)) return null;
            string line = File.ReadAllText(pubPath, Encoding.UTF8).Trim();
            return ValidatePublicKeyLine(line);
        }
        catch
        {
            return null;
        }
    }
}
