using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace OpsDesk.Core.Updates;

public enum InstallKind
{
    Standalone,
    Installer,
    Store,
    Scoop,
    WinGetPortable,
    Chocolatey
}

public sealed record ReleaseInfo(
    string Tag,
    Version Version,
    string Url,
    string Notes,
    string? InstallerUrl,
    string? ExeUrl,
    string? ChecksumsUrl = null,
    string? InstallerName = null,
    string? ExeName = null);

public sealed record VerifiedAsset(string FilePath, string Sha256);

public static class ProjectInfo
{
    public const string Author = "OpsDesk";
    public const string PublisherDisplayName = "OpsDesk";
    public const string WinGetPackageId = "OpsDesk.OpsDesk";
    public const string ScoopPackageName = "opsdesk";
    public const string ChocolateyPackageId = "opsdesk";
    public const string InnoProductCode = "{8F6C8C4E-5B91-4B3C-9B83-2A6D7D4E91A2}_is1";
    public const string RepositoryUrl = "https://github.com/mrzta/opsdesk"; // allowlist: public project home
    public const string LatestReleaseApi = "https://api.github.com/repos/mrzta/opsdesk/releases?per_page=50"; // allowlist: public update feed

    /// <summary>The release page is shared with OpsDesk VPN; only tags that start with this are this app.</summary>
    public const string ReleaseTagPrefix = "opsdesk-windows-v";

    /// <summary>
    /// Base64 SubjectPublicKeyInfo of the ECDSA P-256 key that signs <c>SHA256SUMS.txt</c> (asset <c>SHA256SUMS.txt.sig</c>).
    /// Generate with <c>scripts/New-UpdateSigningKey.ps1</c>. When non-empty the updater fails closed without a valid signature.
    /// </summary>
    public const string UpdateSigningPublicKey = "";
}

/// <summary>Checks the project's release feed (Gitea or GitHub style JSON) and downloads SHA-256-verified release assets on user request.</summary>
public static class UpdateChecker
{
    private const int MaxChecksumsCharacters = 256 * 1024;

    private const int MaxReleaseJsonBytes = 2 * 1024 * 1024;
    private const long MaxDownloadBytes = 500L * 1024 * 1024;
    // Limitation: there is no code-signing certificate, so integrity rests on SHA-256 values from a checksums
    // asset served from the same allowed origin as the download; an attacker controlling that origin defeats it.
    // A present-but-invalid Authenticode signature is always rejected.

    public static ReleaseInfo? ParseLatest(string json) => ParseLatest(json, RuntimeInformation.ProcessArchitecture);

    public static ReleaseInfo? ParseLatest(string json, Architecture architecture)
    {
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;
        if (root.ValueKind == JsonValueKind.Array)
        {
            // A list of releases: the highest finished version of this app, whatever the order.
            ReleaseInfo? best = null;
            foreach (JsonElement r in root.EnumerateArray())
            {
                if (r.ValueKind != JsonValueKind.Object ||
                    !Str(r, "tag_name").StartsWith(ProjectInfo.ReleaseTagPrefix, StringComparison.Ordinal)) continue;
                ReleaseInfo? info = ParseRelease(r, architecture);
                if (info is not null && (best is null || IsNewer(best.Version, info.Version))) best = info;
            }
            return best;
        }
        return root.ValueKind == JsonValueKind.Object ? ParseRelease(root, architecture) : null;
    }

    private static ReleaseInfo? ParseRelease(JsonElement root, Architecture architecture)
    {
        if (Bool(root, "draft") || Bool(root, "prerelease")) return null;

        string tag = Str(root, "tag_name");
        if (tag.StartsWith(ProjectInfo.ReleaseTagPrefix, StringComparison.Ordinal))
            tag = tag[(ProjectInfo.ReleaseTagPrefix.Length - 1)..];
        if (!TryParseVersion(tag, out Version? v)) return null;

        string? installer = null, installerName = null, exe = null, exeName = null, checksums = null;
        if (root.TryGetProperty("assets", out JsonElement assets) && assets.ValueKind == JsonValueKind.Array)
        {
            foreach (JsonElement a in assets.EnumerateArray())
            {
                string name = Str(a, "name"), url = Str(a, "browser_download_url");
                if (string.IsNullOrWhiteSpace(name) || string.IsNullOrWhiteSpace(url)) continue;
                if (!IsSafeAssetName(name) || !IsMatchingArchitecture(name, architecture)) continue;

                if (name.Equals("SHA256SUMS.txt", StringComparison.OrdinalIgnoreCase) ||
                    name.Equals("SHA256SUMS", StringComparison.OrdinalIgnoreCase))
                {
                    checksums = url;
                }
                else if (name.EndsWith("-setup.exe", StringComparison.OrdinalIgnoreCase))
                {
                    installer = url;
                    installerName = name;
                }
                else if (name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && exe is null)
                {
                    exe = url;
                    exeName = name;
                }
            }
        }

        string page = Str(root, "html_url");
        return new ReleaseInfo(
            tag,
            v!,
            page.Length > 0 ? page : ProjectInfo.RepositoryUrl,
            Str(root, "body"),
            installer,
            exe,
            checksums,
            installerName,
            exeName);
    }

    public static InstallKind DetectInstallKind(string? processPath, bool isPackaged)
    {
        if (isPackaged) return InstallKind.Store;
        if (string.IsNullOrWhiteSpace(processPath)) return InstallKind.Standalone;

        string normalized = processPath.Replace('/', '\\');
        if (normalized.Contains(@"\scoop\apps\", StringComparison.OrdinalIgnoreCase))
            return InstallKind.Scoop;
        if (normalized.Contains(@"\Microsoft\WinGet\Packages\", StringComparison.OrdinalIgnoreCase))
            return InstallKind.WinGetPortable;
        if (normalized.Contains(@"\chocolatey\lib\", StringComparison.OrdinalIgnoreCase))
            return InstallKind.Chocolatey;

        string? dir = Path.GetDirectoryName(processPath);
        if (!string.IsNullOrWhiteSpace(dir) && Directory.Exists(dir))
        {
            try
            {
                if (Directory.EnumerateFiles(dir, "unins*.exe").Any())
                    return InstallKind.Installer;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }

        return InstallKind.Standalone;
    }

    public static IReadOnlyDictionary<string, string> ParseChecksums(string checksumsText)
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrWhiteSpace(checksumsText)) return map;

        foreach (ReadOnlySpan<char> rawLine in checksumsText.AsSpan().EnumerateLines())
        {
            ReadOnlySpan<char> line = rawLine.Trim();
            if (line.IsEmpty || line[0] == '#') continue;

            int sep = line.IndexOfAny(' ', '\t');
            if (sep != 64) continue;

            ReadOnlySpan<char> hashSpan = line[..64];
            if (!IsHex64(hashSpan)) continue;

            ReadOnlySpan<char> rest = line[sep..].TrimStart();
            if (!rest.IsEmpty && rest[0] == '*') rest = rest[1..].TrimStart();
            if (rest.IsEmpty) continue;

            string fileName = Path.GetFileName(rest.ToString().Replace('\\', '/'));
            if (string.IsNullOrWhiteSpace(fileName) || fileName is "." or "..") continue;

            map[fileName] = hashSpan.ToString().ToLowerInvariant();
        }

        return map;
    }

    public static bool IsNewer(Version current, Version candidate) =>
        Normalize(candidate).CompareTo(Normalize(current)) > 0;

    /// <summary>
    /// Parses a release tag. Pre-release tags (<c>-rc1</c>, <c>-beta</c>) are rejected rather than treated as the
    /// final version, so they are never offered as an update; <c>+build</c> metadata is ignored.
    /// </summary>
    public static bool TryParseVersion(string tag, out Version? version)
    {
        string t = tag.Trim().TrimStart('v', 'V');
        int plus = t.IndexOf('+');
        if (plus >= 0) t = t[..plus];
        if (t.Contains('-')) { version = null; return false; }
        return Version.TryParse(t, out version);
    }

    /// <summary>True when <paramref name="url"/> is HTTPS and hosted on the update feed host or the project repository host.</summary>
    public static bool IsAllowedDownloadOrigin(string? url, string feedUrl)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out Uri? u) || u.Scheme != Uri.UriSchemeHttps) return false;
        if (Uri.TryCreate(feedUrl, UriKind.Absolute, out Uri? feed) &&
            string.Equals(feed.Host, u.Host, StringComparison.OrdinalIgnoreCase) && feed.Port == u.Port) return true;
        return Uri.TryCreate(ProjectInfo.RepositoryUrl, UriKind.Absolute, out Uri? repo) &&
               string.Equals(repo.Host, u.Host, StringComparison.OrdinalIgnoreCase) && repo.Port == u.Port;
    }

    public static async Task<ReleaseInfo?> FetchLatestAsync(HttpClient http, string apiUrl, CancellationToken ct = default)
    {
        Uri uri = EnsureHttpsUri(apiUrl, nameof(apiUrl));
        using var req = new HttpRequestMessage(HttpMethod.Get, uri);
        req.Headers.UserAgent.ParseAdd("OpsDesk-update-check");
        using HttpResponseMessage resp = await http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        resp.EnsureSuccessStatusCode();
        EnsureFinalOrigin(resp, uri, apiUrl);

        string json = await ReadLimitedStringAsync(resp, MaxReleaseJsonBytes, "Release feed", ct).ConfigureAwait(false);
        ReleaseInfo? info = ParseLatest(json);
        if (info is null) return null;

        // Never follow download links that point away from the project host.
        return info with
        {
            InstallerUrl = IsAllowedDownloadOrigin(info.InstallerUrl, apiUrl) ? info.InstallerUrl : null,
            ExeUrl = IsAllowedDownloadOrigin(info.ExeUrl, apiUrl) ? info.ExeUrl : null,
            ChecksumsUrl = IsAllowedDownloadOrigin(info.ChecksumsUrl, apiUrl) ? info.ChecksumsUrl : null,
            Url = IsAllowedDownloadOrigin(info.Url, apiUrl) ? info.Url : ProjectInfo.RepositoryUrl
        };
    }

    public static Task<IReadOnlyDictionary<string, string>> FetchChecksumsAsync(HttpClient http, string checksumsUrl, CancellationToken ct = default) =>
        FetchChecksumsAsync(http, checksumsUrl, ProjectInfo.UpdateSigningPublicKey, ct);

    internal static async Task<IReadOnlyDictionary<string, string>> FetchChecksumsAsync(HttpClient http, string checksumsUrl, string signingPublicKey, CancellationToken ct = default)
    {
        Uri uri = EnsureHttpsUri(checksumsUrl, nameof(checksumsUrl));
        string text = await GetTextAsync(http, uri, checksumsUrl, "SHA256SUMS file", ct).ConfigureAwait(false);
        if (!string.IsNullOrWhiteSpace(signingPublicKey))
        {
            Uri sigUri = EnsureHttpsUri(checksumsUrl + ".sig", nameof(checksumsUrl));
            string sig;
            try { sig = await GetTextAsync(http, sigUri, checksumsUrl + ".sig", "SHA256SUMS signature", ct).ConfigureAwait(false); }
            catch (HttpRequestException ex) { throw new InvalidDataException("The release has no checksum signature; refusing to update.", ex); }
            if (!VerifyChecksumSignature(Encoding.UTF8.GetBytes(text), sig, signingPublicKey))
                throw new InvalidDataException("The checksum signature is invalid; refusing to update.");
        }
        return ParseChecksums(text);
    }

    /// <summary>Verifies a base64 IEEE-P1363 ECDSA P-256/SHA-256 signature against a base64 SubjectPublicKeyInfo key.</summary>
    internal static bool VerifyChecksumSignature(byte[] data, string signatureBase64, string publicKeyBase64)
    {
        try
        {
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportSubjectPublicKeyInfo(Convert.FromBase64String(publicKeyBase64.Trim()), out _);
            return ecdsa.VerifyData(data, Convert.FromBase64String(signatureBase64.Trim()), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }
        catch (Exception ex) when (ex is FormatException or CryptographicException or ArgumentException)
        {
            return false;
        }
    }

    private static async Task<string> GetTextAsync(HttpClient http, Uri uri, string original, string what, CancellationToken ct)
    {
        using var req = new HttpRequestMessage(HttpMethod.Get, uri);
        req.Headers.UserAgent.ParseAdd("OpsDesk-update-check");
        using HttpResponseMessage resp = await http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        resp.EnsureSuccessStatusCode();
        EnsureFinalOrigin(resp, uri, original);
        return await ReadLimitedStringAsync(resp, MaxChecksumsCharacters, what, ct).ConfigureAwait(false);
    }

    /// <summary>Reads a response body as UTF-8 text, aborting once more than <paramref name="maxBytes"/> arrive.</summary>
    internal static async Task<string> ReadLimitedStringAsync(HttpResponseMessage resp, int maxBytes, string what, CancellationToken ct)
    {
        if (resp.Content.Headers.ContentLength is long len && len > maxBytes)
            throw new InvalidDataException($"{what} exceeds maximum permitted size.");

        await using Stream src = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        using var ms = new MemoryStream();
        byte[] buf = new byte[16 * 1024];
        int n;
        while ((n = await src.ReadAsync(buf, ct).ConfigureAwait(false)) > 0)
        {
            if (ms.Length + n > maxBytes)
                throw new InvalidDataException($"{what} exceeds maximum permitted size.");
            ms.Write(buf, 0, n);
        }
        byte[] bytes = ms.GetBuffer();
        int count = (int)ms.Length, offset = 0;
        if (count >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF) { offset = 3; count -= 3; }
        return Encoding.UTF8.GetString(bytes, offset, count);
    }

    internal static bool IsSafeAssetName(string name) =>
        name.Length is > 0 and <= 200 &&
        name == Path.GetFileName(name) &&
        !name.Contains("..", StringComparison.Ordinal) &&
        name.IndexOfAny(Path.GetInvalidFileNameChars()) < 0 &&
        name.IndexOfAny(['/', '\\', ':']) < 0;

    private static bool IsMatchingArchitecture(string name, Architecture arch)
    {
        bool x64 = name.Contains("x64", StringComparison.OrdinalIgnoreCase);
        bool arm64 = name.Contains("arm64", StringComparison.OrdinalIgnoreCase);
        if (!x64 && !arm64) return true;
        return arch == Architecture.Arm64 ? arm64 : x64;
    }

    public enum SignatureState { Valid, NotSigned, Invalid }

    /// <summary>
    /// Authenticode check via WinVerifyTrust. <see cref="SignatureState.NotSigned"/> is accepted by the updater (the
    /// project has no code-signing certificate yet, so SHA-256 from the release checksums is the only integrity check);
    /// a present-but-invalid signature is rejected.
    /// </summary>
    public static SignatureState VerifyAuthenticode(string filePath)
    {
        if (!OperatingSystem.IsWindows()) return SignatureState.NotSigned;

        IntPtr pathPtr = Marshal.StringToHGlobalUni(filePath);
        IntPtr filePtr = IntPtr.Zero, dataPtr = IntPtr.Zero;
        try
        {
            var fileInfo = new WinTrustFileInfo { cbStruct = (uint)Marshal.SizeOf<WinTrustFileInfo>(), pcwszFilePath = pathPtr };
            filePtr = Marshal.AllocHGlobal(Marshal.SizeOf<WinTrustFileInfo>());
            Marshal.StructureToPtr(fileInfo, filePtr, false);

            var data = new WinTrustData
            {
                cbStruct = (uint)Marshal.SizeOf<WinTrustData>(),
                dwUIChoice = 2,
                fdwRevocationChecks = 0,
                dwUnionChoice = 1,
                pFile = filePtr,
                dwStateAction = 0
            };
            dataPtr = Marshal.AllocHGlobal(Marshal.SizeOf<WinTrustData>());
            Marshal.StructureToPtr(data, dataPtr, false);

            Guid action = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
            int hr = WinVerifyTrust(new IntPtr(-1), ref action, dataPtr);
            return (uint)hr switch
            {
                0 => SignatureState.Valid,
                0x800B0100 or 0x800B0001 or 0x800B0003 => SignatureState.NotSigned,
                _ => SignatureState.Invalid
            };
        }
        finally
        {
            if (dataPtr != IntPtr.Zero) Marshal.FreeHGlobal(dataPtr);
            if (filePtr != IntPtr.Zero) Marshal.FreeHGlobal(filePtr);
            Marshal.FreeHGlobal(pathPtr);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WinTrustFileInfo
    {
        public uint cbStruct;
        public IntPtr pcwszFilePath;
        public IntPtr hFile;
        public IntPtr pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WinTrustData
    {
        public uint cbStruct;
        public IntPtr pPolicyCallbackData;
        public IntPtr pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public IntPtr pFile;
        public uint dwStateAction;
        public IntPtr hWVTStateData;
        public IntPtr pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
        public IntPtr pSignatureSettings;
    }

    [DllImport("wintrust.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    private static extern int WinVerifyTrust(IntPtr hwnd, ref Guid pgActionID, IntPtr pWVTData);

    public static async Task<VerifiedAsset> DownloadVerifiedAsync(
        HttpClient http,
        string assetUrl,
        string expectedSha256,
        string destinationPath,
        IProgress<double>? progress = null,
        CancellationToken ct = default)
    {
        Uri uri = EnsureHttpsUri(assetUrl, nameof(assetUrl));
        if (!TryDecodeSha256(expectedSha256, out byte[] expectedBytes))
            throw new ArgumentException("Expected SHA-256 must be a 64-character hex digest.", nameof(expectedSha256));

        string fullDest = Path.GetFullPath(destinationPath);
        string? parent = Path.GetDirectoryName(fullDest);
        if (!string.IsNullOrWhiteSpace(parent)) Directory.CreateDirectory(parent);

        string partDir = AppDataPaths.Combine("updates");
        Directory.CreateDirectory(partDir);
        string partPath = Path.Combine(partDir, $"{Environment.ProcessId}.{Guid.NewGuid():N}.part");
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, uri);
            req.Headers.UserAgent.ParseAdd("OpsDesk-update-check");
            using HttpResponseMessage resp = await http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
            resp.EnsureSuccessStatusCode();
            EnsureFinalOrigin(resp, uri, assetUrl);

            long? total = resp.Content.Headers.ContentLength;
            if (total > MaxDownloadBytes)
                throw new InvalidDataException("Update download exceeds the maximum permitted size.");
            long received = 0;
            byte[] actualBytes;

            using (IncrementalHash hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256))
            {
                await using (Stream src = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false))
                await using (var dst = new FileStream(partPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, bufferSize: 81920, useAsync: true))
                {
                    byte[] buffer = new byte[81920];
                    int read;
                    while ((read = await src.ReadAsync(buffer, ct).ConfigureAwait(false)) > 0)
                    {
                        received += read;
                        if (received > MaxDownloadBytes || (total is > 0 && received > total.Value))
                            throw new InvalidDataException("Update download exceeded its expected size.");
                        hasher.AppendData(buffer, 0, read);
                        await dst.WriteAsync(buffer.AsMemory(0, read), ct).ConfigureAwait(false);
                        if (total is > 0)
                            progress?.Report(Math.Clamp((double)received / total.Value, 0.0, 1.0));
                    }
                    await dst.FlushAsync(ct).ConfigureAwait(false);
                }

                actualBytes = hasher.GetHashAndReset();
            }

            if (received == 0)
                throw new InvalidDataException("Downloaded update file was empty.");

            string actualHex = Convert.ToHexString(actualBytes).ToLowerInvariant();
            if (!CryptographicOperations.FixedTimeEquals(actualBytes, expectedBytes))
            {
                throw new InvalidDataException(
                    $"SHA-256 verification failed: expected {expectedSha256.ToLowerInvariant()}, got {actualHex}.");
            }

            if (fullDest.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) &&
                VerifyAuthenticode(partPath) == SignatureState.Invalid)
            {
                throw new InvalidDataException("The downloaded file has an invalid Authenticode signature.");
            }

            File.Move(partPath, fullDest, overwrite: true);

            // Re-hash the file at its final location so a swap between verify and use is caught.
            if (!CryptographicOperations.FixedTimeEquals(HashFile(fullDest), expectedBytes))
            {
                try { File.Delete(fullDest); } catch (IOException) { } catch (UnauthorizedAccessException) { }
                throw new InvalidDataException("SHA-256 verification failed after moving the update into place.");
            }
            progress?.Report(1.0);
            return new VerifiedAsset(fullDest, actualHex);
        }
        catch
        {
            try { if (File.Exists(partPath)) File.Delete(partPath); } catch { }
            throw;
        }
    }

    private static byte[] HashFile(string path)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        return SHA256.HashData(fs);
    }

    /// <summary>Where github.com sends the download of a release file.</summary>
    private static bool IsGitHubFileStore(string host) =>
        host.Equals("release-assets.githubusercontent.com", StringComparison.OrdinalIgnoreCase) ||
        host.Equals("objects.githubusercontent.com", StringComparison.OrdinalIgnoreCase);

    /// <summary>Fails closed when a redirect landed on a non-HTTPS or non-allowed origin.</summary>
    private static void EnsureFinalOrigin(HttpResponseMessage resp, Uri requested, string originUrl)
    {
        Uri final = resp.RequestMessage?.RequestUri ?? requested;
        if (final.Scheme == Uri.UriSchemeHttps && final.IsDefaultPort && IsGitHubFileStore(final.Host) &&
            string.Equals(requested.Host, "github.com", StringComparison.OrdinalIgnoreCase)) return;
        if (final.Scheme != Uri.UriSchemeHttps || !IsAllowedDownloadOrigin(final.AbsoluteUri, originUrl))
            throw new InvalidDataException("Update request was redirected to a disallowed origin.");
    }

    /// <summary>
    /// Replaces a standalone OpsDesk.exe in-place when running from a user-chosen writable directory; otherwise returns
    /// <paramref name="verifiedExePath"/> so Program.Main stages it into %LOCALAPPDATA%\OpsDesk\bin on launch.
    /// </summary>
    public static string StageStandaloneSwap(string verifiedExePath, string? currentProcessPath, string localAppDataRoot)
    {
        if (string.IsNullOrWhiteSpace(currentProcessPath) ||
            !string.Equals(Path.GetFileName(currentProcessPath), "OpsDesk.exe", StringComparison.OrdinalIgnoreCase))
        {
            return verifiedExePath;
        }

        string stagingBin = Path.Combine(localAppDataRoot, "OpsDesk", "bin") + Path.DirectorySeparatorChar;
        if (currentProcessPath.StartsWith(stagingBin, StringComparison.OrdinalIgnoreCase))
            return verifiedExePath;

        string newTmp = $"{currentProcessPath}.{Environment.ProcessId}.new";
        string oldBak = $"{currentProcessPath}.old";
        try
        {
            File.Copy(verifiedExePath, newTmp, overwrite: true);
            File.Move(currentProcessPath, oldBak, overwrite: true);
            try
            {
                File.Move(newTmp, currentProcessPath, overwrite: true);
                return currentProcessPath;
            }
            catch
            {
                try { if (!File.Exists(currentProcessPath) && File.Exists(oldBak)) File.Move(oldBak, currentProcessPath); } catch { }
                throw;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            try { if (File.Exists(newTmp)) File.Delete(newTmp); } catch { }
            return verifiedExePath;
        }
    }

    internal static bool IsHex64(ReadOnlySpan<char> value)
    {
        if (value.Length != 64) return false;
        foreach (char c in value)
        {
            bool hex = (c is >= '0' and <= '9') || (c is >= 'a' and <= 'f') || (c is >= 'A' and <= 'F');
            if (!hex) return false;
        }
        return true;
    }

    private static bool TryDecodeSha256(string hex, out byte[] bytes)
    {
        bytes = [];
        ReadOnlySpan<char> span = hex.AsSpan().Trim();
        if (!IsHex64(span)) return false;
        bytes = Convert.FromHexString(span);
        return bytes.Length == 32;
    }

    private static Uri EnsureHttpsUri(string url, string paramName)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out Uri? uri) || uri.Scheme != Uri.UriSchemeHttps)
            throw new ArgumentException("Update URLs must use HTTPS.", paramName);
        return uri;
    }

    private static Version Normalize(Version v) => new(Math.Max(v.Major, 0), Math.Max(v.Minor, 0), Math.Max(v.Build, 0));
    private static string Str(JsonElement e, string name) => e.TryGetProperty(name, out JsonElement p) && p.ValueKind == JsonValueKind.String ? p.GetString() ?? "" : "";
    private static bool Bool(JsonElement e, string name) => e.TryGetProperty(name, out JsonElement p) && p.ValueKind == JsonValueKind.True;
}
