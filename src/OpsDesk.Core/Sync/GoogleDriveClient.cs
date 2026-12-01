using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;

namespace OpsDesk.Core.Sync;

public sealed class GoogleDriveException(string message, HttpStatusCode? status = null) : CloudSyncException(message, status);

/// <summary>
/// Google Drive client for the app's hidden <c>appDataFolder</c> (scope <c>drive.appdata</c>: OpsDesk cannot see any
/// other Drive file). Device-code sign-in (the "limited-input device" flow, which Google allows for this scope).
/// Payloads are already passphrase-encrypted <c>.opsdesk-backup</c> blobs. Tokens are never logged.
/// </summary>
public sealed class GoogleDriveClient : ICloudBackupClient
{
    public const string Scope = "https://www.googleapis.com/auth/drive.appdata";

    /// <summary>
    /// Public identifiers of the project's Google Cloud OAuth client (type "TVs and Limited Input devices").
    /// Google treats the secret of installed/device clients as non-confidential. Maintainer fills these in once;
    /// end users never see them. Empty = in-app sign-in hidden.
    /// </summary>
    public const string AppClientId = "";
    public const string AppClientSecret = "";
    public static bool SignInAvailable => AppClientId.Length > 0;

    public const int MaxUploadBytes = 4 * 1024 * 1024;

    private const string DeviceEndpoint = "https://oauth2.googleapis.com/device/code";
    private const string TokenEndpoint = "https://oauth2.googleapis.com/token";
    private const string Api = "https://www.googleapis.com/drive/v3";
    private const string Upload = "https://www.googleapis.com/upload/drive/v3";

    private readonly HttpClient _http;
    private readonly GoogleDriveSettingsStore _store;
    private readonly string _clientId;
    private readonly string _clientSecret;
    private string? _accessToken;
    private DateTimeOffset _accessExpiry;

    public SemaphoreSlim OperationGate { get; } = new(1, 1);

    public GoogleDriveClient(GoogleDriveSettingsStore store, HttpClient? http = null, string? clientId = null, string? clientSecret = null)
    {
        _store = store;
        _http = http ?? new HttpClient { Timeout = TimeSpan.FromSeconds(60) };
        _clientId = clientId ?? AppClientId;
        _clientSecret = clientSecret ?? AppClientSecret;
    }

    public string ProviderName => "Google Drive";
    public bool IsLinked => _store.Settings.IsLinked;
    public string AccountName => _store.Settings.AccountName;
    public DateTimeOffset? LastUploadUtc => _store.Settings.LastUploadUtc;

    public async Task<DeviceLogin> BeginLoginAsync(CancellationToken ct = default)
    {
        RequireClient();
        (JsonDocument doc, HttpStatusCode status) = await PostFormAsync(DeviceEndpoint, new() { ["client_id"] = _clientId, ["scope"] = Scope }, ct);
        using (doc)
        {
            JsonElement r = doc.RootElement;
            if (status != HttpStatusCode.OK) throw new GoogleDriveException(Describe(r, "Google sign-in request failed."), status);
            return new DeviceLogin(
                r.GetProperty("user_code").GetString()!,
                r.GetProperty("verification_url").GetString()!,
                r.GetProperty("device_code").GetString()!,
                r.TryGetProperty("interval", out JsonElement i) ? Math.Max(1, i.GetInt32()) : 5,
                DateTimeOffset.UtcNow.AddSeconds(r.TryGetProperty("expires_in", out JsonElement e) ? e.GetInt32() : 1800));
        }
    }

    public async Task CompleteLoginAsync(DeviceLogin login, CancellationToken ct = default)
    {
        RequireClient();
        int delay = login.IntervalSeconds;
        while (DateTimeOffset.UtcNow < login.ExpiresUtc)
        {
            await Task.Delay(TimeSpan.FromSeconds(delay), ct);
            (JsonDocument doc, HttpStatusCode status) = await PostFormAsync(TokenEndpoint, new()
            {
                ["client_id"] = _clientId,
                ["client_secret"] = _clientSecret,
                ["device_code"] = login.DeviceCode,
                ["grant_type"] = "urn:ietf:params:oauth:grant-type:device_code"
            }, ct);
            using (doc)
            {
                JsonElement r = doc.RootElement;
                if (status == HttpStatusCode.OK)
                {
                    ApplyToken(r);
                    _store.Settings.AccountName = "Google account";
                    _store.Save();
                    return;
                }

                switch (r.TryGetProperty("error", out JsonElement er) ? er.GetString() : "")
                {
                    case "authorization_pending": break;
                    case "slow_down": delay += 5; break;
                    case "access_denied": throw new GoogleDriveException("Sign-in was declined.");
                    case "expired_token": case "invalid_grant": throw new GoogleDriveException("The sign-in code expired. Start again.");
                    default: throw new GoogleDriveException(Describe(r, "Sign-in failed."), status);
                }
            }
        }

        throw new GoogleDriveException("The sign-in code expired. Start again.");
    }

    public void SignOut()
    {
        _accessToken = null;
        _store.Unlink();
    }

    public async Task<RemoteFileInfo?> GetBackupInfoAsync(CancellationToken ct = default)
    {
        JsonElement? file = await FindAsync(ct);
        if (file is not { } f) return null;
        return new RemoteFileInfo(
            OneDriveClient.BackupFileName,
            f.TryGetProperty("size", out JsonElement s) && long.TryParse(s.GetString(), out long n) ? n : 0,
            f.TryGetProperty("modifiedTime", out JsonElement m) && m.TryGetDateTimeOffset(out DateTimeOffset t) ? t : null);
    }

    public async Task UploadBackupAsync(byte[] data, CancellationToken ct = default)
    {
        if (data.Length > MaxUploadBytes) throw new GoogleDriveException("The profile backup is larger than 4 MB and cannot be uploaded.");
        JsonElement? existing = await FindAsync(ct);

        HttpResponseMessage res;
        if (existing is { } f)
        {
            using var body = new ByteArrayContent(data);
            body.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
            res = await SendAsync(HttpMethod.Patch, $"{Upload}/files/{Uri.EscapeDataString(f.GetProperty("id").GetString()!)}?uploadType=media", body, ct);
        }
        else
        {
            const string boundary = "opsdesk_boundary_7f3a";
            string meta = JsonSerializer.Serialize(new Dictionary<string, object> { ["name"] = OneDriveClient.BackupFileName, ["parents"] = new[] { "appDataFolder" } });
            using var multi = new MultipartContent("related", boundary);
            multi.Add(new StringContent(meta, Encoding.UTF8, "application/json"));
            var bin = new ByteArrayContent(data);
            bin.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
            multi.Add(bin);
            res = await SendAsync(HttpMethod.Post, $"{Upload}/files?uploadType=multipart", multi, ct);
        }

        using (res) EnsureOk(res);
        _store.Settings.LastUploadUtc = DateTimeOffset.UtcNow;
        _store.Save();
    }

    public async Task<byte[]?> DownloadBackupAsync(CancellationToken ct = default)
    {
        JsonElement? file = await FindAsync(ct);
        if (file is not { } f) return null;
        using HttpResponseMessage res = await SendAsync(HttpMethod.Get, $"{Api}/files/{Uri.EscapeDataString(f.GetProperty("id").GetString()!)}?alt=media", null, ct, HttpCompletionOption.ResponseHeadersRead);
        EnsureOk(res);
        byte[] data = await CloudSyncHelpers.ReadCappedAsync(res, Storage.ProfileBackup.MaxBackupBytes, ProviderName, ct);
        _store.Settings.LastDownloadUtc = DateTimeOffset.UtcNow;
        _store.Save();
        return data;
    }

    private async Task<JsonElement?> FindAsync(CancellationToken ct)
    {
        string q = Uri.EscapeDataString($"name = '{OneDriveClient.BackupFileName}' and trashed = false");
        using HttpResponseMessage res = await SendAsync(HttpMethod.Get,
            $"{Api}/files?spaces=appDataFolder&q={q}&orderBy=modifiedTime%20desc&fields=files(id,size,modifiedTime)", null, ct);
        EnsureOk(res);
        using JsonDocument doc = JsonDocument.Parse(await res.Content.ReadAsStringAsync(ct));
        JsonElement files = doc.RootElement.GetProperty("files");
        return files.GetArrayLength() == 0 ? null : files[0].Clone();
    }

    private async Task<HttpResponseMessage> SendAsync(HttpMethod method, string url, HttpContent? content, CancellationToken ct, HttpCompletionOption completion = HttpCompletionOption.ResponseContentRead)
    {
        string token = await GetAccessTokenAsync(ct);
        using var req = new HttpRequestMessage(method, url) { Content = content };
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return await _http.SendAsync(req, completion, ct);
    }

    private async Task<string> GetAccessTokenAsync(CancellationToken ct)
    {
        if (_accessToken is not null && DateTimeOffset.UtcNow < _accessExpiry.AddMinutes(-2)) return _accessToken;
        if (!_store.Settings.IsLinked) throw new GoogleDriveException("Not signed in to Google Drive.");
        RequireClient();

        (JsonDocument doc, HttpStatusCode status) = await PostFormAsync(TokenEndpoint, new()
        {
            ["client_id"] = _clientId,
            ["client_secret"] = _clientSecret,
            ["refresh_token"] = _store.Settings.RefreshToken,
            ["grant_type"] = "refresh_token"
        }, ct);
        using (doc)
        {
            if (status != HttpStatusCode.OK)
            {
                bool revoked = doc.RootElement.TryGetProperty("error", out JsonElement e) && e.GetString() == "invalid_grant";
                if (revoked) { _accessToken = null; _store.Unlink(); }
                throw new GoogleDriveException(revoked ? "Google Drive access expired or was revoked. Sign in again." : Describe(doc.RootElement, "Could not refresh the Google sign-in."), status);
            }

            ApplyToken(doc.RootElement);
            _store.Save();
            return _accessToken!;
        }
    }

    private void ApplyToken(JsonElement r)
    {
        _accessToken = r.GetProperty("access_token").GetString();
        _accessExpiry = DateTimeOffset.UtcNow.AddSeconds(r.TryGetProperty("expires_in", out JsonElement e) ? e.GetInt32() : 3600);
        if (r.TryGetProperty("refresh_token", out JsonElement rt) && rt.GetString() is { Length: > 0 } refresh)
            _store.Settings.RefreshToken = refresh;
    }

    private void RequireClient()
    {
        if (_clientId.Length == 0) throw new GoogleDriveException("Google sign-in is not available in this build.");
    }

    private async Task<(JsonDocument, HttpStatusCode)> PostFormAsync(string url, Dictionary<string, string> form, CancellationToken ct)
    {
        using var content = new FormUrlEncodedContent(form);
        using HttpResponseMessage res = await _http.PostAsync(url, content, ct);
        string text = await res.Content.ReadAsStringAsync(ct);
        try { return (JsonDocument.Parse(text), res.StatusCode); }
        catch (JsonException) { return (JsonDocument.Parse("{}"), res.StatusCode); }
    }

    private static string Describe(JsonElement r, string fallback)
    {
        string? code = r.TryGetProperty("error", out JsonElement e) && e.ValueKind == JsonValueKind.String ? e.GetString() : null;
        return code is null ? fallback : $"{fallback} ({code})";
    }

    private static void EnsureOk(HttpResponseMessage res)
    {
        if (res.IsSuccessStatusCode) return;
        throw new GoogleDriveException(res.StatusCode switch
        {
            HttpStatusCode.Unauthorized => "Google rejected the sign-in. Sign in again.",
            HttpStatusCode.Forbidden => "Google Drive denied access (or the API quota was hit).",
            HttpStatusCode.TooManyRequests => "Google Drive is throttling requests. Try again shortly.",
            _ => $"Google Drive request failed ({(int)res.StatusCode})."
        }, res.StatusCode);
    }
}
