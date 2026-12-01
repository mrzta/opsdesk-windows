using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;

namespace OpsDesk.Core.Sync;

public sealed record DeviceLogin(string UserCode, string VerificationUri, string DeviceCode, int IntervalSeconds, DateTimeOffset ExpiresUtc);

public sealed record RemoteFileInfo(string Name, long Size, DateTimeOffset? ModifiedUtc);

public class CloudSyncException(string message, HttpStatusCode? status = null) : Exception(message)
{
    public HttpStatusCode? Status { get; } = status;
}

public sealed class OneDriveException(string message, HttpStatusCode? status = null) : CloudSyncException(message, status);

/// <summary>Provider-neutral surface the Settings panel drives (device-code sign-in, one encrypted profile blob).</summary>
public interface ICloudBackupClient
{
    string ProviderName { get; }
    bool IsLinked { get; }
    string AccountName { get; }
    DateTimeOffset? LastUploadUtc { get; }
    Task<DeviceLogin> BeginLoginAsync(CancellationToken ct = default);
    Task CompleteLoginAsync(DeviceLogin login, CancellationToken ct = default);
    void SignOut();
    Task<RemoteFileInfo?> GetBackupInfoAsync(CancellationToken ct = default);
    Task UploadBackupAsync(byte[] data, CancellationToken ct = default);
    Task<byte[]?> DownloadBackupAsync(CancellationToken ct = default);
    /// <summary>Held by the UI for the whole of a multi-step operation (export, upload, restore) so two cannot interleave.</summary>
    SemaphoreSlim OperationGate { get; }
}

/// <summary>
/// Minimal Microsoft Graph client for the app's private OneDrive folder (<c>Apps/&lt;app name&gt;</c>).
/// Sign-in uses the OAuth device-code flow (no secret, no redirect listener) with the user's own public-client
/// app registration; only the <c>Files.ReadWrite.AppFolder</c> scope is requested, so OpsDesk cannot see other files.
/// Payloads are already passphrase-encrypted <c>.opsdesk-backup</c> blobs. Tokens are never logged.
/// </summary>
public sealed class OneDriveClient : ICloudBackupClient
{
    public string ProviderName => "OneDrive";
    public bool IsLinked => _store.Settings.IsLinked;
    public string AccountName => _store.Settings.AccountName;
    public DateTimeOffset? LastUploadUtc => _store.Settings.LastUploadUtc;
    public SemaphoreSlim OperationGate { get; } = new(1, 1);

    public const string Scope = "Files.ReadWrite.AppFolder offline_access User.Read";

    /// <summary>
    /// Public (non-secret) Application ID of the project's multi-tenant Entra app registration
    /// (public client flows on, delegated Graph Files.ReadWrite.AppFolder/offline_access/User.Read).
    /// Maintainer fills this in once; end users never see it. Empty = in-app sign-in hidden.
    /// </summary>
    public const string AppClientId = "c3dc1a2d-4609-493a-b4f6-176fa09ca794";
    public static bool SignInAvailable => Guid.TryParse(AppClientId, out _);
    public const string BackupFileName = "opsdesk-profile" + Storage.ProfileBackup.Extension;
    /// <summary>Graph simple upload limit; encrypted profiles are far smaller.</summary>
    public const int MaxUploadBytes = 4 * 1024 * 1024;

    private const string Authority = "https://login.microsoftonline.com/common/oauth2/v2.0";
    private const string Graph = "https://graph.microsoft.com/v1.0";

    private readonly HttpClient _http;
    private readonly OneDriveSettingsStore _store;
    private string? _accessToken;
    private DateTimeOffset _accessExpiry;

    public OneDriveClient(OneDriveSettingsStore store, HttpClient? http = null)
    {
        _store = store;
        _http = http ?? new HttpClient { Timeout = TimeSpan.FromSeconds(60) };
    }

    public OneDriveSettings Settings => _store.Settings;

    public async Task<DeviceLogin> BeginLoginAsync(CancellationToken ct = default)
    {
        string clientId = RequireClientId();
        using JsonDocument doc = await PostFormAsync($"{Authority}/devicecode", new() { ["client_id"] = clientId, ["scope"] = Scope }, ct);
        JsonElement r = doc.RootElement;
        return CloudSyncHelpers.Parse(() => new DeviceLogin(
            r.GetProperty("user_code").GetString()!,
            r.GetProperty("verification_uri").GetString()!,
            r.GetProperty("device_code").GetString()!,
            r.TryGetProperty("interval", out JsonElement i) ? Math.Max(1, i.GetInt32()) : 5,
            DateTimeOffset.UtcNow.AddSeconds(r.TryGetProperty("expires_in", out JsonElement e) ? e.GetInt32() : 900)), ProviderName);
    }

    /// <summary>Polls until the user finishes signing in (or the code expires / is declined), then links the account.</summary>
    public async Task CompleteLoginAsync(DeviceLogin login, CancellationToken ct = default)
    {
        string clientId = RequireClientId();
        int delay = login.IntervalSeconds;
        while (DateTimeOffset.UtcNow < login.ExpiresUtc)
        {
            await Task.Delay(TimeSpan.FromSeconds(delay), ct);
            (JsonDocument doc, HttpStatusCode status) = await PostFormRawAsync($"{Authority}/token", new()
            {
                ["grant_type"] = "urn:ietf:params:oauth:grant-type:device_code",
                ["client_id"] = clientId,
                ["device_code"] = login.DeviceCode
            }, ct);
            using (doc)
            {
                JsonElement r = doc.RootElement;
                if (status == HttpStatusCode.OK)
                {
                    ApplyToken(r);
                    // Persist the refresh token before the optional profile lookup so a failure there cannot lose the sign-in.
                    _store.Save();
                    try { _store.Settings.AccountName = await GetAccountNameAsync(ct); }
                    catch (Exception ex) when (ex is CloudSyncException or HttpRequestException or JsonException or KeyNotFoundException or InvalidOperationException) { }
                    _store.Save();
                    return;
                }

                string error = r.TryGetProperty("error", out JsonElement er) ? er.GetString() ?? "" : "";
                switch (error)
                {
                    case "authorization_pending": break;
                    case "slow_down": delay += 5; break;
                    case "authorization_declined": throw new OneDriveException("Sign-in was declined.");
                    case "expired_token": throw new OneDriveException("The sign-in code expired. Start again.");
                    default: throw new OneDriveException(Describe(r, "Sign-in failed."), status);
                }
            }
        }

        throw new OneDriveException("The sign-in code expired. Start again.");
    }

    public void SignOut()
    {
        _accessToken = null;
        _store.Unlink();
    }

    public async Task<RemoteFileInfo?> GetBackupInfoAsync(CancellationToken ct = default)
    {
        using HttpResponseMessage res = await SendAsync(HttpMethod.Get, ItemUrl(""), null, ct);
        if (res.StatusCode == HttpStatusCode.NotFound) return null;
        await EnsureOkAsync(res);
        using JsonDocument doc = JsonDocument.Parse(await res.Content.ReadAsStringAsync(ct));
        JsonElement r = doc.RootElement;
        return CloudSyncHelpers.Parse(() => new RemoteFileInfo(
            r.GetProperty("name").GetString() ?? BackupFileName,
            r.TryGetProperty("size", out JsonElement s) ? s.GetInt64() : 0,
            r.TryGetProperty("lastModifiedDateTime", out JsonElement m) && m.TryGetDateTimeOffset(out DateTimeOffset t) ? t : null), ProviderName);
    }

    public async Task UploadBackupAsync(byte[] data, CancellationToken ct = default)
    {
        if (data.Length > MaxUploadBytes) throw new OneDriveException("The profile backup is larger than 4 MB and cannot be uploaded.");
        HttpResponseMessage res = await PutAsync(ItemUrl("/content"), data, ct);
        if (res.StatusCode == HttpStatusCode.NotFound)
        {
            // The app folder is created lazily; reading it provisions it, then upload by folder id.
            res.Dispose();
            using HttpResponseMessage folder = await SendAsync(HttpMethod.Get, $"{Graph}/me/drive/special/approot", null, ct);
            await EnsureOkAsync(folder);
            using JsonDocument fdoc = JsonDocument.Parse(await folder.Content.ReadAsStringAsync(ct));
            string id = CloudSyncHelpers.Parse(() => fdoc.RootElement.GetProperty("id").GetString(), ProviderName)
                ?? throw new OneDriveException("OneDrive returned no app folder.");
            res = await PutAsync($"{Graph}/me/drive/items/{Uri.EscapeDataString(id)}:/{BackupFileName}:/content", data, ct);
        }
        using (res) await EnsureOkAsync(res);
        _store.Settings.LastUploadUtc = DateTimeOffset.UtcNow;
        _store.Save();
    }

    private async Task<HttpResponseMessage> PutAsync(string url, byte[] data, CancellationToken ct)
    {
        using var body = new ByteArrayContent(data);
        body.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
        return await SendAsync(HttpMethod.Put, url, body, ct);
    }

    public async Task<byte[]?> DownloadBackupAsync(CancellationToken ct = default)
    {
        using HttpResponseMessage res = await SendAsync(HttpMethod.Get, ItemUrl("/content"), null, ct, HttpCompletionOption.ResponseHeadersRead);
        if (res.StatusCode == HttpStatusCode.NotFound) return null;
        await EnsureOkAsync(res);
        byte[] data = await CloudSyncHelpers.ReadCappedAsync(res, Storage.ProfileBackup.MaxBackupBytes, ProviderName, ct);
        _store.Settings.LastDownloadUtc = DateTimeOffset.UtcNow;
        _store.Save();
        return data;
    }

    private static string ItemUrl(string suffix) => $"{Graph}/me/drive/special/approot:/{BackupFileName}:{suffix}";

    private async Task<string> GetAccountNameAsync(CancellationToken ct)
    {
        using HttpResponseMessage res = await SendAsync(HttpMethod.Get, $"{Graph}/me?$select=displayName,userPrincipalName", null, ct);
        if (!res.IsSuccessStatusCode) return "";
        using JsonDocument doc = JsonDocument.Parse(await res.Content.ReadAsStringAsync(ct));
        JsonElement r = doc.RootElement;
        string? upn = r.TryGetProperty("userPrincipalName", out JsonElement u) && u.ValueKind == JsonValueKind.String ? u.GetString() : null;
        string? name = r.TryGetProperty("displayName", out JsonElement d) && d.ValueKind == JsonValueKind.String ? d.GetString() : null;
        return upn ?? name ?? "";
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
        if (!_store.Settings.IsLinked) throw new OneDriveException("Not signed in to OneDrive.");

        (JsonDocument doc, HttpStatusCode status) = await PostFormRawAsync($"{Authority}/token", new()
        {
            ["grant_type"] = "refresh_token",
            ["client_id"] = RequireClientId(),
            ["refresh_token"] = _store.Settings.RefreshToken,
            ["scope"] = Scope
        }, ct);
        using (doc)
        {
            if (status != HttpStatusCode.OK)
            {
                bool revoked = doc.RootElement.TryGetProperty("error", out JsonElement e) && e.GetString() == "invalid_grant";
                if (revoked) { _accessToken = null; _store.Unlink(); }
                throw new OneDriveException(revoked ? "OneDrive access expired or was revoked. Sign in again." : Describe(doc.RootElement, "Could not refresh the OneDrive sign-in."), status);
            }

            ApplyToken(doc.RootElement);
            _store.Save();
            return _accessToken!;
        }
    }

    private void ApplyToken(JsonElement r)
    {
        (string? access, int expires, string? refresh) = CloudSyncHelpers.Parse(() => (
            r.GetProperty("access_token").GetString(),
            r.TryGetProperty("expires_in", out JsonElement e) ? e.GetInt32() : 3600,
            r.TryGetProperty("refresh_token", out JsonElement rt) ? rt.GetString() : null), ProviderName);
        if (string.IsNullOrEmpty(access)) throw new OneDriveException("OneDrive returned no access token. Sign in again.");
        _accessToken = access;
        _accessExpiry = DateTimeOffset.UtcNow.AddSeconds(expires);
        if (refresh is { Length: > 0 }) _store.Settings.RefreshToken = refresh;
    }

    private string RequireClientId()
    {
        string id = (string.IsNullOrWhiteSpace(_store.Settings.ClientId) ? AppClientId : _store.Settings.ClientId).Trim();
        if (!Guid.TryParse(id, out _)) throw new OneDriveException("Enter the Application (client) ID of your Microsoft Entra app registration first.");
        return id;
    }

    private async Task<JsonDocument> PostFormAsync(string url, Dictionary<string, string> form, CancellationToken ct)
    {
        (JsonDocument doc, HttpStatusCode status) = await PostFormRawAsync(url, form, ct);
        if (status == HttpStatusCode.OK) return doc;
        using (doc) throw new OneDriveException(Describe(doc.RootElement, "Microsoft sign-in request failed."), status);
    }

    private async Task<(JsonDocument, HttpStatusCode)> PostFormRawAsync(string url, Dictionary<string, string> form, CancellationToken ct)
    {
        using var content = new FormUrlEncodedContent(form);
        using HttpResponseMessage res = await _http.PostAsync(url, content, ct);
        string text = await res.Content.ReadAsStringAsync(ct);
        try { return (JsonDocument.Parse(text), res.StatusCode); }
        catch (JsonException) { return (JsonDocument.Parse("{}"), res.StatusCode); }
    }

    private static string Describe(JsonElement r, string fallback)
    {
        // Only the OAuth error code/description, never request bodies or tokens.
        string? code = r.TryGetProperty("error", out JsonElement e) && e.ValueKind == JsonValueKind.String ? CloudSyncHelpers.SafeText(e.GetString(), 40) : null;
        string? desc = r.TryGetProperty("error_description", out JsonElement d) && d.ValueKind == JsonValueKind.String ? CloudSyncHelpers.SafeText(d.GetString()) : null;
        if (string.IsNullOrEmpty(desc)) desc = null;
        if (string.IsNullOrEmpty(code)) code = null;
        return code is null ? fallback : $"{fallback} ({code}{(desc is null ? "" : ": " + desc)})";
    }

    private static async Task EnsureOkAsync(HttpResponseMessage res)
    {
        if (res.IsSuccessStatusCode) return;
        string msg = res.StatusCode switch
        {
            HttpStatusCode.Unauthorized => "OneDrive rejected the sign-in. Sign in again.",
            HttpStatusCode.Forbidden => "OneDrive denied access. Check the app registration permissions.",
            HttpStatusCode.TooManyRequests => "OneDrive is throttling requests. Try again shortly.",
            _ => $"OneDrive request failed ({(int)res.StatusCode})."
        };
        try
        {
            using JsonDocument d = JsonDocument.Parse(await res.Content.ReadAsStringAsync());
            if (d.RootElement.TryGetProperty("error", out JsonElement e) && e.ValueKind == JsonValueKind.Object
                && e.TryGetProperty("code", out JsonElement c) && c.ValueKind == JsonValueKind.String
                && CloudSyncHelpers.SafeText(c.GetString(), 40) is { Length: > 0 } code)
                msg += $" [{code}]";
        }
        catch (JsonException) { }
        throw new OneDriveException(msg, res.StatusCode);
    }
}
