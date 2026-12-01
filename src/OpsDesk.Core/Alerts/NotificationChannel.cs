using System.Text;
using System.Text.Json;
using OpsDesk.Core.Abstractions;

namespace OpsDesk.Core.Alerts;

public enum ChannelKind
{
    /// <summary>ntfy, Gotify, Telegram, Slack, Discord or generic JSON, picked from the URL by <see cref="WebhookFormat"/>.</summary>
    Url,
    Pushover,
    Matrix,
    /// <summary>Apprise API (<c>POST /notify/&lt;key&gt;</c>) so one channel fans out to any Apprise service.</summary>
    Apprise,
    /// <summary>SMTP with STARTTLS (port 587 by default).</summary>
    Email
}

/// <summary>One notification destination. Secrets (<see cref="ProtectedToken"/>) are DPAPI-protected at rest.</summary>
public sealed class NotificationChannel
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = "Channel";
    public ChannelKind Kind { get; set; } = ChannelKind.Url;
    public bool Enabled { get; set; } = true;

    /// <summary>Url kind: the full URL. Matrix: homeserver base URL. Apprise: the full notify URL. Email: SMTP host or host:port. Pushover: unused.</summary>
    public string Url { get; set; } = string.Empty;

    /// <summary>Pushover user key, Matrix room id, or the Email recipient address.</summary>
    public string Target { get; set; } = string.Empty;

    /// <summary>Email only: SMTP login name, also used as the From address unless <see cref="From"/> is set.</summary>
    public string Username { get; set; } = string.Empty;

    /// <summary>Email only: optional From address.</summary>
    public string From { get; set; } = string.Empty;

    /// <summary>Pushover app token, Matrix access token, SMTP password, or an optional bearer token for self-hosted ntfy/Apprise.</summary>
    public string? ProtectedToken { get; set; }

    public AlertSeverity MinSeverity { get; set; } = AlertSeverity.Warning;

    public bool IsUsable => Enabled && Kind switch
    {
        ChannelKind.Pushover => !string.IsNullOrWhiteSpace(Target) && !string.IsNullOrWhiteSpace(ProtectedToken),
        ChannelKind.Matrix => !string.IsNullOrWhiteSpace(Url) && !string.IsNullOrWhiteSpace(Target) && !string.IsNullOrWhiteSpace(ProtectedToken),
        ChannelKind.Email => !string.IsNullOrWhiteSpace(Url) && !string.IsNullOrWhiteSpace(Target),
        _ => !string.IsNullOrWhiteSpace(Url)
    };

    /// <summary>Trims a token; returns null when it is empty, and sets <paramref name="invalid"/> when it contains whitespace or control characters that would break a header.</summary>
    internal static string? CleanToken(string? token, out bool invalid)
    {
        invalid = false;
        string? t = token?.Trim();
        if (string.IsNullOrEmpty(t)) return null;
        if (t.Any(c => char.IsWhiteSpace(c) || char.IsControl(c)))
        {
            invalid = true;
            return null;
        }
        return t;
    }

    /// <summary>Matrix send-message URI that keeps any homeserver base path (e.g. https://host/synapse).</summary>
    public static Uri MatrixSendUri(Uri home, string roomId, string txnId)
    {
        string path = home.AbsolutePath.TrimEnd('/') + "/";
        var baseUri = new UriBuilder(home) { Path = path, Query = string.Empty, Fragment = string.Empty }.Uri;
        return new Uri(baseUri, $"_matrix/client/v3/rooms/{Uri.EscapeDataString(roomId)}/send/m.room.message/{Uri.EscapeDataString(txnId)}");
    }

    /// <summary>Builds the HTTP request for a message, or null when the channel is misconfigured (or is an SMTP channel, which has no HTTP request).</summary>
    public HttpRequestMessage? BuildRequest(string message, ISecretProtector protector)
    {
        string? token = CleanToken(protector.Unprotect(ProtectedToken), out bool badToken);
        if (badToken) return null;
        switch (Kind)
        {
            case ChannelKind.Email:
                return null;
            case ChannelKind.Apprise:
                if (!Uri.TryCreate(Url, UriKind.Absolute, out Uri? apprise) || apprise.Scheme is not ("http" or "https")) return null;
                var notify = new HttpRequestMessage(HttpMethod.Post, apprise)
                {
                    Content = new StringContent(JsonSerializer.Serialize(new Dictionary<string, string> { ["title"] = "OpsDesk", ["body"] = message }), Encoding.UTF8, "application/json")
                };
                if (!string.IsNullOrWhiteSpace(token)) notify.Headers.Authorization = new("Bearer", token);
                return notify;
            case ChannelKind.Pushover:
                if (string.IsNullOrWhiteSpace(token) || string.IsNullOrWhiteSpace(Target)) return null;
                return new HttpRequestMessage(HttpMethod.Post, "https://api.pushover.net/1/messages.json")
                {
                    Content = new FormUrlEncodedContent(new Dictionary<string, string>
                    {
                        ["token"] = token, ["user"] = Target, ["title"] = "OpsDesk", ["message"] = message
                    })
                };
            case ChannelKind.Matrix:
                if (string.IsNullOrWhiteSpace(token) || string.IsNullOrWhiteSpace(Target)
                    || !Uri.TryCreate(Url, UriKind.Absolute, out Uri? home) || home.Scheme is not ("http" or "https")) return null;
                string txn = Guid.NewGuid().ToString("N");
                var matrix = new HttpRequestMessage(HttpMethod.Put, MatrixSendUri(home, Target, txn))
                {
                    Content = new StringContent(JsonSerializer.Serialize(new Dictionary<string, string> { ["msgtype"] = "m.text", ["body"] = message }), Encoding.UTF8, "application/json")
                };
                matrix.Headers.Authorization = new("Bearer", token);
                return matrix;
            default:
                if (!Uri.TryCreate(Url, UriKind.Absolute, out Uri? uri) || uri.Scheme is not ("http" or "https")) return null;
                HttpRequestMessage req = WebhookFormat.BuildRequest(uri, message);
                if (!string.IsNullOrWhiteSpace(token)) req.Headers.Authorization = new("Bearer", token);
                return req;
        }
    }
}
