using System.Text;
using System.Text.Json.Serialization;
using OpsDesk.Core.Abstractions;
using OpsDesk.Core.Notifications;

namespace OpsDesk.Core.Alerts;

public enum ChannelKind
{
    /// <summary>ntfy, Gotify, Telegram, Slack, Discord or generic JSON, picked from the URL.</summary>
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

    /// <summary>What is still missing, or "" when the channel is complete.</summary>
    [JsonIgnore]
    public string Missing => new ChannelRequest(Kind, Url, Target, ProtectedToken).Call("channelMissing", NotificationCoreJson.Default.String)!;

    [JsonIgnore]
    public bool IsUsable => Enabled && Missing.Length == 0;

    /// <summary>The web request that delivers a message, or null when the channel is not complete or is an email channel.</summary>
    public HttpRequestMessage? BuildRequest(string message, ISecretProtector protector)
    {
        string url = Uri.TryCreate(Url, UriKind.Absolute, out Uri? uri) && uri.Scheme is "http" or "https" ? uri.AbsoluteUri : "";
        ChannelHttpRequest? spec = new ChannelRequest(Kind, url, Target, protector.Unprotect(ProtectedToken), message, Guid.NewGuid().ToString("N"))
            .Call("channelRequest", NotificationCoreJson.Default.ChannelHttpRequest);
        if (spec is null) return null;
        var request = new HttpRequestMessage(new HttpMethod(spec.Method), spec.Url) { Content = new StringContent(spec.Body, Encoding.UTF8, spec.ContentType) };
        if (spec.Title is not null) request.Headers.Add("Title", spec.Title);
        if (spec.Authorization is not null) request.Headers.TryAddWithoutValidation("Authorization", spec.Authorization);
        return request;
    }
}
