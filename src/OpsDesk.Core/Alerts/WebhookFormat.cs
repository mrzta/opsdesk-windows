using System.Text;
using System.Text.Json;

namespace OpsDesk.Core.Alerts;

public enum WebhookKind
{
    Generic,
    Ntfy,
    Slack,
    Discord,
    Gotify,
    Telegram
}

/// <summary>Chooses the payload shape for a notification URL, so one URL field serves self-hosted ntfy, Gotify, Telegram, Slack and Discord.</summary>
public static class WebhookFormat
{
    public static WebhookKind Detect(Uri uri)
    {
        string host = uri.Host.ToLowerInvariant();
        string path = uri.AbsolutePath.TrimEnd('/');

        if (host == "hooks.slack.com") return WebhookKind.Slack;
        if (host is "discord.com" or "discordapp.com" or "ptb.discord.com" or "canary.discord.com" && path.StartsWith("/api/webhooks/", StringComparison.OrdinalIgnoreCase))
            return WebhookKind.Discord;
        if (host == "api.telegram.org" && path.Contains("/bot", StringComparison.OrdinalIgnoreCase) && path.EndsWith("/sendMessage", StringComparison.OrdinalIgnoreCase))
            return WebhookKind.Telegram;
        if (path.EndsWith("/message", StringComparison.OrdinalIgnoreCase) && uri.Query.Contains("token=", StringComparison.OrdinalIgnoreCase))
            return WebhookKind.Gotify;
        if (host == "ntfy.sh" || host.StartsWith("ntfy.", StringComparison.Ordinal) || host.Contains(".ntfy.", StringComparison.Ordinal))
            return WebhookKind.Ntfy;
        return WebhookKind.Generic;
    }

    public static HttpRequestMessage BuildRequest(Uri uri, string message)
    {
        switch (Detect(uri))
        {
            case WebhookKind.Ntfy:
                var ntfy = new HttpRequestMessage(HttpMethod.Post, uri) { Content = new StringContent(message, Encoding.UTF8, "text/plain") };
                ntfy.Headers.Add("Title", "OpsDesk");
                return ntfy;
            case WebhookKind.Slack:
                return Json(uri, new Dictionary<string, string> { ["text"] = message });
            case WebhookKind.Discord:
                return Json(uri, new Dictionary<string, string> { ["content"] = Truncate(message, 2000) });
            case WebhookKind.Gotify:
                return Json(uri, new Dictionary<string, object> { ["title"] = "OpsDesk", ["message"] = message, ["priority"] = 5 });
            case WebhookKind.Telegram:
                string? chatId = QueryValue(uri, "chat_id");
                string bare = uri.GetLeftPart(UriPartial.Path);
                return Json(new Uri(bare), new Dictionary<string, string> { ["chat_id"] = chatId ?? string.Empty, ["text"] = Truncate(message, 4096) });
            default:
                return Json(uri, new Dictionary<string, string> { ["content"] = message, ["text"] = message });
        }
    }

    private static HttpRequestMessage Json<T>(Uri uri, T body) =>
        new(HttpMethod.Post, uri) { Content = new StringContent(JsonSerializer.Serialize(body), Encoding.UTF8, "application/json") };

    private static string Truncate(string s, int max) => s.Length <= max ? s : s[..(max - 1)] + "…";

    private static string? QueryValue(Uri uri, string key)
    {
        foreach (string part in uri.Query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            int eq = part.IndexOf('=');
            if (eq > 0 && part[..eq].Equals(key, StringComparison.OrdinalIgnoreCase))
                return Uri.UnescapeDataString(part[(eq + 1)..]);
        }
        return null;
    }
}
