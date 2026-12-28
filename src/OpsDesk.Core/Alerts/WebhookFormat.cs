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
        return (WebhookKind)NativeInterop.RustCore.WebhookDetect(uri.AbsoluteUri);
    }

    public static HttpRequestMessage BuildRequest(Uri uri, string message) =>
        ToRequest(NativeInterop.RustCore.WebhookRequest(uri.AbsoluteUri, message));

    /// <summary>Turns the Rust core's request description into an HTTP request.</summary>
    internal static HttpRequestMessage ToRequest(string specJson)
    {
        using JsonDocument doc = JsonDocument.Parse(specJson);
        JsonElement spec = doc.RootElement;
        string Text(string name) => spec.GetProperty(name).GetString() ?? string.Empty;

        var request = new HttpRequestMessage(new HttpMethod(Text("method")), Text("url"))
        {
            Content = new StringContent(Text("body"), Encoding.UTF8, Text("content_type"))
        };
        if (spec.GetProperty("title_header").GetString() is { } title) request.Headers.Add("Title", title);
        if (spec.GetProperty("authorization").GetString() is { } authorization) request.Headers.TryAddWithoutValidation("Authorization", authorization);
        return request;
    }
}
