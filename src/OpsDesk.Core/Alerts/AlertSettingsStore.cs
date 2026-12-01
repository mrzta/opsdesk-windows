using System.Net.Http.Json;
using System.Text.Json;
using OpsDesk.Core.Abstractions;

namespace OpsDesk.Core.Alerts;

public sealed class AlertSettingsStore
{
    /// <summary>Marks a URL value that was encrypted with the <see cref="Protector"/>; unprefixed values are legacy plain text.</summary>
    public const string EncryptedPrefix = "enc:";

    private readonly string _path;

    /// <summary>When set, channel URLs and the legacy webhook URL (which can embed tokens) are encrypted at rest.</summary>
    public ISecretProtector? Protector { get; set; }

    public AlertSettingsStore(string? path = null, ISecretProtector? protector = null)
    {
        _path = path ?? AppDataPaths.Combine("alerts.json");
        Protector = protector;
    }

    public AlertSettings Load()
    {
        HasUnreadableSecrets = false;
        try
        {
            if (File.Exists(_path))
            {
                AlertSettings loaded = JsonSerializer.Deserialize(OpsDesk.Core.Storage.AtomicFile.ReadAllText(_path), AlertsJsonContext.Default.AlertSettings) ?? new AlertSettings();
                loaded.WebhookUrl = Reveal(loaded.WebhookUrl);
                foreach (NotificationChannel c in loaded.Channels) c.Url = Reveal(c.Url);
                return loaded;
            }
        }
        catch (Exception ex) when (ex is JsonException or InvalidDataException)
        {
            OpsDesk.Core.Monitoring.CorruptFile.Quarantine(_path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }

        return new AlertSettings();
    }

    public void Save(AlertSettings settings)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
        // Protect a copy so the caller's live settings keep their plain URLs.
        AlertSettings copy = JsonSerializer.Deserialize(
            JsonSerializer.Serialize(settings, AlertsJsonContext.Default.AlertSettings),
            AlertsJsonContext.Default.AlertSettings) ?? new AlertSettings();
        copy.WebhookUrl = Conceal(copy.WebhookUrl);
        foreach (NotificationChannel c in copy.Channels) c.Url = Conceal(c.Url);

        OpsDesk.Core.Storage.AtomicFile.WriteAllText(_path, JsonSerializer.Serialize(copy, AlertsJsonContext.Default.AlertSettings));
    }

    private string Conceal(string? value)
    {
        if (string.IsNullOrEmpty(value) || value.StartsWith(EncryptedPrefix, StringComparison.Ordinal)) return value ?? string.Empty;
        if (Protector is null) throw new InvalidOperationException("No secret protector configured; refusing to store notification URLs as plain text.");
        string? cipher = Protector.Protect(value);
        if (string.IsNullOrEmpty(cipher)) throw new InvalidOperationException("Secret protection failed; refusing to store the value as plain text.");
        return EncryptedPrefix + cipher;
    }

    /// <summary>True when the last <see cref="Load"/> could not decrypt a stored URL (e.g. different Windows account); the user must re-enter it.</summary>
    public bool HasUnreadableSecrets { get; private set; }

    private string Reveal(string? value)
    {
        if (string.IsNullOrEmpty(value) || !value.StartsWith(EncryptedPrefix, StringComparison.Ordinal)) return value ?? string.Empty;
        string? plain = null;
        try { plain = Protector?.Unprotect(value[EncryptedPrefix.Length..]); }
        catch (Exception) { }
        if (string.IsNullOrEmpty(plain))
        {
            HasUnreadableSecrets = true;
            OpsDesk.Core.Logging.AppLog.Warn("Alerts", OpsDesk.Core.Logging.LogEvents.ActionFailed, "A stored notification URL could not be decrypted; re-enter it in Settings.");
            return string.Empty;
        }
        return plain;
    }
}

/// <summary>Posts alert text to a notification URL; the payload shape is picked by <see cref="WebhookFormat"/>.</summary>
public static class WebhookNotifier
{
    private static readonly HttpClient Http = OpsDesk.Core.Security.OpsDeskHttp.CreateClient(TimeSpan.FromSeconds(10));

    /// <summary>Sends to every target whose minimum severity admits <paramref name="severity"/>; returns true only if all deliveries succeed.</summary>
    public static Task<bool> SendToTargetsAsync(AlertSettings settings, ISecretProtector protector, string message, AlertSeverity severity, CancellationToken ct = default) =>
        SendToChannelsAsync([.. settings.Targets()], protector, message, severity, ct);

    /// <summary>Same as <see cref="SendToTargetsAsync"/> for a pre-taken snapshot (take it under the settings lock: <c>Settings.Targets().ToArray()</c>).</summary>
    public static async Task<bool> SendToChannelsAsync(IReadOnlyCollection<NotificationChannel> channels, ISecretProtector protector, string message, AlertSeverity severity, CancellationToken ct = default)
    {
        NotificationChannel[] targets = [.. channels.Where(c => severity >= c.MinSeverity)];
        if (targets.Length == 0) return true;
        bool[] results = await Task.WhenAll(targets.Select(c => SendAsync(c, protector, message, ct)));
        return results.All(r => r);
    }

    public static async Task<bool> SendAsync(NotificationChannel channel, ISecretProtector protector, string message, CancellationToken ct = default)
    {
        try
        {
            if (channel.Kind == ChannelKind.Email) return await EmailSender.SendAsync(channel, protector, message, ct);
            using HttpRequestMessage? req = channel.BuildRequest(message, protector);
            if (req is null) return false;
            using HttpResponseMessage response = await Http.SendAsync(req, ct);
            return response.IsSuccessStatusCode;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or FormatException or ArgumentException or InvalidOperationException or UriFormatException)
        {
            return false;
        }
    }

    public static async Task<bool> SendAsync(string url, string message, CancellationToken ct = default)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out Uri? uri) || uri.Scheme is not ("http" or "https")) return false;
        try
        {
            using HttpRequestMessage req = WebhookFormat.BuildRequest(uri, message);
            using HttpResponseMessage response = await Http.SendAsync(req, ct);
            return response.IsSuccessStatusCode;
        }
        catch (HttpRequestException) { return false; }
        catch (TaskCanceledException) { return false; }
    }
}
