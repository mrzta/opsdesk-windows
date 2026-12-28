using System.Text.Json;
using System.Text.Json.Serialization;
using OpsDesk.Core.Storage;

namespace OpsDesk.Core.Sync;

/// <summary>OneDrive link state. The refresh token is a bearer secret, so the whole file goes through <see cref="DataVault"/>.</summary>
public sealed class OneDriveSettings
{
    /// <summary>Application (client) ID of the user's own Microsoft Entra public-client app registration.</summary>
    public string ClientId { get; set; } = "";

    public string AccountName { get; set; } = "";
    public string RefreshToken { get; set; } = "";
    public DateTimeOffset? LastUploadUtc { get; set; }
    public DateTimeOffset? LastDownloadUtc { get; set; }

    [JsonIgnore] public bool IsLinked => !string.IsNullOrWhiteSpace(RefreshToken);
}

[JsonSourceGenerationOptions(WriteIndented = true, PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
[JsonSerializable(typeof(OneDriveSettings))]
internal sealed partial class OneDriveJsonContext : JsonSerializerContext;

public sealed class OneDriveSettingsStore
{
    private readonly string _path;

    public OneDriveSettings Settings { get; private set; }

    public OneDriveSettingsStore(string? path = null)
    {
        _path = path ?? AppDataPaths.Combine("onedrive.json");
        Settings = Load();
    }

    private OneDriveSettings Load()
    {
        try
        {
            if (File.Exists(_path))
                return JsonSerializer.Deserialize(DataVault.ReadAllText(_path), OneDriveJsonContext.Default.OneDriveSettings) ?? new OneDriveSettings();
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException or InvalidDataException or System.Security.Cryptography.CryptographicException) { }

        return new OneDriveSettings();
    }

    public void Save()
    {
        Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
        DataVault.WriteAllText(_path, JsonSerializer.Serialize(Settings, OneDriveJsonContext.Default.OneDriveSettings));
    }

    /// <summary>Forgets the account and tokens (keeps the client ID so signing in again is one click).</summary>
    public void Unlink()
    {
        Settings.RefreshToken = "";
        Settings.AccountName = "";
        Save();
    }
}
