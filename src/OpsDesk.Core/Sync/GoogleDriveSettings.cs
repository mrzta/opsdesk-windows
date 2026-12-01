using System.Text.Json;
using System.Text.Json.Serialization;
using OpsDesk.Core.Storage;

namespace OpsDesk.Core.Sync;

/// <summary>Google Drive link state; the refresh token is a bearer secret so the file goes through <see cref="DataVault"/>.</summary>
public sealed class GoogleDriveSettings
{
    public string AccountName { get; set; } = "";
    public string RefreshToken { get; set; } = "";
    public DateTimeOffset? LastUploadUtc { get; set; }
    public DateTimeOffset? LastDownloadUtc { get; set; }

    [JsonIgnore] public bool IsLinked => !string.IsNullOrWhiteSpace(RefreshToken);
}

[JsonSourceGenerationOptions(WriteIndented = true, PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
[JsonSerializable(typeof(GoogleDriveSettings))]
internal sealed partial class GoogleDriveJsonContext : JsonSerializerContext;

public sealed class GoogleDriveSettingsStore
{
    private readonly string _path;

    public GoogleDriveSettings Settings { get; private set; }

    public GoogleDriveSettingsStore(string? path = null)
    {
        _path = path ?? AppDataPaths.Combine("googledrive.json");
        Settings = Load();
    }

    private GoogleDriveSettings Load()
    {
        try
        {
            if (File.Exists(_path))
                return JsonSerializer.Deserialize(DataVault.ReadAllText(_path), GoogleDriveJsonContext.Default.GoogleDriveSettings) ?? new GoogleDriveSettings();
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException or InvalidDataException or System.Security.Cryptography.CryptographicException) { }

        return new GoogleDriveSettings();
    }

    public void Save()
    {
        Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
        DataVault.WriteAllText(_path, JsonSerializer.Serialize(Settings, GoogleDriveJsonContext.Default.GoogleDriveSettings));
    }

    public void Unlink()
    {
        Settings.RefreshToken = "";
        Settings.AccountName = "";
        Save();
    }
}

/// <summary>Finds the "My Drive" folder of Google Drive for desktop so profiles can be saved there without any login.</summary>
public static class GoogleDriveFolder
{
    public const string SubFolder = "OpsDesk";

    public static string? Locate(IEnumerable<string>? candidates = null)
    {
        candidates ??= DefaultCandidates();
        foreach (string p in candidates)
            if (Directory.Exists(p)) return p;
        return null;
    }

    private static IEnumerable<string> DefaultCandidates()
    {
        string home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        yield return Path.Combine(home, "My Drive");
        yield return Path.Combine(home, "Google Drive");
        // Drive for desktop mounts a virtual drive (usually G:) containing "My Drive".
        foreach (DriveInfo d in DriveInfo.GetDrives())
        {
            string? path = null;
            try { if (d.DriveType == DriveType.Fixed && d.IsReady) path = Path.Combine(d.RootDirectory.FullName, "My Drive"); }
            catch (IOException) { }
            if (path is not null) yield return path;
        }
    }

    public static string BackupPath(string myDriveRoot) =>
        Path.Combine(myDriveRoot, SubFolder, OneDriveClient.BackupFileName);
}
