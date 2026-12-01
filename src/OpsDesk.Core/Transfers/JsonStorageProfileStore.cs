using System.Text.Json;
using System.Text.Json.Serialization;

namespace OpsDesk.Core.Transfers;

public sealed class StorageProfilesDocument
{
    public List<FtpProfile> FtpProfiles { get; set; } = [];
    public List<S3Profile> S3Profiles { get; set; } = [];
}

[JsonSourceGenerationOptions(WriteIndented = true, PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase, UseStringEnumConverter = true)]
[JsonSerializable(typeof(StorageProfilesDocument))]
internal sealed partial class StorageProfilesJsonContext : JsonSerializerContext;

public sealed class JsonStorageProfileStore
{
    private readonly SemaphoreSlim _ioLock = new(1, 1);
    public string StoragePath { get; }

    public JsonStorageProfileStore(string? customPath = null)
    {
        StoragePath = !string.IsNullOrWhiteSpace(customPath)
            ? customPath
            : AppDataPaths.Combine("storage-profiles.json");
    }

    public async Task<StorageProfilesDocument> LoadAsync(CancellationToken ct = default)
    {
        await _ioLock.WaitAsync(ct);
        try
        {
            if (!File.Exists(StoragePath)) return new StorageProfilesDocument();
            ct.ThrowIfCancellationRequested();
            return JsonSerializer.Deserialize(OpsDesk.Core.Storage.AtomicFile.ReadAllText(StoragePath), StorageProfilesJsonContext.Default.StorageProfilesDocument)
                ?? new StorageProfilesDocument();
        }
        finally
        {
            _ioLock.Release();
        }
    }

    public async Task SaveAsync(StorageProfilesDocument doc, CancellationToken ct = default)
    {
        await _ioLock.WaitAsync(ct);
        try
        {
            string? dir = Path.GetDirectoryName(StoragePath);
            if (!string.IsNullOrWhiteSpace(dir)) Directory.CreateDirectory(dir);
            ct.ThrowIfCancellationRequested();
            OpsDesk.Core.Storage.AtomicFile.WriteAllText(StoragePath, JsonSerializer.Serialize(doc, StorageProfilesJsonContext.Default.StorageProfilesDocument));
        }
        finally
        {
            _ioLock.Release();
        }
    }
}
