using System.Text.Json;
using System.Text.Json.Serialization;
using OpsDesk.Core.Abstractions;
using OpsDesk.Core.Models;

namespace OpsDesk.Core.Storage;

[JsonSourceGenerationOptions(
    WriteIndented = true,
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    UseStringEnumConverter = true)]
[JsonSerializable(typeof(List<HostConfig>))]
internal sealed partial class OpsDeskJsonContext : JsonSerializerContext
{
}

public sealed class JsonHostStore : IHostStore
{
    private readonly SemaphoreSlim _ioLock = new(1, 1);

    public string StoragePath { get; }

    public JsonHostStore(string? customPath = null)
    {
        if (!string.IsNullOrWhiteSpace(customPath))
        {
            StoragePath = customPath;
        }
        else
        {
            StoragePath = AppDataPaths.Combine("hosts.json");
        }
    }

    public async Task<List<HostConfig>> LoadAsync(CancellationToken ct = default)
    {
        await _ioLock.WaitAsync(ct);
        try
        {
            if (!File.Exists(StoragePath))
                return [];

            ct.ThrowIfCancellationRequested();
            List<HostConfig>? items = JsonSerializer.Deserialize(
                AtomicFile.ReadAllText(StoragePath),
                OpsDeskJsonContext.Default.ListHostConfig);
            return items ?? [];
        }
        catch (JsonException)
        {
            DataVault.KeepBeforeOverwriting(StoragePath);
            throw;
        }
        finally
        {
            _ioLock.Release();
        }
    }

    public async Task SaveAsync(IEnumerable<HostConfig> hosts, CancellationToken ct = default)
    {
        await _ioLock.WaitAsync(ct);
        try
        {
            string? dir = Path.GetDirectoryName(StoragePath);
            if (!string.IsNullOrWhiteSpace(dir))
                Directory.CreateDirectory(dir);

            ct.ThrowIfCancellationRequested();
            AtomicFile.WriteAllText(StoragePath, JsonSerializer.Serialize(
                hosts.ToList(),
                OpsDeskJsonContext.Default.ListHostConfig));
        }
        finally
        {
            _ioLock.Release();
        }
    }
}
