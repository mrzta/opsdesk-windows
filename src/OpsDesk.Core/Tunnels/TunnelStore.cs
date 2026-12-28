using System.Text.Json;
using System.Text.Json.Serialization;
using OpsDesk.Core.Logging;

namespace OpsDesk.Core.Tunnels;

[JsonSourceGenerationOptions(
    WriteIndented = true,
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    UseStringEnumConverter = true)]
[JsonSerializable(typeof(TunnelConfig))]
[JsonSerializable(typeof(TunnelConfig[]))]
[JsonSerializable(typeof(List<TunnelConfig>))]
internal sealed partial class TunnelJsonContext : JsonSerializerContext;

public sealed class TunnelStore
{
    private readonly string _path;
    private readonly Lock _gate = new();

    public TunnelStore(string? path = null)
    {
        _path = path ?? AppDataPaths.Combine("tunnels.json");
    }

    public List<TunnelConfig> Load()
    {
        lock (_gate)
        {
            try
            {
                if (!File.Exists(_path)) return [];
                string json = OpsDesk.Core.Storage.AtomicFile.ReadAllText(_path);
                return JsonSerializer.Deserialize(json, TunnelJsonContext.Default.ListTunnelConfig) ?? [];
            }
            catch (Exception ex)
            {
                AppLog.Warn("Tunnels", LogEvents.ActionFailed, $"Failed reading tunnels.json: {ex.Message}");
                if (ex is JsonException or InvalidDataException or NotSupportedException)
                    OpsDesk.Core.Monitoring.CorruptFile.Quarantine(_path);
                return [];
            }
        }
    }

    public void Save(IEnumerable<TunnelConfig> items)
    {
        lock (_gate)
        {
            List<TunnelConfig> snapshot = items.Select(t => t.Clone()).ToList();
            string? dir = Path.GetDirectoryName(_path);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            string json = JsonSerializer.Serialize(snapshot, TunnelJsonContext.Default.ListTunnelConfig);
            OpsDesk.Core.Storage.AtomicFile.WriteAllText(_path, json);
        }
    }

    public void Upsert(TunnelConfig config)
    {
        lock (_gate)
        {
            List<TunnelConfig> all = Load();
            int idx = all.FindIndex(t => t.Id == config.Id);
            TunnelConfig copy = config.Clone();
            if (idx >= 0) all[idx] = copy;
            else all.Add(copy);
            Save(all);
        }
    }

    public void Delete(Guid tunnelId)
    {
        lock (_gate)
        {
            List<TunnelConfig> all = Load();
            all.RemoveAll(t => t.Id == tunnelId);
            Save(all);
        }
    }
}
