using System.Text.Json;
using System.Text.Json.Serialization;
using OpsDesk.Core.Storage;

namespace OpsDesk.Core.Databases;

/// <summary>The databases the user added by hand, per host, in databases.json. Never holds a password.</summary>
public sealed class DatabaseTargetStore(string? path = null)
{
    private readonly string _path = path ?? AppDataPaths.Combine("databases.json");
    private readonly Lock _gate = new();

    public IReadOnlyList<DatabaseTarget> Get(Guid hostId)
    {
        lock (_gate) return Load().TryGetValue(hostId, out List<DatabaseTarget>? list) ? list : [];
    }

    /// <summary>Adds the database. One with the same id is replaced.</summary>
    public void Add(Guid hostId, DatabaseTarget target) => Change(hostId, list =>
    {
        list.RemoveAll(t => t.Id == target.Id);
        list.Add(DatabaseTargets.Validate(target));
    });

    public void Remove(Guid hostId, string targetId) => Change(hostId, list => list.RemoveAll(t => t.Id == targetId));

    private void Change(Guid hostId, Action<List<DatabaseTarget>> change)
    {
        lock (_gate)
        {
            Dictionary<Guid, List<DatabaseTarget>> all = Load();
            if (!all.TryGetValue(hostId, out List<DatabaseTarget>? list)) all[hostId] = list = [];
            change(list);
            if (list.Count == 0) all.Remove(hostId);
            AtomicFile.WriteAllText(_path, JsonSerializer.Serialize(all, DatabaseTargetsJsonContext.Default.DictionaryGuidListDatabaseTarget));
        }
    }

    private Dictionary<Guid, List<DatabaseTarget>> Load()
    {
        try
        {
            if (File.Exists(_path))
                return JsonSerializer.Deserialize(AtomicFile.ReadAllText(_path), DatabaseTargetsJsonContext.Default.DictionaryGuidListDatabaseTarget) ?? [];
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException or InvalidDataException) { }
        return [];
    }
}

[JsonSourceGenerationOptions(WriteIndented = true, UseStringEnumConverter = true, PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
[JsonSerializable(typeof(Dictionary<Guid, List<DatabaseTarget>>))]
internal sealed partial class DatabaseTargetsJsonContext : JsonSerializerContext;
