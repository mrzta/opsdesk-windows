using System.Text.Json;
using System.Text.Json.Serialization;
using OpsDesk.Core.Storage;

namespace OpsDesk.Core.Navigation;

/// <summary>User choices for optional sidebar modules. Hiding never deletes any module data.</summary>
public sealed class SidebarSettings
{
    public List<string> HiddenIds { get; set; } = [];
    public List<string> PinnedIds { get; set; } = [];
    public bool LegacyChecked { get; set; }

    public bool IsHidden(string id) => HiddenIds?.Contains(id, StringComparer.OrdinalIgnoreCase) == true;
    public bool IsPinned(string id) => PinnedIds?.Contains(id, StringComparer.OrdinalIgnoreCase) == true;

    public void Pin(string id)
    {
        Normalize();
        HiddenIds.RemoveAll(x => string.Equals(x, id, StringComparison.OrdinalIgnoreCase));
        if (!IsPinned(id)) PinnedIds.Add(id);
    }

    public void Hide(string id)
    {
        Normalize();
        PinnedIds.RemoveAll(x => string.Equals(x, id, StringComparison.OrdinalIgnoreCase));
        if (!IsHidden(id)) HiddenIds.Add(id);
    }

    public void Normalize()
    {
        HiddenIds = Clean(HiddenIds);
        PinnedIds = Clean(PinnedIds);
    }

    private static List<string> Clean(List<string>? ids) =>
        (ids ?? [])
            .Where(id => !string.IsNullOrWhiteSpace(id))
            .Select(id => id.Trim())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
}

/// <summary>Service ids found per host by ServiceDetector; kept so the sidebar is right after a restart.</summary>
public sealed class DetectionSnapshot
{
    public Dictionary<string, List<string>> Hosts { get; set; } = [];

    public void Normalize()
    {
        Hosts ??= [];
        foreach (string key in Hosts.Keys.ToList())
            Hosts[key] = (Hosts[key] ?? [])
                .Where(id => !string.IsNullOrWhiteSpace(id))
                .Select(id => id.Trim())
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
    }
}

[JsonSourceGenerationOptions(WriteIndented = true, PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
[JsonSerializable(typeof(SidebarSettings))]
[JsonSerializable(typeof(DetectionSnapshot))]
internal sealed partial class SidebarJsonContext : JsonSerializerContext;

public sealed class SidebarStore
{
    private readonly string _path;

    public SidebarSettings Settings { get; private set; }

    public event Action? Changed;

    public SidebarStore(string? path = null)
    {
        _path = path ?? AppDataPaths.Combine("sidebar.json");
        Settings = Load();
    }

    private SidebarSettings Load()
    {
        try
        {
            if (File.Exists(_path))
            {
                SidebarSettings loaded = JsonSerializer.Deserialize(AtomicFile.ReadAllText(_path), SidebarJsonContext.Default.SidebarSettings) ?? new SidebarSettings();
                loaded.Normalize();
                return loaded;
            }
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException or InvalidDataException) { }

        return new SidebarSettings();
    }

    public void Pin(string id) => Apply(s => s.Pin(id));

    public void Hide(string id) => Apply(s => s.Hide(id));

    public void Update(Action<SidebarSettings> change) => Apply(change);

    private void Apply(Action<SidebarSettings> change)
    {
        Settings.Normalize();
        change(Settings);
        Settings.Normalize();
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
            AtomicFile.WriteAllText(_path, JsonSerializer.Serialize(Settings, SidebarJsonContext.Default.SidebarSettings));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        Changed?.Invoke();
    }
}

/// <summary>Persisted per-host ServiceDetector results (service ids only).</summary>
public sealed class DetectionStore
{
    private readonly string _path;
    private readonly object _gate = new();
    private readonly DetectionSnapshot _data;

    public event Action? Changed;

    public DetectionStore(string? path = null)
    {
        _path = path ?? AppDataPaths.Combine("detected-services.json");
        _data = Load();
    }

    private DetectionSnapshot Load()
    {
        try
        {
            if (File.Exists(_path))
            {
                DetectionSnapshot loaded = JsonSerializer.Deserialize(AtomicFile.ReadAllText(_path), SidebarJsonContext.Default.DetectionSnapshot) ?? new DetectionSnapshot();
                loaded.Normalize();
                return loaded;
            }
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException or InvalidDataException) { }

        return new DetectionSnapshot();
    }

    public void Set(Guid hostId, IEnumerable<string> serviceIds)
    {
        lock (_gate)
        {
            _data.Hosts[hostId.ToString()] = serviceIds
                .Where(id => !string.IsNullOrWhiteSpace(id))
                .Select(id => id.Trim())
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
                AtomicFile.WriteAllText(_path, JsonSerializer.Serialize(_data, SidebarJsonContext.Default.DetectionSnapshot));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }
        Changed?.Invoke();
    }

    public bool HasAny
    {
        get { lock (_gate) return _data.Hosts.Count > 0; }
    }

    /// <summary>Facts for the given hosts only; hosts never probed get an empty list.</summary>
    public IReadOnlyList<HostFacts> FactsFor(IEnumerable<Guid> hostIds)
    {
        lock (_gate)
        {
            return hostIds
                .Select(id => new HostFacts(id, _data.Hosts.TryGetValue(id.ToString(), out List<string>? ids) ? ids.ToList() : []))
                .ToList();
        }
    }
}
