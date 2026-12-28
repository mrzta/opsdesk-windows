using System.Text.Json;
using System.Text.Json.Serialization;
using OpsDesk.Core.Storage;

namespace OpsDesk.Core.Updates;

/// <summary>Whether OpsDesk looks for a new version by itself, and what it already told (updates.json).</summary>
public sealed class UpdateSettings
{
    public bool Daily { get; set; } = true;
    public DateTimeOffset? LastCheck { get; set; }

    /// <summary>The version whose message was closed. It is not shown again; a newer one is.</summary>
    public string Dismissed { get; set; } = "";

    /// <summary>A day has passed since the last check, or the clock was set back.</summary>
    public bool IsDue(DateTimeOffset now) => Daily && (LastCheck is not { } last || now - last >= TimeSpan.FromDays(1) || last > now);
}

[JsonSourceGenerationOptions(WriteIndented = true, PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
[JsonSerializable(typeof(UpdateSettings))]
internal sealed partial class UpdateSettingsJson : JsonSerializerContext;

public sealed class UpdateSettingsStore
{
    private readonly string _path;

    public UpdateSettings Settings { get; }

    public UpdateSettingsStore(string? path = null)
    {
        _path = path ?? AppDataPaths.Combine("updates.json");
        Settings = Load();
    }

    private UpdateSettings Load()
    {
        try
        {
            if (File.Exists(_path)) return JsonSerializer.Deserialize(AtomicFile.ReadAllText(_path), UpdateSettingsJson.Default.UpdateSettings) ?? new();
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException or InvalidDataException) { }
        return new();
    }

    public void Save()
    {
        Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
        AtomicFile.WriteAllText(_path, JsonSerializer.Serialize(Settings, UpdateSettingsJson.Default.UpdateSettings));
    }
}
