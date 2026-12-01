using System.Text.Json;
using System.Text.Json.Serialization;
using OpsDesk.Core.Storage;

namespace OpsDesk.Core.Notifications;

/// <summary>Settings › Notifications. Stored in <c>notifications.json</c>; holds no secrets.</summary>
public sealed class NotificationSettings
{
    public bool Enabled { get; set; } = true;

    /// <summary>Per-kind overrides by <see cref="NoticeKind"/> name; a missing entry means the catalogue default.</summary>
    public Dictionary<string, bool> Kinds { get; set; } = [];

    public bool SoundCritical { get; set; } = true;
    public bool SoundWarning { get; set; } = true;
    public bool SoundInfo { get; set; }

    /// <summary>Critical toasts use the urgent scenario and may break through Do Not Disturb. Off by default.</summary>
    public bool CriticalBreakthrough { get; set; }

    /// <summary>While Windows is locked, toasts about Production hosts carry no names or reasons.</summary>
    public bool HideDetailsWhenLocked { get; set; } = true;

    /// <summary>Consecutive checks an issue must persist before it toasts.</summary>
    public int FlapChecks { get; set; } = 2;

    /// <summary>The same issue does not toast again within this window unless its severity rises.</summary>
    public int CooldownMinutes { get; set; } = 30;

    /// <summary>Warn when a monitor's 30-day error budget falls below this percentage.</summary>
    public int SlaRiskPercent { get; set; } = 25;

    public bool IsOn(NoticeKind kind) =>
        Kinds.TryGetValue(kind.ToString(), out bool on) ? on : NotificationCatalogue.For(kind).DefaultOn;

    public void Set(NoticeKind kind, bool on) => Kinds[kind.ToString()] = on;

    public bool SoundFor(NoticeSeverity severity) => severity switch
    {
        NoticeSeverity.Critical => SoundCritical,
        NoticeSeverity.Warning => SoundWarning,
        _ => SoundInfo
    };

    public void Normalize()
    {
        Kinds ??= [];
        FlapChecks = Math.Clamp(FlapChecks, 1, 10);
        CooldownMinutes = Math.Clamp(CooldownMinutes, 0, 24 * 60);
        SlaRiskPercent = Math.Clamp(SlaRiskPercent, 1, 99);
    }
}

/// <summary>Remembered issue ids so one-off notices (new finding, expiring certificate) are not repeated after a restart.</summary>
public sealed class NotificationState
{
    public List<string> Remembered { get; set; } = [];
}

[JsonSourceGenerationOptions(WriteIndented = true, PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
[JsonSerializable(typeof(NotificationSettings))]
[JsonSerializable(typeof(NotificationState))]
internal sealed partial class NotificationJsonContext : JsonSerializerContext;

public sealed class NotificationSettingsStore
{
    private const int MaxRemembered = 500;
    private readonly string _path;
    private readonly string _statePath;

    public NotificationSettings Settings { get; private set; }

    public event Action? Changed;

    public NotificationSettingsStore(string? path = null, string? statePath = null)
    {
        _path = path ?? AppDataPaths.Combine("notifications.json");
        _statePath = statePath ?? AppDataPaths.Combine("notification-state.json");
        Settings = Read(_path, NotificationJsonContext.Default.NotificationSettings) ?? new NotificationSettings();
        Settings.Normalize();
    }

    public void Update(Action<NotificationSettings> change)
    {
        change(Settings);
        Settings.Normalize();
        Write(_path, JsonSerializer.Serialize(Settings, NotificationJsonContext.Default.NotificationSettings));
        Changed?.Invoke();
    }

    public IReadOnlyList<string> LoadRemembered() =>
        Read(_statePath, NotificationJsonContext.Default.NotificationState)?.Remembered ?? [];

    public void SaveRemembered(IEnumerable<string> ids)
    {
        var state = new NotificationState { Remembered = ids.Distinct().TakeLast(MaxRemembered).ToList() };
        Write(_statePath, JsonSerializer.Serialize(state, NotificationJsonContext.Default.NotificationState));
    }

    private static T? Read<T>(string path, System.Text.Json.Serialization.Metadata.JsonTypeInfo<T> info) where T : class
    {
        try
        {
            if (File.Exists(path)) return JsonSerializer.Deserialize(AtomicFile.ReadAllText(path), info);
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException or InvalidDataException) { }
        return null;
    }

    private static void Write(string path, string json)
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            AtomicFile.WriteAllText(path, json);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }
}
