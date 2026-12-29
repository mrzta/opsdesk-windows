using System.Text.Json;
using System.Text.Json.Serialization;

namespace OpsDesk.Core.Storage;

/// <summary>Persisted UI preferences (theme, window geometry, terminal font, sidebar state).</summary>
public sealed class UiSettings
{
    public const double DefaultTerminalFontSize = 13;
    public const double MinTerminalFontSize = 8;
    public const double MaxTerminalFontSize = 28;

    /// <summary>"System", "Dark" or "Light".</summary>
    public string Theme { get; set; } = "System";
    public double? WindowWidth { get; set; }
    public double? WindowHeight { get; set; }
    public bool WindowMaximized { get; set; }
    public double TerminalFontSize { get; set; } = DefaultTerminalFontSize;
    /// <summary>The user collapsed the sidebar to the icon rail; kept even on wide windows.</summary>
    public bool SidebarCollapsed { get; set; }

    /// <summary>The user pinned the sidebar open; it stays inline (pushing content) down to the minimal breakpoint.</summary>
    public bool SidebarPinned { get; set; }

    /// <summary>Solid surfaces instead of Mica transparency. Also applied automatically when Windows transparency is off.</summary>
    public bool ReduceEffects { get; set; }

    /// <summary>The user answered whether OpsDesk keeps running when its window is closed.</summary>
    public bool CloseExplained { get; set; }

    /// <summary>How often the live figures of the servers change, 1 to 60.</summary>
    public int RefreshSeconds { get; set; } = 1;

    public static double ClampFontSize(double size) =>
        double.IsFinite(size) ? Math.Clamp(size, MinTerminalFontSize, MaxTerminalFontSize) : DefaultTerminalFontSize;

    public static string NormalizeTheme(string? theme) => theme switch
    {
        "Dark" => "Dark",
        "Light" => "Light",
        _ => "System"
    };
}

[JsonSourceGenerationOptions(WriteIndented = true, PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
[JsonSerializable(typeof(UiSettings))]
internal sealed partial class UiSettingsJsonContext : JsonSerializerContext;

/// <summary>Loads/saves ui-settings.json atomically; corrupt files fall back to defaults.</summary>
public sealed class UiSettingsStore
{
    private readonly string _path;

    public UiSettings Settings { get; private set; }

    public UiSettingsStore(string? path = null)
    {
        _path = path ?? AppDataPaths.Combine("ui-settings.json");
        Settings = Load();
    }

    private UiSettings Load()
    {
        try
        {
            if (File.Exists(_path))
            {
                var loaded = JsonSerializer.Deserialize(AtomicFile.ReadAllText(_path), UiSettingsJsonContext.Default.UiSettings);
                if (loaded is not null)
                {
                    loaded.Theme = UiSettings.NormalizeTheme(loaded.Theme);
                    loaded.TerminalFontSize = UiSettings.ClampFontSize(loaded.TerminalFontSize);
                    loaded.RefreshSeconds = Math.Clamp(loaded.RefreshSeconds, 1, 60);
                    return loaded;
                }
            }
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException or InvalidDataException) { }
        return new UiSettings();
    }

    public void Save()
    {
        Settings.Theme = UiSettings.NormalizeTheme(Settings.Theme);
        Settings.TerminalFontSize = UiSettings.ClampFontSize(Settings.TerminalFontSize);
        Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
        AtomicFile.WriteAllText(_path, JsonSerializer.Serialize(Settings, UiSettingsJsonContext.Default.UiSettings));
    }
}
