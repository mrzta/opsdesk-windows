using System.Text.Json;
using System.Text.Json.Serialization;

namespace OpsDesk.Core.Storage;

/// <summary>How long historic data is kept on this PC. Defaults keep a full month.</summary>
public sealed class RetentionSettings
{
    public const int DefaultDays = 30;
    public const int MinDays = 7;
    public const int MaxDays = 365;

    /// <summary>Choices offered in the UI.</summary>
    public static readonly int[] Options = [7, 14, 30, 60, 90, 180, 365];

    public int MetricsDays { get; set; } = DefaultDays;
    public int MonitorDays { get; set; } = DefaultDays;
    public int ActivityDays { get; set; } = DefaultDays;

    public TimeSpan Metrics => TimeSpan.FromDays(Clamp(MetricsDays));
    public TimeSpan Monitors => TimeSpan.FromDays(Clamp(MonitorDays));
    public TimeSpan Activity => TimeSpan.FromDays(Clamp(ActivityDays));

    public static int Clamp(int days) => OpsDesk.Core.NativeInterop.RustCore.RetentionClamp(days);

    public static string Describe(int days) => days switch
    {
        7 => "7 days",
        14 => "14 days",
        30 => "30 days (default)",
        60 => "60 days",
        90 => "90 days",
        180 => "6 months",
        365 => "1 year",
        _ => $"{days} days"
    };
}

[JsonSourceGenerationOptions(WriteIndented = true, PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
[JsonSerializable(typeof(RetentionSettings))]
internal sealed partial class RetentionJsonContext : JsonSerializerContext;

/// <summary>Holds the live retention settings (persisted in retention.json) so stores can read them on every prune.</summary>
public sealed class RetentionStore
{
    private readonly string _path;

    public RetentionSettings Settings { get; private set; }

    public RetentionStore(string? path = null)
    {
        _path = path ?? AppDataPaths.Combine("retention.json");
        Settings = Load();
    }

    private RetentionSettings Load()
    {
        try
        {
            if (File.Exists(_path))
                return JsonSerializer.Deserialize(OpsDesk.Core.Storage.AtomicFile.ReadAllText(_path), RetentionJsonContext.Default.RetentionSettings) ?? new RetentionSettings();
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException or InvalidDataException) { }

        return new RetentionSettings();
    }

    public void Save()
    {
        Settings.MetricsDays = RetentionSettings.Clamp(Settings.MetricsDays);
        Settings.MonitorDays = RetentionSettings.Clamp(Settings.MonitorDays);
        Settings.ActivityDays = RetentionSettings.Clamp(Settings.ActivityDays);
        Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
        OpsDesk.Core.Storage.AtomicFile.WriteAllText(_path, JsonSerializer.Serialize(Settings, RetentionJsonContext.Default.RetentionSettings));
    }
}
