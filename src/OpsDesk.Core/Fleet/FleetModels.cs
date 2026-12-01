using System.Text.Json;
using System.Text.Json.Serialization;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.Models;

namespace OpsDesk.Core.Fleet;

public enum FleetActionKind
{
    CheckUpdates,
    UpdateServer,
    UpdateAllStacks,
    Custom
}

public static class FleetCommands
{
    public static string Label(FleetActionKind kind) => kind switch
    {
        FleetActionKind.CheckUpdates => "Check for updates",
        FleetActionKind.UpdateServer => "Update server (OS packages)",
        FleetActionKind.UpdateAllStacks => "Update all Docker stacks",
        _ => "Custom command"
    };

    public static bool ChangesState(FleetActionKind kind) => kind != FleetActionKind.CheckUpdates;

    /// <summary>Builds the command for one host, or null when the action does not apply (for example no compose stacks).</summary>
    public static string? Build(
        FleetActionKind kind,
        string? custom,
        IReadOnlyList<DockerComposeProjectInfo> stacks,
        PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) => kind switch
    {
        FleetActionKind.CheckUpdates => RemoteActionCommands.ServerCheckUpdates(elevation),
        FleetActionKind.UpdateServer => RemoteActionCommands.ServerUpgrade(elevation),
        FleetActionKind.UpdateAllStacks => stacks.Count == 0 ? null : RemoteActionCommands.ComposeUpdateAll(stacks, elevation),
        _ => string.IsNullOrWhiteSpace(custom) ? null : RemoteActionCommands.Elevate(custom, elevation)
    };
}

public sealed class ScheduledJob
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = "Scheduled job";
    public FleetActionKind Action { get; set; } = FleetActionKind.CheckUpdates;
    public string? CustomCommand { get; set; }

    /// <summary>"*" for every host, otherwise a group name.</summary>
    public string Target { get; set; } = "*";

    public int Hour { get; set; } = 3;
    public int Minute { get; set; }

    /// <summary>Empty means every day.</summary>
    public List<DayOfWeek> Days { get; set; } = [];

    public bool Enabled { get; set; } = true;
    public DateTimeOffset? LastRunUtc { get; set; }

    public string Describe()
    {
        string days = Days.Count == 0 || Days.Count == 7 ? "daily" : string.Join(", ", Days.Select(d => d.ToString()[..3]));
        return $"{FleetCommands.Label(Action)} · {(Target == "*" ? "all hosts" : Target)} · {days} at {Hour:00}:{Minute:00}";
    }
}

public sealed class ScheduleSettings
{
    public List<ScheduledJob> Jobs { get; set; } = [];
}

public static class ScheduleLogic
{
    /// <summary>A job is due once its time today has passed, it has not run since, and it is not stale (missed by over the grace period).</summary>
    public static bool IsDue(ScheduledJob job, DateTimeOffset now, TimeSpan? grace = null)
    {
        if (!job.Enabled) return false;
        TimeSpan window = grace ?? TimeSpan.FromHours(2);

        // Yesterday's slot counts too, so a 23:30 job missed by a restart still runs shortly after midnight.
        for (int back = 0; back <= 1; back++)
        {
            DateTime day = now.DateTime.Date.AddDays(-back);
            if (job.Days.Count > 0 && !job.Days.Contains(day.DayOfWeek)) continue;

            DateTime local = day.AddHours(job.Hour).AddMinutes(job.Minute);
            // Resolve the offset for that wall-clock time so a DST change between slot and now doesn't shift it by an hour.
            TimeSpan offset = TimeZoneInfo.Local.GetUtcOffset(now) == now.Offset ? TimeZoneInfo.Local.GetUtcOffset(local) : now.Offset;
            DateTimeOffset scheduled = new(local, offset);
            if (now < scheduled || now - scheduled > window) continue;
            if (job.LastRunUtc is null || job.LastRunUtc.Value < scheduled) return true;
        }

        return false;
    }
}

[JsonSourceGenerationOptions(WriteIndented = true, PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase, UseStringEnumConverter = true)]
[JsonSerializable(typeof(ScheduleSettings))]
internal sealed partial class ScheduleJsonContext : JsonSerializerContext;

public sealed class ScheduleStore
{
    private readonly string _path;
    private readonly Lock _gate = new();

    public ScheduleStore(string? path = null)
    {
        _path = path ?? AppDataPaths.Combine("schedules.json");
    }

    public ScheduleSettings Load()
    {
        try
        {
            lock (_gate)
            {
                if (File.Exists(_path))
                {
                    try
                    {
                        return JsonSerializer.Deserialize(OpsDesk.Core.Storage.AtomicFile.ReadAllText(_path), ScheduleJsonContext.Default.ScheduleSettings) ?? new ScheduleSettings();
                    }
                    catch (JsonException)
                    {
                        OpsDesk.Core.Monitoring.CorruptFile.Quarantine(_path);
                    }
                }
            }
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException or InvalidDataException) { }

        return new ScheduleSettings();
    }

    public void Save(ScheduleSettings settings)
    {
        string json = JsonSerializer.Serialize(settings, ScheduleJsonContext.Default.ScheduleSettings);
        lock (_gate)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
            OpsDesk.Core.Storage.AtomicFile.WriteAllText(_path, json);
        }
    }
}
