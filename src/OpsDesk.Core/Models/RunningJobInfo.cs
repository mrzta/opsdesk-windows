namespace OpsDesk.Core.Models;

/// <summary>A systemd service that is currently starting up or running a oneshot job (for example a backup).</summary>
public sealed record RunningJobInfo(string Unit, string Description, long ElapsedSeconds)
{
    public string Name => Unit.EndsWith(".service", StringComparison.OrdinalIgnoreCase) ? Unit[..^8] : Unit;

    public string ElapsedText
    {
        get
        {
            TimeSpan t = TimeSpan.FromSeconds(ElapsedSeconds);
            if (t.TotalHours >= 1) return $"{(int)t.TotalHours}h {t.Minutes}m";
            if (t.TotalMinutes >= 1) return $"{t.Minutes}m {t.Seconds}s";
            return $"{t.Seconds}s";
        }
    }

    public string Summary => string.IsNullOrWhiteSpace(Description) ? $"running {ElapsedText}" : $"{Description} · running {ElapsedText}";
}
