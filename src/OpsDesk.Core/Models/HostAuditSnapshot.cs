using System.Globalization;

namespace OpsDesk.Core.Models;

public sealed record BlockDeviceInfo(
    string Name,
    string Size,
    string Type,
    string FileSystem,
    string MountPoint,
    string Model)
{
    public string Detail => string.Join(" · ", new[] { Size, Type, FileSystem, MountPoint, Model }.Where(s => !string.IsNullOrWhiteSpace(s)));
}

public sealed record RaidArrayInfo(
    string Device,
    string State,
    string Level,
    string Members,
    string HealthSummary)
{
    public bool IsRedundant => !Level.Equals("raid0", StringComparison.OrdinalIgnoreCase);
    public string Summary => $"{Level.ToUpperInvariant()} · {State} · {Members}" +
        (string.IsNullOrWhiteSpace(HealthSummary) ? string.Empty : $" · {HealthSummary}");
}

public sealed record SmartDiskInfo(
    string Device,
    string Health,
    string TemperatureC,
    string PowerOnHours,
    string ReallocatedSectors,
    string PendingSectors)
{
    public bool IsHealthy => Health.Contains("PASSED", StringComparison.OrdinalIgnoreCase)
        || Health.Equals("OK", StringComparison.OrdinalIgnoreCase);
    public string Summary => $"{Health} · {TemperatureC}°C · {PowerOnHours}h · Realloc: {ReallocatedSectors} · Pending: {PendingSectors}";
}

public sealed record DockerContainerInfo(
    string Name,
    string Image,
    string Status,
    string Ports)
{
    public bool IsRunning => Status.StartsWith("Up", StringComparison.OrdinalIgnoreCase);
    public bool IsHealthy => Status.Contains("(healthy)", StringComparison.OrdinalIgnoreCase);
    public string PortsDisplay => string.IsNullOrWhiteSpace(Ports) ? "internal" : Ports;
    public string StartStopLabel => IsRunning ? "Stop" : "Start";
}

public sealed record DockerComposeProjectInfo(
    string Name,
    string Status,
    string ConfigFile);

public sealed record DockerDiskUsageInfo(
    string Type,
    string Total,
    string Active,
    string Size,
    string Reclaimable)
{
    public string Summary => $"{Total} total ({Active} active) · {Size} · Reclaimable: {Reclaimable}";
}

public sealed record SystemdServiceInfo(
    string Unit,
    string LoadState,
    string ActiveState,
    string SubState,
    string Description)
{
    public bool IsFailed => ActiveState.Equals("failed", StringComparison.OrdinalIgnoreCase)
        || SubState.Equals("failed", StringComparison.OrdinalIgnoreCase);
    public string StateBadge => $"{ActiveState}/{SubState}";
}

public sealed record SystemdTimerInfo(
    string TimerUnit,
    string ActivatesUnit,
    string NextRun,
    string TimeLeft,
    string LastRun,
    string Passed)
{
    public string ScheduleSummary => $"Next: {NextRun} ({TimeLeft}) · Last: {LastRun}";
}

public sealed record CronJobInfo(
    string Source,
    string Schedule,
    string User,
    string Command)
{
    public string Summary => string.IsNullOrWhiteSpace(User)
        ? $"{Schedule}  {Command}"
        : $"{Schedule}  ({User})  {Command}";
}

public sealed record BackupJobInfo(
    string Name,
    string Description,
    string ActiveState,
    string SubState,
    string Result,
    string LastStart,
    string LastExit,
    string NextRun,
    string Schedule)
{
    public bool IsRunning => ActiveState.Equals("activating", StringComparison.OrdinalIgnoreCase)
        || SubState.Equals("running", StringComparison.OrdinalIgnoreCase)
        || SubState.Equals("start", StringComparison.OrdinalIgnoreCase);

    public bool IsFailed => Result.Contains("fail", StringComparison.OrdinalIgnoreCase)
        || ActiveState.Equals("failed", StringComparison.OrdinalIgnoreCase);

    public string StatusLabel => IsRunning
        ? "Running now"
        : (IsFailed ? $"Failed ({Result})" : $"{ActiveState} ({Result})");

    public bool IsDataBackupService =>
        Name.EndsWith(".service", StringComparison.OrdinalIgnoreCase)
        && !Name.StartsWith("dpkg-db-backup", StringComparison.OrdinalIgnoreCase)
        && !Name.Contains("-notify@", StringComparison.OrdinalIgnoreCase);

    public DateTimeOffset? LastActivityUtc =>
        TryParseSystemdTimestamp(LastExit) ?? TryParseSystemdTimestamp(LastStart);

    public static DateTimeOffset? TryParseSystemdTimestamp(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw) || raw.Equals("n/a", StringComparison.OrdinalIgnoreCase))
            return null;

        string trimmed = raw.Trim();
        if (DateTimeOffset.TryParse(trimmed, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out DateTimeOffset direct))
            return direct.ToUniversalTime();

        // Systemd format: "Wed 2026-11-25 02:04:16 UTC"
        string[] parts = trimmed.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length >= 3)
        {
            string dateTimePart = $"{parts[1]} {parts[2]}";
            if (DateTime.TryParseExact(dateTimePart, "yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out DateTime dt))
                return new DateTimeOffset(dt, TimeSpan.Zero);
        }

        return null;
    }

    public string TimingSummary
    {
        get
        {
            List<string> parts = [];
            if (!string.IsNullOrWhiteSpace(Schedule)) parts.Add($"Schedule: {Schedule}");
            if (!string.IsNullOrWhiteSpace(LastStart)) parts.Add($"Last start: {LastStart}");
            if (!string.IsNullOrWhiteSpace(LastExit)) parts.Add($"Last exit: {LastExit}");
            if (!string.IsNullOrWhiteSpace(NextRun)) parts.Add($"Next: {NextRun}");
            return parts.Count > 0 ? string.Join(" · ", parts) : "—";
        }
    }
}

public sealed record NetworkInterfaceInfo(
    string Name,
    string State,
    string Addresses);

public sealed record ListeningPortInfo(
    string Protocol,
    string LocalAddress,
    string Process);

public sealed record SshHardeningInfo(
    string Port,
    string PermitRootLogin,
    string PasswordAuthentication,
    string PubkeyAuthentication,
    string MaxAuthTries)
{
    public string Summary =>
        $"Port {Port} · PasswordAuth: {PasswordAuthentication} · Pubkey: {PubkeyAuthentication} · Root: {PermitRootLogin} · MaxTries: {MaxAuthTries}";
}

public sealed record ProcessInfo(
    string Pid,
    string User,
    string CpuPercent,
    string MemPercent,
    string Command)
{
    public string Summary => $"PID {Pid} ({User}) · CPU {CpuPercent}% · RAM {MemPercent}%";
}

public sealed record HostAuditSnapshot
{
    public Guid HostId { get; init; }
    public DateTimeOffset CollectedAtUtc { get; init; } = DateTimeOffset.UtcNow;
    public long DurationMs { get; init; }
    public bool Success { get; init; }
    public string? ErrorMessage { get; init; }

    // Hardware & OS
    public string StaticHostname { get; init; } = string.Empty;
    public string OsPrettyName { get; init; } = string.Empty;
    public string KernelVersion { get; init; } = string.Empty;
    public string Architecture { get; init; } = string.Empty;
    public string HardwareVendor { get; init; } = string.Empty;
    public string HardwareModel { get; init; } = string.Empty;
    public string FirmwareVersion { get; init; } = string.Empty;
    public string CpuModel { get; init; } = string.Empty;
    public int CpuCores { get; init; }
    public int PhysicalCores { get; init; }
    public int ThreadsPerCore { get; init; }
    public bool RebootRequired { get; init; }
    public string RebootPackages { get; init; } = string.Empty;
    public int UpgradablePackagesCount { get; init; }

    // Storage & RAID
    public IReadOnlyList<BlockDeviceInfo> BlockDevices { get; init; } = [];
    public IReadOnlyList<RaidArrayInfo> RaidArrays { get; init; } = [];
    public IReadOnlyList<SmartDiskInfo> SmartDisks { get; init; } = [];

    // Docker
    public bool DockerAvailable { get; init; }
    public IReadOnlyList<DockerContainerInfo> Containers { get; init; } = [];
    public IReadOnlyList<DockerComposeProjectInfo> ComposeProjects { get; init; } = [];
    public IReadOnlyList<DockerDiskUsageInfo> DockerDiskUsage { get; init; } = [];

    // Systemd
    public IReadOnlyList<SystemdServiceInfo> FailedUnits { get; init; } = [];
    public IReadOnlyList<SystemdServiceInfo> RunningServices { get; init; } = [];
    public IReadOnlyList<SystemdTimerInfo> Timers { get; init; } = [];

    // Cron
    public IReadOnlyList<CronJobInfo> CronJobs { get; init; } = [];

    // Backups
    public IReadOnlyList<string> BackupTools { get; init; } = [];
    public IReadOnlyList<BackupJobInfo> BackupJobs { get; init; } = [];
    public IReadOnlyList<string> RecentBackupLogs { get; init; } = [];

    // Network, Security & Processes
    public IReadOnlyList<NetworkInterfaceInfo> Interfaces { get; init; } = [];
    public IReadOnlyList<ListeningPortInfo> ListeningPorts { get; init; } = [];
    public SshHardeningInfo SshConfig { get; init; } = new("22", "unknown", "unknown", "unknown", "—");
    public string FirewallSummary { get; init; } = "Unknown";
    public string Fail2BanStatus { get; init; } = "Not installed";
    public IReadOnlyList<ProcessInfo> TopCpuProcesses { get; init; } = [];
    public IReadOnlyList<ProcessInfo> TopMemoryProcesses { get; init; } = [];

    public IReadOnlyList<string> HealthWarnings
    {
        get
        {
            List<string> warnings = [];
            if (FailedUnits.Count > 0)
                warnings.Add($"{FailedUnits.Count} failed systemd unit(s): {string.Join(", ", FailedUnits.Select(u => u.Unit))}");

            List<RaidArrayInfo> raid0Arrays = RaidArrays.Where(r => !r.IsRedundant).ToList();
            if (raid0Arrays.Count > 0)
            {
                string? raidBackupWarning = EvaluateRaid0BackupRisk(raid0Arrays);
                if (!string.IsNullOrEmpty(raidBackupWarning))
                    warnings.Add(raidBackupWarning);
            }

            foreach (SmartDiskInfo smart in SmartDisks.Where(s => !s.IsHealthy))
                warnings.Add($"SMART warning on {smart.Device}: {smart.Health}");
            if (RebootRequired)
                warnings.Add(string.IsNullOrWhiteSpace(RebootPackages)
                    ? "System reboot is required to finish applying updates"
                    : $"System reboot is required to finish applying updates ({RebootPackages})");
            if (UpgradablePackagesCount > 0)
                warnings.Add($"{UpgradablePackagesCount} package update(s) available");
            return warnings;
        }
    }

    private string? EvaluateRaid0BackupRisk(List<RaidArrayInfo> raid0Arrays)
    {
        string devices = string.Join(", ", raid0Arrays.Select(r => r.Device));
        List<BackupJobInfo> dataBackups = BackupJobs.Where(b => b.IsDataBackupService).ToList();

        if (dataBackups.Count == 0)
            return $"{devices} is RAID 0 with no verified data backup configured";

        List<(BackupJobInfo Job, DateTimeOffset? LastRun)> tracked = dataBackups
            .Select(b => (Job: b, LastRun: b.LastActivityUtc))
            .ToList();

        if (tracked.All(t => t.LastRun is null && !t.Job.IsRunning))
            return $"{devices} is RAID 0 and configured backups have no recorded run yet";

        DateTimeOffset now = CollectedAtUtc;
        (BackupJobInfo Job, DateTimeOffset LastRun)? oldest = tracked
            .Where(t => t.LastRun is not null)
            .Select(t => (t.Job, LastRun: t.LastRun!.Value))
            .OrderBy(t => t.LastRun)
            .Cast<(BackupJobInfo Job, DateTimeOffset LastRun)?>()
            .FirstOrDefault();

        if (oldest is { } item)
        {
            TimeSpan age = now - item.LastRun;
            if (age > TimeSpan.FromDays(7))
            {
                return $"{devices} is RAID 0 and oldest backup '{item.Job.Name}' is {(int)Math.Floor(age.TotalDays)} days old (> 7 days)";
            }
        }

        // At least one data backup exists and the oldest backup is within 7 days.
        return null;
    }

    public static HostAuditSnapshot Failed(Guid hostId, string error, long durationMs = 0) => new()
    {
        HostId = hostId,
        CollectedAtUtc = DateTimeOffset.UtcNow,
        DurationMs = durationMs,
        Success = false,
        ErrorMessage = error
    };
}
