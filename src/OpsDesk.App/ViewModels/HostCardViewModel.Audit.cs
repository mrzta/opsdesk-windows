using System.Collections.ObjectModel;
using System.Text;
using Microsoft.UI.Xaml;
using OpsDesk.Core.Docker;
using OpsDesk.Core.Models;

namespace OpsDesk.App.ViewModels;

public sealed partial class HostCardViewModel
{
    // Deep Audit Computed Properties
    public string AuditStatusText => IsAuditing
        ? "Reading the details of this server…"
        : IsUnverified && Audit is null
            ? "Not connected yet. The details follow after the first connection."
            : (Audit is { Success: true }
            ? $"Audit collected {Audit.CollectedAtUtc.ToLocalTime():HH:mm:ss} ({Audit.DurationMs} ms)"
            : (Audit is not null ? $"Audit failed: {OpsDesk.Core.Fleet.Reachability.Explain(Audit.ErrorMessage)}" : "The details have not been read yet."));

    public Visibility NoAuditVisibility => Audit is { Success: true } || IsAuditing ? Visibility.Collapsed : Visibility.Visible;
    public string NoAuditMessage => IsUnverified
        ? "This host hasn't connected successfully yet, so nothing has been collected. Verify the connection in Edit, then run the audit."
        : Audit is { Success: false }
            ? $"The last audit failed. {OpsDesk.Core.Fleet.Reachability.Explain(Audit.ErrorMessage)}"
            : "The deep audit hasn't run for this host. It is read-only and installs nothing on the server.";

    public Visibility AuditingVisibility => IsAuditing ? Visibility.Visible : Visibility.Collapsed;
    public Visibility HealthWarningsVisibility => HealthWarnings.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
    public string HealthWarningsSummary => string.Join("\n• ", HealthWarnings.Select((w, i) => i == 0 ? $"• {w}" : w));

    public string HardwareSummary => Audit is { Success: true }
        ? string.Join(" ", new[] { Audit.HardwareVendor, Audit.HardwareModel }.Where(s => !string.IsNullOrWhiteSpace(s)))
            is { Length: > 0 } hw ? hw : "Virtual / Unknown"
        : "—";

    public string CpuModelSummary => Audit is { Success: true } && !string.IsNullOrWhiteSpace(Audit.CpuModel)
        ? $"{Audit.CpuModel} ({Audit.PhysicalCores}C / {Audit.CpuCores}T)"
        : "—";

    public string FirmwareSummary => Audit is { Success: true } && !string.IsNullOrWhiteSpace(Audit.FirmwareVersion)
        ? Audit.FirmwareVersion
        : "—";

    public string UpdatesSummary => Audit is { Success: true }
        ? $"{Audit.UpgradablePackagesCount} upgradable · Reboot required: {(Audit.RebootRequired ? "YES" : "No")}"
        : "—";

    public string DockerHeader => Audit is { Success: true }
        ? $"Containers ({Containers.Count})"
        : "Containers";

    public bool HasContainerData => _containerProbe is not null || Audit is { Success: true, DockerAvailable: true };
    public bool ContainerNeedsElevation { get; private set; }
    public Visibility ElevationVisibility => ContainerNeedsElevation ? Visibility.Visible : Visibility.Collapsed;
    public int ContainersRunning => _containerProbe is { } p ? p.Running : HasContainerData ? Containers.Count(c => c.IsRunning) : 0;
    public int ContainersStopped => _containerProbe is { } p ? p.Stopped : HasContainerData ? Containers.Count(c => !c.IsRunning) : 0;

    private ContainerCounts? _containerProbe;

    /// <summary>Latest counts from the lightweight probe; hosts without a container engine report no data.</summary>
    public void SetContainerCounts(ContainerCounts counts)
    {
        bool needs = counts.EngineFound && counts.NeedsElevation;
        if (needs != ContainerNeedsElevation)
        {
            ContainerNeedsElevation = needs;
            OnPropertyChanged(nameof(ContainerNeedsElevation));
            OnPropertyChanged(nameof(ElevationVisibility));
        }
        // A failed query says nothing about the real counts, so keep the last good ones.
        if (counts.Error is not null) return;
        _containerProbe = counts.EngineFound ? counts : null;
        OnPropertyChanged(nameof(HasContainerData));
        OnPropertyChanged(nameof(ContainersRunning));
        OnPropertyChanged(nameof(ContainersStopped));
    }

    public string DockerSummary => Audit is { Success: true }
        ? (Audit.DockerAvailable
            ? $"{Containers.Count(c => c.IsRunning)}/{Containers.Count} running · {ComposeProjects.Count} compose stack(s)"
            : "Docker not installed")
        : "Run audit to inspect containers";

    public string BackupsHeader => Audit is { Success: true }
        ? $"Backups ({BackupJobs.Count})"
        : "Backups";

    public string BackupToolsSummary => Audit is { Success: true } && Audit.BackupTools.Count > 0
        ? string.Join(", ", Audit.BackupTools)
        : "None detected";

    public string BackupLogsText => Audit is { Success: true } && Audit.RecentBackupLogs.Count > 0
        ? string.Join(Environment.NewLine, Audit.RecentBackupLogs)
        : "No recent backup service logs captured.";

    public string ServicesHeader => Audit is { Success: true }
        ? (FailedUnits.Count > 0 ? $"Services ({RunningServices.Count}) · {FailedUnits.Count} failed" : $"Services ({RunningServices.Count})")
        : "Services";

    public Visibility FailedUnitsVisibility => FailedUnits.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
    public string FailedUnitsSummary => string.Join("\n", FailedUnits.Select(u => $"• {u.Unit} ({u.StateBadge}) — {u.Description}"));

    public string CronHeader => Audit is { Success: true }
        ? $"Cron Jobs ({CronJobs.Count})"
        : "Cron Jobs";

    public string SshHardeningSummary => Audit is { Success: true } ? Audit.SshConfig.Summary : "—";
    public string FirewallSummary => Audit is { Success: true } ? Audit.FirewallSummary : "—";
    public string Fail2BanSummary => Audit is { Success: true } ? Audit.Fail2BanStatus : "—";

    public void ApplyAudit(HostAuditSnapshot audit)
    {
        Audit = audit;

        Replace(HealthWarnings, audit.HealthWarnings);
        Replace(BlockDevices, audit.BlockDevices);
        Replace(RaidArrays, audit.RaidArrays);
        Replace(SmartDisks, audit.SmartDisks);
        Replace(Containers, audit.Containers);
        Replace(ComposeProjects, audit.ComposeProjects);
        Replace(DockerDiskUsage, audit.DockerDiskUsage);
        Replace(FailedUnits, audit.FailedUnits);
        Replace(RunningServices, audit.RunningServices);
        Replace(Timers, audit.Timers);
        Replace(CronJobs, audit.CronJobs);
        Replace(BackupJobs, audit.BackupJobs);
        Replace(Interfaces, audit.Interfaces);
        Replace(ListeningPorts, audit.ListeningPorts);
        Replace(TopCpuProcesses, audit.TopCpuProcesses);
        Replace(TopMemoryProcesses, audit.TopMemoryProcesses);

        RaiseAuditProperties();
    }

    public string BuildMarkdownReport()
    {
        StringBuilder sb = new();
        sb.AppendLine($"# OpsDesk Audit Report — {Name} ({Config.Hostname}:{Config.Port})");
        sb.AppendLine();
        sb.AppendLine($"- **OS:** {OsSummary}");
        sb.AppendLine($"- **Kernel:** {KernelSummary}");
        sb.AppendLine($"- **Hardware:** {HardwareSummary} | {CpuModelSummary} | Firmware {FirmwareSummary}");
        sb.AppendLine($"- **Updates:** {UpdatesSummary}");
        sb.AppendLine($"- **Live Load:** CPU {CpuText}, RAM {MemoryDetail}, Uptime {UptimeText}, Load {LoadText}");
        sb.AppendLine();

        if (HealthWarnings.Count > 0)
        {
            sb.AppendLine("## Health Warnings");
            foreach (string w in HealthWarnings) sb.AppendLine($"- {w}");
            sb.AppendLine();
        }

        if (RaidArrays.Count > 0)
        {
            sb.AppendLine("## RAID Arrays");
            foreach (RaidArrayInfo r in RaidArrays) sb.AppendLine($"- `{r.Device}`: {r.Summary}");
            sb.AppendLine();
        }

        if (SmartDisks.Count > 0)
        {
            sb.AppendLine("## SMART Disk Health");
            foreach (SmartDiskInfo s in SmartDisks) sb.AppendLine($"- `{s.Device}`: {s.Summary}");
            sb.AppendLine();
        }

        if (Containers.Count > 0)
        {
            sb.AppendLine($"## Docker Containers ({Containers.Count})");
            foreach (DockerContainerInfo c in Containers) sb.AppendLine($"- `{c.Name}` (`{c.Image}`): {c.Status}");
            sb.AppendLine();
        }

        if (BackupJobs.Count > 0)
        {
            sb.AppendLine($"## Backups (Tools: {BackupToolsSummary})");
            foreach (BackupJobInfo b in BackupJobs) sb.AppendLine($"- `{b.Name}` — {b.StatusLabel} | {b.TimingSummary}");
            sb.AppendLine();
        }

        if (Timers.Count > 0)
        {
            sb.AppendLine($"## Systemd Timers ({Timers.Count})");
            foreach (SystemdTimerInfo t in Timers) sb.AppendLine($"- `{t.TimerUnit}` → `{t.ActivatesUnit}` ({t.ScheduleSummary})");
            sb.AppendLine();
        }

        if (CronJobs.Count > 0)
        {
            sb.AppendLine($"## Cron Jobs ({CronJobs.Count})");
            foreach (CronJobInfo c in CronJobs) sb.AppendLine($"- `{c.Source}`: `{c.Summary}`");
            sb.AppendLine();
        }

        sb.AppendLine("## Security & Network");
        sb.AppendLine($"- **SSH:** {SshHardeningSummary}");
        sb.AppendLine($"- **Firewall:** {FirewallSummary}");
        sb.AppendLine($"- **Fail2Ban:** {Fail2BanSummary}");
        return sb.ToString();
    }

    private static void Replace<T>(ObservableCollection<T> target, IEnumerable<T> items)
    {
        target.Clear();
        foreach (T item in items)
            target.Add(item);
    }

    private void RaiseAuditProperties()
    {
        OnPropertyChanged(nameof(AuditStatusText));
        OnPropertyChanged(nameof(NoAuditVisibility));
        OnPropertyChanged(nameof(NoAuditMessage));
        OnPropertyChanged(nameof(HealthWarningsVisibility));
        OnPropertyChanged(nameof(HealthWarningsSummary));
        OnPropertyChanged(nameof(HardwareSummary));
        OnPropertyChanged(nameof(CpuModelSummary));
        OnPropertyChanged(nameof(FirmwareSummary));
        OnPropertyChanged(nameof(UpdatesSummary));
        OnPropertyChanged(nameof(DockerHeader));
        OnPropertyChanged(nameof(DockerSummary));
        OnPropertyChanged(nameof(HasContainerData));
        OnPropertyChanged(nameof(ContainersRunning));
        OnPropertyChanged(nameof(ContainersStopped));
        OnPropertyChanged(nameof(BackupToolsSummary));
        OnPropertyChanged(nameof(BackupLogsText));
        OnPropertyChanged(nameof(ServicesHeader));
        OnPropertyChanged(nameof(FailedUnitsVisibility));
        OnPropertyChanged(nameof(FailedUnitsSummary));
        OnPropertyChanged(nameof(CronHeader));
        OnPropertyChanged(nameof(SshHardeningSummary));
        OnPropertyChanged(nameof(FirewallSummary));
        OnPropertyChanged(nameof(Fail2BanSummary));
    }
}
