using System.Collections.ObjectModel;
using System.Text;
using CommunityToolkit.Mvvm.ComponentModel;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Media;
using OpsDesk.Core.Fleet;
using OpsDesk.Core.Models;
using Windows.UI;

namespace OpsDesk.App.ViewModels;

public sealed partial class HostCardViewModel : ObservableObject
{
    // Lazily created on the UI thread when bound — never in a static constructor. Dropped on a theme change.
    private SolidColorBrush? _greenBrush;
    private SolidColorBrush? _amberBrush;
    private SolidColorBrush? _redBrush;
    private SolidColorBrush? _neutralBrush;

    private SolidColorBrush GreenBrush => _greenBrush ??= new SolidColorBrush(Theming.StatusColors.Ok);
    private SolidColorBrush AmberBrush => _amberBrush ??= new SolidColorBrush(Theming.StatusColors.Warning);
    private SolidColorBrush RedBrush => _redBrush ??= new SolidColorBrush(Theming.StatusColors.Critical);
    private SolidColorBrush NeutralBrush => _neutralBrush ??= new SolidColorBrush(Theming.StatusColors.Neutral);

    /// <summary>Re-resolves the status colours after the theme or high-contrast mode changed.</summary>
    public void RefreshTheme()
    {
        _greenBrush = _amberBrush = _redBrush = _neutralBrush = null;
        Notify(nameof(StatusBrush), StatusBrush);
        Notify(nameof(TriageBrush), TriageBrush);
        Notify(nameof(CpuBrush), CpuBrush);
        Notify(nameof(MemoryBrush), MemoryBrush);
        Notify(nameof(DiskBrush), DiskBrush);
        Notify(nameof(LiveBadgeBackground), LiveBadgeBackground);
        Notify(nameof(LiveBadgeForeground), LiveBadgeForeground);
    }

    public HostConfig Config { get; private set; }

    [ObservableProperty]
    public partial HostMetrics? Metrics { get; set; }

    [ObservableProperty]
    public partial bool IsPolling { get; set; }

    [ObservableProperty]
    public partial HostAuditSnapshot? Audit { get; set; }

    [ObservableProperty]
    public partial bool IsAuditing { get; set; }

    public ObservableCollection<DiskMetric> Disks { get; } = [];

    /// <summary>Systemd jobs (backups, updates) running on the host right now, from the live stream.</summary>
    public ObservableCollection<RunningJobInfo> RunningJobs { get; } = [];
    public Visibility RunningJobsVisibility => RunningJobs.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
    public string RunningJobsText => string.Join("  ·  ", RunningJobs.Select(j => $"{j.Name} ({j.ElapsedText})"));
    // Deep Audit Collections
    public ObservableCollection<string> HealthWarnings { get; } = [];
    public ObservableCollection<BlockDeviceInfo> BlockDevices { get; } = [];
    public ObservableCollection<RaidArrayInfo> RaidArrays { get; } = [];
    public ObservableCollection<SmartDiskInfo> SmartDisks { get; } = [];
    public ObservableCollection<DockerContainerInfo> Containers { get; } = [];
    public ObservableCollection<DockerComposeProjectInfo> ComposeProjects { get; } = [];
    public ObservableCollection<DockerDiskUsageInfo> DockerDiskUsage { get; } = [];
    public ObservableCollection<SystemdServiceInfo> FailedUnits { get; } = [];
    public ObservableCollection<SystemdServiceInfo> RunningServices { get; } = [];
    public ObservableCollection<SystemdTimerInfo> Timers { get; } = [];
    public ObservableCollection<CronJobInfo> CronJobs { get; } = [];
    public ObservableCollection<BackupJobInfo> BackupJobs { get; } = [];
    public ObservableCollection<NetworkInterfaceInfo> Interfaces { get; } = [];
    public ObservableCollection<ListeningPortInfo> ListeningPorts { get; } = [];
    public ObservableCollection<ProcessInfo> TopCpuProcesses { get; } = [];
    public ObservableCollection<ProcessInfo> TopMemoryProcesses { get; } = [];

    public HostCardViewModel(HostConfig config)
    {
        Config = config;
    }

    public Guid Id => Config.Id;
    public string Name => string.IsNullOrWhiteSpace(Config.Name) ? Config.Hostname : Config.Name;
    public string Group => string.IsNullOrWhiteSpace(Config.Group) ? "Default" : Config.Group;
    public string EndpointLabel => $"{Config.Username}@{Config.Hostname}:{Config.Port}";

    public bool HasMetrics => Metrics is not null;
    public bool IsOnline => Metrics?.IsOnline ?? false;
    public bool IsUnverified => Config.Unverified;
    public Visibility PollingVisibility => IsPolling ? Visibility.Visible : Visibility.Collapsed;
    public bool IsStreaming => Metrics is { IsOnline: true, IsStreaming: true };
    public Visibility LiveBadgeVisibility => IsStreaming ? Visibility.Visible : Visibility.Collapsed;
    public SolidColorBrush LiveBadgeBackground => new(Color.FromArgb(45, Theming.StatusColors.Ok.R, Theming.StatusColors.Ok.G, Theming.StatusColors.Ok.B));
    public SolidColorBrush LiveBadgeForeground => GreenBrush;
    public string NetworkRateText => Metrics is { IsOnline: true } ? Metrics.NetworkRateSummary : "—";

    public string StatusText => Metrics is null
        ? (IsPolling ? "Connecting…" : IsUnverified ? UnverifiedText : "Pending")
        : (Metrics.IsOnline ? "Online" : IsUnverified ? UnverifiedText : "Offline");

    // Glyph + word so the state never relies on colour alone.
    private const string UnverifiedText = "⚠ Unverified";

    public SolidColorBrush StatusBrush => Metrics is null
        ? (IsUnverified && !IsPolling ? AmberBrush : NeutralBrush)
        : (Metrics.IsOnline ? GreenBrush : IsUnverified ? AmberBrush : RedBrush);

    public string LatencyText => Metrics is { IsOnline: true }
        ? $"{Metrics.LatencyMs} ms"
        : (IsPolling && Metrics is null ? "…" : "—");

    public string OsSummary => Metrics is { IsOnline: true }
        ? $"{Metrics.OsName} ({Metrics.Architecture})"
        : (IsPolling && Metrics is null ? "Connecting…" : "Not connected");

    public string KernelSummary => Metrics is { IsOnline: true }
        ? $"Kernel {Metrics.KernelVersion} · {Metrics.CpuCores} vCPU"
        : "—";

    // Raw 1 s samples jump around; meters show an exponential moving average instead.
    private const double SmoothingAlpha = 0.3;
    private double _cpuSmooth, _memSmooth, _swapSmooth, _diskSmooth;
    private bool _hasSmooth;

    private static double Smooth(double previous, double sample, bool seeded) =>
        seeded ? previous + SmoothingAlpha * (sample - previous) : sample;

    private void UpdateSmoothing(HostMetrics m)
    {
        if (!m.IsOnline) { _hasSmooth = false; return; }
        _cpuSmooth = Smooth(_cpuSmooth, m.CpuUsagePercent, _hasSmooth);
        _memSmooth = Smooth(_memSmooth, m.MemoryUsagePercent, _hasSmooth);
        _swapSmooth = Smooth(_swapSmooth, m.SwapUsagePercent, _hasSmooth);
        _diskSmooth = Smooth(_diskSmooth, m.PrimaryDiskUsagePercent, _hasSmooth);
        _hasSmooth = true;
    }

    public double CpuPercent => Metrics is { IsOnline: true } ? _cpuSmooth : 0;
    public string CpuText => Metrics is { IsOnline: true } ? $"{_cpuSmooth:F1}%" : "—";
    public SolidColorBrush CpuBrush => GetMeterBrush(CpuPercent, IsOnline);

    public double MemoryPercent => Metrics is { IsOnline: true } ? _memSmooth : 0;
    public string MemoryText => Metrics is { IsOnline: true } ? $"{_memSmooth:F0}%" : "—";
    public string MemoryDetail => Metrics is { IsOnline: true } ? Metrics.MemorySummaryGb : "—";
    public SolidColorBrush MemoryBrush => GetMeterBrush(MemoryPercent, IsOnline);

    public double SwapPercent => Metrics is { IsOnline: true } ? _swapSmooth : 0;
    public string SwapDetail => Metrics is { IsOnline: true, SwapTotalBytes: > 0 }
        ? $"{DiskMetric.FormatBytes(Metrics.SwapUsedBytes)} / {DiskMetric.FormatBytes(Metrics.SwapTotalBytes)} ({Metrics.SwapUsagePercent:F0}%)"
        : Metrics is { IsOnline: true } ? "No swap" : "—";

    public double DiskPercent => Metrics is { IsOnline: true } ? _diskSmooth : 0;
    public string DiskText => Metrics is { IsOnline: true } && Metrics.PrimaryDisk is { } d
        ? $"{_diskSmooth:F0}% · {DiskMetric.FormatGb(d.AvailableBytes)} free"
        : "—";
    public string DiskLabel => Metrics is { IsOnline: true } && Metrics.PrimaryDisk is { } d ? $"Disk {d.MountPoint}" : "Disk";
    public string DiskDetail => Metrics is { IsOnline: true } && Metrics.PrimaryDisk is not null
        ? $"{Metrics.PrimaryDisk.MountPoint}: {Metrics.PrimaryDisk.Summary}"
        : "—";
    public SolidColorBrush DiskBrush => GetMeterBrush(DiskPercent, IsOnline);

    public string UptimeText => Metrics is { IsOnline: true } ? Metrics.FormattedUptime : "—";
    public string LoadText => Metrics is { IsOnline: true } ? Metrics.LoadSummaryPerCore : "—";
    public string LastUpdatedText => Metrics is not null
        ? $"Updated {Metrics.TimestampUtc.ToLocalTime():HH:mm:ss}"
        : (IsPolling ? "Polling now…" : "Never polled");

    public string ErrorMessage => Metrics is { IsOnline: false } ? OpsDesk.Core.Fleet.Reachability.Explain(Metrics.ErrorMessage) is { Length: > 0 } text ? text : "The server cannot be reached." : string.Empty;

    /// <summary>Why the host is known to be offline, or null when it is online, reconnecting or not tried yet. Pages use it to say so at once.</summary>
    public string? OfflineReason => Metrics is { IsOnline: false } && !OpsDesk.Core.Fleet.Reachability.Classify(Metrics.ErrorMessage).IsTransient ? ErrorMessage : null;
    /// <summary>Waits for the reading, or returns null as soon as the live connection finds that the host is off: a command can take much longer to give up.</summary>
    public async Task<T?> ReadOrOfflineAsync<T>(Task<T> reading) where T : class
    {
        using var stop = new CancellationTokenSource();
        try
        {
            while (await Task.WhenAny(reading, Task.Delay(1000, stop.Token)) != reading)
            {
                if (OfflineReason is null) continue;
                _ = reading.ContinueWith(late => late.Exception, TaskContinuationOptions.OnlyOnFaulted);
                return null;
            }
            return await reading;
        }
        finally { stop.Cancel(); }
    }

    public Visibility MetersVisibility => Metrics is { IsOnline: false } ? Visibility.Collapsed : Visibility.Visible;
    public Visibility ErrorVisibility => Metrics is { IsOnline: false } ? Visibility.Visible : Visibility.Collapsed;

    public void UpdateConfig(HostConfig updated)
    {
        Config = updated;
        OnPropertyChanged(nameof(Name));
        OnPropertyChanged(nameof(Group));
        OnPropertyChanged(nameof(EndpointLabel));
        RaiseVerificationProperties();
    }

    /// <summary>Called on the UI thread after the host's first online sample.</summary>
    public void MarkVerified()
    {
        if (!Config.Unverified) return;
        Config.Unverified = false;
        RaiseVerificationProperties();
    }

    public TriageResult Triage => FleetTriage.Classify(new TriageInput(
        HasMetrics, IsOnline, IsUnverified,
        CpuPercent,
        MemoryPercent, DiskPercent,
        MonitorFacts(FleetTriage.BuildFacts(App.SecurityPosture.GetSummary(Id), App.Attention.AcceptedIds(Id), App.Attention.FailedFor(Id), DateTimeOffset.UtcNow)),
        Metrics?.ErrorMessage,
        Metrics is null ? null : DateTimeOffset.UtcNow - Metrics.TimestampUtc));

    public IReadOnlyList<FailedJob> FailedJobs => App.Attention.FailedFor(Id);
    public Visibility FailedJobVisibility => FailedJobs.Count > 0 ? Visibility.Visible : Visibility.Collapsed;

    public string FailedJobText
    {
        get
        {
            IReadOnlyList<FailedJob> jobs = FailedJobs;
            if (jobs.Count == 0) return string.Empty;
            string more = jobs.Count > 1 ? $" (+{jobs.Count - 1} more)" : string.Empty;
            return $"▲ {jobs[0].Job} failed {OpsDesk.App.Views.SecurityScanner.AgeText(jobs[0].At)}{more}\n{jobs[0].Detail}";
        }
    }

    /// <summary>Re-evaluates triage after security findings, accepted risks or failed jobs changed.</summary>
    public void RefreshAttention()
    {
        RaiseTriageProperties();
        OnPropertyChanged(nameof(MonitorSummaryText));
        OnPropertyChanged(nameof(MonitorSummaryVisibility));
        Notify(nameof(FailedJobText), FailedJobText);
        Notify(nameof(FailedJobVisibility), FailedJobVisibility);
    }

    public string TriageLabel => Triage.Label;
    public string TriageReason => Triage.Reason;
    public bool NeedsAttention => Triage.NeedsAttention;

    public SolidColorBrush TriageBrush => Triage.Level switch
    {
        TriageLevel.Critical => RedBrush,
        TriageLevel.Warning or TriageLevel.Unverified => AmberBrush,
        TriageLevel.Healthy => GreenBrush,
        _ => NeutralBrush
    };

    /// <summary>Raised when the triage level changes so the fleet list can re-sort.</summary>
    public event Action<HostCardViewModel>? TriageChanged;

    private TriageLevel? _lastTriage;

    private void RaiseTriageProperties()
    {
        TriageResult t = Triage;
        Notify(nameof(TriageLabel), t.Label);
        Notify(nameof(TriageReason), t.Reason);
        Notify(nameof(TriageBrush), TriageBrush);
        if (_lastTriage != t.Level)
        {
            _lastTriage = t.Level;
            OnPropertyChanged(nameof(NeedsAttention));
            TriageChanged?.Invoke(this);
        }
    }

    private void RaiseVerificationProperties()
    {
        OnPropertyChanged(nameof(IsUnverified));
        RaiseTriageProperties();
        Notify(nameof(StatusText), StatusText);
        Notify(nameof(StatusBrush), StatusBrush);
        OnPropertyChanged(nameof(AuditStatusText));
    }

    public void ApplyMetrics(HostMetrics metrics)
    {
        UpdateSmoothing(metrics);
        Metrics = metrics;
        if (Disks.Count != metrics.Disks.Count || !Disks.SequenceEqual(metrics.Disks))
        {
            Disks.Clear();
            foreach (DiskMetric disk in metrics.Disks)
                Disks.Add(disk);
        }

        if (metrics.IsOnline && metrics.IsStreaming)
        {
            // Jobs are only re-probed every few seconds; frames without a probe carry the last known list.
            if (!RunningJobs.SequenceEqual(metrics.RunningJobs))
            {
                RunningJobs.Clear();
                foreach (RunningJobInfo job in metrics.RunningJobs)
                    RunningJobs.Add(job);
            }
        }
        else if (!metrics.IsOnline && RunningJobs.Count > 0)
        {
            RunningJobs.Clear();
        }

        OnPropertyChanged(nameof(RunningJobsVisibility));
        OnPropertyChanged(nameof(RunningJobsText));
        RaiseMetricProperties();
    }

    partial void OnIsPollingChanged(bool value)
    {
        OnPropertyChanged(nameof(PollingVisibility));
        Notify(nameof(StatusText), StatusText);
        Notify(nameof(LatencyText), LatencyText);
        Notify(nameof(OsSummary), OsSummary);
        Notify(nameof(LastUpdatedText), LastUpdatedText);
    }

    partial void OnIsAuditingChanged(bool value)
    {
        OnPropertyChanged(nameof(AuditStatusText));
        OnPropertyChanged(nameof(AuditingVisibility));
        OnPropertyChanged(nameof(NoAuditVisibility));
    }

    private readonly Dictionary<string, object?> _lastRaised = new();

    // Only notify bindings whose value actually changed; unchanged text/brushes cost a binding update each second otherwise.
    private void Notify(string name, object? value)
    {
        if (_lastRaised.TryGetValue(name, out object? old) && Equals(old, value)) return;
        _lastRaised[name] = value;
        OnPropertyChanged(name);
    }

    private void RaiseMetricProperties()
    {
        Notify(nameof(HasMetrics), HasMetrics);
        Notify(nameof(IsOnline), IsOnline);
        Notify(nameof(IsStreaming), IsStreaming);
        Notify(nameof(LiveBadgeVisibility), LiveBadgeVisibility);
        Notify(nameof(NetworkRateText), NetworkRateText);
        Notify(nameof(StatusText), StatusText);
        Notify(nameof(StatusBrush), StatusBrush);
        RaiseTriageProperties();
        Notify(nameof(LatencyText), LatencyText);
        Notify(nameof(OsSummary), OsSummary);
        Notify(nameof(KernelSummary), KernelSummary);
        Notify(nameof(CpuPercent), CpuPercent);
        Notify(nameof(CpuText), CpuText);
        Notify(nameof(CpuBrush), CpuBrush);
        Notify(nameof(MemoryPercent), MemoryPercent);
        Notify(nameof(MemoryText), MemoryText);
        Notify(nameof(MemoryDetail), MemoryDetail);
        Notify(nameof(MemoryBrush), MemoryBrush);
        Notify(nameof(SwapPercent), SwapPercent);
        Notify(nameof(SwapDetail), SwapDetail);
        Notify(nameof(DiskPercent), DiskPercent);
        Notify(nameof(DiskText), DiskText);
        Notify(nameof(DiskLabel), DiskLabel);
        Notify(nameof(DiskDetail), DiskDetail);
        Notify(nameof(DiskBrush), DiskBrush);
        Notify(nameof(UptimeText), UptimeText);
        Notify(nameof(LoadText), LoadText);
        Notify(nameof(LastUpdatedText), LastUpdatedText);
        Notify(nameof(ErrorMessage), ErrorMessage);
        Notify(nameof(ErrorVisibility), ErrorVisibility);
        Notify(nameof(MetersVisibility), MetersVisibility);
    }

    private SolidColorBrush GetMeterBrush(double percent, bool isOnline)
    {
        if (!isOnline) return NeutralBrush;
        if (percent >= 88) return RedBrush;
        if (percent >= 70) return AmberBrush;
        return GreenBrush;
    }
}
