using System.Collections.Concurrent;
using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using OpsDesk.Core.Abstractions;
using OpsDesk.Core.Activity;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.Logging;
using OpsDesk.Core.Models;

namespace OpsDesk.App.ViewModels;

public sealed partial class MainViewModel : ObservableObject
{
    private readonly IHostStore _store;
    private readonly HostConnectorRegistry _connectors;
    private readonly SemaphoreSlim _pollConcurrency = new(6, 6);
    private readonly ConcurrentDictionary<Guid, CancellationTokenSource> _hostStreams = new();
    private DispatcherQueue? _dispatcher;
    private bool _initialized;

    public ObservableCollection<HostCardViewModel> AllHosts { get; } = [];
    public ObservableCollection<HostCardViewModel> FilteredHosts { get; } = [];

    [ObservableProperty]
    public partial HostCardViewModel? SelectedHost { get; set; }

    [ObservableProperty]
    public partial string SearchQuery { get; set; } = string.Empty;

    [ObservableProperty]
    public partial bool AutoPollEnabled { get; set; } = true;

    [ObservableProperty]
    public partial int PollIntervalSeconds { get; set; } = 1;

    [ObservableProperty]
    public partial bool IsRefreshing { get; set; }

    [ObservableProperty]
    public partial string StatusBarText { get; set; } = string.Empty;

    [ObservableProperty]
    public partial string StreamStatusText { get; set; } = "Initializing…";

    public string StoragePath => _store.StoragePath;

    public int TotalHostCount => AllHosts.Count;
    public int OnlineHostCount => AllHosts.Count(h => h.IsOnline);
    public int OfflineHostCount => AllHosts.Count(h => h.HasMetrics && !h.IsOnline && !h.IsUnverified);

    public int ContainersRunning => AllHosts.Sum(h => h.ContainersRunning);
    public int ContainersStopped => AllHosts.Sum(h => h.ContainersStopped);

    public string ContainersRunningSub
    {
        get
        {
            int hostsWithDocker = AllHosts.Count(h => h.HasContainerData);
            if (AllHosts.Count == 0) return "Add a host to begin";
            if (hostsWithDocker == 0) return "No Docker data yet";
            int total = ContainersRunning + ContainersStopped;
            return $"of {total} on {hostsWithDocker} host{(hostsWithDocker == 1 ? "" : "s")}";
        }
    }

    public string ContainersStoppedSub => ContainersStopped == 0 ? "None stopped" : "Exited or not running";

    /// <summary>Single tile value, e.g. "31 running · 0 stopped".</summary>
    public string ContainersTileText => $"{ContainersRunning} running · {ContainersStopped} stopped";

    public Microsoft.UI.Xaml.Media.Brush ContainersTileBrush => ContainersStopped > 0
        ? new Microsoft.UI.Xaml.Media.SolidColorBrush(Windows.UI.Color.FromArgb(255, 245, 158, 11))
        : (Microsoft.UI.Xaml.Media.Brush)Application.Current.Resources["TextFillColorPrimaryBrush"];

    public int SecurityIssues => SecuritySummaries().Sum(s => s.Issues);
    public int SecurityHigh => SecuritySummaries().Sum(s => s.HighIssues);
    public string SecurityTileText => SecuritySummaries().Count == 0
        ? "Not scanned"
        : $"{SecurityIssues} issues · {SecurityHigh} high";
    public string SecurityTileSub => SecurityFilterActive ? "Showing affected hosts · click to clear" : "Click to show affected hosts";

    [ObservableProperty]
    public partial bool SecurityFilterActive { get; set; }

    public Visibility FilterBannerVisibility => SecurityFilterActive ? Visibility.Visible : Visibility.Collapsed;
    public string FilterBannerText => $"Showing {FilteredHosts.Count} of {AllHosts.Count} hosts · only hosts with security findings";

    partial void OnSecurityFilterActiveChanged(bool value)
    {
        OnPropertyChanged(nameof(FilterBannerVisibility));
        OnPropertyChanged(nameof(FilterBannerText));
        OnPropertyChanged(nameof(SecurityTileSub));
        RunOnUi(ApplyFilter);
    }

    private List<OpsDesk.Core.Security.SecuritySummary> SecuritySummaries()
    {
        var ids = AllHosts.Select(h => h.Id).ToHashSet();
        return App.SecurityPosture.All().Where(s => ids.Contains(s.HostId)).ToList();
    }

    public void RefreshAllAttention()
    {
        foreach (HostCardViewModel h in AllHosts.ToList()) h.RefreshAttention();
        ApplyFilter();
    }

    public void RaiseSecurityTile()
    {
        foreach (HostCardViewModel h in AllHosts.ToList()) h.RefreshAttention();
        OnPropertyChanged(nameof(SecurityIssues));
        OnPropertyChanged(nameof(SecurityHigh));
        OnPropertyChanged(nameof(SecurityTileText));
        OnPropertyChanged(nameof(SecurityTileSub));
        RunOnUi(ApplyFilter);
    }

    public Visibility EmptyStateVisibility => AllHosts.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
    public Visibility HostsGridVisibility => AllHosts.Count > 0 ? Visibility.Visible : Visibility.Collapsed;

    public MainViewModel(IHostStore store, HostConnectorRegistry connectors)
    {
        _store = store;
        _connectors = connectors;
    }

    public async Task InitializeAsync(DispatcherQueue dispatcher)
    {
        if (_initialized) return;
        _initialized = true;
        _dispatcher = dispatcher;
        App.SecurityPosture.Changed += () => RunOnUi(RaiseSecurityTile);
        App.Attention.Changed += () => RunOnUi(RefreshAllAttention);

        // Samples stop arriving when a stream stalls, so staleness has to be re-evaluated on a clock, not on samples.
        DispatcherQueueTimer staleTimer = dispatcher.CreateTimer();
        staleTimer.Interval = TimeSpan.FromSeconds(5);
        staleTimer.Tick += (_, _) =>
        {
            foreach (HostCardViewModel h in AllHosts.ToList())
                if (h.IsOnline) h.RefreshAttention();
        };
        staleTimer.Start();

        try
        {
            RunOnUi(() =>
            {
                StatusBarText = "Loading hosts…";
                StreamStatusText = "Loading…";
            });
            List<HostConfig> saved = await _store.LoadAsync();
            Log($"Loaded {saved.Count} host(s) from {_store.StoragePath}");

            await RunOnUiAsync(() =>
            {
                AllHosts.Clear();
                foreach (HostConfig config in saved)
                    AllHosts.Add(Track(new HostCardViewModel(config)));

                ApplyFilter();
                RaiseSummaryChanged();
                RaiseSecurityTile();
            });

            if (saved.Count == 0)
            {
                RunOnUi(() =>
                {
                    StatusBarText = "Add a Linux host to begin";
                    StreamStatusText = "No hosts";
                });
                return;
            }

            RunOnUi(() => StatusBarText = string.Empty);

            if (AutoPollEnabled)
                StartAllStreams();
            else
                await RefreshAllAsync();
        }
        catch (Exception ex)
        {
            Log($"InitializeAsync failed: {ex}");
            RunOnUi(() =>
            {
                StatusBarText = $"Startup error: {ex.Message}";
                StreamStatusText = "Error";
            });
        }
    }

    /// <summary>Hosts that are critical, warning or unverified.</summary>
    public int AttentionCount => AllHosts.Count(h => h.NeedsAttention);

    private void RaiseSummaryChanged()
    {
        OnPropertyChanged(nameof(TotalHostCount));
        OnPropertyChanged(nameof(OnlineHostCount));
        OnPropertyChanged(nameof(OfflineHostCount));
        OnPropertyChanged(nameof(AttentionCount));
        RaiseContainerSummary();
        OnPropertyChanged(nameof(EmptyStateVisibility));
        OnPropertyChanged(nameof(HostsGridVisibility));
    }

    private void RaiseContainerSummary()
    {
        OnPropertyChanged(nameof(ContainersRunning));
        OnPropertyChanged(nameof(ContainersStopped));
        OnPropertyChanged(nameof(ContainersRunningSub));
        OnPropertyChanged(nameof(ContainersStoppedSub));
        OnPropertyChanged(nameof(ContainersTileText));
        OnPropertyChanged(nameof(ContainersTileBrush));
    }
}
