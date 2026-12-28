using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using Microsoft.UI.Xaml;
using OpsDesk.Core.Fleet;
using OpsDesk.Core.Logging;

namespace OpsDesk.App.ViewModels;

public enum FleetState { Pending, Running, Succeeded, Failed, Skipped }

public sealed partial class FleetResultItem(string host) : ObservableObject
{
    public string Host { get; } = host;

    [ObservableProperty]
    public partial FleetState State { get; set; } = FleetState.Pending;

    [ObservableProperty]
    public partial string Summary { get; set; } = "Waiting";

    public string Output { get; set; } = string.Empty;

    partial void OnStateChanged(FleetState value)
    {
        OnPropertyChanged(nameof(Glyph));
        OnPropertyChanged(nameof(IsRunning));
        OnPropertyChanged(nameof(HasOutput));
    }

    public bool IsRunning => State == FleetState.Running;
    public bool HasOutput => State is FleetState.Succeeded or FleetState.Failed;

    public string Glyph => State switch
    {
        FleetState.Succeeded => "\uE73E",
        FleetState.Failed => "\uE783",
        FleetState.Skipped => "\uE738",
        FleetState.Running => "\uE768",
        _ => "\uE916"
    };
}

/// <summary>Runs one action across several hosts and fires scheduled jobs while the app is open.</summary>
public sealed partial class FleetService : ObservableObject
{
    private const int MaxParallel = 3;
    private readonly ScheduleStore _store;
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromSeconds(30) };

    public ScheduleSettings Settings { get; }
    public ObservableCollection<FleetResultItem> Results { get; } = [];

    [ObservableProperty]
    public partial bool IsRunning { get; set; }

    [ObservableProperty]
    public partial string RunTitle { get; set; } = string.Empty;

    public FleetService(ScheduleStore store)
    {
        _store = store;
        Settings = store.Load();
    }

    public void Start()
    {
        _timer.Tick += (_, _) => UiSafe.Fire(CheckScheduleAsync(), "FleetScheduleTick");
        _timer.Start();
    }

    public void Save() => _store.Save(Settings);

    public IReadOnlyList<HostCardViewModel> ResolveTargets(string target) =>
        App.ViewModel.AllHosts
            .Where(h => h.Config.Enabled && (target == "*" || string.Equals(h.Group, target, StringComparison.OrdinalIgnoreCase)))
            .ToList();

    private async Task CheckScheduleAsync()
    {
        if (IsRunning) return;
        DateTimeOffset now = DateTimeOffset.Now;
        ScheduledJob? due = Settings.Jobs.FirstOrDefault(j => ScheduleLogic.IsDue(j, now));
        if (due is null) return;

        due.LastRunUtc = DateTimeOffset.UtcNow;
        Save();
        IReadOnlyList<HostCardViewModel> targets = ResolveTargets(due.Target);
        AppLog.Warn("Fleet", LogEvents.ActionOk, $"Scheduled job '{due.Name}' ({FleetCommands.Label(due.Action)}) starting on {targets.Count} host(s): {string.Join(", ", targets.Select(h => h.Name))}");
        await RunAsync(targets, due.Action, due.CustomCommand, $"Scheduled: {due.Name}");
    }

    public async Task RunAsync(IReadOnlyList<HostCardViewModel> hosts, FleetActionKind kind, string? custom, string title)
    {
        if (IsRunning) return;
        IsRunning = true;
        RunTitle = title;
        Results.Clear();
        AppLog.Info("Fleet", LogEvents.ActionOk, $"{title}: {FleetCommands.Label(kind)} on {hosts.Count} host(s)");
        List<(HostCardViewModel Host, FleetResultItem Item)> work = hosts.Select(h => (h, new FleetResultItem(h.Name))).ToList();
        foreach ((_, FleetResultItem item) in work) Results.Add(item);

        TimeSpan timeout = kind == FleetActionKind.UpdateAllStacks ? TimeSpan.FromHours(2) : kind == FleetActionKind.Custom ? TimeSpan.FromMinutes(10) : TimeSpan.FromMinutes(45);
        using SemaphoreSlim gate = new(MaxParallel);
        string jobId = Guid.NewGuid().ToString("N");
        int finished = 0;
        bool showProgress = work.Count > 1;
        if (showProgress) App.Notifications.JobProgress(jobId, title, 0, work.Count, "Starting");

        try
        {
            await Task.WhenAll(work.Select(async w =>
            {
                await gate.WaitAsync();
                try
                {
                    string? command = FleetCommands.Build(kind, custom, w.Host.ComposeProjects.ToList(), w.Host.Config.ElevationMode);
                    if (command is null)
                    {
                        w.Item.Summary = "Not applicable on this host";
                        w.Item.State = FleetState.Skipped;
                        return;
                    }

                    w.Item.State = FleetState.Running;
                    w.Item.Summary = "Running…";
                    var result = await App.ViewModel.ExecuteHostCommandAsync(w.Host, $"{FleetCommands.Label(kind)} (fleet)", command, refreshAuditAfter: kind != FleetActionKind.CheckUpdates && kind != FleetActionKind.Custom, timeout);
                    w.Item.Output = result.CombinedOutput;
                    w.Item.Summary = result.Success ? $"Done in {result.DurationMs / 1000}s" : $"Exit {result.ExitCode}";
                    w.Item.State = result.Success ? FleetState.Succeeded : FleetState.Failed;
                }
                catch (Exception ex)
                {
                    w.Item.Output = ex.Message;
                    w.Item.Summary = "Error";
                    w.Item.State = FleetState.Failed;
                }
                finally
                {
                    gate.Release();
                    int n = Interlocked.Increment(ref finished);
                    if (showProgress && n < work.Count) App.Notifications.JobProgress(jobId, title, n, work.Count, $"{w.Host.Name}: {w.Item.Summary}");
                }
            }));
        }
        finally
        {
            IsRunning = false;
        }

        int failed = Results.Count(r => r.State == FleetState.Failed);
        int ran = Results.Count(r => r.State != FleetState.Skipped);
        if (ran > 0) App.Notifications.JobFinished(jobId, title, failed, ran);
        if (failed > 0 && Results.Count > 0)
            App.Alerts.NotifyText($"{title}: {failed} of {Results.Count} host(s) failed.");
    }
}
