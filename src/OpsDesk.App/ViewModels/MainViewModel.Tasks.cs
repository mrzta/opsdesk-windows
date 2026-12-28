using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using Microsoft.UI.Xaml;

namespace OpsDesk.App.ViewModels;

public sealed partial class MainViewModel
{
    /// <summary>
    /// Updates the left-side user activity status message without being overwritten by 1-second telemetry ticks.
    /// </summary>
    public void SetActivity(string message)
    {
        RunOnUi(() => StatusBarText = $"{message} at {DateTime.Now:HH:mm}");
    }

    /// <summary>The one shared status-bar line: stream state · online · last job · time.</summary>
    [ObservableProperty]
    public partial string StatusLineText { get; set; } = "Initializing…";

    /// <summary>True while the live stream is healthy; colours the status dot.</summary>
    public bool IsStreamLive => StreamStatusText.StartsWith("● LIVE", StringComparison.Ordinal);

    partial void OnStatusBarTextChanged(string value) => RefreshStatusLine();

    partial void OnStreamStatusTextChanged(string value)
    {
        OnPropertyChanged(nameof(IsStreamLive));
        RefreshStatusLine();
    }

    public void RefreshStatusLine()
    {
        // The dot is drawn separately so it can be coloured; the text starts with the state word.
        string state = StreamStatusText.StartsWith("● ", StringComparison.Ordinal) ? StreamStatusText[2..] : StreamStatusText;
        StatusLineText = OpsDesk.Core.Navigation.StatusLine.Compose(state, OnlineHostCount, TotalHostCount, StatusBarText, DateTime.Now);
    }

    public ObservableCollection<RunningTask> RunningTasks { get; } = [];

    public Visibility RunningTasksVisibility => RunningTasks.Count > 0 ? Visibility.Visible : Visibility.Collapsed;

    public string RunningTasksHeader => RunningTasks.Count == 1 ? "Running task" : $"Running tasks ({RunningTasks.Count})";

    /// <summary>Registers a task on the dashboard; dispose the returned handle (or call EndTask) when it finishes.</summary>
    public RunningTask BeginTask(string kind, string title, string detail = "")
    {
        RunningTask task = new(kind, title, detail);
        RunOnUi(() =>
        {
            RunningTasks.Add(task);
            RaiseRunningTasksChanged();
        });
        return task;
    }

    public void UpdateTask(RunningTask task, string? detail = null, bool? isIndeterminate = null, double? percent = null)
    {
        RunOnUi(() =>
        {
            if (detail is not null) task.Detail = detail;
            if (isIndeterminate is not null) task.IsIndeterminate = isIndeterminate.Value;
            if (percent is not null) task.Percent = percent.Value;
        });
    }

    public void EndTask(RunningTask? task)
    {
        if (task is null) return;
        RunOnUi(() =>
        {
            RunningTasks.Remove(task);
            RaiseRunningTasksChanged();
        });
    }

    private void RaiseRunningTasksChanged()
    {
        OnPropertyChanged(nameof(RunningTasksVisibility));
        OnPropertyChanged(nameof(RunningTasksHeader));
    }
}
