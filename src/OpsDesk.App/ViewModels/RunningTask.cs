using CommunityToolkit.Mvvm.ComponentModel;
using Microsoft.UI.Xaml;

namespace OpsDesk.App.ViewModels;

/// <summary>A long-running operation (audit, remote action, transfer, AI request) shown on the dashboard.</summary>
public sealed partial class RunningTask : ObservableObject
{
    public RunningTask(string kind, string title, string detail = "", DateTime? started = null)
    {
        Kind = kind;
        Title = title;
        Detail = detail;
        Started = started ?? DateTime.Now;
    }

    public string Kind { get; }
    public DateTime Started { get; }

    [ObservableProperty]
    public partial string Title { get; set; }

    [ObservableProperty]
    public partial string Detail { get; set; }

    [ObservableProperty]
    public partial bool IsIndeterminate { get; set; } = true;

    [ObservableProperty]
    public partial double Percent { get; set; }

    public string StartedText => $"since {Started:HH:mm:ss}";
    public Visibility DetailVisibility => string.IsNullOrWhiteSpace(Detail) ? Visibility.Collapsed : Visibility.Visible;

    partial void OnDetailChanged(string value) => OnPropertyChanged(nameof(DetailVisibility));
}
