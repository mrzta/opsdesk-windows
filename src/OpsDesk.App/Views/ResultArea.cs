using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using OpsDesk.App.ViewModels;
using OpsDesk.Core.Fleet;
using OpsDesk.Core.Models;
using static OpsDesk.App.Views.RowKit;

namespace OpsDesk.App.Views;

/// <summary>
/// The part of a page that depends on reading a server. It shows the results only when there are any. Otherwise it says that the server is being read, or
/// that it could not be read and why, so an empty list never looks like good news.
/// </summary>
public sealed partial class ResultArea : Grid
{
    private readonly DispatcherTimer _watch = new() { Interval = TimeSpan.FromSeconds(1) };
    private Border? _message;
    private string _host = "";
    private bool _hasResults;
    private int _seconds;
    private HostCardViewModel? _reading;
    private Func<Task>? _retry;

    public ResultArea()
    {
        _watch.Tick += (_, _) =>
        {
            // The live connection often knows sooner than the running command that the server is off.
            if (_reading?.OfflineReason is { } offline && _retry is { } retry) ShowProblem(_host, offline, retry);
            else if (++_seconds == 10) Show(Empty($"Still reading {_host}…", "This takes longer than usual. The server may be busy, or it may be off."), keepWatching: true);
        };
        Unloaded += (_, _) => _watch.Stop();
    }

    /// <summary>The page's progress bar. It stops as soon as it is known that the server cannot be read.</summary>
    public FrameworkElement? Progress { get; set; }

    /// <summary>Call this before reading. Earlier results of the same server stay visible.</summary>
    public void ShowReading(HostCardViewModel host, Func<Task> retry)
    {
        if (_hasResults && host.Name == _host) return;
        _host = host.Name;
        _hasResults = false;
        _reading = host;
        _retry = retry;
        _seconds = 0;
        Show(Empty($"Reading {host.Name}…", ""), keepWatching: true);
        _watch.Start();
    }

    public void ShowProblem(string host, string? error, Func<Task> retry)
    {
        _host = host;
        _hasResults = false;
        if (Progress is not null) Progress.Visibility = Visibility.Collapsed;
        string reason = Reachability.Explain(error);
        Show(PageKit.Card(Line(Tone.Bad, Lines($"{host} could not be read", "", Tone.Bad, reason.Length > 0 ? reason : "The server gave no answer."),
            Action("Try again", retry, $"Read {host} again"), new MenuFlyout(), host)));
    }

    public void ShowResults()
    {
        _hasResults = true;
        Show(null);
    }

    private void Show(Border? message, bool keepWatching = false)
    {
        if (!keepWatching) _watch.Stop();
        if (_message is not null) Children.Remove(_message);
        foreach (UIElement child in Children) child.Visibility = message is null ? Visibility.Visible : Visibility.Collapsed;
        _message = message;
        if (message is not null) Children.Add(message);
    }
}
