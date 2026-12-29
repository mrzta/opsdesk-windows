using System.Collections.Concurrent;
using System.Text;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using OpsDesk.App.ViewModels;
using Windows.ApplicationModel.DataTransfer;
using Windows.UI;

namespace OpsDesk.App.Views;

/// <summary>Live, filterable output of a streaming remote command (log follow or long-running job).</summary>
public sealed partial class StreamViewerDialog : ContentDialog
{
    private const int MaxLines = 5000;

    private readonly HostCardViewModel _host;
    private readonly string _label;
    private readonly string _command;
    private readonly bool _isJob;
    private readonly Action<string>? _onLine;
    private readonly ConcurrentQueue<string> _incoming = new();
    private readonly List<string> _lines = [];
    private readonly CancellationTokenSource _cts = new();
    private readonly DispatcherTimer _flush = new() { Interval = TimeSpan.FromMilliseconds(300) };
    private readonly DateTime _started = DateTime.Now;
    private bool _paused;
    private bool _dirty;
    private bool _finished;
    private bool _stopped;

    public StreamViewerDialog(string title, HostCardViewModel host, string command, bool isJob, Action<string>? onLine = null)
    {
        _host = host;
        _label = title;
        _command = command;
        _isJob = isJob;
        _onLine = onLine;
        InitializeComponent();
        Title = title;
        if (isJob)
        {
            PrimaryButtonText = string.Empty;
            FilterBox.Visibility = Visibility.Collapsed;
        }

        Loaded += OnLoaded;
        Closed += OnDialogClosed;
    }

    /// <summary>A line of OpsDesk itself between the output of the server.</summary>
    public void Add(string line) => _incoming.Enqueue(line);

    public new Task<ContentDialogResult> ShowAsync() => DialogGate.ShowAsync(this);

    // Closed also fires for Esc / programmatic Hide, which never raise the close-button click.
    private void OnDialogClosed(ContentDialog sender, ContentDialogClosedEventArgs args) => StopStream();

    private void StopStream()
    {
        _flush.Stop();
        // Disposed by OnLoadedCore once the stream task has finished.
        try { _cts.Cancel(); } catch (ObjectDisposedException) { }
    }

    private void OnLoaded(object sender, RoutedEventArgs e) => UiSafe.Fire(OnLoadedCore(sender, e), nameof(OnLoaded));

    private async Task OnLoadedCore(object sender, RoutedEventArgs e)
    {
        Loaded -= OnLoaded;
        _flush.Tick += (_, _) => Flush();
        _flush.Start();

        int? exit;
        try
        {
            exit = await App.ViewModel.StreamHostCommandAsync(_host, _label, _command, line => { _incoming.Enqueue(line); _onLine?.Invoke(line); }, _isJob, _cts.Token);
        }
        catch (Exception ex)
        {
            exit = null;
            if (ex is not OperationCanceledException)
                OpsDesk.Core.Logging.AppLog.Warn("Stream", OpsDesk.Core.Logging.LogEvents.ActionFailed, $"Stream '{_label}' failed: {ex.Message}");
        }
        finally
        {
            bool wasCancelled = _cts.IsCancellationRequested;
            _cts.Dispose();
            _stopped = wasCancelled;
        }

        _finished = true;
        _flush.Stop();
        Flush();

        BusyBar.IsIndeterminate = false;
        BusyBar.Visibility = Visibility.Collapsed;
        BusyRing.IsActive = false;
        BusyRing.Visibility = Visibility.Collapsed;
        PrimaryButtonText = string.Empty;

        if (_isJob)
        {
            bool ok = exit == 0;
            ExitBadgeText.Text = exit is null ? "Ended" : ok ? "EXIT 0" : $"EXIT {exit}";
            ExitBadge.Background = new SolidColorBrush(ok ? Color.FromArgb(60, 16, 185, 129) : Color.FromArgb(60, 239, 68, 68));
            ExitBadge.Visibility = Visibility.Visible;
            StatusText.Text = ok ? $"Completed in {Elapsed()}" : $"Finished with problems after {Elapsed()}";
        }
        else
        {
            StatusText.Text = _stopped ? "Stopped" : "Stream ended";
        }
    }

    private string Elapsed()
    {
        TimeSpan t = DateTime.Now - _started;
        return t.TotalMinutes >= 1 ? $"{(int)t.TotalMinutes}m {t.Seconds}s" : $"{t.Seconds}s";
    }

    private void Flush()
    {
        while (_incoming.TryDequeue(out string? line))
        {
            _lines.Add(line);
            _dirty = true;
        }

        if (_lines.Count > MaxLines)
            _lines.RemoveRange(0, _lines.Count - MaxLines);

        if (!_finished)
            StatusText.Text = _paused
                ? $"Paused · {_lines.Count} lines"
                : _isJob ? $"Running… {Elapsed()} · {_lines.Count} lines" : $"Live · {_lines.Count} lines";

        if (_dirty && !_paused)
            Render();
    }

    private void Render()
    {
        _dirty = false;
        string filter = FilterBox.Text.Trim();
        IEnumerable<string> view = filter.Length == 0
            ? _lines
            : _lines.Where(l => l.Contains(filter, StringComparison.OrdinalIgnoreCase));

        StringBuilder sb = new();
        foreach (string l in view) sb.AppendLine(l);
        OutputBox.Text = sb.ToString();

        OutputBox.Select(OutputBox.Text.Length, 0);
        ScrollViewer? sv = FindScrollViewer(OutputBox);
        sv?.ChangeView(null, sv.ScrollableHeight, null, true);
    }

    private static ScrollViewer? FindScrollViewer(DependencyObject root)
    {
        int count = VisualTreeHelper.GetChildrenCount(root);
        for (int i = 0; i < count; i++)
        {
            DependencyObject child = VisualTreeHelper.GetChild(root, i);
            if (child is ScrollViewer sv) return sv;
            ScrollViewer? nested = FindScrollViewer(child);
            if (nested is not null) return nested;
        }

        return null;
    }

    private void OnFilterChanged(object sender, TextChangedEventArgs e)
    {
        _dirty = true;
        if (!_paused) Render();
    }

    private void OnClearClick(object sender, RoutedEventArgs e)
    {
        _lines.Clear();
        OutputBox.Text = string.Empty;
    }

    private void OnPauseClick(ContentDialog sender, ContentDialogButtonClickEventArgs args)
    {
        args.Cancel = true;
        _paused = !_paused;
        PrimaryButtonText = _paused ? "Resume" : "Pause";
        if (!_paused) Render();
    }

    private void OnCopyClick(ContentDialog sender, ContentDialogButtonClickEventArgs args)
    {
        args.Cancel = true;
        ClipboardHelper.Copy(string.Join(Environment.NewLine, _lines));
        StatusText.Text = "Copied to clipboard";
    }

    private void OnCloseClick(ContentDialog sender, ContentDialogButtonClickEventArgs args) => StopStream();
}
