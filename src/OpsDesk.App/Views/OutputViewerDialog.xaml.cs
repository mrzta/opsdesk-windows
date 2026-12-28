using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using OpsDesk.Core.Abstractions;
using Windows.ApplicationModel.DataTransfer;
using Windows.UI;

namespace OpsDesk.App.Views;

public sealed partial class OutputViewerDialog : ContentDialog
{
    private readonly Func<CancellationToken, Task<CommandExecutionResult>> _executor;
    private CancellationTokenSource? _cts;
    private bool _closed;
    private bool _isRunning;

    public CommandExecutionResult? LastResult { get; private set; }

    /// <summary>Re-run repeats the command without a new confirmation, so only read-only callers may enable it.</summary>
    public bool AllowRerun
    {
        get => !string.IsNullOrEmpty(PrimaryButtonText);
        set => PrimaryButtonText = value ? "Re-run" : string.Empty;
    }

    public new Task<ContentDialogResult> ShowAsync() => DialogGate.ShowAsync(this);

    public OutputViewerDialog(string title, Func<Task<CommandExecutionResult>> executor)
        : this(title, _ => executor())
    {
    }

    /// <summary>The token is cancelled when the dialog closes so a pending credential prompt never outlives it.</summary>
    public OutputViewerDialog(string title, Func<CancellationToken, Task<CommandExecutionResult>> executor)
    {
        _executor = executor;
        InitializeComponent();
        AllowRerun = false;
        Title = title;
        Loaded += OnLoaded;
        Closed += (_, _) =>
        {
            _closed = true;
            try { _cts?.Cancel(); } catch (ObjectDisposedException) { }
        };
    }

    private void OnLoaded(object sender, RoutedEventArgs e) => UiSafe.Fire(OnLoadedCore(sender, e), nameof(OnLoaded));

    private async Task OnLoadedCore(object sender, RoutedEventArgs e)
    {
        Loaded -= OnLoaded;
        await ExecuteAsync();
    }

    private async Task ExecuteAsync()
    {
        if (_isRunning) return;
        _isRunning = true;
        IsPrimaryButtonEnabled = false;
        BusyRing.IsActive = true;
        BusyRing.Visibility = Visibility.Visible;
        ExitBadge.Visibility = Visibility.Collapsed;
        BusyBar.Visibility = Visibility.Visible;
        BusyBar.IsIndeterminate = true;
        StatusText.Text = "Running… 0s";
        OutputBox.Text = string.Empty;

        DateTime started = DateTime.Now;
        DispatcherTimer ticker = new() { Interval = TimeSpan.FromSeconds(1) };
        ticker.Tick += (_, _) =>
        {
            TimeSpan t = DateTime.Now - started;
            StatusText.Text = t.TotalMinutes >= 1 ? $"Running… {(int)t.TotalMinutes}m {t.Seconds}s" : $"Running… {t.Seconds}s";
        };
        ticker.Start();

        using CancellationTokenSource cts = new();
        _cts = cts;
        try
        {
            CommandExecutionResult result = await _executor(cts.Token);
            if (_closed) return;
            LastResult = result;

            string output = result.CombinedOutput;
            OutputBox.Text = string.IsNullOrWhiteSpace(output)
                ? "(Command completed with no output)"
                : output;

            StatusText.Text = result.Success
                ? $"Completed in {result.DurationMs} ms"
                : $"Exited with code {result.ExitCode} ({result.DurationMs} ms)";

            ExitBadgeText.Text = result.Success ? $"EXIT 0 · {result.DurationMs} ms" : $"EXIT {result.ExitCode}";
            ExitBadge.Background = new SolidColorBrush(result.Success
                ? Color.FromArgb(60, 16, 185, 129)
                : Color.FromArgb(60, 239, 68, 68));
            ExitBadge.Visibility = Visibility.Visible;
        }
        catch (Exception ex)
        {
            StatusText.Text = "Execution failed";
            OutputBox.Text = ex.ToString();
            ExitBadgeText.Text = "Error";
            ExitBadge.Background = new SolidColorBrush(Color.FromArgb(60, 239, 68, 68));
            ExitBadge.Visibility = Visibility.Visible;
        }
        finally
        {
            _cts = null;
            ticker.Stop();
            BusyBar.IsIndeterminate = false;
            BusyBar.Visibility = Visibility.Collapsed;
            BusyRing.IsActive = false;
            BusyRing.Visibility = Visibility.Collapsed;
            IsPrimaryButtonEnabled = true;
            _isRunning = false;
        }
    }

    private void OnRerunClick(ContentDialog sender, ContentDialogButtonClickEventArgs args) => UiSafe.Fire(OnRerunClickCore(sender, args), nameof(OnRerunClick));

    private async Task OnRerunClickCore(ContentDialog sender, ContentDialogButtonClickEventArgs args)
    {
        args.Cancel = true;
        await ExecuteAsync();
    }

    private void OnCopyClick(ContentDialog sender, ContentDialogButtonClickEventArgs args)
    {
        args.Cancel = true;
        ClipboardHelper.Copy(OutputBox.Text ?? string.Empty);
        StatusText.Text = "Copied output to clipboard";
    }
}
