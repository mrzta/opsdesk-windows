using System.Runtime.InteropServices;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using OpsDesk.Core.Logging;
using Windows.Graphics;
using WinRT.Interop;

namespace OpsDesk.App;

/// <summary>What a prompt shows: the body element, an optional control to focus, and how to read the answer on "primary".</summary>
public sealed class PromptParts<T>
{
    public required UIElement Body { get; init; }
    public Control? Focus { get; init; }
    public required Func<T> Read { get; init; }
}

// Interactive credential/host-key prompts live in their own small owned window instead of a ContentDialog, so they
// never compete with a modal dialog (DialogGate / the single ContentDialog slot) that is itself waiting on the SSH
// operation that raised the prompt. Prompts are serialised; ct cancellation closes the window and yields `fallback`.
public static class PromptWindow
{
    private const int GwlpHwndParent = -8;
    private static readonly SemaphoreSlim Gate = new(1, 1);

    public static async Task<T> ShowAsync<T>(
        string title,
        Func<PromptParts<T>> build,
        string primaryText,
        string closeText,
        bool primaryIsDefault,
        T fallback,
        CancellationToken ct,
        int widthDip = 460,
        int heightDip = 280,
        TimeSpan? maxWait = null,
        Func<T>? onDecline = null)
    {
        if (ct.IsCancellationRequested) return fallback;
        try
        {
            if (maxWait is { } wait)
            {
                if (!await Gate.WaitAsync(wait, ct).ConfigureAwait(false)) return fallback;
            }
            else
            {
                await Gate.WaitAsync(ct).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
            return fallback;
        }

        try
        {
            MainWindow? owner = App.MainWindowInstance;
            if (owner is null || ct.IsCancellationRequested) return fallback;

            TaskCompletionSource<T> result = new(TaskCreationOptions.RunContinuationsAsynchronously);
            TaskCompletionSource closed = new(TaskCreationOptions.RunContinuationsAsynchronously);
            Window? window = null;

            bool queued = owner.DispatcherQueue.TryEnqueue(() =>
            {
                try
                {
                    window = Create(owner, title, build, primaryText, closeText, primaryIsDefault, fallback, onDecline, result, closed, widthDip, heightDip);
                    // ct fired while the window was being built.
                    if (result.Task.IsCompleted) window.Close();
                }
                catch (Exception ex)
                {
                    AppLog.Warn("Prompt", LogEvents.ActionFailed, "Prompt window failed: " + ex.Message);
                    result.TrySetResult(fallback);
                    closed.TrySetResult();
                }
            });
            if (!queued) return fallback;

            using CancellationTokenRegistration reg = ct.Register(() =>
            {
                result.TrySetResult(fallback);
                owner.DispatcherQueue.TryEnqueue(() =>
                {
                    try { window?.Close(); } catch { /* already closed */ }
                });
            });

            T answer = await result.Task.ConfigureAwait(false);
            // Let the window finish closing before the next prompt opens.
            using CancellationTokenSource closeWait = new(TimeSpan.FromSeconds(2));
            try { await closed.Task.WaitAsync(closeWait.Token).ConfigureAwait(false); }
            catch (OperationCanceledException) { /* window didn't confirm close in time */ }
            return answer;
        }
        finally
        {
            Gate.Release();
        }
    }

    private static Window Create<T>(
        MainWindow owner,
        string title,
        Func<PromptParts<T>> build,
        string primaryText,
        string closeText,
        bool primaryIsDefault,
        T fallback,
        Func<T>? onDecline,
        TaskCompletionSource<T> result,
        TaskCompletionSource closed,
        int widthDip,
        int heightDip)
    {
        PromptParts<T> parts = build();
        Window window = new() { Title = title };

        Button primary = new() { Content = primaryText, MinWidth = 100 };
        if (Application.Current.Resources.TryGetValue("AccentButtonStyle", out object? accent) && accent is Style accentStyle)
            primary.Style = accentStyle;
        Button close = new() { Content = closeText, MinWidth = 100 };

        void Accept()
        {
            try { result.TrySetResult(parts.Read()); }
            catch (Exception ex)
            {
                AppLog.Warn("Prompt", LogEvents.ActionFailed, "Prompt read failed: " + ex.Message);
                result.TrySetResult(fallback);
            }
            window.Close();
        }

        void Decline()
        {
            result.TrySetResult(onDecline is null ? fallback : onDecline());
            window.Close();
        }

        primary.Click += (_, _) => Accept();
        close.Click += (_, _) => Decline();

        StackPanel buttons = new()
        {
            Orientation = Orientation.Horizontal,
            Spacing = 8,
            HorizontalAlignment = HorizontalAlignment.Right,
            Children = { primary, close }
        };
        StackPanel root = new()
        {
            Padding = new Thickness(24, 20, 24, 20),
            Spacing = 16,
            Children =
            {
                new TextBlock { Text = title, FontSize = 20, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold, TextWrapping = TextWrapping.Wrap },
                parts.Body,
                buttons
            }
        };
        // Parsed so the background is a live ThemeResource that follows the shell's RequestedTheme, not the OS theme.
        Grid shell = (Grid)Microsoft.UI.Xaml.Markup.XamlReader.Load(
            "<Grid xmlns='http://schemas.microsoft.com/winfx/2006/xaml/presentation' Background='{ThemeResource ApplicationPageBackgroundThemeBrush}'/>");
        if (owner.Content is FrameworkElement ownerRoot)
            shell.RequestedTheme = ownerRoot.RequestedTheme;
        shell.Children.Add(new ScrollViewer { Content = root, VerticalScrollBarVisibility = ScrollBarVisibility.Auto });
        shell.KeyDown += (_, e) =>
        {
            if (e.Key == Windows.System.VirtualKey.Escape) { e.Handled = true; Decline(); }
            else if (e.Key == Windows.System.VirtualKey.Enter && primaryIsDefault && e.OriginalSource is not Button) { e.Handled = true; Accept(); }
        };
        shell.Loaded += (_, _) => (parts.Focus ?? (Control)(primaryIsDefault ? primary : close)).Focus(FocusState.Programmatic);
        window.Content = shell;

        window.Closed += (_, _) =>
        {
            result.TrySetResult(fallback);
            closed.TrySetResult();
        };

        IntPtr ownerHwnd = WindowNative.GetWindowHandle(owner);
        IntPtr hwnd = WindowNative.GetWindowHandle(window);
        AppWindow appWindow = window.AppWindow;

        try
        {
            SetWindowLongPtrW(hwnd, GwlpHwndParent, ownerHwnd);
            OverlappedPresenter presenter = OverlappedPresenter.CreateForDialog();
            presenter.IsModal = true;
            appWindow.SetPresenter(presenter);
        }
        catch (Exception ex)
        {
            AppLog.Warn("Prompt", LogEvents.ActionFailed, "Modal prompt presenter unavailable: " + ex.Message);
            if (appWindow.Presenter is OverlappedPresenter p)
            {
                p.IsAlwaysOnTop = true;
                p.IsMaximizable = false;
                p.IsMinimizable = false;
                p.IsResizable = false;
            }
        }

        double scale = Math.Max(1.0, GetDpiForWindow(hwnd) / 96.0);
        SizeInt32 size = new((int)(widthDip * scale), (int)(heightDip * scale));
        appWindow.Resize(size);

        RectInt32 area;
        if (owner.AppWindow.IsVisible && owner.AppWindow.Presenter is not OverlappedPresenter { State: OverlappedPresenterState.Minimized })
            area = new RectInt32(owner.AppWindow.Position.X, owner.AppWindow.Position.Y, owner.AppWindow.Size.Width, owner.AppWindow.Size.Height);
        else
            area = DisplayArea.GetFromWindowId(appWindow.Id, DisplayAreaFallback.Primary).WorkArea;
        appWindow.Move(new PointInt32(area.X + Math.Max(0, (area.Width - size.Width) / 2), area.Y + Math.Max(0, (area.Height - size.Height) / 2)));

        if (!owner.AppWindow.IsVisible) owner.AppWindow.Show();
        window.Activate();
        return window;
    }

    [DllImport("user32.dll", EntryPoint = "SetWindowLongPtrW")]
    private static extern IntPtr SetWindowLongPtrW(IntPtr hWnd, int nIndex, IntPtr dwNewLong);

    [DllImport("user32.dll")]
    private static extern uint GetDpiForWindow(IntPtr hWnd);
}
