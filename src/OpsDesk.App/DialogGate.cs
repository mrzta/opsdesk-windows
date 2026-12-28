using System.Runtime.InteropServices;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace OpsDesk.App;

// DialogGate.ShowAsync(dialog, ct, maxWait): UI-thread only. Queues modal ContentDialogs one at a time (WinUI allows one per window).
// Returns ContentDialogResult.None if ct fires or maxWait elapses before the dialog could open; ct also hides an open dialog.
// IsOpen is true while a gated dialog is showing (used to ignore Ctrl+K). Retries when WinUI reports 0x80000019 ("already open").
public static class DialogGate
{
    private const int DialogAlreadyOpen = unchecked((int)0x80000019);
    private static readonly SemaphoreSlim Gate = new(1, 1);

    public static bool IsOpen => Gate.CurrentCount == 0;

    public static async Task<ContentDialogResult> ShowAsync(ContentDialog dialog, CancellationToken ct = default, TimeSpan? maxWait = null)
    {
        DateTime deadline = maxWait is { } w ? DateTime.UtcNow + w : DateTime.MaxValue;
        try
        {
            if (maxWait is { } wait)
            {
                if (!await Gate.WaitAsync(wait, ct)) return ContentDialogResult.None;
            }
            else
            {
                await Gate.WaitAsync(ct);
            }
        }
        catch (OperationCanceledException)
        {
            return ContentDialogResult.None;
        }

        try
        {
            using CancellationTokenRegistration hide = ct.Register(() =>
            {
                try { dialog.DispatcherQueue?.TryEnqueue(() => { try { dialog.Hide(); } catch { /* already closed */ } }); } catch { }
            });

            // A dialog opens outside the page, so it follows Windows instead of the theme chosen in OpsDesk unless it is told.
            if (dialog.XamlRoot?.Content is FrameworkElement root) dialog.RequestedTheme = root.ActualTheme;

            while (true)
            {
                if (ct.IsCancellationRequested) return ContentDialogResult.None;
                try
                {
                    return await dialog.ShowAsync();
                }
                catch (COMException ex) when (ex.HResult == DialogAlreadyOpen)
                {
                    // A dialog that did not use the gate is still open: wait for it to close.
                    if (DateTime.UtcNow >= deadline) return ContentDialogResult.None;
                    try { await Task.Delay(200, ct); }
                    catch (OperationCanceledException) { return ContentDialogResult.None; }
                }
            }
        }
        finally
        {
            Gate.Release();
        }
    }
}
