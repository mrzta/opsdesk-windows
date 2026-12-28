using Microsoft.UI.Dispatching;
using Windows.ApplicationModel.DataTransfer;

namespace OpsDesk.App.Views;

/// <summary>Central clipboard writer. Secret copies stay out of Windows clipboard history / cloud sync and are cleared after a delay if still unchanged.</summary>
public static class ClipboardHelper
{
    public static readonly TimeSpan SecretLifetime = TimeSpan.FromSeconds(30);

    private static DispatcherQueueTimer? _timer;
    private static string? _pending;

    public static void Copy(string text, bool isSecret = true)
    {
        var dp = new DataPackage();
        dp.SetText(text);
        if (!isSecret)
        {
            Clipboard.SetContent(dp);
            return;
        }

        Clipboard.SetContentWithOptions(dp, new ClipboardContentOptions { IsAllowedInHistory = false, IsRoamable = false });
        ScheduleClear(text);
    }

    private static void ScheduleClear(string text)
    {
        DispatcherQueue? queue = DispatcherQueue.GetForCurrentThread();
        if (queue is null) return;
        _pending = text;
        _timer?.Stop();
        _timer = queue.CreateTimer();
        _timer.Interval = SecretLifetime;
        _timer.IsRepeating = false;
        _timer.Tick += async (t, _) =>
        {
            t.Stop();
            await ClearIfUnchangedAsync();
        };
        _timer.Start();
    }

    /// <summary>Clears our secret from the clipboard now (also called on app exit).</summary>
    public static async Task ClearIfUnchangedAsync()
    {
        string? secret = _pending;
        _pending = null;
        if (secret is null) return;
        try
        {
            DataPackageView view = Clipboard.GetContent();
            if (view.Contains(StandardDataFormats.Text) && await view.GetTextAsync() == secret) Clipboard.Clear();
        }
        catch { }
    }
}
