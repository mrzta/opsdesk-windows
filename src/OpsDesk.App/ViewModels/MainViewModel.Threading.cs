using Microsoft.UI.Dispatching;
using OpsDesk.Core.Logging;

namespace OpsDesk.App.ViewModels;

public sealed partial class MainViewModel
{
    private void RunOnUi(Action action)
    {
        if (_dispatcher is null || _dispatcher.HasThreadAccess)
            action();
        else
            _dispatcher.TryEnqueue(() => action());
    }

    private Task RunOnUiAsync(Action action)
    {
        if (_dispatcher is null || _dispatcher.HasThreadAccess)
        {
            action();
            return Task.CompletedTask;
        }

        TaskCompletionSource tcs = new(TaskCreationOptions.RunContinuationsAsynchronously);
        if (!_dispatcher.TryEnqueue(() =>
            {
                try
                {
                    action();
                    tcs.SetResult();
                }
                catch (Exception ex)
                {
                    // A failing UI update must not tear down the background stream that called it.
                    Log($"UI update failed: {ex.GetType().Name}: {ex.Message}{Environment.NewLine}{ex.StackTrace}");
                    tcs.TrySetResult();
                }
            }))
        {
            tcs.TrySetCanceled();
        }

        return tcs.Task;
    }

    private Task<T> RunOnUiAsync<T>(Func<T> func)
    {
        if (_dispatcher is null || _dispatcher.HasThreadAccess)
            return Task.FromResult(func());

        TaskCompletionSource<T> tcs = new(TaskCreationOptions.RunContinuationsAsynchronously);
        if (!_dispatcher.TryEnqueue(() =>
            {
                try
                {
                    tcs.SetResult(func());
                }
                catch (Exception ex)
                {
                    tcs.SetException(ex);
                }
            }))
        {
            tcs.TrySetCanceled();
        }

        return tcs.Task;
    }

    private static void Log(string message) => AppLog.Write(AppLogLevel.Debug, "Stream", 0, message);
}
