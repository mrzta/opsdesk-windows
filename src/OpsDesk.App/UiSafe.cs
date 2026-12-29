using OpsDesk.Core.Logging;

namespace OpsDesk.App;

/// <summary>
/// Guard for UI event handlers. Convert <c>async void Foo(...) { body }</c> to
/// <c>void Foo(...) =&gt; UiSafe.Fire(FooCore(...), nameof(Foo)); async Task FooCore(...) { body }</c>
/// so a failure is logged with the handler name instead of reaching the global crash handler.
/// </summary>
internal static class UiSafe
{
    public static async void Fire(Task work, string handler)
    {
        try
        {
            await work;
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex)
        {
            AppLog.Error("UI", LogEvents.Unhandled, $"Handler '{handler}' failed: {ex.Message}", ex);
            try { App.MainWindowInstance?.ShowProblem(Views.PageKit.Why(ex)); }
            catch (Exception) { /* the window is closing */ }
        }
    }
}
