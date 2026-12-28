using Microsoft.Win32;
using Microsoft.Windows.AppLifecycle;
using OpsDesk.Core.Logging;
using Windows.ApplicationModel;

namespace OpsDesk.App;

/// <summary>Per-user "start with Windows" registration. Unpackaged builds use a Run key (launched with --tray so it starts hidden); the MSIX build uses the manifest startupTask.</summary>
public static class StartupRegistration
{
    private const string StartupTaskId = "OpsDeskStartup";
    private const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string ValueName = "OpsDesk";

    /// <summary>Synchronous; call from a background thread (it blocks on the Store API when packaged).</summary>
    public static bool IsEnabled()
    {
        if (PackagedPaths.IsPackaged)
            return Task.Run(async () => (await StartupTask.GetAsync(StartupTaskId)).State is StartupTaskState.Enabled or StartupTaskState.EnabledByPolicy).GetAwaiter().GetResult();

        using RegistryKey? key = Registry.CurrentUser.OpenSubKey(RunKey);
        return key?.GetValue(ValueName) is string;
    }

    /// <summary>Synchronous; call from a background thread (it blocks on the Store API when packaged).</summary>
    public static void SetEnabled(bool enabled)
    {
        if (PackagedPaths.IsPackaged)
        {
            // MSIX apps live under WindowsApps and must use the manifest's startupTask rather than a Run key.
            Task.Run(async () =>
            {
                StartupTask task = await StartupTask.GetAsync(StartupTaskId);
                if (enabled) await task.RequestEnableAsync();
                else task.Disable();
            }).GetAwaiter().GetResult();
            return;
        }

        using RegistryKey key = Registry.CurrentUser.CreateSubKey(RunKey);
        if (enabled && Environment.ProcessPath is { } exe) key.SetValue(ValueName, $"\"{exe}\" --tray");
        else key.DeleteValue(ValueName, throwOnMissingValue: false);
    }

    /// <summary>
    /// A portable download runs from a per-version staging folder that is pruned on the next update. If the Run key points
    /// into that area, move it to the current copy so "Start with Windows" survives updates.
    /// </summary>
    public static void RepointStagedRunKey(string? stagedExe)
    {
        try
        {
            if (stagedExe is null || PackagedPaths.IsPackaged) return;
            using RegistryKey? key = Registry.CurrentUser.OpenSubKey(RunKey, writable: true);
            if (key?.GetValue(ValueName) is not string current || !current.Contains(@"\OpsDesk\bin\", StringComparison.OrdinalIgnoreCase)) return;
            string wanted = $"\"{stagedExe}\" --tray";
            if (!string.Equals(current, wanted, StringComparison.OrdinalIgnoreCase)) key.SetValue(ValueName, wanted);
        }
        catch (Exception ex) { AppLog.Warn("Lifecycle", LogEvents.ActionFailed, "Could not update the startup entry: " + ex.Message); }
    }

    public static bool StartedHidden
    {
        get
        {
            if (Environment.GetCommandLineArgs().Contains("--tray", StringComparer.OrdinalIgnoreCase)) return true;
            if (!PackagedPaths.IsPackaged) return false;
            try { return Microsoft.Windows.AppLifecycle.AppInstance.GetCurrent().GetActivatedEventArgs().Kind == ExtendedActivationKind.StartupTask; }
            catch { return false; }
        }
    }
}
