using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using OpsDesk.Core.Logging;

namespace OpsDesk.App;

public static class Program
{
    private const string ExpectedExeName = "OpsDesk.exe";

    [STAThread]
    private static void Main(string[] args)
    {
        // WinUI finds its resources (<exe name>.pri) by the executable's file name, so a renamed download such as
        // "OpsDesk-v1.0.0-win-x64.exe" crashes at startup. Run from a correctly named per-user copy instead.
        AppLog.InitializeDefaults();
        if (RelaunchUnderExpectedName(args)) return;
        if (!SingleInstance.Claim(background: args.Contains("--tray", StringComparer.OrdinalIgnoreCase))) return;
        CleanupOldInPlaceBackup(Environment.ProcessPath);
        StartupRegistration.RepointStagedRunKey(Environment.ProcessPath);

        WinRT.ComWrappersSupport.InitializeComWrappers();
        Application.Start(p =>
        {
            SynchronizationContext.SetSynchronizationContext(new DispatcherQueueSynchronizationContext(DispatcherQueue.GetForCurrentThread()));
            _ = new App();
        });
    }

    private static bool RelaunchUnderExpectedName(string[] args)
    {
        try
        {
            string? self = Environment.ProcessPath;
            if (self is null || string.Equals(Path.GetFileName(self), ExpectedExeName, StringComparison.OrdinalIgnoreCase)) return false;

            string root = Path.Combine(OpsDesk.Core.AppDataPaths.Root, "bin");
            var src = new FileInfo(self);
            // One folder per build, so an older copy that is still running (e.g. in the tray) never locks the new one's files.
            string dir = Path.Combine(root, $"{src.Length:x}-{src.LastWriteTimeUtc.Ticks:x}");
            Directory.CreateDirectory(dir);
            string target = Path.Combine(dir, ExpectedExeName);

            if (!File.Exists(target) || new FileInfo(target).Length != src.Length)
            {
                // Unique temp name so two simultaneous launches of the same download don't clobber each other.
                string tmp = $"{target}.{Environment.ProcessId}.tmp";
                File.Copy(self, tmp, overwrite: true);
                File.Move(tmp, target, overwrite: true);
            }

            PruneOldVersions(root, dir);

            var psi = new ProcessStartInfo(target) { UseShellExecute = false, WorkingDirectory = dir };
            foreach (string a in args) psi.ArgumentList.Add(a);
            Process.Start(psi);
            return true;
        }
        catch (Exception ex)
        {
            // Falling through would start the renamed exe, which crashes without its resources; tell the user instead.
            AppLog.Error("Lifecycle", LogEvents.Unhandled, "Could not stage OpsDesk.exe for launch.", ex);
            MessageBoxW(IntPtr.Zero, "OpsDesk could not start from this file name:\n" + ex.Message + "\n\nRename the file to OpsDesk.exe and run it again.", "OpsDesk", 0x10);
            return true;
        }
    }

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int MessageBoxW(IntPtr hWnd, string text, string caption, uint type);

    private static void PruneOldVersions(string root, string keep)
    {
        try
        {
            DateTime keepCreated = Directory.GetCreationTimeUtc(keep);
            foreach (string old in Directory.GetDirectories(root))
            {
                // Only builds staged before this one; a newer build must survive an older exe being launched.
                if (string.Equals(old, keep, StringComparison.OrdinalIgnoreCase) || Directory.GetCreationTimeUtc(old) >= keepCreated) continue;
                try { Directory.Delete(old, recursive: true); }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { } // still running or locked
            }
            string legacy = Path.Combine(root, ExpectedExeName);
            if (File.Exists(legacy))
            {
                try { File.Delete(legacy); }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
            }
        }
        catch (Exception ex) { AppLog.Warn("Lifecycle", LogEvents.ActionFailed, "Cleaning old staged builds failed: " + ex.Message); }
    }

    private static void CleanupOldInPlaceBackup(string? self)
    {
        if (string.IsNullOrWhiteSpace(self)) return;
        string old = self + ".old";
        if (!File.Exists(old)) return;
        try { File.Delete(old); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }
}
