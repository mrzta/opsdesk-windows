using System.Diagnostics;
using System.Reflection;
using System.Security.AccessControl;
using System.Security.Principal;
using OpsDesk.Core.Logging;

namespace OpsDesk.App;

/// <summary>
/// Keeps one OpsDesk per user (across sessions such as console + RDP). A second launch of the same or an older build
/// shows the running window. A newer build asks the running one to quit, waits, and takes over, so two copies never
/// poll hosts or write the same JSON files. The running build's version is recorded in instance.txt.
/// </summary>
public static class SingleInstance
{
    private static readonly string Suffix = UserSuffix();
    private static readonly string MutexName = $@"Global\OpsDesk.SingleInstance.{Suffix}";
    private static readonly string ShowEventName = $@"Global\OpsDesk.Show.{Suffix}";
    private static readonly string QuitEventName = $@"Global\OpsDesk.Quit.{Suffix}";

    private static Mutex? _mutex;
    private static EventWaitHandle? _showEvent;
    private static EventWaitHandle? _quitEvent;

    private static string InstanceFile => Path.Combine(OpsDesk.Core.AppDataPaths.Root, "instance.txt");

    private static string UserSuffix()
    {
        // An explicit suffix keeps isolated UI/screenshot runs from stealing the user's normal instance.
        string? isolated = Environment.GetEnvironmentVariable("OPSDESK_INSTANCE_SUFFIX");
        if (!string.IsNullOrWhiteSpace(isolated)) return isolated.Trim();
        try { return WindowsIdentity.GetCurrent().User?.Value ?? Environment.UserName; }
        catch { return Environment.UserName; }
    }

    // Resolved here (not via App statics) because Main runs before the Application and its service initialisers exist.
    private static readonly Lazy<Version> OwnVersionLazy = new(() =>
    {
        try
        {
            if (PackagedPaths.IsPackaged)
            {
                var pv = Windows.ApplicationModel.Package.Current.Id.Version;
                return new Version(pv.Major, pv.Minor, pv.Build, pv.Revision);
            }
        }
        catch { /* fall back to the assembly version */ }

        return typeof(SingleInstance).Assembly.GetName().Version ?? new Version(0, 0);
    });

    internal static Version OwnVersion => OwnVersionLazy.Value;

    /// <summary>Returns true when this process should run; false when an existing instance was handled and we should exit.</summary>
    public static bool Claim(bool background)
    {
        try
        {
            // Explicit ACL: an elevated copy would otherwise own objects a normal-integrity launch of the same user cannot open.
            SecurityIdentifier? sid = WindowsIdentity.GetCurrent().User;
            _mutex = CreateMutex(sid);
            // The events exist before the window does, so a signal sent during startup is not lost.
            _showEvent = CreateEvent(ShowEventName, sid);
            _quitEvent = CreateEvent(QuitEventName, sid);

            if (TryTakeMutex(0))
            {
                // Builds from before the mutex existed run unguarded and cannot be asked to quit; clean them up once.
                string marker = Path.Combine(Path.GetDirectoryName(InstanceFile)!, "legacy-cleaned");
                if (!File.Exists(marker))
                {
                    TerminateOtherProcesses();
                    Directory.CreateDirectory(Path.GetDirectoryName(marker)!);
                    File.WriteAllText(marker, "");
                }
                WriteInstanceFile();
                return true;
            }

            Version? running = ReadRunningVersion();
            if (running is null || OwnVersion > running)
            {
                // Newer build: ask the running one to quit. A build without the quit listener is terminated after a grace period.
                _quitEvent.Set();
                if (TryTakeMutex(10_000) || (running is null && TerminateOtherProcesses() && TryTakeMutex(5_000)))
                {
                    _quitEvent.Reset(); // don't let our own quit listener see the request we just sent
                    WriteInstanceFile();
                    return true;
                }
                AppLog.Warn("Lifecycle", LogEvents.AppStarted, "Could not take over from the running OpsDesk instance; showing it instead.");
            }

            // A background (--tray) launch must not pop open a window the user has hidden.
            if (!background) _showEvent.Set();
            return false;
        }
        catch (UnauthorizedAccessException ex) when (ReadRunningVersion() is not null)
        {
            // A live instance we cannot signal (e.g. started elevated): never run a second copy.
            AppLog.Warn("Lifecycle", LogEvents.AppStarted, "OpsDesk is already running with different privileges and cannot be signalled; close it first. " + ex.Message);
            return false;
        }
        catch (Exception ex)
        {
            AppLog.Warn("Lifecycle", LogEvents.AppStarted, "Single-instance check failed, starting anyway: " + ex.Message);
            return true; // never block startup because of a naming or permission problem
        }
    }

    private static Mutex CreateMutex(SecurityIdentifier? sid)
    {
        if (sid is null) return new Mutex(false, MutexName);
        var sec = new MutexSecurity();
        sec.AddAccessRule(new MutexAccessRule(sid, MutexRights.FullControl, AccessControlType.Allow));
        return MutexAcl.Create(false, MutexName, out _, sec);
    }

    private static EventWaitHandle CreateEvent(string name, SecurityIdentifier? sid)
    {
        if (sid is null) return new EventWaitHandle(false, EventResetMode.AutoReset, name);
        var sec = new EventWaitHandleSecurity();
        sec.AddAccessRule(new EventWaitHandleAccessRule(sid, EventWaitHandleRights.FullControl, AccessControlType.Allow));
        return EventWaitHandleAcl.Create(false, EventResetMode.AutoReset, name, out _, sec);
    }

    private static bool TryTakeMutex(int timeoutMs)
    {
        try { return _mutex!.WaitOne(timeoutMs); }
        catch (AbandonedMutexException) { return true; } // previous owner died; we own it now
    }

    // Only our own staged copies are ever killed: other users' and Store-packaged instances are left alone.
    private static bool TerminateOtherProcesses()
    {
        bool any = false;
        try
        {
            int self = Environment.ProcessId;
            string stagingRoot = Path.Combine(OpsDesk.Core.AppDataPaths.Root, "bin") + Path.DirectorySeparatorChar;
            foreach (Process p in Process.GetProcessesByName("OpsDesk"))
            {
                using (p)
                {
                    if (p.Id == self) continue;
                    try
                    {
                        string? path = p.MainModule?.FileName;
                        if (path is null || !path.StartsWith(stagingRoot, StringComparison.OrdinalIgnoreCase)) continue;
                        p.Kill(); p.WaitForExit(3000); any = true;
                    }
                    catch (Exception ex) { AppLog.Warn("Lifecycle", LogEvents.AppStopped, $"Could not stop old OpsDesk process {p.Id}: {ex.Message}"); }
                }
            }
        }
        catch (Exception ex) { AppLog.Warn("Lifecycle", LogEvents.AppStopped, "Could not enumerate OpsDesk processes: " + ex.Message); }
        return any;
    }

    private static void WriteInstanceFile()
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(InstanceFile)!);
            long started = Process.GetCurrentProcess().StartTime.ToUniversalTime().Ticks;
            File.WriteAllText(InstanceFile, $"{Environment.ProcessId} {OwnVersion} {started}");
            AppDomain.CurrentDomain.ProcessExit += (_, _) => RemoveInstanceFile();
        }
        catch (Exception ex) { AppLog.Warn("Lifecycle", LogEvents.ActionFailed, "Could not write instance.txt: " + ex.Message); }
    }

    private static void RemoveInstanceFile()
    {
        try
        {
            string[] parts = File.ReadAllText(InstanceFile).Split(' ');
            if (parts.Length > 0 && parts[0] == Environment.ProcessId.ToString()) File.Delete(InstanceFile);
        }
        catch { /* best effort on exit */ }
    }

    // Trusts the file only if that PID is still the same process (start time matches), not a recycled PID.
    private static Version? ReadRunningVersion()
    {
        try
        {
            string[] parts = File.ReadAllText(InstanceFile).Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length != 3 || !int.TryParse(parts[0], out int pid) || !Version.TryParse(parts[1], out Version? v) || !long.TryParse(parts[2], out long ticks)) return null;
            using Process p = Process.GetProcessById(pid); // throws if that process is gone
            return Math.Abs(p.StartTime.ToUniversalTime().Ticks - ticks) < TimeSpan.TicksPerSecond ? v : null;
        }
        catch { return null; }
    }

    public static void StartListening(Action onShowRequested, Action onQuitRequested)
    {
        Listen(_showEvent, onShowRequested, "OpsDesk.SingleInstance.Show");
        Listen(_quitEvent, onQuitRequested, "OpsDesk.SingleInstance.Quit");
    }

    private static void Listen(EventWaitHandle? handle, Action action, string name)
    {
        if (handle is null) return;
        new Thread(() =>
        {
            try { while (handle.WaitOne()) action(); }
            catch (ObjectDisposedException) { }
        })
        { IsBackground = true, Name = name }.Start();
    }
}
