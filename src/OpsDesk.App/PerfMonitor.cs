using System.Diagnostics;
using Microsoft.UI.Dispatching;
using OpsDesk.Core.Logging;

namespace OpsDesk.App;

/// <summary>
/// Lightweight UI health probes. The stall watchdog logs whenever the UI thread was blocked for a noticeable time
/// (with the page that was showing). Setting OPSDESK_PERF=1 also logs managed heap / working set / CPU every 10 s.
/// </summary>
public static class PerfMonitor
{
    private const int TickMs = 200;
    private const int StallLogThresholdMs = 250;
    private static DispatcherQueueTimer? _stallTimer;
    private static long _lastTick;
    private static Timer? _resourceTimer;
    private static TimeSpan _lastCpu;
    private static long _lastCpuAt;

    public static bool Enabled => Environment.GetEnvironmentVariable("OPSDESK_PERF") is "1" or "tour";

    public static Func<string?>? CurrentPage { get; set; }

    [System.Runtime.InteropServices.DllImport("user32.dll")] private static extern IntPtr GetForegroundWindow();
    [System.Runtime.InteropServices.DllImport("user32.dll")] private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint pid);

    // Background windows get timer-coalesced by Windows, which would look like stalls; only report while the user can see it.
    private static bool IsForeground() =>
        GetWindowThreadProcessId(GetForegroundWindow(), out uint pid) != 0 && pid == (uint)Environment.ProcessId;

    private static readonly List<WeakReference> Tracked = new();

    /// <summary>Remembers a page so the resource log can report how many instances survive a full GC (leak check).</summary>
    public static void Track(object? page)
    {
        if (page is null || !Enabled) return;
        lock (Tracked)
        {
            if (!Tracked.Any(w => ReferenceEquals(w.Target, page))) Tracked.Add(new WeakReference(page));
        }
    }

    private static string LivePages()
    {
        GC.Collect(); GC.WaitForPendingFinalizers(); GC.Collect();
        lock (Tracked)
        {
            Tracked.RemoveAll(w => !w.IsAlive);
            return string.Join(",", Tracked.GroupBy(w => w.Target!.GetType().Name).Select(g => $"{g.Key}x{g.Count()}"));
        }
    }

    public static void Start(DispatcherQueue queue)
    {
        _lastTick = Stopwatch.GetTimestamp();
        _stallTimer = queue.CreateTimer();
        _stallTimer.Interval = TimeSpan.FromMilliseconds(TickMs);
        _stallTimer.Tick += (_, _) =>
        {
            long now = Stopwatch.GetTimestamp();
            double lateMs = Stopwatch.GetElapsedTime(_lastTick, now).TotalMilliseconds - TickMs;
            _lastTick = now;
            if (lateMs >= StallLogThresholdMs && IsForeground())
                AppLog.Info("Perf", LogEvents.ActionFailed, $"UI thread stalled ~{lateMs:F0} ms (page: {CurrentPage?.Invoke() ?? "?"})");
        };
        _stallTimer.Start();

        if (Enabled)
        {
            _lastCpu = Process.GetCurrentProcess().TotalProcessorTime;
            _lastCpuAt = Stopwatch.GetTimestamp();
            _resourceTimer = new Timer(_ => LogResources(), null, TimeSpan.FromSeconds(10), TimeSpan.FromSeconds(10));
        }
    }

    private static void LogResources()
    {
        try
        {
            using Process p = Process.GetCurrentProcess();
            long managed = GC.GetTotalMemory(false);
            double cpuPct = (p.TotalProcessorTime - _lastCpu).TotalMilliseconds / Stopwatch.GetElapsedTime(_lastCpuAt).TotalMilliseconds * 100;
            _lastCpu = p.TotalProcessorTime;
            _lastCpuAt = Stopwatch.GetTimestamp();
            AppLog.Info("Perf", LogEvents.ActionFailed,
                $"Resources: managed {managed / 1048576} MB, working set {p.WorkingSet64 / 1048576} MB, cpu {cpuPct:F1}%, handles {p.HandleCount}, threads {p.Threads.Count}, gen2 {GC.CollectionCount(2)}, page {CurrentPage?.Invoke() ?? "?"}, live pages [{LivePages()}]");
        }
        catch { }
    }
}
