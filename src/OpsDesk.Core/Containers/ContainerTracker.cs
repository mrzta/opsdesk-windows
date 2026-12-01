namespace OpsDesk.Core.Containers;

public enum ContainerSeverity { Info, Warning, Critical }

public sealed record ContainerIssue(string ContainerName, string Kind, ContainerSeverity Severity, string Detail);

/// <summary>Short in-memory per-host history: sparkline samples (30 min), restart-count deltas and unhealthy-since.</summary>
public sealed class ContainerTracker
{
    public static readonly TimeSpan HistoryWindow = TimeSpan.FromMinutes(30);
    public static readonly TimeSpan LoopWindow = TimeSpan.FromMinutes(10);
    public const int LoopRestarts = 3;

    private readonly object _gate = new();
    private readonly Dictionary<string, List<(DateTimeOffset At, double Cpu, long Mem, long Net, long Blk)>> _samples = new();
    private readonly Dictionary<string, List<(DateTimeOffset At, int Restarts)>> _restarts = new();
    private readonly Dictionary<string, DateTimeOffset> _unhealthySince = new();

    public void Record(ContainerInventory inv, DateTimeOffset now)
    {
        if (!inv.Ok) return;
        lock (_gate)
        {
            var live = new HashSet<string>();
            foreach (ContainerInfo c in inv.Containers)
            {
                live.Add(c.Name);
                if (inv.StatFor(c) is { } s)
                {
                    List<(DateTimeOffset, double, long, long, long)> list = Get(_samples, c.Name);
                    list.Add((now, ContainerMath.CpuOfHost(s.CpuPercent, inv.Host.Cores), s.MemBytes, s.NetRxBytes + s.NetTxBytes, s.BlockReadBytes + s.BlockWriteBytes));
                    list.RemoveAll(x => now - x.Item1 > HistoryWindow);
                }

                List<(DateTimeOffset, int)> r = Get(_restarts, c.Name);
                r.Add((now, c.RestartCount));
                r.RemoveAll(x => now - x.Item1 > LoopWindow + TimeSpan.FromMinutes(1));

                if (c.Health == ContainerHealth.Unhealthy) _unhealthySince.TryAdd(c.Name, now);
                else _unhealthySince.Remove(c.Name);
            }

            foreach (string gone in _samples.Keys.Where(k => !live.Contains(k)).ToList())
            {
                _samples.Remove(gone);
                _restarts.Remove(gone);
                _unhealthySince.Remove(gone);
            }
        }
    }

    public IReadOnlyList<double> CpuHistory(string name)
    {
        lock (_gate) return _samples.TryGetValue(name, out var l) ? l.Select(x => x.Cpu).ToList() : [];
    }

    public IReadOnlyList<double> MemHistory(string name)
    {
        lock (_gate) return _samples.TryGetValue(name, out var l) ? l.Select(x => (double)x.Mem).ToList() : [];
    }

    /// <summary>Cumulative net (rx+tx) and block (read+write) byte counters per sample; charts derive rates from deltas.</summary>
    public IReadOnlyList<(DateTimeOffset At, long Net, long Block)> IoHistory(string name)
    {
        lock (_gate) return _samples.TryGetValue(name, out var l) ? l.Select(x => (x.At, x.Net, x.Blk)).ToList() : [];
    }

    public IReadOnlyList<DateTimeOffset> SampleTimes(string name)
    {
        lock (_gate) return _samples.TryGetValue(name, out var l) ? l.Select(x => x.At).ToList() : [];
    }

    /// <summary>Restarts seen inside the loop window (counter delta), or the container is mid-restart with a high lifetime count.</summary>
    public bool IsRestartLoop(ContainerInfo c, DateTimeOffset now)
    {
        lock (_gate)
        {
            if (_restarts.TryGetValue(c.Name, out var r))
            {
                var inWindow = r.Where(x => now - x.At <= LoopWindow).ToList();
                if (inWindow.Count > 0 && c.RestartCount - inWindow.Min(x => x.Restarts) >= LoopRestarts) return true;
            }
        }

        return c.State == ContainerRunState.Restarting && c.RestartCount >= LoopRestarts;
    }

    public TimeSpan? UnhealthyFor(string name, DateTimeOffset now)
    {
        lock (_gate) return _unhealthySince.TryGetValue(name, out var t) ? now - t : null;
    }

    private static List<T> Get<T>(Dictionary<string, List<T>> d, string key)
    {
        if (!d.TryGetValue(key, out var l)) d[key] = l = [];
        return l;
    }
}

/// <summary>Maps container state to attention. Updates available are a badge only and never produce an issue.</summary>
public static class ContainerAssessment
{
    private static readonly HashSet<int> DeliberateStopCodes = [0, 137, 143];

    public static readonly TimeSpan UnhealthyEscalation = TimeSpan.FromMinutes(10);

    public static IReadOnlyList<ContainerIssue> Assess(ContainerInventory inv, ContainerTracker tracker, DateTimeOffset now)
    {
        var list = new List<ContainerIssue>();
        if (inv.Error == InventoryError.NeedsElevation)
        {
            list.Add(new ContainerIssue("", "needs-elevation", ContainerSeverity.Warning, "Containers can't be read: the SSH user has no access to the container engine."));
            return list;
        }

        foreach (ContainerInfo c in inv.Containers)
        {
            if (c.OomKilled)
                list.Add(new ContainerIssue(c.Name, "oom", ContainerSeverity.Critical, $"{c.Name} was killed for running out of memory."));
            if (tracker.IsRestartLoop(c, now))
                list.Add(new ContainerIssue(c.Name, "restart-loop", ContainerSeverity.Critical, $"{c.Name} restarted {c.RestartCount} times and keeps restarting."));
            else if (c.State is ContainerRunState.Exited or ContainerRunState.Dead && c.ExitCode != 0 && !DeliberateStopCodes.Contains(c.ExitCode))
                list.Add(new ContainerIssue(c.Name, "exited", c.ExpectsToRun ? ContainerSeverity.Critical : ContainerSeverity.Warning,
                    $"{c.Name} exited with code {c.ExitCode}."));

            if (c.Health == ContainerHealth.Unhealthy)
            {
                bool long_ = tracker.UnhealthyFor(c.Name, now) is { } t && t >= UnhealthyEscalation;
                list.Add(new ContainerIssue(c.Name, "unhealthy", long_ ? ContainerSeverity.Critical : ContainerSeverity.Warning,
                    $"{c.Name} is failing its health check."));
            }
        }

        return list;
    }

    /// <summary>Only issues that should drive Fleet attention and notifications (Info never does).</summary>
    public static (int Critical, int Warning) Counts(IEnumerable<ContainerIssue> issues) =>
        (issues.Count(i => i.Severity == ContainerSeverity.Critical), issues.Count(i => i.Severity == ContainerSeverity.Warning));
}

public sealed record ContainerStack(string Name, IReadOnlyList<ContainerInfo> Members)
{
    public bool IsUngrouped => Name.Length == 0;
    public int Running => Members.Count(m => m.State == ContainerRunState.Running);
    public string Aggregate => Running == Members.Count ? $"{Running}/{Members.Count} running" : $"{Running}/{Members.Count} running ▲";
    public string WorkingDir => Members.Select(m => m.WorkingDir).FirstOrDefault(d => d.Length > 0) ?? "";
}

public static class ContainerGrouping
{
    /// <summary>Stacks by compose project (alphabetical), standalone containers last as one ungrouped stack.</summary>
    public static IReadOnlyList<ContainerStack> Stacks(IEnumerable<ContainerInfo> containers)
    {
        List<ContainerInfo> all = containers.ToList();
        var result = all.Where(c => c.HasStack).GroupBy(c => c.Project, StringComparer.Ordinal)
            .OrderBy(g => g.Key, StringComparer.OrdinalIgnoreCase)
            .Select(g => new ContainerStack(g.Key, g.ToList())).ToList();
        List<ContainerInfo> loose = all.Where(c => !c.HasStack).ToList();
        if (loose.Count > 0) result.Add(new ContainerStack("", loose));
        return result;
    }

    /// <summary>Problems first, then by name.</summary>
    public static int ProblemRank(ContainerInfo c, bool loop) =>
        c.OomKilled || loop ? 0
        : c.State is ContainerRunState.Exited or ContainerRunState.Dead && c.ExitCode != 0 ? 1
        : c.Health == ContainerHealth.Unhealthy ? 2
        : c.State == ContainerRunState.Running ? 4 : 3;
}
