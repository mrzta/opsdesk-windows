using System.Collections.Concurrent;
using OpsDesk.Core.Logging;
using OpsDesk.Core.Security;

namespace OpsDesk.App.ViewModels;

public sealed record SecurityEntry(HostSecurityDeep Deep, DateTimeOffset At, string? Error);

/// <summary>Per-host deep security state (CrowdSec, fail2ban, sshd, keys). Read-only probes; the page refreshes it every 60 s while open.</summary>
public sealed class SecurityService
{
    private readonly ConcurrentDictionary<Guid, SecurityEntry> _state = new();
    private readonly ConcurrentDictionary<Guid, PauseWindow> _pauses = new();
    private readonly ConcurrentDictionary<Guid, bool> _busy = new();
    private readonly SemaphoreSlim _gate = new(3);

    public event Action? Changed;

    public SecurityEntry? Get(Guid hostId) => _state.TryGetValue(hostId, out SecurityEntry? e) ? e : null;

    public bool IsBusy(Guid hostId) => _busy.ContainsKey(hostId);

    public PauseWindow PauseOf(Guid hostId) =>
        _pauses.TryGetValue(hostId, out PauseWindow? p) ? p.Tick(DateTimeOffset.UtcNow) : PauseWindow.Running;

    public void SetPause(Guid hostId, PauseWindow window)
    {
        _pauses[hostId] = window;
        Changed?.Invoke();
    }

    private bool _demo;

    public void SetDemo(Guid hostId, HostSecurityDeep deep)
    {
        _demo = true;
        _state[hostId] = new SecurityEntry(deep, DateTimeOffset.UtcNow, null);
        Changed?.Invoke();
    }

    public async Task RefreshAsync(HostCardViewModel host, CancellationToken ct = default)
    {
        if (_demo || !_busy.TryAdd(host.Id, true)) return;
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var res = await Views.PageKit.Quiet(host, SecurityDeepProbe.Build(host.Config.ElevationMode), 75, ct).ConfigureAwait(false);
            _state[host.Id] = string.IsNullOrWhiteSpace(res.StdOut) && !res.Success
                ? new SecurityEntry(HostSecurityDeep.Empty, DateTimeOffset.UtcNow, string.IsNullOrWhiteSpace(res.StdErr) ? "No output from the host." : res.StdErr.Trim())
                : new SecurityEntry(SecurityDeepParser.Parse(res.StdOut), DateTimeOffset.UtcNow, null);
        }
        catch (OperationCanceledException) { }
        catch (Exception ex)
        {
            AppLog.Warn("Security", LogEvents.ActionFailed, $"Deep probe failed on {host.Name}: {ex.Message}");
            _state[host.Id] = new SecurityEntry(HostSecurityDeep.Empty, DateTimeOffset.UtcNow, ex.Message);
        }
        finally
        {
            _gate.Release();
            _busy.TryRemove(host.Id, out _);
            Changed?.Invoke();
        }
    }

    public Task RefreshAllAsync(IEnumerable<HostCardViewModel> hosts, CancellationToken ct = default) =>
        Task.WhenAll(hosts.Select(h => RefreshAsync(h, ct)));

    /// <summary>Attention issues for one host. Titles carry no addresses or user names.</summary>
    public IReadOnlyList<SecurityIntel.SecurityIssue> IssuesFor(HostCardViewModel host, DateTimeOffset now)
    {
        SecurityReport? report = App.SecurityPosture.GetReport(host.Id);
        SecuritySummary? summary = App.SecurityPosture.GetSummary(host.Id);
        SecurityEntry? e = Get(host.Id);
        HostSecurityDeep d = e?.Deep ?? HostSecurityDeep.Empty;
        IReadOnlySet<string> accepted = App.Attention.AcceptedIds(host.Id);

        int critical = 0, high = 0;
        if (report is not null)
        {
            critical = report.Findings.Count(f => f.Penalty > 0 && f.Severity == FindingSeverity.Critical && !accepted.Contains(f.Id));
            high = report.Findings.Count(f => f.Penalty > 0 && f.Severity == FindingSeverity.High && !accepted.Contains(f.Id));
        }
        else if (summary?.Findings is { } sf)
        {
            critical = sf.Count(f => f.Severity == FindingSeverity.Critical && !accepted.Contains(f.Id));
            high = sf.Count(f => f.Severity == FindingSeverity.High && !accepted.Contains(f.Id));
        }

        IReadOnlyList<int> sshPorts = report?.Facts.AllSshPorts ?? new[] { host.Config.Port };
        var ports = new List<(int, bool)>();
        if (report is not null)
            foreach (ExposureAssessment a in report.Facts.Ports.Select(p => ExposureAssessor.Assess(p, sshPorts)).Where(a => a.Level >= ExposureLevel.Warning))
                ports.Add((a.Port.Port, a.Db));

        DateTimeOffset[] times = d.Cs.Local.Select(l => l.LastSeen ?? l.FirstSeen).Where(t => t is not null).Select(t => t!.Value).ToArray();
        var input = new SecurityIntel.HostSecurityInput(
            host.Name, report is not null || summary is not null, report?.ScannedAt ?? summary?.ScannedAt, critical, high,
            PauseOf(host.Id).State == PauseState.Paused || d.Cs.EnforcementStopped,
            d.Cs.Bouncers.Select(b => (b.Name, SecurityDeepParser.IsBouncerStale(b, now))).ToList(),
            d.Cs.Installed && !d.Cs.Capi.Enrolled, d.Cs.HubOutdated, SecurityIntel.IsAttackSpike(times, now), ports);
        return SecurityIntel.BuildIssues(input, now);
    }
}
