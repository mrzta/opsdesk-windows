using Microsoft.UI.Xaml;
using OpsDesk.Core.Certificates;
using OpsDesk.Core.Logging;

namespace OpsDesk.App.ViewModels;

/// <summary>Probes the watched TLS endpoints (certs.json) in the background so expiry reaches notifications and badges even when Certs &amp; DNS is closed.</summary>
public sealed class CertWatchService
{
    public sealed record CertCheck(Guid TargetId, string Host, int Port, int? DaysLeft, CertState State, DateTimeOffset CheckedAt);

    private static readonly TimeSpan Every = TimeSpan.FromHours(6);
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromSeconds(30) };
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly Lock _lock = new();
    private Dictionary<Guid, CertCheck> _results = [];
    private bool _started;

    public int WarnDays { get; private set; } = 21;

    public IReadOnlyList<CertCheck> Snapshot()
    {
        lock (_lock) return _results.Values.ToList();
    }

    /// <summary>What the page has just seen. Without it a renewed certificate would be reported as expiring until the next round.</summary>
    public void Report(CertTarget t, CertInfo info, int warnDays)
    {
        lock (_lock) _results = new(_results) { [t.Id] = new(t.Id, t.Host, t.Port, info.DaysLeft, info.State(warnDays), DateTimeOffset.UtcNow) };
    }

    /// <summary>The certificate is not watched any more.</summary>
    public void Forget(Guid targetId)
    {
        lock (_lock)
        {
            _results = new(_results);
            _results.Remove(targetId);
        }
    }

    public void Start()
    {
        if (_started) return;
        _started = true;
        _timer.Tick += (_, _) =>
        {
            _timer.Interval = Every;
            UiSafe.Fire(CheckAllAsync(), "CertWatchTick");
        };
        _timer.Start();
    }

    public void Stop()
    {
        _timer.Stop();
        _started = false;
    }

    public async Task CheckAllAsync()
    {
        if (!await _gate.WaitAsync(0)) return;
        try
        {
            CertSettings settings = new CertSettingsStore().Load();
            WarnDays = settings.WarnDays;
            var next = new Dictionary<Guid, CertCheck>();
            foreach (CertTarget t in settings.Targets.Where(t => !string.IsNullOrWhiteSpace(t.Host)))
            {
                CertInfo info = await CertProbe.ProbeAsync(t.Host, t.Port, TimeSpan.FromSeconds(10));
                next[t.Id] = new CertCheck(t.Id, t.Host, t.Port, info.DaysLeft, info.State(settings.WarnDays), DateTimeOffset.UtcNow);
            }
            lock (_lock) _results = next;
            if (next.Count > 0) AppLog.Info("Certificates", LogEvents.ActionOk, $"Background certificate check: {next.Count} endpoint(s)");
        }
        catch (Exception ex)
        {
            AppLog.Warn("Certificates", LogEvents.ActionFailed, "Background certificate check failed: " + ex.Message);
        }
        finally
        {
            _gate.Release();
        }
    }
}
