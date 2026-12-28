using System.Collections.Concurrent;
using System.Text.Json;
using OpsDesk.Core.Abstractions;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.Logging;
using OpsDesk.Core.Security;

namespace OpsDesk.App.ViewModels;

/// <summary>
/// Scans hosts and reads their protection state. Everything it runs on its own is read-only. What the results mean is decided by the Rust core.
/// </summary>
public sealed class SecurityService
{
    /// <param name="Reading">The last state that could be read; it stays when a later attempt fails.</param>
    private sealed record Entry(JsonElement? Reading = null, string ReadError = "", string ScanError = "");

    private sealed record KnownIssues(SecurityReport? Report, SecuritySummary? Summary, Entry Entry, string Accepted, long Minute, IReadOnlyList<SecurityIssue> Issues);

    private readonly ConcurrentDictionary<Guid, Entry> _state = new();
    private readonly ConcurrentDictionary<Guid, bool> _busy = new();
    private readonly ConcurrentDictionary<Guid, KnownIssues> _issues = new();
    private readonly SemaphoreSlim _gate = new(3);

    public event Action? Changed;

    /// <summary>Demo data is shown, so nothing may reach a host.</summary>
    public bool IsDemo { get; private set; }

    public void SetDemo(Guid hostId, SecurityReport report, JsonElement reading)
    {
        IsDemo = true;
        App.SecurityPosture.Update(hostId, report);
        _state[hostId] = new(reading);
        Changed?.Invoke();
    }

    /// <summary>Everything that is known about a host, for the page and the notifications.</summary>
    public SecurityHost Describe(HostCardViewModel host)
    {
        Entry entry = _state.GetValueOrDefault(host.Id) ?? new();
        return new(host.Name, host.Config.Username, host.Config.Port, App.SecurityPosture.GetReport(host.Id), App.SecurityPosture.GetSummary(host.Id),
            entry.Reading, App.Attention.AcceptedIds(host.Id), entry.ScanError, entry.ReadError);
    }

    /// <summary>Scans the hosts and reads their protection state, three at a time.</summary>
    public Task ScanAsync(IEnumerable<HostCardViewModel> hosts) => Task.WhenAll(hosts.Select(async host =>
    {
        await _gate.WaitAsync();
        try { await ScanHostAsync(host); }
        finally { _gate.Release(); }
        await ReadHostAsync(host);
    }));

    /// <summary>Reads only the protection state: CrowdSec, fail2ban, SSH settings, keys and sudo rights.</summary>
    public Task ReadAsync(IEnumerable<HostCardViewModel> hosts) => Task.WhenAll(hosts.Select(host =>
    {
        if (host.OfflineReason is not { } offline) return ReadHostAsync(host);
        Update(host.Id, entry => entry with { ReadError = offline });
        return Task.CompletedTask;
    }));

    private async Task ScanHostAsync(HostCardViewModel host)
    {
        if (IsDemo) return;
        string error;
        try
        {
            string nonce = ProbeNonce.Generate();
            CommandExecutionResult result = await App.ViewModel.ExecuteHostCommandAsync(
                host, "Security scan", SecurityScan.Command(nonce, host.Config.ElevationMode), false, TimeSpan.FromSeconds(120));
            SecurityReport? report = SecurityScan.Read(result.StdOut, nonce, DateTimeOffset.Now);
            if (report is not null) App.SecurityPosture.Update(host.Id, report);
            error = report is null ? OpsDesk.Core.Fleet.Reachability.Explain(Reason(result)) : "";
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            error = OpsDesk.Core.Fleet.Reachability.Explain(ex.Message);
        }
        if (error.Length > 0) AppLog.Warn("Security", LogEvents.ActionFailed, $"Scan of {host.Name} failed: {error}");
        Update(host.Id, entry => entry with { ScanError = error });
    }

    private async Task ReadHostAsync(HostCardViewModel host)
    {
        if (IsDemo || !_busy.TryAdd(host.Id, true)) return;
        await _gate.WaitAsync();
        try
        {
            CommandExecutionResult result = await Views.PageKit.Quiet(host, SecurityActions.ReadCommand(host.Config.ElevationMode), 90);
            if (result.Success || result.StdOut.Contains("@@CS|", StringComparison.Ordinal))
            {
                JsonElement reading = SecurityActions.Read(result.StdOut, DateTimeOffset.Now);
                Update(host.Id, entry => entry with { Reading = reading, ReadError = "" });
            }
            else
            {
                Update(host.Id, entry => entry with { ReadError = Reason(result) });
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            AppLog.Warn("Security", LogEvents.ActionFailed, $"Reading the protection state of {host.Name} failed: {ex.Message}");
            Update(host.Id, entry => entry with { ReadError = ex.Message });
        }
        finally
        {
            _gate.Release();
            _busy.TryRemove(host.Id, out _);
        }
    }

    /// <summary>Why the last scan of a host did not work, empty when it did.</summary>
    public string ScanError(Guid hostId) => _state.TryGetValue(hostId, out Entry? entry) ? entry.ScanError : "";

    private static string Reason(CommandExecutionResult result) => result.CombinedOutput.Trim() is { Length: > 0 } text ? text : "The host gave no answer.";

    private void Update(Guid hostId, Func<Entry, Entry> change)
    {
        _state.AddOrUpdate(hostId, _ => change(new()), (_, entry) => change(entry));
        Changed?.Invoke();
    }

    /// <summary>What the notifications should mention. They ask every few seconds, so the answer is kept until something changes or a minute passes.</summary>
    public IReadOnlyList<SecurityIssue> IssuesFor(HostCardViewModel host, DateTimeOffset now)
    {
        SecurityReport? report = App.SecurityPosture.GetReport(host.Id);
        SecuritySummary? summary = App.SecurityPosture.GetSummary(host.Id);
        Entry entry = _state.GetValueOrDefault(host.Id) ?? new();
        string accepted = string.Join('|', App.Attention.AcceptedIds(host.Id).Order(StringComparer.Ordinal));
        long minute = now.ToUnixTimeSeconds() / 60;
        if (_issues.TryGetValue(host.Id, out KnownIssues? known) && known.Report == report && known.Summary == summary && known.Entry == entry
            && known.Accepted == accepted && known.Minute == minute) return known.Issues;
        IReadOnlyList<SecurityIssue> issues = SecurityIssue.Find(Describe(host), now);
        _issues[host.Id] = new(report, summary, entry, accepted, minute, issues);
        return issues;
    }
}
