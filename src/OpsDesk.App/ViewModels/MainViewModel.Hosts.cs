using System.Collections.ObjectModel;
using Microsoft.UI.Xaml;
using OpsDesk.Core.Abstractions;
using OpsDesk.Core.Activity;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.Logging;
using OpsDesk.Core.Models;

namespace OpsDesk.App.ViewModels;

public sealed partial class MainViewModel
{
    /// <summary>Streams a command's output line by line. Returns the exit code when the command emitted the exit marker (jobs), otherwise null.</summary>
    public async Task<int?> StreamHostCommandAsync(
        HostCardViewModel hostVm,
        string actionLabel,
        string command,
        Action<string> onLine,
        bool trackAsJob,
        CancellationToken ct)
    {
        HostConfig configSnapshot = hostVm.Config.Clone();
        const string marker = "===OPSDESK_EXIT:";
        string script = trackAsJob
            // In a shell of its own, so a command that ends with "exit" does not take the exit code with it.
            ? RemoteActionCommands.StreamWrap($"(\n{command}\n)") + $"\necho \"{marker}$?===\""
            : command;

        string? lastLine = null;
        void Capture(string line)
        {
            if (!string.IsNullOrWhiteSpace(line)) lastLine = line.Trim();
            onLine(line);
        }

        RunningTask? task = trackAsJob ? BeginTask("Action", $"{actionLabel} · {hostVm.Name}", configSnapshot.Hostname) : null;
        DateTime started = DateTime.UtcNow;
        int? exit = null;
        Exception? failure = null;
        try
        {
            await foreach (string line in _connectors.StreamCommandLinesAsync(configSnapshot, script, ct))
            {
                if (trackAsJob && line.StartsWith(marker, StringComparison.Ordinal))
                {
                    string code = line[marker.Length..].TrimEnd('=');
                    if (int.TryParse(code, out int parsed)) exit = parsed;
                    continue;
                }

                Capture(line);
            }
        }
        catch (OperationCanceledException) { }
        catch (Exception ex)
        {
            failure = ex;
            Capture($"[connection error] {ex.Message}");
        }
        finally
        {
            if (task is not null) EndTask(task);
        }

        if (trackAsJob)
        {
            bool ok = failure is null && exit == 0;
            long ms = (long)(DateTime.UtcNow - started).TotalMilliseconds;
            string detail = failure is not null ? failure.Message : $"exit {exit?.ToString() ?? "?"}" + (lastLine is null ? "" : $" · {lastLine}");
            App.Activity.Append(new ActivityEntry(DateTimeOffset.UtcNow, hostVm.Name, actionLabel, ok, exit ?? -1, ms, ok ? configSnapshot.Hostname : $"{configSnapshot.Hostname} · {LogRedactor.Redact(detail)}"));
            Log($"Action [{actionLabel}] on {configSnapshot.Hostname} -> exit={exit?.ToString() ?? "?"} ({ms}ms)");
            SetActivity(ok ? $"{actionLabel} succeeded" : $"{actionLabel} did not complete cleanly");
            // A stopped job is the operator's choice, not a failure.
            if (ok) JobAttention.Succeeded(hostVm, actionLabel);
            else if (!ct.IsCancellationRequested) JobAttention.Failed(hostVm, actionLabel, detail);
            if (ok) UiSafe.Fire(RunAuditAsync(hostVm, CancellationToken.None), "PostActionAudit");
        }

        return exit;
    }

    public async Task<CommandExecutionResult> ExecuteHostCommandAsync(
        HostCardViewModel hostVm,
        string actionLabel,
        string command,
        bool refreshAuditAfter = false,
        TimeSpan? timeout = null,
        CancellationToken ct = default)
    {
        HostConfig configSnapshot = hostVm.Config.Clone();
        SetActivity($"{actionLabel} on {hostVm.Name}…");
        Log($"Action [{actionLabel}] on {configSnapshot.Hostname}");

        CommandExecutionResult result;
        RunningTask task = BeginTask("Action", $"{actionLabel} · {hostVm.Name}", configSnapshot.Hostname);
        try
        {
            result = await _connectors.ExecuteCommandAsync(configSnapshot, command, timeout, ct);
        }
        finally
        {
            EndTask(task);
        }
        Log($"Action [{actionLabel}] on {configSnapshot.Hostname} -> exit={result.ExitCode} ({result.DurationMs}ms)");
        App.Activity.Append(new ActivityEntry(DateTimeOffset.UtcNow, hostVm.Name, actionLabel, result.Success, result.ExitCode, result.DurationMs, configSnapshot.Hostname));

        SetActivity(result.Success
            ? $"{actionLabel} succeeded ({result.DurationMs} ms)"
            : result.NotReached ? $"{actionLabel} did not run: {OpsDesk.Core.Fleet.Reachability.Explain(result.StdErr)}"
            : $"{actionLabel} exited with code {result.ExitCode}");

        if (refreshAuditAfter)
        {
            UiSafe.Fire(RunAuditAsync(hostVm, ct), "PostCommandAudit");
        }

        return result;
    }

    public async Task AddOrUpdateHostAsync(HostConfig config, bool verifiedByTest = false)
    {
        App.FileTransferService?.InvalidateProfile(config.Id);

        HostCardViewModel target = await RunOnUiAsync(() =>
        {
            HostCardViewModel? existing = AllHosts.FirstOrDefault(h => h.Id == config.Id);
            config.Unverified = HostVerification.ResolveUnverified(existing?.Config, config, verifiedByTest);
            if (existing is not null)
            {
                if (config.Unverified && !existing.IsUnverified) App.Alerts.RemoveHost(config.Id);
                existing.UpdateConfig(config);
            }
            else
            {
                existing = Track(new HostCardViewModel(config));
                AllHosts.Add(existing);
            }

            ApplyFilter();
            RaiseSummaryChanged();
            return existing;
        });

        List<HostConfig> toSave = await RunOnUiAsync(() => AllHosts.Select(h => h.Config).ToList());
        await _store.SaveAsync(toSave);
        SetActivity($"Saved host '{target.Name}'");

        if (!target.Config.Enabled)
        {
            // A disabled host must not be polled; also drop any pooled session left from before it was disabled.
            StopHostStream(target.Id);
            CancelAudit(target.Id);
            try { await App.Ssh.Sessions.DisconnectAsync(target.Id); }
            catch (Exception ex) { AppLog.Warn("Hosts", LogEvents.ActionFailed, $"Closing the SSH session for {target.Name} failed: {ex.Message}"); }
        }
        else if (AutoPollEnabled)
            StartHostStream(target);
        else
            UiSafe.Fire(PollSingleHostAsync(target), "PollNewHost");
    }

    public async Task DeleteHostAsync(HostCardViewModel hostVm)
    {
        StopHostStream(hostVm.Id);
        CancelAudit(hostVm.Id);
        App.Alerts.RemoveHost(hostVm.Id);
        App.FileTransferService?.InvalidateProfile(hostVm.Id);
        App.Ssh.SudoCache.Clear(hostVm.Id);
        App.SecurityPosture.Remove(hostVm.Id);
        JobAttention.RemoveHost(hostVm.Id);
        try { await App.Ssh.Sessions.DisconnectAsync(hostVm.Id); }
        catch (Exception ex) { AppLog.Warn("Hosts", LogEvents.ActionFailed, $"Closing the SSH session for {hostVm.Name} failed: {ex.Message}"); }

        await RunOnUiAsync(() =>
        {
            AllHosts.Remove(hostVm);
            hostVm.TriageChanged -= OnTriageChanged;
            if (SelectedHost == hostVm)
                SelectedHost = null;

            ApplyFilter();
            RaiseSummaryChanged();
        });

        List<HostConfig> toSave = await RunOnUiAsync(() => AllHosts.Select(h => h.Config).ToList());
        await _store.SaveAsync(toSave);
        SetActivity($"Removed host '{hostVm.Name}'");
    }

    partial void OnSearchQueryChanged(string value) => RunOnUi(ApplyFilter);

    private HostCardViewModel Track(HostCardViewModel vm)
    {
        vm.TriageChanged += OnTriageChanged;
        vm.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName == nameof(HostCardViewModel.ContainersRunning))
                RunOnUi(RaiseContainerSummary);
        };
        return vm;
    }

    private void OnTriageChanged(HostCardViewModel _) => RunOnUi(() =>
    {
        ApplyFilter();
        OnPropertyChanged(nameof(AttentionCount));
    });

    private void ApplyFilter()
    {
        string q = SearchQuery.Trim();
        HashSet<Guid>? affected = SecurityFilterActive
            ? App.SecurityPosture.All().Where(s => s.Issues > 0).Select(s => s.HostId).ToHashSet()
            : null;

        // Most urgent first; stable within a level so cards don't shuffle between samples.
        List<HostCardViewModel> target = AllHosts
            .Where(host => affected is null || affected.Contains(host.Id))
            .Where(host => string.IsNullOrEmpty(q)
                || host.Name.Contains(q, StringComparison.OrdinalIgnoreCase)
                || host.Config.Hostname.Contains(q, StringComparison.OrdinalIgnoreCase)
                || host.Group.Contains(q, StringComparison.OrdinalIgnoreCase))
            .OrderBy(host => (int)host.Triage.Level)
            .ToList();

        SyncCollection(FilteredHosts, target);
        SyncCollection(AttentionHosts, AllHosts.Where(h => h.NeedsAttention).OrderBy(h => (int)h.Triage.Level).ToList());
        OnPropertyChanged(nameof(AttentionCount));
        OnPropertyChanged(nameof(AttentionVisibility));
        OnPropertyChanged(nameof(FilterBannerText));
        OnPropertyChanged(nameof(NoMatchVisibility));
    }

    public Visibility NoMatchVisibility => AllHosts.Count > 0 && FilteredHosts.Count == 0 ? Visibility.Visible : Visibility.Collapsed;

    // Moves existing items instead of clearing, so cards keep their state and don't flicker.
    private static void SyncCollection(ObservableCollection<HostCardViewModel> list, List<HostCardViewModel> target)
    {
        for (int i = list.Count - 1; i >= 0; i--)
            if (!target.Contains(list[i])) list.RemoveAt(i);

        for (int i = 0; i < target.Count; i++)
        {
            if (i < list.Count && ReferenceEquals(list[i], target[i])) continue;
            int at = list.IndexOf(target[i]);
            if (at >= 0) list.Move(at, i);
            else list.Insert(i, target[i]);
        }
    }

    public ObservableCollection<HostCardViewModel> AttentionHosts { get; } = [];
    public Visibility AttentionVisibility => AttentionHosts.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
}
