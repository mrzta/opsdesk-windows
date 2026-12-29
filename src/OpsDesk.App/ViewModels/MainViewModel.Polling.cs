using CommunityToolkit.Mvvm.Input;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.Logging;
using OpsDesk.Core.Models;

namespace OpsDesk.App.ViewModels;

public sealed partial class MainViewModel
{
    public void StopBackgroundPolling()
    {
        foreach (KeyValuePair<Guid, CancellationTokenSource> entry in _hostStreams.ToArray())
        {
            if (_hostStreams.TryRemove(entry.Key, out CancellationTokenSource? cts))
            {
                // Disposed by the stream task itself once it has observed the cancellation.
                try { cts.Cancel(); } catch { }
            }
        }
    }

    private void StartAllStreams()
    {
        StopBackgroundPolling();
        if (!AutoPollEnabled) return;

        foreach (HostCardViewModel hostVm in AllHosts.ToList())
        {
            if (hostVm.Config.Enabled)
                StartHostStream(hostVm);
        }
    }

    private void StopHostStream(Guid hostId)
    {
        if (_hostStreams.TryRemove(hostId, out CancellationTokenSource? cts))
        {
            try { cts.Cancel(); } catch { }
        }
    }

    private void StartHostStream(HostCardViewModel hostVm)
    {
        StopHostStream(hostVm.Id);
        if (!AutoPollEnabled) return;

        CancellationTokenSource cts = new();
        _hostStreams[hostVm.Id] = cts;
        CancellationToken ct = cts.Token;

        _ = Task.Run(async () =>
        {
            int retryDelaySec = 3;
            while (!ct.IsCancellationRequested)
            {
                HostConfig configSnapshot = hostVm.Config.Clone();
                TimeSpan interval = TimeSpan.FromSeconds(Math.Clamp(PollIntervalSeconds, 1, 60));

                try
                {
                    RunOnUi(() =>
                    {
                        hostVm.IsPolling = true;
                        if (OnlineHostCount == 0)
                            StreamStatusText = $"Connecting ({hostVm.Name})…";
                    });

                    Log($"Opening persistent {interval.TotalSeconds:0}s SSH stream to {configSnapshot.Hostname}:{configSnapshot.Port}");
                    bool receivedAny = false;

                    await foreach (HostMetrics metrics in _connectors.StreamMetricsAsync(configSnapshot, interval, ct))
                    {
                        if (!receivedAny)
                        {
                            receivedAny = true;
                            retryDelaySec = 3;
                            Log($"Live stream active for {configSnapshot.Hostname} (connect {metrics.LatencyMs}ms)");
                        }

                        if (!ct.IsCancellationRequested) ObserveMetrics(hostVm, metrics);
                        await RunOnUiAsync(() =>
                        {
                            long t0 = System.Diagnostics.Stopwatch.GetTimestamp();
                            hostVm.ApplyMetrics(metrics);
                            hostVm.IsPolling = false;
                            RaiseSummaryChanged();
                            StreamStatusText = $"● LIVE ({PollIntervalSeconds}s)";
                            RefreshStatusLine();
                            double ms = System.Diagnostics.Stopwatch.GetElapsedTime(t0).TotalMilliseconds;
                            if (ms > 50) AppLog.Info("Perf", LogEvents.ActionFailed, $"Metrics apply {hostVm.Name} took {ms:F0} ms");
                        });
                    }

                    if (!ct.IsCancellationRequested)
                    {
                        Log($"Stream ended for {configSnapshot.Hostname}; reconnecting in {retryDelaySec}s…");
                        if (!ct.IsCancellationRequested) ObserveMetrics(hostVm, HostMetrics.Offline(configSnapshot.Id, "Live stream disconnected."));
                        await RunOnUiAsync(() =>
                        {
                            hostVm.ApplyMetrics(HostMetrics.Offline(configSnapshot.Id, "Live stream disconnected. Reconnecting…"));
                            hostVm.IsPolling = false;
                            RaiseSummaryChanged();
                            StreamStatusText = $"Reconnecting ({hostVm.Name})";
                        });
                    }
                }
                catch (OperationCanceledException)
                {
                    RunOnUi(() => hostVm.IsPolling = false);
                    break;
                }
                catch (Exception ex)
                {
                    Log($"Stream error for {configSnapshot.Hostname}: {ex.GetType().Name}: {ex.Message}{Environment.NewLine}{ex.StackTrace}");
                    if (!ct.IsCancellationRequested) ObserveMetrics(hostVm, HostMetrics.Offline(configSnapshot.Id, ex.Message));
                    await RunOnUiAsync(() =>
                    {
                        hostVm.ApplyMetrics(HostMetrics.Offline(configSnapshot.Id, ex.Message));
                        hostVm.IsPolling = false;
                        RaiseSummaryChanged();
                        StreamStatusText = $"Reconnecting ({hostVm.Name})";
                    });
                }

                try
                {
                    await Task.Delay(TimeSpan.FromSeconds(retryDelaySec), ct);
                    retryDelaySec = Math.Min(retryDelaySec * 2, 15);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
            }
        }, ct).ContinueWith(_ => cts.Dispose(), TaskScheduler.Default);
    }

    [RelayCommand]
    public async Task RefreshAllAsync(CancellationToken ct = default)
    {
        List<HostCardViewModel> snapshot = await RunOnUiAsync(() => AllHosts.ToList());
        if (snapshot.Count == 0)
        {
            SetActivity("No hosts configured");
            return;
        }

        if (AutoPollEnabled)
        {
            SetActivity("Restarted live telemetry streams");
            StartAllStreams();
            return;
        }

        RunOnUi(() =>
        {
            IsRefreshing = true;
            StreamStatusText = $"Polling {snapshot.Count} host(s)…";
        });

        try
        {
            IEnumerable<Task> tasks = snapshot.Select(host => PollSingleHostAsync(host, ct));
            await Task.WhenAll(tasks);
        }
        finally
        {
            RunOnUi(() =>
            {
                IsRefreshing = false;
                RaiseSummaryChanged();
                StreamStatusText = "Paused";
                RefreshStatusLine();
                SetActivity($"Refreshed {snapshot.Count} host(s)");
            });
        }
    }

    public async Task PollSingleHostAsync(HostCardViewModel hostVm, CancellationToken ct = default)
    {
        await _pollConcurrency.WaitAsync(ct);
        try
        {
            HostConfig configSnapshot = hostVm.Config.Clone();
            RunOnUi(() => hostVm.IsPolling = true);

            HostMetrics metrics;
            try
            {
                metrics = await _connectors.CollectMetricsAsync(configSnapshot, ct);
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception ex)
            {
                Log($"Poll error for {configSnapshot.Hostname}: {ex}");
                metrics = HostMetrics.Offline(configSnapshot.Id, ex.Message);
            }

            await RunOnUiAsync(() =>
            {
                hostVm.ApplyMetrics(metrics);
                hostVm.IsPolling = false;
                RaiseSummaryChanged();
            });
            if (HostVerification.ShouldVerify(hostVm.Config, metrics)) await MarkVerifiedAsync(hostVm);
        }
        catch (OperationCanceledException)
        {
            RunOnUi(() => hostVm.IsPolling = false);
        }
        finally
        {
            _pollConcurrency.Release();
        }
    }

    // Flips the host to verified on the UI thread and persists it, so the state survives restarts.
    private async Task MarkVerifiedAsync(HostCardViewModel hostVm)
    {
        List<HostConfig>? toSave = await RunOnUiAsync(() =>
        {
            if (!hostVm.IsUnverified || !AllHosts.Contains(hostVm)) return null;
            hostVm.MarkVerified();
            return AllHosts.Select(h => h.Config).ToList();
        });
        if (toSave is null) return;

        Log($"Host {hostVm.Config.Hostname}:{hostVm.Config.Port} verified (first successful connection)");
        try { await _store.SaveAsync(toSave); }
        catch (Exception ex) { AppLog.Warn("Hosts", LogEvents.ActionFailed, $"Saving the verified state of {hostVm.Name} failed: {ex.Message}"); }
    }

    private void ObserveMetrics(HostCardViewModel hostVm, HostMetrics metrics)
    {
        try
        {
            if (!HostVerification.ShouldTrack(hostVm.Config, metrics)) return;
            if (HostVerification.ShouldVerify(hostVm.Config, metrics)) UiSafe.Fire(MarkVerifiedAsync(hostVm), "MarkHostVerified");
            App.History.Record(metrics);
            App.Alerts.Process(hostVm.Name, metrics);
        }
        catch (Exception ex)
        {
            OpsDesk.Core.Logging.AppLog.Error("Metrics", OpsDesk.Core.Logging.LogEvents.Unhandled, $"Metric observers failed for '{hostVm.Name}'", ex);
        }
    }

    partial void OnAutoPollEnabledChanged(bool value)
    {
        if (!_initialized) return;
        if (value)
        {
            SetActivity("Resumed live telemetry streams");
            StartAllStreams();
        }
        else
        {
            StopBackgroundPolling();
            RunOnUi(() => StreamStatusText = "Paused");
            SetActivity("Live stream paused");
        }
    }

    partial void OnPollIntervalSecondsChanged(int value)
    {
        // An emptied number box is no number at all.
        int valid = Math.Clamp(value, 1, 60);
        if (valid != value) { PollIntervalSeconds = valid; return; }
        if (!_initialized) return;
        App.UiSettings.Settings.RefreshSeconds = valid;
        App.UiSettings.Save();
        if (AutoPollEnabled) StartAllStreams();
    }
}
