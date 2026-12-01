using OpsDesk.Core.Models;

namespace OpsDesk.Core.Abstractions;

public enum ConnectionStage
{
    Reach = 0,
    HostKey = 1,
    Auth = 2,
    Probe = 3
}

/// <param name="FailedStage">Where a failed test stopped; null when unknown (the UI then shows only the message).</param>
public sealed record ConnectionTestResult(bool Success, string Message, long LatencyMs, ConnectionStage? FailedStage = null);

public sealed record CommandExecutionResult(
    bool Success,
    int ExitCode,
    string StdOut,
    string StdErr,
    long DurationMs)
{
    public string CombinedOutput
    {
        get
        {
            if (string.IsNullOrWhiteSpace(StdErr)) return StdOut;
            if (string.IsNullOrWhiteSpace(StdOut)) return StdErr;
            return $"{StdOut.TrimEnd()}{Environment.NewLine}{Environment.NewLine}--- STDERR ---{Environment.NewLine}{StdErr}";
        }
    }
}

public interface IHostConnector
{
    HostConnectionMode SupportedMode { get; }
    Task<HostMetrics> CollectMetricsAsync(HostConfig host, CancellationToken ct = default);
    IAsyncEnumerable<HostMetrics> StreamMetricsAsync(HostConfig host, TimeSpan interval, CancellationToken ct = default);
    Task<HostAuditSnapshot> CollectAuditAsync(HostConfig host, CancellationToken ct = default);
    Task<CommandExecutionResult> ExecuteCommandAsync(HostConfig host, string command, TimeSpan? timeout = null, CancellationToken ct = default);
    IAsyncEnumerable<string> StreamCommandLinesAsync(HostConfig host, string command, CancellationToken ct = default);
    Task<ConnectionTestResult> TestConnectionAsync(HostConfig host, CancellationToken ct = default);
}
