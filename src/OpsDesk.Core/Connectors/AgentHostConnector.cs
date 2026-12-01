using OpsDesk.Core.Abstractions;
using OpsDesk.Core.Models;

namespace OpsDesk.Core.Connectors;

/// <summary>
/// Placeholder transport for the upcoming OpsDesk Linux Agent (hybrid mode).
/// </summary>
public sealed class AgentHostConnector : IHostConnector
{
    public HostConnectionMode SupportedMode => HostConnectionMode.Agent;

    public Task<HostMetrics> CollectMetricsAsync(HostConfig host, CancellationToken ct = default)
    {
        return Task.FromResult(HostMetrics.Offline(
            host.Id,
            "Linux Agent transport is not enabled yet. Switch this host to SSH mode for live metrics."));
    }

    public async IAsyncEnumerable<HostMetrics> StreamMetricsAsync(
        HostConfig host,
        TimeSpan interval,
        [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken ct = default)
    {
        yield return await CollectMetricsAsync(host, ct);
    }

    public Task<HostAuditSnapshot> CollectAuditAsync(HostConfig host, CancellationToken ct = default)
    {
        return Task.FromResult(HostAuditSnapshot.Failed(
            host.Id,
            "Linux Agent transport is not enabled yet. Switch this host to SSH mode for deep audits."));
    }

    public Task<CommandExecutionResult> ExecuteCommandAsync(
        HostConfig host,
        string command,
        TimeSpan? timeout = null,
        CancellationToken ct = default)
    {
        return Task.FromResult(new CommandExecutionResult(
            false,
            -1,
            string.Empty,
            "Linux Agent transport is not enabled yet. Switch this host to SSH mode to execute remote commands.",
            0));
    }

    public async IAsyncEnumerable<string> StreamCommandLinesAsync(
        HostConfig host,
        string command,
        [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken ct = default)
    {
        await Task.CompletedTask;
        yield break;
    }

    public Task<ConnectionTestResult> TestConnectionAsync(HostConfig host, CancellationToken ct = default)
    {
        return Task.FromResult(new ConnectionTestResult(
            false,
            "Linux Agent transport is scheduled for v2. Use SSH mode to connect right now.",
            0));
    }
}
