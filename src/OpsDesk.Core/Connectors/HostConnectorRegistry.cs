using OpsDesk.Core.Abstractions;
using OpsDesk.Core.Models;

namespace OpsDesk.Core.Connectors;

public sealed class HostConnectorRegistry
{
    private readonly Dictionary<HostConnectionMode, IHostConnector> _connectors;

    public HostConnectorRegistry(IEnumerable<IHostConnector> connectors)
    {
        _connectors = connectors.GroupBy(c => c.SupportedMode).ToDictionary(g => g.Key, g => g.Last());
    }

    public IHostConnector Resolve(HostConnectionMode mode)
    {
        if (_connectors.TryGetValue(mode, out IHostConnector? connector))
            return connector;

        throw new NotSupportedException($"No connector registered for mode '{mode}'.");
    }

    public Task<HostMetrics> CollectMetricsAsync(HostConfig host, CancellationToken ct = default) =>
        Resolve(host.ConnectionMode).CollectMetricsAsync(host, ct);

    public IAsyncEnumerable<HostMetrics> StreamMetricsAsync(HostConfig host, TimeSpan interval, CancellationToken ct = default) =>
        Resolve(host.ConnectionMode).StreamMetricsAsync(host, interval, ct);

    public Task<HostAuditSnapshot> CollectAuditAsync(HostConfig host, CancellationToken ct = default) =>
        Resolve(host.ConnectionMode).CollectAuditAsync(host, ct);

    public Task<CommandExecutionResult> ExecuteCommandAsync(
        HostConfig host,
        string command,
        TimeSpan? timeout = null,
        CancellationToken ct = default) =>
        Resolve(host.ConnectionMode).ExecuteCommandAsync(host, command, timeout, ct);

    public IAsyncEnumerable<string> StreamCommandLinesAsync(
        HostConfig host,
        string command,
        CancellationToken ct = default) =>
        Resolve(host.ConnectionMode).StreamCommandLinesAsync(host, command, ct);

    public Task<ConnectionTestResult> TestConnectionAsync(HostConfig host, CancellationToken ct = default) =>
        Resolve(host.ConnectionMode).TestConnectionAsync(host, ct);
}
