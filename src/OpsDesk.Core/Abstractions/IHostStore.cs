using OpsDesk.Core.Models;

namespace OpsDesk.Core.Abstractions;

public interface IHostStore
{
    string StoragePath { get; }
    Task<List<HostConfig>> LoadAsync(CancellationToken ct = default);
    Task SaveAsync(IEnumerable<HostConfig> hosts, CancellationToken ct = default);
}
