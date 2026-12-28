using System.Net.Sockets;
using OpsDesk.Core.Connectors;
using Renci.SshNet.Common;
using Xunit;

namespace OpsDesk.Core.Tests;

public class SshSessionPoolTests
{
    [Fact]
    public void Dropped_connections_are_recognised_as_retryable()
    {
        Assert.True(SshSessionPool.IsConnectionFailure(new SshConnectionException("Client not connected.")));
        Assert.True(SshSessionPool.IsConnectionFailure(new SocketException()));
        Assert.True(SshSessionPool.IsConnectionFailure(new InvalidOperationException("wrapper", new SocketException())));
    }

    [Fact]
    public void Command_timeouts_and_other_errors_are_not_retried()
    {
        Assert.False(SshSessionPool.IsConnectionFailure(new SshOperationTimeoutException("timed out")));
        Assert.False(SshSessionPool.IsConnectionFailure(new ArgumentException("bad")));
    }

    [Fact]
    public void Unknown_host_has_no_session()
    {
        using var pool = new SshSessionPool();
        Assert.Null(pool.Get(Guid.NewGuid()));
    }
}
