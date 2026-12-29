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
    public void A_command_that_started_is_never_sent_again()
    {
        var dropped = new SshConnectionException("An established connection was aborted by the server.");
        Assert.True(SshSessionPool.MayRetry(0, reused: true, dropped));
        Assert.False(SshSessionPool.MayRetry(1, reused: true, dropped));
        Assert.False(SshSessionPool.MayRetry(0, reused: false, dropped));

        var interrupted = new CommandInterruptedException(dropped);
        Assert.False(SshSessionPool.MayRetry(0, reused: true, interrupted));
        // The dead session is still thrown away, and the user is told what is known.
        Assert.True(SshSessionPool.IsConnectionFailure(interrupted));
        Assert.Contains("may still have finished", OpsDesk.Core.Fleet.Reachability.Explain(interrupted.Message));
    }

    [Fact]
    public void Unknown_host_has_no_session()
    {
        using var pool = new SshSessionPool();
        Assert.Null(pool.Get(Guid.NewGuid()));
    }
}
