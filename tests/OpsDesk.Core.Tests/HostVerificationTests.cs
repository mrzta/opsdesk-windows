using System.Net.Sockets;
using OpsDesk.Core.Abstractions;
using OpsDesk.Core.Models;
using Renci.SshNet.Common;
using Renci.SshNet.Messages.Transport;
using Xunit;

namespace OpsDesk.Core.Tests;

public class HostVerificationTests
{
    private static HostConfig Host(bool unverified = false, int port = 22) =>
        new() { Hostname = "192.0.2.10", Port = port, Username = "ops", Unverified = unverified };

    private static HostMetrics Online() => new() { HostId = Guid.NewGuid(), IsOnline = true };
    private static HostMetrics Offline() => HostMetrics.Offline(Guid.NewGuid(), "refused");

    [Fact]
    public void LegacyHostsDeserializeAsVerified() => Assert.True(HostVerification.IsVerified(new HostConfig()));

    [Fact]
    public void WrongPortHost_NeverVerifiesAndTracksNothingWhileOffline()
    {
        HostConfig host = Host(unverified: true, port: 22);
        for (int i = 0; i < 5; i++)
        {
            Assert.False(HostVerification.ShouldVerify(host, Offline()));
            Assert.False(HostVerification.ShouldTrack(host, Offline()));
        }

        Assert.False(HostVerification.IsVerified(host));
    }

    [Fact]
    public void FirstOnlineSampleVerifiesAndIsTracked()
    {
        HostConfig host = Host(unverified: true);
        Assert.True(HostVerification.ShouldVerify(host, Online()));
        Assert.True(HostVerification.ShouldTrack(host, Online()));
    }

    [Fact]
    public void VerifiedHostTracksOfflineSamples()
    {
        HostConfig host = Host();
        Assert.True(HostVerification.ShouldTrack(host, Offline()));
        Assert.False(HostVerification.ShouldVerify(host, Online()));
    }

    [Fact]
    public void ResolveUnverified_NewHostNeedsATest_PassedTestVerifies()
    {
        HostConfig saved = Host();
        Assert.True(HostVerification.ResolveUnverified(null, saved, verifiedByTest: false));
        Assert.False(HostVerification.ResolveUnverified(null, saved, verifiedByTest: true));
    }

    [Fact]
    public void ResolveUnverified_EditKeepsStateUnlessEndpointChanges()
    {
        HostConfig verified = Host();
        HostConfig renamed = verified.Clone();
        renamed.Name = "web";
        renamed.Group = "prod";
        Assert.False(HostVerification.ResolveUnverified(verified, renamed, verifiedByTest: false));

        HostConfig moved = verified.Clone();
        moved.Port = 54321;
        Assert.True(HostVerification.ResolveUnverified(verified, moved, verifiedByTest: false));
        Assert.False(HostVerification.ResolveUnverified(verified, moved, verifiedByTest: true));

        HostConfig stillUnverified = Host(unverified: true);
        Assert.True(HostVerification.ResolveUnverified(stillUnverified, stillUnverified.Clone(), verifiedByTest: false));
    }

    [Fact]
    public void ClonePreservesUnverified() => Assert.True(Host(unverified: true).Clone().Unverified);
}

public class ConnectionStepsTests
{
    [Fact]
    public void Success_PassesEveryStep() =>
        Assert.All(ConnectionSteps.Resolve(new ConnectionTestResult(true, "ok", 5)), s => Assert.Equal(ConnectionStepState.Passed, s));

    [Theory]
    [InlineData(ConnectionStage.Reach, new[] { ConnectionStepState.Failed, ConnectionStepState.NotReached, ConnectionStepState.NotReached, ConnectionStepState.NotReached })]
    [InlineData(ConnectionStage.Auth, new[] { ConnectionStepState.Passed, ConnectionStepState.Passed, ConnectionStepState.Failed, ConnectionStepState.NotReached })]
    [InlineData(ConnectionStage.Probe, new[] { ConnectionStepState.Passed, ConnectionStepState.Passed, ConnectionStepState.Passed, ConnectionStepState.Failed })]
    public void Failure_MarksEarlierPassedAndLaterNotReached(ConnectionStage stage, ConnectionStepState[] expected) =>
        Assert.Equal(expected, ConnectionSteps.Resolve(new ConnectionTestResult(false, "x", 0, stage)));

    [Fact]
    public void FailureWithoutStage_ClaimsNothing() =>
        Assert.All(ConnectionSteps.Resolve(new ConnectionTestResult(false, "x", 0)), s => Assert.Equal(ConnectionStepState.Unknown, s));

    [Fact]
    public void Classify_WrongPort_IsReach() =>
        Assert.Equal(ConnectionStage.Reach, ConnectionSteps.Classify(new SocketException((int)SocketError.ConnectionRefused)));

    [Fact]
    public void Classify_BadCredentials_IsAuth() =>
        Assert.Equal(ConnectionStage.Auth, ConnectionSteps.Classify(new SshAuthenticationException("Permission denied")));

    [Fact]
    public void Classify_ChangedHostKey_IsHostKey() =>
        Assert.Equal(ConnectionStage.HostKey, ConnectionSteps.Classify(new SshConnectionException("changed", DisconnectReason.HostKeyNotVerifiable)));

    [Fact]
    public void Classify_UnrelatedException_IsUnknown() =>
        Assert.Null(ConnectionSteps.Classify(new NotSupportedException()));
}
