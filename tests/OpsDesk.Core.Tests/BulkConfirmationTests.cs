using OpsDesk.Core.Fleet;
using OpsDesk.Core.Models;
using Xunit;

namespace OpsDesk.Core.Tests;

public class BulkConfirmationTests
{
    [Theory]
    [InlineData(1, false)]
    [InlineData(2, true)]
    [InlineData(7, true)]
    public void TypedCount_IsRequiredOnlyForMultipleHosts(int count, bool expected) =>
        Assert.Equal(expected, BulkConfirmation.RequiresTypedCount(count));

    [Fact]
    public void Token_MustEqualHostCount()
    {
        Assert.True(BulkConfirmation.TokenMatches(" 7 ", 7));
        Assert.False(BulkConfirmation.TokenMatches("07", 7));
        Assert.False(BulkConfirmation.TokenMatches("", 7));
        Assert.False(BulkConfirmation.TokenMatches(null, 7));
    }

    [Fact]
    public void Describe_ShowsEndpointUserAuthAndPrivilege()
    {
        var host = new HostConfig
        {
            Name = "web-01", Hostname = "192.0.2.10", Port = 2222, Username = "deploy",
            AuthMethod = HostAuthMethod.SshAgent, ElevationMode = PrivilegeEscalationMode.SudoNoPass
        };
        BulkTargetRow row = BulkConfirmation.Describe(host);
        Assert.Equal("192.0.2.10:2222", row.Endpoint);
        Assert.Equal("deploy", row.User);
        Assert.Equal("ssh-agent", row.Auth);
        Assert.Equal("sudo (no password)", row.Privilege);
    }
}
