using OpsDesk.Core.Fleet;
using Xunit;

namespace OpsDesk.Core.Tests;

public class ReachabilityTests
{
    [Theory]
    [InlineData("Permission denied (password).", ReachabilityCause.AuthFailed)]
    [InlineData("No connection could be made because the target machine actively refused it", ReachabilityCause.Refused)]
    [InlineData("A connection attempt failed because the connected party did not properly respond", ReachabilityCause.TimedOut)]
    [InlineData("No such host is known.", ReachabilityCause.NameNotFound)]
    [InlineData("The host key for 192.0.2.10:22 changed (now ssh-ed25519 SHA256:abc).", ReachabilityCause.HostKeyChanged)]
    [InlineData("Live stream disconnected. Reconnecting…", ReachabilityCause.Reconnecting)]
    [InlineData("something odd", ReachabilityCause.Unknown)]
    public void Classifies_error_text(string error, ReachabilityCause expected) =>
        Assert.Equal(expected, Reachability.Classify(error).Cause);

    [Fact]
    public void Connection_errors_say_what_to_check()
    {
        Assert.StartsWith("The server does not answer.", Reachability.Explain("A connection attempt failed because the connected party did not properly respond after a period of time"));
        Assert.StartsWith("The server refused", Reachability.Explain("No connection could be made because the target machine actively refused it."));
        Assert.StartsWith("Windows blocked", Reachability.Explain("An attempt was made to access a socket in a way forbidden by its access permissions."));
        Assert.StartsWith("This PC has no connection", Reachability.Explain("A socket operation was attempted to an unreachable network."));
        Assert.Contains("SHA256:abc", Reachability.Explain("The host key for 192.0.2.10:22 changed (now ssh-ed25519 SHA256:abc)."));
        Assert.Equal("Could not stage the script.", Reachability.Explain(" Could not stage the script. "));
    }

    private static TriageInput Offline(string? error) => new(true, false, false, 0, 0, 0, default, error);

    [Fact]
    public void Dropped_stream_is_a_warning_not_an_outage()
    {
        TriageResult r = FleetTriage.Classify(Offline("Live stream disconnected. Reconnecting…"));
        Assert.Equal(TriageLevel.Warning, r.Level);
        Assert.Contains("reconnecting", r.Reason);
    }

    [Fact]
    public void Real_failures_stay_critical_with_the_cause()
    {
        TriageResult r = FleetTriage.Classify(Offline("Permission denied (publickey)."));
        Assert.Equal(TriageLevel.Critical, r.Level);
        Assert.Equal("Authentication failed", r.Reason);
    }

    [Fact]
    public void Silent_online_host_is_stale()
    {
        var input = new TriageInput(true, true, false, 5, 5, 5, default, null, TimeSpan.FromSeconds(45));
        TriageResult r = FleetTriage.Classify(input);
        Assert.Equal(TriageLevel.Warning, r.Level);
        Assert.StartsWith("Stale", r.Reason);
        Assert.Equal(TriageLevel.Healthy, FleetTriage.Classify(input with { SampleAge = TimeSpan.FromSeconds(2) }).Level);
    }
}
