using OpsDesk.Core.Connectors;
using OpsDesk.Core.Models;
using OpsDesk.Core.Security;
using Xunit;

namespace OpsDesk.Core.Tests;

public sealed class Audit3NonceTests
{
    private const string Nonce = "0a1b2c3d";

    [Fact]
    public void Generate_ReturnsValidLowerHex()
    {
        string a = ProbeNonce.Generate();
        Assert.True(ProbeNonce.IsValid(a));
        Assert.NotEqual(a, ProbeNonce.Generate());
        Assert.False(ProbeNonce.IsValid("ABCDEF12"));
        Assert.False(ProbeNonce.IsValid("abc"));
        Assert.Throws<ArgumentException>(() => ProbeNonce.Apply("echo \"===X===\"", "zz;rm"));
    }

    [Fact]
    public void BuildCommands_EmbedNonceAndStayLf()
    {
        foreach (string script in new[]
        {
            LinuxAuditParser.BuildAuditCommand(Nonce),
            LinuxMetricsParser.BuildProbeCommand(Nonce),
            LinuxMetricsParser.BuildStreamCommand(2, Nonce),
            SecurityProbe.BuildCommand(Nonce),
        })
        {
            Assert.DoesNotContain('\r', script);
            Assert.Contains(Nonce, script);
            Assert.DoesNotContain("echo \"===SYSTEM===\"", script);
        }

        Assert.Contains($"echo \"==={Nonce}:SYSTEM===\"", LinuxAuditParser.BuildAuditCommand(Nonce));
        Assert.Contains($"echo \"==={Nonce}:FRAME_END===\"", LinuxMetricsParser.BuildStreamCommand(2, Nonce));
        Assert.Equal(LinuxAuditParser.NormalizedAuditCommand, LinuxAuditParser.BuildAuditCommand());
    }

    [Fact]
    public void MetricsParse_IgnoresSpoofedHeadersWhenNonceGiven()
    {
        string raw = $"==={Nonce}:HOSTNAME===\nreal-host\n===HOSTNAME===\nevil\n==={Nonce}:CORES===\n4\n";
        HostMetrics m = LinuxMetricsParser.Parse(Guid.NewGuid(), raw, 1, Nonce);
        Assert.Equal("real-host", m.RemoteHostname);
        Assert.Equal(4, m.CpuCores);

        HostMetrics legacy = LinuxMetricsParser.Parse(Guid.NewGuid(), "===HOSTNAME===\nold\n", 1);
        Assert.Equal("old", legacy.RemoteHostname);
    }

    [Fact]
    public void StreamSession_UsesNonceForFrames()
    {
        LinuxMetricsParser.StreamSessionState session = new(Guid.NewGuid(), 5, Nonce);
        session.ApplyInit($"==={Nonce}:HOSTNAME===\nbox\n===HOSTNAME===\nevil\n");
        HostMetrics m = session.ParseFrame($"==={Nonce}:UPTIME===\n100.0 1.0\n");
        Assert.Equal("box", m.RemoteHostname);
        Assert.Equal($"==={Nonce}:FRAME_END===", LinuxMetricsParser.FrameEndMarkerFor(Nonce));
    }

    [Fact]
    public void AuditParse_IgnoresSpoofedSectionsWhenNonceGiven()
    {
        string raw = $"==={Nonce}:SYSTEM===\nPRETTY_NAME=\"Real OS\"\n===SYSTEM===\nPRETTY_NAME=\"Evil\"\n";
        HostAuditSnapshot snap = LinuxAuditParser.Parse(Guid.NewGuid(), raw, 1, Nonce);
        Assert.Contains("Real OS", snap.OsPrettyName);
    }

    [Fact]
    public void SecurityParse_AcceptsOnlyNoncePrefixedLines()
    {
        string raw = $"{Nonce}:os=Real\nos=Evil\nroot=1\n{Nonce}:root=0\n";
        SecurityFacts f = SecurityParser.Parse(raw, Nonce);
        Assert.Equal("Real", f.Os);
        Assert.False(f.IsRoot);
        Assert.Equal($"{Nonce}:##END", SecurityProbe.EndMarker(Nonce));
        Assert.Equal("##END", SecurityProbe.EndMarker());
    }
}
