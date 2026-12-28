using OpsDesk.Core.Discovery;
using OpsDesk.Core.Models;
using OpsDesk.Core.Onboarding;
using Xunit;

namespace OpsDesk.Core.Tests;

public class ReviewFinalAppTests
{
    [Fact]
    public void UrlInput_strips_ipv6_brackets_from_urls()
    {
        Assert.True(UrlInput.TryParseHostPort("https://[2001:db8::1]:8443/x", out string host, out int port));
        Assert.Equal("2001:db8::1", host);
        Assert.Equal(8443, port);
    }

    [Theory]
    [InlineData("exa mple.com")]
    [InlineData("exa\tmple.com:443")]
    [InlineData("a\u0001b.example.com")]
    public void UrlInput_rejects_whitespace_and_control_chars_in_bare_hosts(string raw) =>
        Assert.False(UrlInput.TryParseHostPort(raw, out _, out _));

    [Fact]
    public void HostsTransfer_rejects_option_like_key_paths_and_spaced_proxyjump()
    {
        HostConfig Make(string key, string? jump) => new()
        {
            Name = "n", Hostname = "192.0.2.10", Username = "ops", PrivateKeyPath = key, ProxyJump = jump
        };

        string json = HostsTransfer.Export([
            Make(" -oProxyCommand=x", null),
            Make("~/.ssh/id", "a.example.com -oProxyCommand=x"),
            Make("~/.ssh/id", "bastion.example.com")
        ]);
        ImportResult res = HostsTransfer.Import(json, []);
        Assert.Equal(1, res.Added);
        Assert.Equal(2, res.Skipped);
    }
}
