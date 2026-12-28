using OpsDesk.Core.Onboarding;
using Xunit;

namespace OpsDesk.Core.Tests;

public class ReviewPagesTests
{
    [Theory]
    [InlineData("example.com", "example.com", 443)]
    [InlineData("example.com:8443", "example.com", 8443)]
    [InlineData("https://example.com:8443/", "example.com", 8443)]
    [InlineData("https://example.com/path?q=1", "example.com", 443)]
    [InlineData("example.com/path", "example.com", 443)]
    [InlineData("[2001:db8::1]:8443", "2001:db8::1", 8443)]
    public void ParsesHostAndPort(string raw, string host, int port)
    {
        Assert.True(UrlInput.TryParseHostPort(raw, out string h, out int p));
        Assert.Equal(host, h);
        Assert.Equal(port, p);
    }

    [Theory]
    [InlineData("")]
    [InlineData("example.com:99999")]
    [InlineData("example.com:abc")]
    [InlineData("ftp://example.com")]
    [InlineData(":443")]
    public void RejectsBadInput(string raw) => Assert.False(UrlInput.TryParseHostPort(raw, out _, out _));

    [Theory]
    [InlineData("https://example.com/x", true)]
    [InlineData("ftp://example.com", false)]
    [InlineData("example.com", false)]
    public void ChecksHttpUrl(string text, bool expected) => Assert.Equal(expected, UrlInput.IsHttpUrl(text));
}
