using OpsDesk.Core.Alerts;
using OpsDesk.Core.Transfers;
using Xunit;

namespace OpsDesk.Core.Tests;

public class AuditMiscTests
{
    [Theory]
    [InlineData("CON", "_CON")]
    [InlineData("nul.txt", "_nul.txt")]
    [InlineData("COM1.log", "_COM1.log")]
    [InlineData("report.txt. ", "report.txt")]
    [InlineData("console.txt", "console.txt")]
    [InlineData("...", "download")]
    public void SafeLocalName_HandlesWindowsQuirks(string input, string expected) =>
        Assert.Equal(expected, TransferPaths.SafeLocalName(input));

    [Theory]
    [InlineData("http://127.0.0.1:9000", true)]
    [InlineData("http://192.168.1.5", true)]
    [InlineData("http://172.32.0.1", false)]
    [InlineData("http://example.com", false)]
    [InlineData("https://example.com", true)]
    public void IsTransportAcceptable_AllowsHttpOnlyForLocal(string url, bool ok) =>
        Assert.Equal(ok, TransferPaths.IsTransportAcceptable(new Uri(url)));

    [Fact]
    public void MatrixSendUri_KeepsHomeserverBasePath()
    {
        Uri uri = NotificationChannel.MatrixSendUri(new Uri("https://example.com/synapse"), "!room:example.com", "t1");
        Assert.StartsWith("https://example.com/synapse/_matrix/client/v3/rooms/", uri.AbsoluteUri);
        Assert.EndsWith("/send/m.room.message/t1", uri.AbsoluteUri);
    }
}
