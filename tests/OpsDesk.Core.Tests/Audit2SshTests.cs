using OpsDesk.Core.Connectors;
using OpsDesk.Core.Discovery;
using OpsDesk.Core.Models;
using OpsDesk.Core.Terminal;
using Xunit;

namespace OpsDesk.Core.Tests;

public class Audit2SshTests
{
    [Fact]
    public void NeedsSudoStdin_IgnoresTextThatOnlyMentionsSudo()
    {
        Assert.False(PrivilegeElevation.NeedsSudoStdin("echo \"sudo -S -p ''\"", PrivilegeEscalationMode.SudoPrompt));
        string wrapped = PrivilegeElevation.Wrap("id", PrivilegeEscalationMode.SudoPrompt);
        Assert.True(PrivilegeElevation.NeedsSudoStdin(wrapped, PrivilegeEscalationMode.SudoPrompt));
    }

    [Fact]
    public void Osc52AndLongTitles_AreNotApplied()
    {
        var buf = new AnsiTerminalBuffer();
        string? title = null;
        buf.TitleChanged += t => title = t;
        buf.Feed("\x1b]52;c;aGVsbG8=\x07");
        Assert.Null(title);
        buf.Feed("\x1b]0;" + new string('a', 400) + "\x07");
        Assert.Equal(256, title!.Length);
    }

    [Fact]
    public void ExtractUrls_OnlyReturnsHttpSchemes()
    {
        var urls = TerminalLinks.ExtractUrls("see file://x javascript:alert(1) https://example.com/a and www.example.org/b");
        Assert.Equal(["https://example.com/a", "https://www.example.org/b"], urls);
    }

    [Fact]
    public void SshConfig_SkipsOptionLikeHostNames()
    {
        var hosts = SshConfigImporter.ParseConfig("Host good\n  HostName 192.0.2.5\nHost bad\n  HostName -oProxyCommand=x\n");
        Assert.Single(hosts);
        Assert.Equal("good", hosts[0].Name);
    }
}
