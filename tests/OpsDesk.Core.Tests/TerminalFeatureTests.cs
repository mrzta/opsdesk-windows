using OpsDesk.Core.Terminal;
using Xunit;

namespace OpsDesk.Core.Tests;

public class TerminalFeatureTests
{
    private const string Esc = "\x1b";

    private static string[] Lines(AnsiTerminalBuffer b) =>
        b.RenderVisibleText().Split(["\r\n", "\n"], StringSplitOptions.None);

    [Fact]
    public void CursorAddressingPlacesText()
    {
        var b = new AnsiTerminalBuffer(20, 5);
        b.Feed($"{Esc}[3;5HX{Esc}[1;1HA");
        string[] lines = Lines(b);
        Assert.Equal('A', lines[0][0]);
        Assert.Equal("    X", lines[2]);
    }

    [Fact]
    public void AlternateScreenRestoresMainScreen()
    {
        var b = new AnsiTerminalBuffer(20, 5);
        b.Feed("main");
        b.Feed($"{Esc}[?1049h{Esc}[2J{Esc}[HALT");
        Assert.True(b.IsAlternateScreen);
        Assert.Equal("ALT", b.RenderVisibleText());
        b.Feed($"{Esc}[?1049l");
        Assert.False(b.IsAlternateScreen);
        Assert.Equal("main", b.RenderVisibleText());
    }

    [Fact]
    public void ScrollRegionKeepsOutsideRowsFixed()
    {
        var b = new AnsiTerminalBuffer(10, 5);
        b.Feed($"{Esc}[1;1HTOP{Esc}[5;1HBOT{Esc}[2;4r{Esc}[4;1H");
        b.Feed("a\nb\nc");
        string[] lines = Lines(b);
        Assert.Equal("TOP", lines[0]);
        Assert.Equal("BOT", lines[4]);
        Assert.Equal(" b", lines[2].TrimEnd());
    }

    [Fact]
    public void EraseOperations()
    {
        var b = new AnsiTerminalBuffer(10, 3);
        b.Feed($"abcdef{Esc}[1;3H{Esc}[K");
        Assert.Equal("ab", Lines(b)[0]);
        b.Feed($"{Esc}[2J");
        Assert.Equal(string.Empty, b.RenderVisibleText());
    }

    [Fact]
    public void TruecolorAndPalette256()
    {
        var b = new AnsiTerminalBuffer(20, 3);
        b.Feed($"{Esc}[38;2;10;20;30;48;5;196mX{Esc}[0m");
        TerminalSpan span = b.GetVisibleRowSpans()[0][0];
        Assert.Equal(0x0A141Eu, span.FgRgb);
        Assert.Equal(0xFF0000u, span.BgRgb);
    }

    [Fact]
    public void ColonSeparatedTruecolor()
    {
        var b = new AnsiTerminalBuffer(20, 3);
        b.Feed($"{Esc}[38:2::1:2:3mX");
        Assert.Equal(0x010203u, b.GetVisibleRowSpans()[0][0].FgRgb);
    }

    [Fact]
    public void PrivateModesAreTracked()
    {
        var b = new AnsiTerminalBuffer(20, 3);
        Assert.False(b.ApplicationCursorKeys);
        b.Feed($"{Esc}[?1h{Esc}[?2004h{Esc}[?25l");
        Assert.True(b.ApplicationCursorKeys);
        Assert.True(b.BracketedPasteEnabled);
        Assert.False(b.CursorVisible);
        b.Feed($"{Esc}[?1l{Esc}[?2004l");
        Assert.False(b.ApplicationCursorKeys);
        Assert.False(b.BracketedPasteEnabled);
    }

    [Fact]
    public void SecondaryDeviceAttributesDoNotActAsSgr()
    {
        var b = new AnsiTerminalBuffer(20, 3);
        b.Feed($"{Esc}[>4;2mX");
        TerminalSpan span = b.GetVisibleRowSpans()[0][0];
        Assert.False(span.Bold);
        Assert.Equal(AnsiTerminalBuffer.DefaultColor, span.FgRgb);
    }

    [Fact]
    public void CursorPositionReportIsEmitted()
    {
        var b = new AnsiTerminalBuffer(20, 5);
        string? reply = null;
        b.Reply += r => reply = r;
        b.Feed($"{Esc}[2;3H{Esc}[6n");
        Assert.Equal($"{Esc}[2;3R", reply);
    }

    [Fact]
    public void DcsStringsAreSwallowedAndLineDrawingMaps()
    {
        var b = new AnsiTerminalBuffer(20, 3);
        b.Feed($"{Esc}P+q544e{Esc}\\ok{Esc}(0q{Esc}(Bq");
        Assert.Equal("ok─q", b.RenderVisibleText());
    }

    [Fact]
    public void ScrollbackIsSearchable()
    {
        var b = new AnsiTerminalBuffer(20, 4);
        for (int i = 0; i < 10; i++) b.Feed($"line{i}\r\n");
        (int count, _) = b.Search("line2");
        Assert.Equal(1, count);
        Assert.Contains(b.GetLinesMatching("LINE3"), l => l.EndsWith("line3"));
    }

    [Fact]
    public void KeyEncodingHonoursApplicationCursorMode()
    {
        Assert.Equal("\x1b[A"u8.ToArray(), PtySession.EncodeKey(PtyKey.Up, false));
        Assert.Equal("\x1bOA"u8.ToArray(), PtySession.EncodeKey(PtyKey.Up, true));
        Assert.Equal("\x1b[15~"u8.ToArray(), PtySession.EncodeKey(PtyKey.F5));
        Assert.Equal(new byte[] { 0x02 }, PtySession.EncodeControl('b'));
    }

    [Fact]
    public void BracketedPasteWrapsAndSanitises()
    {
        byte[] plain = PtySession.EncodePaste("a\r\nb", bracketed: false);
        Assert.Equal("a\rb", System.Text.Encoding.UTF8.GetString(plain));

        string wrapped = System.Text.Encoding.UTF8.GetString(PtySession.EncodePaste("x\x1b[201~y", bracketed: true));
        Assert.Equal("\x1b[200~xy\x1b[201~", wrapped);
    }

    [Fact]
    public void WindowsTerminalArgumentsUseArgumentListSafely()
    {
        var host = new OpsDesk.Core.Models.HostConfig { Name = "demo", Hostname = "192.0.2.10", Username = "admin", Port = 2222 };
        IReadOnlyList<string> args = ExternalTerminalLauncher.BuildWindowsTerminalArguments(host);
        Assert.Contains("ssh.exe", args);
        Assert.Contains("admin@192.0.2.10", args);
        Assert.Contains("2222", args);
    }

    [Fact]
    public void RustNativeTerminalExportsLinksAndControlSequences()
    {
        var buffer = new AnsiTerminalBuffer(20, 3);
        buffer.Feed("\x1b]2;native terminal\x07");
        Assert.Equal("native terminal", buffer.WindowTitle);

        IReadOnlyList<string> urls = TerminalLinks.ExtractUrls(
            "https://example.com/a and www.example.org/b",
            max: 10);
        Assert.Equal(["https://example.com/a", "https://www.example.org/b"], urls);

        Assert.Equal("\x1bOA", System.Text.Encoding.UTF8.GetString(PtySession.EncodeKey(PtyKey.Up, applicationCursor: true)));
        Assert.Equal((byte)0x02, PtySession.EncodeControl('b')[0]);
    }
}
