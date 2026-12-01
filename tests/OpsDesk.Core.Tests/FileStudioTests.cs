using OpsDesk.Core.Transfers;
using Xunit;

namespace OpsDesk.Core.Tests;

public class FileStudioTests
{
    [Theory]
    [InlineData("-rwxr-xr-x", 0b111_101_101)]
    [InlineData("drwx------", 0b111_000_000)]
    [InlineData("rw-r--r--", 0b110_100_100)]
    [InlineData("-rwsr-xr-x", 0b111_101_101)]
    [InlineData("-rwSr--r--", 0b110_100_100)]
    public void ParsesSymbolic(string raw, int expected)
    {
        Assert.True(FilePermissions.TryFromSymbolic(raw, out int mode));
        Assert.Equal(expected, mode);
    }

    [Theory]
    [InlineData("")]
    [InlineData("rwx")]
    [InlineData("wrxr-xr-x")]
    public void RejectsBadSymbolic(string raw) => Assert.False(FilePermissions.TryFromSymbolic(raw, out _));

    [Fact]
    public void OctalRoundTrips()
    {
        Assert.True(FilePermissions.TryParseOctal("0755", out int m));
        Assert.Equal("rwxr-xr-x", FilePermissions.ToSymbolic(m));
        Assert.Equal("755", FilePermissions.ToOctal(m));
        Assert.False(FilePermissions.TryParseOctal("789", out _));
        Assert.False(FilePermissions.TryParseOctal("75", out _));
    }

    [Fact]
    public void WarnsOnWorldWritable()
    {
        Assert.NotNull(FilePermissions.Warning(0b111_111_111, false));
        Assert.Null(FilePermissions.Warning(0b111_101_101, true));
        Assert.NotNull(FilePermissions.Warning(0b110_100_100, true));
    }

    [Fact]
    public void BookmarksToggleAndPersist()
    {
        string file = Path.Combine(Path.GetTempPath(), "bm-" + Guid.NewGuid().ToString("N") + ".json");
        try
        {
            var store = new FileBookmarkStore(file);
            Guid id = Guid.NewGuid();
            Assert.True(store.Toggle(id, "/var/www/"));
            Assert.Equal(["/var/www"], new FileBookmarkStore(file).Get(id));
            Assert.False(store.Toggle(id, "/var/www"));
            Assert.Empty(store.Get(id));
        }
        finally { File.Delete(file); }
    }
}
