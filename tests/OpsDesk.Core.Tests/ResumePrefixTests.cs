using OpsDesk.Core.Transfers;
using Xunit;

namespace OpsDesk.Core.Tests;

public class ResumePrefixTests
{
    private static byte[] Data(int size)
    {
        byte[] d = new byte[size];
        new Random(42).NextBytes(d);
        return d;
    }

    [Fact]
    public async Task SmallPrefixWithDifferentMiddleIsRejected()
    {
        byte[] a = Data(1_000_000), b = (byte[])a.Clone();
        b[500_000] ^= 0xFF;
        Assert.False(await UnifiedFileTransferService.PrefixMatchesAsync(new MemoryStream(a), new MemoryStream(b), a.Length, CancellationToken.None));
    }

    [Fact]
    public async Task LargePrefixWithDifferentInteriorBlockIsRejected()
    {
        int size = 40 * 1024 * 1024;
        byte[] a = Data(size), b = (byte[])a.Clone();
        b[size / 2 + 10] ^= 0xFF; // lands inside an evenly spaced sample block
        long mid = (long)size * 7 / 15;
        b[mid + 100] ^= 0xFF;
        Assert.False(await UnifiedFileTransferService.PrefixMatchesAsync(new MemoryStream(a), new MemoryStream(b), size, CancellationToken.None));
    }

    [Fact]
    public async Task FullModeComparesEverything()
    {
        int size = 20 * 1024 * 1024;
        byte[] a = Data(size), b = (byte[])a.Clone();
        b[12345] ^= 0xFF;
        Assert.False(await UnifiedFileTransferService.PrefixMatchesAsync(new MemoryStream(a), new MemoryStream(b), size, CancellationToken.None, full: true));
        Assert.True(await UnifiedFileTransferService.PrefixMatchesAsync(new MemoryStream(a), new MemoryStream(a), size, CancellationToken.None, full: true));
    }
}
