using OpsDesk.Core;
using Xunit;

namespace OpsDesk.Core.Tests;

public class AppDataPathsTests
{
    [Fact]
    public void Data_root_can_be_overridden()
    {
        string local = Path.Combine(Path.GetTempPath(), "opsdesk-local");
        string custom = Path.Combine(Path.GetTempPath(), "opsdesk-custom");
        Assert.Equal(Path.Combine(local, "OpsDesk"), AppDataPaths.ResolveRoot(null, local));
        Assert.Equal(Path.Combine(local, "OpsDesk"), AppDataPaths.ResolveRoot("  ", local));
        Assert.Equal(Path.GetFullPath(custom), AppDataPaths.ResolveRoot(custom, local));
    }
}
