using OpsDesk.Core.Storage;
using Xunit;

namespace OpsDesk.Core.Tests;

public sealed class UiSettingsTests
{
    [Fact]
    public void The_refresh_time_is_still_there_after_a_restart()
    {
        string path = Path.Combine(Path.GetTempPath(), "opsdesk-ui-" + Guid.NewGuid().ToString("N") + ".json");
        try
        {
            var first = new UiSettingsStore(path);
            Assert.Equal(1, first.Settings.RefreshSeconds);
            first.Settings.RefreshSeconds = 15;
            first.Save();
            Assert.Equal(15, new UiSettingsStore(path).Settings.RefreshSeconds);

            first.Settings.RefreshSeconds = 0;
            first.Save();
            Assert.Equal(1, new UiSettingsStore(path).Settings.RefreshSeconds);
        }
        finally { File.Delete(path); }
    }
}
