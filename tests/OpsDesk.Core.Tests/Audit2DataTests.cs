using OpsDesk.Core.Onboarding;
using OpsDesk.Core.Updates;
using Xunit;

namespace OpsDesk.Core.Tests;

public class Audit2DataTests
{
    [Fact]
    public void Onboarding_corrupt_file_is_quarantined()
    {
        string dir = Path.Combine(AppContext.BaseDirectory, "onb-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        string path = Path.Combine(dir, "onboarding.json");
        try
        {
            File.WriteAllText(path, "{ not json");
            var store = new OnboardingStore(path);
            Assert.Empty(store.Progress.Status);
            Assert.False(File.Exists(path));
            Assert.True(File.Exists(path + ".corrupt"));
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }
}
