using OpsDesk.Core.Backups;
using OpsDesk.Core.Models;
using Xunit;

namespace OpsDesk.Core.Tests;

public class BackupOverviewTests
{
    [Fact]
    public void EveryDemoStateHasARowPerItem()
    {
        foreach (BackupDebugState state in BackupDebug.States.Where(s => s != BackupDebugState.None))
        {
            BackupDebugData demo = BackupDebug.Create(state, DateTimeOffset.UtcNow);
            BackupOverview view = BackupOverview.Create(demo.Items, demo.Sets, DateTimeOffset.UtcNow);
            Assert.Equal(Enumerable.Range(0, demo.Items.Count), view.Rows.Select(r => r.Index).Order());
            Assert.Equal(4, view.Filters.Count);
            foreach (BackupSet set in demo.Sets)
                Assert.Equal(set.Repositories.Count, BackupSetCard.Create(set, null, DateTimeOffset.UtcNow).Repositories.Count);
        }
    }

    [Fact]
    public void StatusCommandReadsAsRootAndParsesEverySet()
    {
        Assert.Contains("sudo", BackupStatusParser.Command(["nightly"], PrivilegeEscalationMode.SudoNoPass));
        IReadOnlyList<BackupRunStatus> found = BackupStatusParser.ParseAll("""
            {"set":"nightly","started":1795700000,"finished":1795703600,"result":"partial","repositories":[{"name":"nas","ok":true},{"name":"cloud","ok":false}]}
            {"set":"weekly","started":1795700000,"finished":1795703600,"result":"success","repositories":[]}
            """);
        Assert.Equal(["nightly", "weekly"], found.Select(s => s.Set));
        Assert.True(found[0].Partial);
        Assert.True(found[1].Success);
    }

    [Fact]
    public void AdoptingTheSameRepositoryTwiceGivesTheSameName()
    {
        BackupConfigInfo config = new("borgmatic", "/etc/borgmatic/config.yaml", "/mnt/backup");
        BackupSet first = BackupAdoption.CreateSet(config, Guid.NewGuid(), "web-01"), second = BackupAdoption.CreateSet(config, Guid.NewGuid(), "web-01");
        Assert.Equal(first.Name, second.Name);
        Assert.True(first.Repositories[0].Adopted);
        Assert.Equal(BackupEngine.Borg, first.Engine);
    }
}
