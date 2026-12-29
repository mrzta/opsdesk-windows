using OpsDesk.Core.Databases;
using OpsDesk.Core.Storage;
using Xunit;

namespace OpsDesk.Core.Tests;

public sealed class DatabaseTargetStoreTests : IDisposable
{
    private readonly string _path = Path.Combine(Path.GetTempPath(), "opsdesk-databases-" + Guid.NewGuid().ToString("N") + ".json");

    public void Dispose() => File.Delete(_path);

    private static DatabaseTarget Shop(string? database = null) =>
        new("manual:Postgres:shop:shop-db-1", DbKind.Postgres, "shop", DatabaseSourceKind.Container, DatabaseRuntime.Docker, ContainerId: "shop-db-1", Database: database);

    [Fact]
    public void Added_databases_stay_with_their_server_after_a_restart()
    {
        Guid web = Guid.NewGuid(), db = Guid.NewGuid();
        new DatabaseTargetStore(_path).Add(web, Shop());
        new DatabaseTargetStore(_path).Add(web, Shop("orders"));

        var afterRestart = new DatabaseTargetStore(_path);
        Assert.Equal(Shop("orders"), Assert.Single(afterRestart.Get(web)));
        Assert.Empty(afterRestart.Get(db));

        afterRestart.Remove(web, Shop().Id);
        Assert.Empty(new DatabaseTargetStore(_path).Get(web));
    }

    [Fact]
    public void A_database_that_cannot_be_read_is_not_saved()
    {
        var store = new DatabaseTargetStore(_path);
        var relative = new DatabaseTarget("manual:sqlite:app", DbKind.Sqlite, "app", DatabaseSourceKind.File, DatabaseRuntime.Native, FilePath: "app.db");
        Assert.Throws<ArgumentException>(() => store.Add(Guid.NewGuid(), relative));
        Assert.False(File.Exists(_path));
    }

    [Fact]
    public void A_backup_of_the_settings_has_the_databases_and_the_notification_choices()
    {
        Assert.Contains("databases.json", ProfileBackup.ProfileFiles);
        Assert.Contains("notifications.json", ProfileBackup.ProfileFiles);
    }
}
