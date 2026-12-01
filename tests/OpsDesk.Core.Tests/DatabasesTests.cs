using OpsDesk.Core.Databases;
using Xunit;

namespace OpsDesk.Core.Tests;

public class DatabasesTests
{
    [Theory]
    [InlineData("web")]
    [InlineData("my_db123")]
    [InlineData("A")]
    public void ValidNames_Accepted(string name)
    {
        Assert.Equal(name, DbProbe.ValidateDbName(name));
        Assert.Contains($"'{name}'", DbProbe.PostgresHealth(name));
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("a b")]
    [InlineData("a-b")]
    [InlineData("a;b")]
    [InlineData("-lead")]
    [InlineData("it's")]
    [InlineData("a/b")]
    [InlineData("$var")]
    public void InvalidNames_Rejected(string name)
    {
        Assert.Throws<ArgumentException>(() => DbProbe.ValidateDbName(name));
        Assert.Throws<ArgumentException>(() => DbProbe.PostgresHealth(name));
        Assert.Throws<ArgumentException>(() => DbProbe.MariaDbHealth(name));
        Assert.Throws<ArgumentException>(() => DbProbe.MongoHealth(name));
        Assert.Throws<ArgumentException>(() => DbProbe.RedisHealth(name, OpsDesk.Core.Models.PrivilegeEscalationMode.None));
        Assert.Throws<ArgumentException>(() => DbProbe.DumpCommand(DbKind.Postgres, name, "/tmp/x.dump"));
        Assert.Throws<ArgumentException>(() => DbProbe.DumpCommand(DbKind.MariaDb, name, "/tmp/x.sql.gz"));
        Assert.Throws<ArgumentException>(() => DbProbe.DumpCommand(DbKind.Mongo, name, "/tmp/x.archive.gz"));
    }

    [Fact]
    public void LongName_Rejected() =>
        Assert.Throws<ArgumentException>(() => DbProbe.ValidateDbName(new string('a', 64)));

    [Theory]
    [InlineData("relative/x.dump")]
    [InlineData("-oops")]
    [InlineData("")]
    [InlineData("/tmp/it's.dump")]
    public void InvalidOutPaths_Rejected(string path)
    {
        Assert.Throws<ArgumentException>(() => DbProbe.ValidateOutPath(path));
        Assert.Throws<ArgumentException>(() => DbProbe.DumpCommand(DbKind.Postgres, "web", path));
        Assert.Throws<ArgumentException>(() => DbProbe.SqliteHealth("main", path));
    }

    [Fact]
    public void DetectCommand_UsesLfAndTags()
    {
        string cmd = DbProbe.DetectCommand();
        Assert.DoesNotContain("\r", cmd);
        Assert.Contains("@@DBKIND|", cmd);
        Assert.Contains("command -v psql", cmd);
        Assert.Contains("command -v redis-cli", cmd);
        Assert.Contains("command -v sqlite3", cmd);
        Assert.Contains("docker ps", cmd);
        Assert.Contains("postgres|mariadb|mysql|redis|valkey|mongo", cmd);
    }

    [Fact]
    public void HealthScripts_UseLfAndReadOnlyStatements()
    {
        string pg = DbProbe.PostgresHealth("web");
        Assert.DoesNotContain("\r", pg);
        Assert.Contains("pg_stat_activity", pg);
        Assert.Contains("pg_database_size", pg);
        Assert.Contains("SHOW server_version;", pg);
        Assert.Contains("psql -tAX", pg);
        Assert.DoesNotContain("PGPASSWORD", pg);

        string my = DbProbe.MariaDbHealth("wp");
        Assert.Contains("INFORMATION_SCHEMA", my);
        Assert.Contains("Threads_connected", my);
        Assert.Contains("PROCESSLIST", my);

        string redis = DbProbe.RedisHealth("cache");
        Assert.Contains("INFO memory", redis);
        Assert.Contains("INFO replication", redis);
        Assert.Contains("INFO clients", redis);
        Assert.Contains("used_memory", redis);
        Assert.Contains("master_link_status", redis);

        string lite = DbProbe.SqliteHealth("main", "/var/lib/app.db");
        Assert.Contains("PRAGMA quick_check;", lite);
        Assert.Contains("stat ", lite);

        string mongo = DbProbe.MongoHealth("app");
        Assert.Contains("serverStatus", mongo);
    }

    [Fact]
    public void RedisInfo_ParsesKeyValues()
    {
        const string info = "# Memory\r\nused_memory:1048576\r\nmaxmemory_policy:noeviction\r\n# Replication\r\nrole:master\r\nmaster_link_status:up\r\n# Clients\r\nconnected_clients:7\r\nevicted_keys:3\r\n";
        var d = DbParser.ParseRedisInfo(info);
        Assert.Equal("1048576", d["used_memory"]);
        Assert.Equal("noeviction", d["maxmemory_policy"]);
        Assert.Equal("master", d["role"]);
        Assert.Equal("up", d["master_link_status"]);
        Assert.Equal("7", d["connected_clients"]);
        Assert.Equal("3", d["evicted_keys"]);
    }

    [Fact]
    public void PgPairs_ParseIntoHealth()
    {
        const string output = """
            some banner noise
            @@DB|postgres|web|reachable=1;version=15.4;active=7;maxc=100;size=123456;replication=streaming
            @@DB|bogus|skip|reachable=1
            @@DB|postgres|broken|reachable=1;active=abc;size=xyz
            """;
        DbSnapshot snap = DbParser.ParseSnapshot(output);
        Assert.Equal(2, snap.Databases.Count);
        DbHealth web = snap.Databases[0];
        Assert.Equal("web", web.Name);
        Assert.Equal(DbKind.Postgres, web.Kind);
        Assert.True(web.Reachable);
        Assert.Equal("15.4", web.Version);
        Assert.Equal(7, web.ActiveConnections);
        Assert.Equal(100, web.MaxConnections);
        Assert.Equal(123456, web.SizeBytes);
        Assert.Equal("streaming", web.Replication);
        DbHealth broken = snap.Databases[1];
        Assert.Null(broken.ActiveConnections);
        Assert.Null(broken.SizeBytes);
    }

    [Fact]
    public void RedisPairs_ParseIntoHealth()
    {
        const string output = "@@DB|redis|cache|reachable=1;version=7.2.4;active=3;role=master;used_memory=1048576;maxmemory_policy=noeviction;evicted_keys=0;master_link_status=up";
        DbHealth db = Assert.Single(DbParser.ParseSnapshot(output).Databases);
        Assert.Equal(DbKind.Redis, db.Kind);
        Assert.True(db.Reachable);
        Assert.Equal(1048576, db.SizeBytes);
        Assert.Equal("7.2.4", db.Version);
        Assert.Contains("master", db.Replication);
        Assert.Contains("noeviction", db.Extra);
    }

    [Fact]
    public void MongoExtra_SubstringParsed_BestEffort()
    {
        const string output = "@@DB|mongo|app|reachable=1;extra=version=7.0.5 active=4 maxc=50";
        DbHealth db = Assert.Single(DbParser.ParseSnapshot(output).Databases);
        Assert.Equal("7.0.5", db.Version);
        Assert.Equal(4, db.ActiveConnections);
        Assert.Equal(50, db.MaxConnections);

        const string garbage = "@@DB|mongo|app|reachable=1;extra=error=something broke (no numbers here)";
        DbHealth bad = Assert.Single(DbParser.ParseSnapshot(garbage).Databases);
        Assert.Equal("", bad.Version);
        Assert.Null(bad.ActiveConnections);
        Assert.Null(bad.MaxConnections);

        Assert.Empty(DbParser.ParseSnapshot(null).Databases);
        Assert.Empty(DbParser.ParseSnapshot("no tags here\n@@DB|only").Databases);
    }

    [Fact]
    public void DumpCommands_QuotePaths()
    {
        string pg = DbProbe.DumpCommand(DbKind.Postgres, "web", "/tmp/my backups/web.dump");
        Assert.Contains("pg_dump -Fc", pg);
        Assert.Contains("'/tmp/my backups/web.dump'", pg);
        Assert.Contains("'web'", pg);

        string my = DbProbe.DumpCommand(DbKind.MariaDb, "wp", "/tmp/my backups/wp.sql");
        Assert.Contains("mariadb-dump", my);
        Assert.Contains("--single-transaction", my);
        Assert.Contains("gzip", my);
        Assert.Contains("'/tmp/my backups/wp.sql.gz'", my);

        string lite = DbProbe.DumpCommand(DbKind.Sqlite, "/var/lib/app.db", "/tmp/my backups/app.db");
        Assert.Contains("sqlite3 -readonly '/var/lib/app.db'", lite);
        Assert.Contains("/tmp/my backups/app.db", lite);
        Assert.Contains(".backup", lite);

        string redis = DbProbe.DumpCommand(DbKind.Redis, "cache", "/tmp/redis.rdb");
        Assert.Contains("redis-cli --rdb '/tmp/redis.rdb'", redis);

        string mongo = DbProbe.DumpCommand(DbKind.Mongo, "app", "/tmp/app.archive.gz");
        Assert.Contains("mongodump --db 'app'", mongo);
        Assert.Contains("--archive='/tmp/app.archive.gz'", mongo);
    }

    [Fact]
    public void Detected_ParsesKinds()
    {
        const string output = "@@DBKIND|postgres|client|psql\nnoise\n@@DBKIND|docker|pg|postgres:15\n@@DBKIND|broken\n";
        var kinds = DbParser.ParseDetected(output);
        Assert.Equal(2, kinds.Count);
        Assert.Equal("postgres", kinds[0].Engine);
        Assert.Equal("docker", kinds[1].Engine);
        Assert.Equal("pg", kinds[1].Source);
        Assert.Equal("postgres:15", kinds[1].Detail);
    }
}
