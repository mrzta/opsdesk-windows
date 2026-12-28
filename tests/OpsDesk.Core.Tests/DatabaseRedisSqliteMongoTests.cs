using OpsDesk.Core.Databases;
using OpsDesk.Core.Models;
using Xunit;

namespace OpsDesk.Core.Tests;

public class DatabaseRedisSqliteMongoTests
{
    [Fact]
    public void RedisCommand_BoundsAllInfoSections_AndSupportsContainerExecution()
    {
        DatabaseTarget target = Host(DbKind.Redis, "fake-cache", "192.0.2.10:6379");
        string command = RedisProbe.Command(target);

        Assert.DoesNotContain("\r", command);
        Assert.Contains("redis-cli", command);
        Assert.Contains("valkey-cli", command);
        Assert.Contains("timeout 10s", command);
        Assert.Contains("head -c 262144", command);
        Assert.Contains("server clients memory stats replication persistence keyspace", command);
        Assert.Contains("--raw -e INFO", command);
        Assert.Contains("-h '192.0.2.10' -p 6379", command);
        Assert.DoesNotContain("--version", command);

        DatabaseTarget container = Host(DbKind.Redis, "fake-cache") with
        {
            Source = DatabaseSourceKind.Container,
            Runtime = DatabaseRuntime.Docker,
            ContainerId = "fake-cache",
            Endpoint = null
        };
        string wrapped = RedisProbe.Command(container, PrivilegeEscalationMode.SudoNoPass);
        Assert.Contains("docker exec", wrapped);
        Assert.Contains("sh -c", wrapped);
        Assert.Contains("sudo -n", wrapped);
    }

    [Fact]
    public void RedisParse_ProjectsServerInfo_AndUnlimitedMemory()
    {
        const string output = """
            redis-cli 6.0.0 client noise
            @@OPSDESK_REDIS_BEGIN
            @@OPSDESK_REDIS_SECTION|server
            # Server
            redis_version:8.0.1
            uptime_in_seconds:3661
            @@OPSDESK_REDIS_SECTION|clients
            connected_clients:12
            blocked_clients:2
            maxclients:100
            @@OPSDESK_REDIS_SECTION|memory
            used_memory:1048576
            used_memory_rss:2097152
            used_memory_peak:3145728
            maxmemory:0
            maxmemory_policy:noeviction
            mem_fragmentation_ratio:1.25
            @@OPSDESK_REDIS_SECTION|stats
            keyspace_hits:90
            keyspace_misses:10
            evicted_keys:4
            @@OPSDESK_REDIS_SECTION|replication
            role:master
            connected_slaves:1
            master_repl_offset:1000
            slave0:ip=192.0.2.20,port=6379,state=online,offset=900,lag=2
            @@OPSDESK_REDIS_SECTION|persistence
            aof_enabled:0
            rdb_last_save_time:100
            rdb_last_bgsave_status:ok
            loading:0
            @@OPSDESK_REDIS_SECTION|keyspace
            db0:keys=25,expires=10,avg_ttl=0
            malformed line
            @@OPSDESK_REDIS_END
            """;

        DatabaseProbeResult result = RedisProbe.Parse(output, Host(DbKind.Redis, "fake-cache"));

        Assert.Equal(DatabaseProbeStatus.Healthy, result.Status);
        Assert.Equal("8.0.1", result.Version);
        Assert.Equal(TimeSpan.FromSeconds(3661), result.Uptime);
        Assert.Equal(12, result.Connections.Connected);
        Assert.Equal(2, result.Connections.Active);
        Assert.Equal(100, result.Connections.Maximum);
        Assert.Equal(88, result.Connections.Available);
        Assert.NotNull(result.Redis);
        Assert.Equal(1048576, result.Redis.UsedBytes);
        Assert.Equal(2097152, result.Redis.RssBytes);
        Assert.Equal(3145728, result.Redis.PeakBytes);
        Assert.Equal(0, result.Redis.LimitBytes);
        Assert.Equal("noeviction", result.Redis.Policy);
        Assert.Equal(1.25, result.Redis.Fragmentation);
        Assert.Equal(4, result.Redis.EvictedKeys);
        Assert.True(result.Redis.PersistenceEnabled);
        Assert.Equal(0.9, result.Cache.Ratio.GetValueOrDefault(), 6);
        Assert.Equal("master", result.Replication.Role);
        Assert.Equal("streaming", result.Replication.State);
        Assert.Equal(100, result.Replication.LagBytes);
        Assert.Equal(2, result.Replication.LagSeconds);
        Assert.Equal(1048576, result.Storage.DatabaseBytes);
        Assert.Contains("db0", result.Maintenance.Notes, StringComparison.Ordinal);
    }

    [Fact]
    public void RedisParse_UsesReplicaOffsetAndLinkState()
    {
        const string output = """
            redis_version:8.0.2
            uptime_in_seconds:10
            connected_clients:3
            blocked_clients:0
            maxclients:50
            used_memory:1024
            used_memory_rss:2048
            used_memory_peak:2048
            maxmemory:4096
            maxmemory_policy:allkeys-lru
            mem_fragmentation_ratio:1
            role:slave
            master_host:example.com
            master_port:6379
            master_link_status:up
            master_repl_offset:1200
            slave_repl_offset:1100
            aof_enabled:1
            """;

        DatabaseProbeResult result = RedisProbe.Parse(output, Host(DbKind.Redis, "fake-replica"));
        Assert.Equal(DatabaseProbeStatus.Healthy, result.Status);
        Assert.Equal("slave", result.Replication.Role);
        Assert.Equal("streaming", result.Replication.State);
        Assert.Equal(100, result.Replication.LagBytes);
        Assert.Equal("example.com:6379", result.Replication.Source);
        Assert.True(result.Redis!.PersistenceEnabled);

        DatabaseProbeResult down = RedisProbe.Parse(output.Replace("master_link_status:up", "master_link_status:down", StringComparison.Ordinal),
            Host(DbKind.Redis, "fake-replica"));
        Assert.Equal(DatabaseProbeStatus.Degraded, down.Status);
        Assert.Equal("down", down.Replication.State);
    }

    [Theory]
    [InlineData("NOAUTH Authentication required.", DatabaseProbeStatus.PermissionDenied)]
    [InlineData("NOPERM this user has no permissions", DatabaseProbeStatus.PermissionDenied)]
    [InlineData("Could not connect to Redis at 192.0.2.10:6379", DatabaseProbeStatus.Unreachable)]
    [InlineData("ERR unknown command", DatabaseProbeStatus.Unreachable)]
    [InlineData("@@OPSDESK_REDIS_STATUS|unsupported|redis-cli and valkey-cli not found", DatabaseProbeStatus.Unsupported)]
    public void RedisParse_TypesFailures(string output, DatabaseProbeStatus expected)
    {
        DatabaseProbeResult result = RedisProbe.Parse(output, Host(DbKind.Redis, "fake-cache"));
        Assert.Equal(expected, result.Status);
        Assert.NotEqual(DatabaseProbeStatus.Healthy, result.Status);
    }

    [Fact]
    public void RedisParse_IncompleteBoundedProbe_IsUnreachable()
    {
        const string output = """
            @@OPSDESK_REDIS_BEGIN
            @@OPSDESK_REDIS_SECTION|server
            redis_version:8.0.1
            uptime_in_seconds:10
            """;
        Assert.Equal(DatabaseProbeStatus.Unreachable, RedisProbe.Parse(output, Host(DbKind.Redis, "fake-cache")).Status);
    }

    [Fact]
    public void SqliteCommand_IsReadOnlyBounded_AndQuotesTheFile()
    {
        DatabaseTarget target = File("/srv/fake/my app.sqlite");
        string command = SqliteProbe.Command(target);

        Assert.DoesNotContain("\r", command);
        Assert.Contains("sqlite3 -readonly -batch -init /dev/null", command);
        Assert.Contains("'/srv/fake/my app.sqlite'", command);
        Assert.Contains(".timeout 2000", command);
        Assert.Contains("PRAGMA busy_timeout=2000", command);
        Assert.Contains("PRAGMA query_only=ON", command);
        Assert.Contains("sqlite_version()", command);
        Assert.Contains("pragma_page_count", command);
        Assert.Contains("pragma_page_size", command);
        Assert.Contains("pragma_freelist_count", command);
        Assert.Contains("pragma_journal_mode", command);
        Assert.Contains("PRAGMA quick_check", command);
        Assert.Contains("FROM dbstat", command);
        Assert.Contains("LIMIT 5", command);
        Assert.Contains("timeout 10s", command);
        Assert.Contains("head -c 262144", command);

        DatabaseTarget container = File("/data/fake.sqlite") with
        {
            Source = DatabaseSourceKind.Container,
            Runtime = DatabaseRuntime.Podman,
            ContainerId = "fake-container"
        };
        Assert.Contains("podman exec", SqliteProbe.Command(container), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("relative/fake.sqlite")]
    [InlineData("/srv/../fake.sqlite")]
    [InlineData("/srv/fake\n.sqlite")]
    [InlineData("")]
    public void SqliteCommand_RejectsInvalidPaths(string path)
    {
        Assert.Throws<ArgumentException>(() => SqliteProbe.Command(File(path)));
    }

    [Fact]
    public void SqliteParse_ProjectsIntegrityStorageAndNotApplicableMetrics()
    {
        const string output = """
            noisy banner
            @@OPSDESK_SQLITE_BEGIN
            sqlite_version=3.46.0
            page_count=200
            page_size=4096
            freelist_count=10
            journal_mode=wal
            busy_timeout=2000
            query_only=1
            @@OPSDESK_SQLITE_QUICK_CHECK
            ok
            @@OPSDESK_SQLITE_DBSTAT
            dbstat|fake_orders|819200
            dbstat|fake_index|40960
            @@OPSDESK_SQLITE_END
            """;

        DatabaseProbeResult result = SqliteProbe.Parse(output, File("/srv/fake/app.sqlite"));
        Assert.Equal(DatabaseProbeStatus.Healthy, result.Status);
        Assert.Equal("3.46.0", result.Version);
        Assert.Null(result.Uptime);
        Assert.Null(result.Connections.Connected);
        Assert.Null(result.Connections.Active);
        Assert.Null(result.Connections.Maximum);
        Assert.Null(result.Connections.Available);
        Assert.Equal("n/a", result.Replication.Role);
        Assert.Equal("n/a", result.Replication.State);
        Assert.Equal(819200, result.Storage.DatabaseBytes);
        Assert.Equal(40960, result.Storage.FreeBytes);
        Assert.Equal(0.05, result.Maintenance.FreePageRatio);
        Assert.Equal(2, result.Storage.TopItems.Count);
        Assert.Equal("fake_orders", result.Storage.TopItems[0].Name);
        Assert.Equal(819200, result.Storage.TopItems[0].Bytes);
    }

    [Theory]
    [InlineData("@@OPSDESK_SQLITE_STATUS|unsupported|sqlite3 not found", DatabaseProbeStatus.Unsupported)]
    [InlineData("@@OPSDESK_SQLITE_STATUS|missing|database file not found", DatabaseProbeStatus.Unreachable)]
    [InlineData("@@OPSDESK_SQLITE_STATUS|permission|database file is not readable", DatabaseProbeStatus.PermissionDenied)]
    [InlineData("Error: unable to open database file", DatabaseProbeStatus.PermissionDenied)]
    [InlineData("Error: database disk image is malformed", DatabaseProbeStatus.Degraded)]
    [InlineData("Error: database is locked", DatabaseProbeStatus.Degraded)]
    public void SqliteParse_TypesFailures(string output, DatabaseProbeStatus expected)
    {
        Assert.Equal(expected, SqliteProbe.Parse(output, File("/srv/fake/app.sqlite")).Status);
    }

    [Fact]
    public void SqliteParse_FailedQuickCheck_IsDegraded()
    {
        const string output = """
            sqlite_version=3.46.0
            page_count=2
            page_size=4096
            freelist_count=0
            journal_mode=delete
            @@OPSDESK_SQLITE_QUICK_CHECK
            *** in database main ***
            Page 2: btreeInitPage() returns error code 11
            @@OPSDESK_SQLITE_END
            """;
        DatabaseProbeResult result = SqliteProbe.Parse(output, File("/srv/fake/app.sqlite"));
        Assert.Equal(DatabaseProbeStatus.Degraded, result.Status);
        Assert.Contains("btreeInitPage", result.Error, StringComparison.Ordinal);
    }

    [Fact]
    public void SqliteParse_MissingOptionalDbStat_DoesNotFailIntegrity()
    {
        const string output = """
            sqlite_version=3.40.0
            page_count=1
            page_size=4096
            freelist_count=0
            journal_mode=delete
            @@OPSDESK_SQLITE_QUICK_CHECK
            ok
            @@OPSDESK_SQLITE_DBSTAT
            Error: no such table: dbstat
            @@OPSDESK_SQLITE_END
            """;
        Assert.Equal(DatabaseProbeStatus.Healthy, SqliteProbe.Parse(output, File("/srv/fake/app.sqlite")).Status);
    }

    [Fact]
    public void MongoCommand_ProjectsBoundedCommands_WithoutQueryBodies()
    {
        string command = MongoProbe.Command(Host(DbKind.Mongo, "fake-mongo", "example.com:27017") with { Database = "fake" });

        Assert.DoesNotContain("\r", command);
        Assert.Contains("mongosh", command);
        Assert.Contains("mongo", command);
        Assert.Contains("--host 'example.com' --port 27017", command);
        Assert.Contains("timeout 15s", command);
        Assert.Contains("head -c 524288", command);
        Assert.Contains("serverStatus: 1, maxTimeMS", command);
        Assert.Contains("hello: 1, maxTimeMS", command);
        Assert.Contains("dbStats: 1, maxTimeMS", command);
        Assert.Contains("$currentOp", command);
        Assert.Contains("$project: { _id: 0, opid: 1", command);
        Assert.Contains("$limit: 20", command);
        Assert.Contains("maxTimeMS: maxTimeMS", command);
        Assert.DoesNotContain("command: 1", command);
        Assert.DoesNotContain("originatingCommand", command);

        DatabaseTarget container = Host(DbKind.Mongo, "fake-mongo") with
        {
            Source = DatabaseSourceKind.Container,
            Runtime = DatabaseRuntime.Docker,
            ContainerId = "fake-mongo",
            Database = "fake"
        };
        string wrapped = MongoProbe.Command(container);
        Assert.Contains("docker exec", wrapped);
        Assert.Contains("mongosh", wrapped);
    }

    [Fact]
    public void MongoParse_ProjectsConnectionsStorageCacheReplicationAndOperations()
    {
        const string output = """
            startup noise
            @@OPSDESK_MONGO_BEGIN
            @@OPSDESK_MONGO_JSON
            {
              "version": "8.0.2",
              "uptime": 7200,
              "connections": { "current": 15, "active": 3, "available": 85 },
              "dbStats": { "dataSize": 4096, "storageSize": 8192, "indexSize": 1024, "fsTotalSize": 10000, "fsUsedSize": 4000 },
              "wiredTiger": { "cacheBytes": 2048, "cacheMaxBytes": 4096, "cacheDirtyBytes": 128, "cacheReads": 50, "cacheWrites": 25, "cacheEvictions": 2 },
              "hello": { "setName": "fake-rs", "primary": "fake-1.example.com:27017", "me": "fake-2.example.com:27017", "isWritablePrimary": false },
              "replication": {
                "setName": "fake-rs",
                "members": [
                  { "name": "fake-1.example.com:27017", "health": 1, "state": "PRIMARY", "optimeDate": "2026-01-01T00:00:10Z" },
                  { "name": "fake-2.example.com:27017", "health": 1, "state": "SECONDARY", "optimeDate": "2026-01-01T00:00:05Z" }
                ]
              },
              "operations": [
                { "opid": 123, "op": "query", "ns": "fake.orders", "secs_running": 12.5, "waiting": true, "waitState": "storage", "command": { "find": "fake-body" } },
                { "opid": 124, "op": "update", "ns": "fake.orders", "secs_running": 3, "waiting": false, "waitState": "" }
              ],
              "errors": []
            }
            @@OPSDESK_MONGO_END
            """;

        DatabaseProbeResult result = MongoProbe.Parse(output, Host(DbKind.Mongo, "fake-mongo") with { Database = "fake" });
        Assert.Equal(DatabaseProbeStatus.Healthy, result.Status);
        Assert.Equal("8.0.2", result.Version);
        Assert.Equal(TimeSpan.FromHours(2), result.Uptime);
        Assert.Equal(15, result.Connections.Connected);
        Assert.Equal(3, result.Connections.Active);
        Assert.Equal(85, result.Connections.Available);
        Assert.Null(result.Connections.Maximum);
        Assert.Equal(4096, result.Storage.DatabaseBytes);
        Assert.Equal(1024, result.Storage.IndexBytes);
        Assert.Equal(6000, result.Storage.FreeBytes);
        Assert.Contains("wiredtiger_cache_reads=50", result.Maintenance.Notes, StringComparison.Ordinal);
        Assert.Contains("wiredtiger_cache_evictions=2", result.Maintenance.Notes, StringComparison.Ordinal);
        Assert.Equal("secondary", result.Replication.Role);
        Assert.Equal("healthy", result.Replication.State);
        Assert.Equal(5, result.Replication.LagSeconds);
        Assert.Equal("fake-1.example.com:27017", result.Replication.Source);
        Assert.Contains("fake-2.example.com", result.Maintenance.Notes, StringComparison.Ordinal);
        Assert.Equal(2, result.LongQueries.Count);
        Assert.Equal("123", result.LongQueries[0].Id);
        Assert.Null(result.LongQueries[0].User);
        Assert.Equal("waiting", result.LongQueries[0].State);
        Assert.Equal(12.5, result.LongQueries[0].AgeSeconds);
        Assert.Equal("storage", result.LongQueries[0].WaitEvent);
        Assert.Empty(result.LongQueries[0].Blockers);
        Assert.DoesNotContain("fake-body", result.Maintenance.Notes, StringComparison.Ordinal);
    }

    [Fact]
    public void MongoParse_SupportsRawNestedServerStatus()
    {
        const string output = """
            {
              "serverStatus": {
                "version": "7.0.5",
                "uptime": 60,
                "connections": { "current": 4, "active": 1, "available": 96 },
                "wiredTiger": { "cache": { "pages read into cache": 12 } }
              },
              "dbStats": { "dataSize": 2048, "indexSize": 512 },
              "hello": { "isWritablePrimary": true },
              "currentOp": { "inprog": [] }
            }
            """;

        DatabaseProbeResult result = MongoProbe.Parse(output, Host(DbKind.Mongo, "fake-mongo"));
        Assert.Equal(DatabaseProbeStatus.Healthy, result.Status);
        Assert.Equal("7.0.5", result.Version);
        Assert.Null(result.Connections.Maximum);
        Assert.Equal(512, result.Storage.IndexBytes);
        Assert.Equal("standalone", result.Replication.Role);
        Assert.Contains("wiredtiger_cache_reads=12", result.Maintenance.Notes, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("MongoServerError: not authorized on fake to execute command { serverStatus: 1 }", DatabaseProbeStatus.PermissionDenied)]
    [InlineData("MongoServerError: Authentication failed.", DatabaseProbeStatus.PermissionDenied)]
    [InlineData("MongoNetworkError: connect ECONNREFUSED 192.0.2.10:27017", DatabaseProbeStatus.Unreachable)]
    [InlineData("@@OPSDESK_MONGO_STATUS|unsupported|mongosh and mongo not found", DatabaseProbeStatus.Unsupported)]
    public void MongoParse_TypesFailures(string output, DatabaseProbeStatus expected)
    {
        DatabaseProbeResult result = MongoProbe.Parse(output, Host(DbKind.Mongo, "fake-mongo"));
        Assert.Equal(expected, result.Status);
        Assert.NotEqual(DatabaseProbeStatus.Healthy, result.Status);
    }

    [Fact]
    public void MongoParse_UnhealthyReplica_IsDegraded()
    {
        const string output = """
            {
              "version": "8.0.0",
              "uptime": 100,
              "connections": { "current": 2, "active": 0, "available": 8 },
              "hello": { "setName": "fake-rs", "primary": "fake-1.example.com:27017", "isWritablePrimary": false },
              "replication": {
                "members": [
                  { "name": "fake-1.example.com:27017", "health": 1, "state": "PRIMARY", "optimeDate": "2026-01-01T00:00:10Z" },
                  { "name": "fake-2.example.com:27017", "health": 0, "state": "DOWN", "optimeDate": "2026-01-01T00:00:00Z" }
                ]
              }
            }
            """;
        DatabaseProbeResult result = MongoProbe.Parse(output, Host(DbKind.Mongo, "fake-mongo"));
        Assert.Equal(DatabaseProbeStatus.Degraded, result.Status);
        Assert.Equal("degraded", result.Replication.State);
        Assert.Equal(10, result.Replication.LagSeconds);
        Assert.Contains("fake-2.example.com", result.Replication.LastError, StringComparison.Ordinal);
    }

    [Fact]
    public void Parsers_AcceptSharedDatabaseMetadataTags()
    {
        const string redis = """
            @@DBPROBE|redis|status=healthy;version=8.0.3;uptime=30;connected=4;blocked=1;maximum=20;used_memory=2048;maxmemory=0;role=master
            @@DBCACHE|hits=9;misses=1
            @@DBREPLICATION|role=master;state=streaming;lag_bytes=64;lag_seconds=1
            """;
        DatabaseProbeResult redisResult = RedisProbe.Parse(redis, Host(DbKind.Redis, "fake-cache"));
        Assert.Equal(DatabaseProbeStatus.Healthy, redisResult.Status);
        Assert.Equal(1, redisResult.Connections.Active);
        Assert.Equal(0.9, redisResult.Cache.Ratio.GetValueOrDefault(), 6);
        Assert.Equal(64, redisResult.Replication.LagBytes);

        const string sqlite = """
            @@DBPROBE|sqlite|status=healthy;version=3.45.1;page_count=4;page_size=4096;freelist_count=1;journal_mode=wal
            @@DBSTORAGE|total|16384|0|4096
            """;
        DatabaseProbeResult sqliteResult = SqliteProbe.Parse(sqlite, File("/srv/fake/app.sqlite"));
        Assert.Equal(DatabaseProbeStatus.Healthy, sqliteResult.Status);
        Assert.Equal(16384, sqliteResult.Storage.DatabaseBytes);
        Assert.Equal(4096, sqliteResult.Storage.FreeBytes);

        const string mongo = """
            @@DBPROBE|mongo|status=healthy;version=8.0.1;uptime=60;connected=5;active=2;available=95
            @@DBREPLICATION|role=primary;state=healthy;lag_seconds=0
            @@DBSTORAGE|total|4096|1024|2048
            @@DBQUERY|77|fake-user|waiting|15|storage|88,89
            """;
        DatabaseProbeResult mongoResult = MongoProbe.Parse(mongo, Host(DbKind.Mongo, "fake-mongo"));
        Assert.Equal(DatabaseProbeStatus.Healthy, mongoResult.Status);
        Assert.Null(mongoResult.Connections.Maximum);
        Assert.Equal(4096, mongoResult.Storage.DatabaseBytes);
        Assert.Equal(1024, mongoResult.Storage.IndexBytes);
        Assert.Equal("primary", mongoResult.Replication.Role);
        Assert.Equal("77", Assert.Single(mongoResult.LongQueries).Id);
        Assert.Equal(new[] { "88", "89" }, mongoResult.LongQueries[0].Blockers);
    }

    [Fact]
    public void Parsers_NeverThrow_OnNullMalformedOrOversizedOutput()
    {
        DatabaseTarget redis = Host(DbKind.Redis, "fake-cache");
        DatabaseTarget sqlite = File("/srv/fake/app.sqlite");
        DatabaseTarget mongo = Host(DbKind.Mongo, "fake-mongo");
        string oversized = new string('x', 1100 * 1024);

        Assert.NotNull(RedisProbe.Parse(null, redis));
        Assert.NotNull(RedisProbe.Parse("not INFO\n@@broken", redis));
        Assert.NotNull(RedisProbe.Parse(oversized, redis));
        Assert.NotNull(SqliteProbe.Parse(null, sqlite));
        Assert.NotNull(SqliteProbe.Parse("not SQLite\n@@broken", sqlite));
        Assert.NotNull(SqliteProbe.Parse(oversized, sqlite));
        Assert.NotNull(MongoProbe.Parse(null, mongo));
        Assert.NotNull(MongoProbe.Parse("not JSON\n@@broken", mongo));
        Assert.NotNull(MongoProbe.Parse(oversized, mongo));

        Assert.NotNull(RedisProbe.Parse(null!, null!));
        Assert.NotNull(SqliteProbe.Parse(null!, null!));
        Assert.NotNull(MongoProbe.Parse(null!, null!));
    }

    private static DatabaseTarget Host(DbKind kind, string name, string? endpoint = null) =>
        new("fake-" + kind.ToString().ToLowerInvariant(), kind, name, DatabaseSourceKind.Host, DatabaseRuntime.Native, Endpoint: endpoint);

    private static DatabaseTarget File(string path) =>
        new("fake-sqlite", DbKind.Sqlite, "fake-sqlite", DatabaseSourceKind.File, DatabaseRuntime.Native, FilePath: path);
}
