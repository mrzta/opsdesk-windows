using OpsDesk.Core.Databases;
using OpsDesk.Core.Models;
using Xunit;

namespace OpsDesk.Core.Tests;

public class DatabaseDiscoveryPostgresTests
{
    [Fact]
    public void NativeDatabaseBoundaries_ParseDiscoveryPairsAndStableIds()
    {
        const string output = """
            @@DBTARGET|kind=postgres;source=host;runtime=native;name=main;endpoint=local:5432;service=postgresql.service
            @@DBTARGET|kind=mariadb;source=container;runtime=docker;name=orders-db;container=orders-db
            """;

        IReadOnlyList<DatabaseTarget> targets = DatabaseDiscovery.Parse(output);

        Assert.Contains(targets, target => target.Kind == DbKind.Postgres && target.Name == "main");
        Assert.Contains(targets, target => target.Kind == DbKind.MariaDb && target.ContainerId == "orders-db");
        Assert.All(targets, target => Assert.Matches("^[a-z]+-[a-z]+-[0-9a-f]{16}$", target.Id));
        Assert.All(targets, target => Assert.DoesNotContain("password", target.Id, StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void DiscoveryCommand_IsBoundedReadOnlyAndCoversNativeAndContainers()
    {
        string command = DatabaseDiscovery.Command();

        Assert.DoesNotContain("\r", command);
        Assert.Contains("pg_lsclusters", command);
        Assert.Contains("systemctl list-units", command);
        Assert.Contains("ss -H -lntp", command);
        Assert.Contains("docker ps", command);
        Assert.Contains("podman ps", command);
        Assert.Contains("timeout 5s", command);
        Assert.Contains("head -n", command);
        Assert.Contains("base==\"postgres\"", command);
        Assert.Contains("base==\"mariadb\"", command);
        Assert.DoesNotContain("find /", command, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("sqlite", command, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("{{.Env}}", command);
    }

    [Fact]
    public void DiscoveryParse_MergesNativeEvidenceAndCreatesStableSecretFreeIds()
    {
        const string output = """
            noise before tags
            @@DBTARGET|postgres|host|native|16-main|local:5432|postgresql@16-main.service|||
            @@DBTARGET|postgres|host|native|postgres-5432|0.0.0.0:5432||||
            @@DBTARGET|mariadb|container|docker|orders-db|192.0.2.10:3306||0123456789abcdef||
            @@DBTARGET|postgresql|container|podman|analytics|192.0.2.11:5432||fedcba9876543210||
            @@DBTARGET|sqlite|file|native|ignored|/var/lib/app.db|||||
            @@DBTARGET|notpostgres|host|native|ignored|local:5432||||
            @@DBTARGET|postgres|host|native||local:5432||||
            """;

        IReadOnlyList<DatabaseTarget> first = DatabaseDiscovery.Parse(output);
        IReadOnlyList<DatabaseTarget> second = DatabaseDiscovery.Parse("prefix\n" + output);

        Assert.Equal(3, first.Count);
        Assert.Equal(first.Select(t => t.Id), second.Select(t => t.Id));
        DatabaseTarget postgres = Assert.Single(first, t => t.Kind == DbKind.Postgres && t.Source == DatabaseSourceKind.Host);
        Assert.Equal("postgresql@16-main.service", postgres.ServiceUnit);
        Assert.Equal("local:5432", postgres.Endpoint);
        Assert.Contains("0123456789abcdef", first.Select(t => t.ContainerId));
        Assert.All(first, t => Assert.DoesNotContain("password", t.Id, StringComparison.OrdinalIgnoreCase));
        Assert.All(first, t => Assert.Matches("^[a-z]+-[a-z]+-[0-9a-f]{16}$", t.Id));
        DatabaseTarget listenerOnly = Assert.Single(DatabaseDiscovery.Parse(
            "@@DBTARGET|postgres|host|native|postgres-5432|0.0.0.0:5432||||"));
        DatabaseTarget serviceOnly = Assert.Single(DatabaseDiscovery.Parse(
            "@@DBTARGET|postgres|host|native|main|local:5432|postgresql.service|||"));
        Assert.Equal(listenerOnly.Id, serviceOnly.Id);
    }

    [Fact]
    public void DiscoveryParse_AcceptsPairsAndRejectsCredentialBearingEndpoints()
    {
        const string output = """
            @@DBTARGET|kind=postgres;source=host;runtime=native;name=main;endpoint=postgres://user:fake@example.com:5432;service=postgresql.service
            @@DBTARGET|kind=mariadb;source=container;runtime=podman;name=db;container=abc123
            @@DBTARGET|kind=mysql;source=host;runtime=native;name=mysql
            """;

        IReadOnlyList<DatabaseTarget> targets = DatabaseDiscovery.Parse(output);

        Assert.Equal(3, targets.Count);
        Assert.All(targets, t => Assert.True(string.IsNullOrEmpty(t.Endpoint) || !t.Endpoint.Contains('@')));
        Assert.Contains(targets, t => t.ServiceUnit == "postgresql.service");
        Assert.Contains(targets, t => t.Runtime == DatabaseRuntime.Podman && t.ContainerId == "abc123");
    }

    [Fact]
    public void PostgresCommand_UsesPeerReadOnlyTimeoutsAndValidatedContainerExecution()
    {
        var host = new DatabaseTarget("pg-host", DbKind.Postgres, "main", DatabaseSourceKind.Host,
            DatabaseRuntime.Native, ServiceUnit: "postgresql.service", Endpoint: "192.0.2.10:5433", Database: "app");
        string command = PostgresProbe.Command(host);

        Assert.DoesNotContain("\r", command);
        Assert.Contains("psql -X -w", command);
        Assert.Contains("runuser -u postgres --", command);
        Assert.Contains("BEGIN READ ONLY", command);
        Assert.Contains("statement_timeout = '5s'", command);
        Assert.Contains("lock_timeout = '1s'", command);
        Assert.Contains("PGCONNECT_TIMEOUT=3", command);
        Assert.Contains("pg_blocking_pids", command);
        Assert.Contains("LIMIT 8", command);
        Assert.DoesNotContain("SELECT query", command, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("export PGPORT=5433", command);
        Assert.Contains("DB='app'", command);
        Assert.Contains("--dbname=\"$DB\"", command);
        Assert.DoesNotContain("PGPASSWORD", command);

        var container = host with { Id = "pg-container", Name = "db", Source = DatabaseSourceKind.Container,
            Runtime = DatabaseRuntime.Docker, ContainerId = "abc123", ServiceUnit = null, Endpoint = null };
        string containerCommand = PostgresProbe.Command(container);
        Assert.Contains("docker exec 'abc123' sh -c", containerCommand);
        Assert.Contains("</dev/null", containerCommand);
        Assert.Contains("psql -X -w", containerCommand);
    }

    [Fact]
    public void PostgresParse_ReadsHealthReplicationStorageMaintenanceAndQueryMetadata()
    {
        var target = PostgresTarget();
        const string output = """
            psql banner noise
            @@DBPROBE|postgres|status=healthy;version=16.4;uptime=3661;connected=12;active=3;maximum=100;database_bytes=10485760
            @@DBCACHE|source=pg_stat_database;hits=90;misses=10
            @@DBREPLICATION|role=primary;state=streaming;lag_bytes=4096;lag_seconds=1.5
            @@DBSTORAGE|table|public.orders|1048576|262144|120|7200|3600|0.125
            @@DBSTORAGE|index|public.orders_pkey|262144|262144||||
            @@DBQUERY|123|app|active|120|Lock:relation|456,789
            malformed numbers follow
            @@DBPROBE|postgres|status=healthy;connected=not-a-number
            """;

        DatabaseProbeResult result = PostgresProbe.Parse(output, target);

        Assert.Equal(DatabaseProbeStatus.Healthy, result.Status);
        Assert.Equal("16.4", result.Version);
        Assert.Equal(TimeSpan.FromSeconds(3661), result.Uptime);
        Assert.Equal(12, result.Connections.Connected);
        Assert.Equal(3, result.Connections.Active);
        Assert.Equal(100, result.Connections.Maximum);
        Assert.Equal(88, result.Connections.Available);
        Assert.Equal(0.12, result.Connections.Utilization);
        Assert.Equal(90, result.Cache.Hits);
        Assert.Equal(10, result.Cache.Misses);
        Assert.Equal(0.9, result.Cache.Ratio);
        Assert.Equal("primary", result.Replication.Role);
        Assert.Equal("streaming", result.Replication.State);
        Assert.Equal(4096, result.Replication.LagBytes);
        Assert.Equal(1.5, result.Replication.LagSeconds);
        Assert.Equal(10485760, result.Storage.DatabaseBytes);
        Assert.Equal(2, result.Storage.TopItems.Count);
        Assert.Equal(120, result.Maintenance.DeadTuples);
        Assert.Equal(0.125, result.Maintenance.DeadTupleRatio);
        Assert.NotNull(result.Maintenance.LastVacuum);
        Assert.True(result.Maintenance.LastVacuum.Value < DateTimeOffset.UtcNow.AddHours(-1));
        QueryActivityItem query = Assert.Single(result.LongQueries);
        Assert.Equal("123", query.Id);
        Assert.Equal("Lock:relation", query.WaitEvent);
        Assert.Equal(new[] { "456", "789" }, query.Blockers);
    }

    [Fact]
    public void PostgresParse_ReadsStandbyRecoveryAndReplayLag()
    {
        const string output = """
            @@DBPROBE|postgres|status=healthy;version=15.8;uptime=900;connected=4;active=1;maximum=100
            @@DBREPLICATION|role=standby;state=recovery;lag_bytes=8192;lag_seconds=2.25
            """;

        DatabaseProbeResult result = PostgresProbe.Parse(output, PostgresTarget());

        Assert.Equal("standby", result.Replication.Role);
        Assert.Equal("recovery", result.Replication.State);
        Assert.Equal(8192, result.Replication.LagBytes);
        Assert.Equal(2.25, result.Replication.LagSeconds);
    }

    [Theory]
    [InlineData("@@DBPROBE|postgres|status=unreachable;error=connection-unavailable", DatabaseProbeStatus.Unreachable)]
    [InlineData("@@DBPROBE|postgres|status=permission-denied", DatabaseProbeStatus.PermissionDenied)]
    [InlineData("@@DBPROBE|postgres|status=unsupported", DatabaseProbeStatus.Unsupported)]
    [InlineData("@@DBPROBE|postgres|status=unknown", DatabaseProbeStatus.Unknown)]
    [InlineData("psql: connection refused", DatabaseProbeStatus.Unreachable)]
    [InlineData("psql: peer authentication failed", DatabaseProbeStatus.PermissionDenied)]
    [InlineData("psql: command not found", DatabaseProbeStatus.Unsupported)]
    [InlineData("FATAL: database \"missing\" does not exist", DatabaseProbeStatus.Unreachable)]
    [InlineData("FATAL: role \"root\" does not exist", DatabaseProbeStatus.PermissionDenied)]
    public void PostgresParse_DistinguishesFailureStates(string output, DatabaseProbeStatus expected)
    {
        Assert.Equal(expected, PostgresProbe.Parse(output, PostgresTarget()).Status);
    }

    [Fact]
    public void PostgresParse_NeverThrowsOnNullOrMalformedOutput()
    {
        Assert.Equal(DatabaseProbeStatus.Unknown, PostgresProbe.Parse(null, PostgresTarget()).Status);
        const string malformed = """
            @@DBPROBE|postgres|status=healthy;uptime=999999999999999999999999;connected=-4;maximum=NaN
            @@DBCACHE|hits=999999999999999999999999;misses=bad
            @@DBREPLICATION|role=primary;state=streaming;lag_seconds=NaN;lag_bytes=-1
            @@DBSTORAGE|table|x|not-bytes|bad|bad|bad|bad|bad
            @@DBQUERY|||||||||
            """;
        DatabaseProbeResult result = PostgresProbe.Parse(malformed, PostgresTarget());
        Assert.Equal(DatabaseProbeStatus.Healthy, result.Status);
        Assert.Null(result.Uptime);
        Assert.Null(result.Connections.Connected);
        Assert.Null(result.Replication.LagSeconds);
        Assert.Empty(result.LongQueries);
    }

    [Fact]
    public void MariaDbCommand_UsesConnectTimeoutWithoutPasswordOrQueryTextSelection()
    {
        var target = new DatabaseTarget("maria-host", DbKind.MariaDb, "main", DatabaseSourceKind.Host,
            DatabaseRuntime.Native, ServiceUnit: "mariadb.service", Endpoint: "192.0.2.20:3306", Database: "app");
        string command = MariaDbProbe.Command(target);

        Assert.DoesNotContain("\r", command);
        Assert.Contains("--connect-timeout=3", command);
        Assert.Contains("max_statement_time=5", command);
        Assert.Contains("START TRANSACTION READ ONLY", command);
        Assert.Contains("Threads_connected", command);
        Assert.Contains("Threads_running", command);
        Assert.Contains("INFORMATION_SCHEMA", command);
        Assert.Contains("PROCESSLIST", command);
        Assert.Contains("data_lock_waits", command);
        Assert.Contains("LIMIT 8", command);
        Assert.DoesNotContain("--password", command, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("MYSQL_PWD", command);
        Assert.DoesNotContain("INFO FROM information_schema.PROCESSLIST", command, StringComparison.OrdinalIgnoreCase);

        var container = target with { Id = "maria-container", Name = "db", Source = DatabaseSourceKind.Container,
            Runtime = DatabaseRuntime.Podman, ContainerId = "abc123", ServiceUnit = null, Endpoint = null };
        string containerCommand = MariaDbProbe.Command(container);
        Assert.Contains("podman exec 'abc123' sh -c", containerCommand);
        Assert.Contains("</dev/null", containerCommand);
    }

    [Fact]
    public void MariaDbParse_ReadsStatusStorageReplicationGtidAndLockMetadata()
    {
        var target = new DatabaseTarget("maria", DbKind.MariaDb, "main", DatabaseSourceKind.Host, DatabaseRuntime.Native);
        const string output = """
            @@DBPROBE|mariadb|status=healthy;version=11.4.3;maximum=151
            @@DBMYSTATUS|Uptime|7200
            @@DBMYSTATUS|Threads_connected|9
            @@DBMYSTATUS|Threads_running|2
            @@DBMYSTATUS|Innodb_buffer_pool_read_requests|950
            @@DBMYSTATUS|Innodb_buffer_pool_reads|50
            @@DBMYSTATUS|gtid_mode|ON
            @@DBMYSTATUS|gtid_current_pos|0-1-42
            @@DBREPLICATION|role=standby;state=connected;io=Yes;sql=Yes;behind=3
            @@DBSTORAGE|total|2048|512|64
            @@DBSTORAGE|table|orders|1536|512|64
            @@DBQUERY|77|app|executing|90||
            @@DBLOCK|request=88;blocker=99
            @@DBNOTE|section=queries;status=unavailable
            """;

        DatabaseProbeResult result = MariaDbProbe.Parse(output, target);

        Assert.Equal(DatabaseProbeStatus.Healthy, result.Status);
        Assert.Equal("11.4.3", result.Version);
        Assert.Equal(TimeSpan.FromHours(2), result.Uptime);
        Assert.Equal(9, result.Connections.Connected);
        Assert.Equal(2, result.Connections.Active);
        Assert.Equal(151, result.Connections.Maximum);
        Assert.Equal(0.95, result.Cache.Ratio);
        Assert.Equal("standby", result.Replication.Role);
        Assert.Contains("connected", result.Replication.State);
        Assert.Contains("gtid=ON:0-1-42", result.Replication.State);
        Assert.Equal(3, result.Replication.LagSeconds);
        Assert.Equal(2048, result.Storage.DatabaseBytes);
        Assert.Equal(64, result.Storage.FreeBytes);
        Assert.Equal(2, result.LongQueries.Count);
        Assert.Equal("lock-wait", result.LongQueries[1].State);
        Assert.Equal(new[] { "99" }, result.LongQueries[1].Blockers);
        Assert.Contains("queries=unavailable", result.Maintenance.Notes);
    }

    [Theory]
    [InlineData("ERROR 1045 (28000): Access denied for user", DatabaseProbeStatus.PermissionDenied)]
    [InlineData("ERROR 2002: Can't connect to server", DatabaseProbeStatus.Unreachable)]
    [InlineData("ERROR 1193: unknown variable", DatabaseProbeStatus.Unsupported)]
    [InlineData("unrecognized output", DatabaseProbeStatus.Unknown)]
    public void MariaDbParse_DistinguishesFailureStates(string output, DatabaseProbeStatus expected)
    {
        var target = new DatabaseTarget("maria", DbKind.MariaDb, "main", DatabaseSourceKind.Host, DatabaseRuntime.Native);
        Assert.Equal(expected, MariaDbProbe.Parse(output, target).Status);
        Assert.Equal(DatabaseProbeStatus.Unknown, MariaDbProbe.Parse(null, target).Status);
    }

    private static DatabaseTarget PostgresTarget() => new("pg-test", DbKind.Postgres, "main",
        DatabaseSourceKind.Host, DatabaseRuntime.Native, ServiceUnit: "postgresql.service", Endpoint: "192.0.2.10:5432");
}
