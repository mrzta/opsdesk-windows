using System.Diagnostics;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using OpsDesk.Core.Databases;
using OpsDesk.Core.Models;
using Xunit;

namespace OpsDesk.Core.Tests;

[CollectionDefinition("DatabaseDumpSafetySerial", DisableParallelization = true)]
public sealed class DatabaseDumpSafetySerial { }

[Collection("DatabaseDumpSafetySerial")]
public class DatabaseDumpSafetyTests
{
    private const string Root = "/var/backups/opsdesk/databases";
    private static readonly DateTimeOffset Now = new(2026, 11, 29, 12, 0, 0, TimeSpan.Zero);

    [Theory]
    [InlineData("")]
    [InlineData("/tmp/example.dump")]
    [InlineData("/var/backups/opsdesk/databases-other/example.dump")]
    [InlineData("/var/backups/opsdesk/databases")]
    [InlineData("/var/backups/opsdesk/databases/../example.dump")]
    [InlineData("/var/backups/opsdesk/databases/example|name.dump")]
    [InlineData("/var/backups/opsdesk/databases/")]
    public void Build_RejectsUnsafeDestinations(string destination)
    {
        DatabaseTarget target = Target(DbKind.Postgres);
        Assert.Throws<ArgumentException>(() => DatabaseDumpCommands.Build(target, DatabaseDumpFormat.PostgresCustom, destination));
    }

    [Theory]
    [InlineData("example; exit 91")]
    [InlineData("example$(exit 92)")]
    [InlineData("example`exit 93`")]
    [InlineData("-example")]
    public void Build_RejectsDatabaseNameInjection(string database)
    {
        DatabaseTarget target = Target(DbKind.Postgres) with { Database = database };
        Assert.Throws<ArgumentException>(() => DatabaseDumpCommands.Build(target, DatabaseDumpFormat.PostgresCustom, Root + "/example.dump"));
    }

    [Fact]
    public void Build_RejectsFormatMismatchAndSourceTraversal()
    {
        DatabaseTarget postgres = Target(DbKind.Postgres);
        Assert.Throws<ArgumentException>(() => DatabaseDumpCommands.Build(postgres, DatabaseDumpFormat.RedisRdb, Root + "/example.dump"));

        DatabaseTarget sqlite = Target(DbKind.Sqlite, DatabaseSourceKind.File, filePath: "/var/lib/../etc/example.db");
        Assert.Throws<ArgumentException>(() => DatabaseDumpCommands.Build(sqlite, DatabaseDumpFormat.SqliteSnapshot, Root + "/example.sqlite"));

        DatabaseTarget serverFile = Target(DbKind.Mongo, DatabaseSourceKind.File, filePath: "/var/lib/example.db");
        Assert.Throws<ArgumentException>(() => DatabaseDumpCommands.Build(serverFile, DatabaseDumpFormat.MongoArchive, Root + "/example.archive.gz"));
    }

    [Fact]
    public void Build_QuotesContainerAndDestinationValues()
    {
        const string container = "cache'; exit 91; #";
        const string destination = Root + "/example'; exit 92; #.dump";
        DatabaseTarget target = Target(DbKind.Postgres, DatabaseSourceKind.Container, DatabaseRuntime.Docker) with { ContainerId = container };
        string script = DatabaseDumpCommands.Build(target, DatabaseDumpFormat.PostgresCustom, destination);

        Assert.Contains(DatabaseText.Q(container), script);
        Assert.Contains(DatabaseText.Q(destination), script);
        Assert.Contains("\"$RT\" exec -- \"$C\" sh -c", script);
        Assert.DoesNotContain(container, script, StringComparison.Ordinal);
    }

    [Fact]
    public void Build_AllEnginesUseSecureStagingAndPublication()
    {
        foreach ((DbKind kind, DatabaseDumpFormat format) in EngineCases())
        {
            DatabaseTarget target = Target(kind, kind == DbKind.Sqlite ? DatabaseSourceKind.File : DatabaseSourceKind.Host);
            string destination = DatabaseTargets.DumpFileName(target, format, Now);
            string script = DatabaseDumpCommands.Build(target, format, destination);

            Assert.DoesNotContain("\r", script);
            Assert.All(script, c => Assert.True(c <= 0x7f));
            Assert.Contains("umask 077", script);
            Assert.Contains("mktemp \"$OUTDIR/.opsdesk-dump.XXXXXXXX\"", script);
            Assert.Contains("dump_require \"$?\" 'mktemp'\n", script);
            Assert.Contains("trap dump_cleanup EXIT", script);
            Assert.Contains("rm -f -- \"$T\"", script);
            Assert.Contains("dump_require \"$?\"", script);
            Assert.True(script.Contains("chmod 0600 -- \"$P\"", StringComparison.Ordinal) || script.Contains("chmod 0640 -- \"$P\"", StringComparison.Ordinal));
            Assert.Contains("sha256sum < \"$P\"", script);
            Assert.Contains("ln -T -- \"$P\" \"$D\"", script);
            Assert.Contains("@@DBDUMP|%s|%s|%s|%s", script);
            Assert.Contains(DatabaseText.Q(destination), script);
            Assert.DoesNotContain("rm -f -- \"$D\"", script);
            Assert.DoesNotContain("mv -f", script);
            Assert.DoesNotContain("set -x", script);
            Assert.DoesNotContain("PGPASSWORD", script);
            Assert.DoesNotContain("MYSQL_PWD", script);
            Assert.DoesNotContain("REDISCLI_AUTH", script);

            switch (kind)
            {
                case DbKind.Postgres:
                    Assert.Contains("pg_dump -Fc", script);
                    Assert.Contains("pg_restore --list", script);
                    Assert.Contains("runuser -u postgres --", script);
                    break;
                case DbKind.MariaDb:
                    Assert.Contains("mariadb-dump", script);
                    Assert.Contains("mysqldump", script);
                    Assert.Contains("--single-transaction", script);
                    Assert.Contains("gzip -c -- \"$T\" > \"$T2\"", script);
                    Assert.Contains("gzip -t -- \"$T2\"", script);
                    break;
                case DbKind.Sqlite:
                    Assert.Contains("readlink -f -- \"$S\"", script);
                    Assert.Contains("[ \"$S\" -ef \"$D\" ]", script);
                    Assert.Contains("sqlite3 -readonly \"$SRC\" \".backup $SQLITE_PATH\"", script);
                    Assert.Contains("PRAGMA quick_check;", script);
                    break;
                case DbKind.Redis:
                    Assert.Contains("BGSAVE", script);
                    Assert.Contains("rdb_bgsave_in_progress", script);
                    Assert.Contains("rdb_last_bgsave_status", script);
                    Assert.Contains("[ \"$I\" -lt 120 ]", script);
                    Assert.Contains("CONFIG GET dir", script);
                    Assert.Contains("CONFIG GET dbfilename", script);
                    Assert.Contains("redis-check-rdb \"$T\"", script);
                    break;
                case DbKind.Mongo:
                    Assert.Contains("mongodump --db", script);
                    Assert.Contains("--archive --gzip", script);
                    break;
            }
        }
    }

    [Fact]
    public void Build_UsesTheContainersOwnDatabase()
    {
        DatabaseTarget container = Target(DbKind.Postgres, DatabaseSourceKind.Container, DatabaseRuntime.Docker) with { Name = "nextcloud-db-1", Database = null };
        string script = DatabaseDumpCommands.Build(container, DatabaseDumpFormat.PostgresCustom, Root + "/a.dump");
        Assert.Contains("POSTGRES_DB", script);
        Assert.DoesNotContain("pg_dump -Fc 'nextcloud", script.Replace("'\\''", "'"));
        var host = Assert.Throws<ArgumentException>(() => DatabaseDumpCommands.Build(Target(DbKind.Postgres) with { Database = "" }, DatabaseDumpFormat.PostgresCustom, Root + "/a.dump"));
        Assert.Contains("database name", host.Message);
    }

    /// <summary>The probes run in real shells here, with a client that answers like the real one when it refuses.</summary>
    [Theory]
    [InlineData(DbKind.MariaDb, "mariadb", "ERROR 1045 (28000): Access denied for user 'root'@'localhost' (using password: NO)", "permission-denied")]
    [InlineData(DbKind.MariaDb, "mariadb", "ERROR 2002 (HY000): Can't connect to local server through socket", "unreachable")]
    [InlineData(DbKind.Postgres, "psql", "psql: error: connection to server at \"localhost\" (127.0.0.1), port 5432 failed: Connection refused", "unreachable")]
    [InlineData(DbKind.Postgres, "psql", "psql: error: connection to server on socket failed: FATAL:  role \"root\" does not exist", "permission-denied")]
    public void Probes_RecogniseWhatTheClientSays(DbKind kind, string client, string answer, string status)
    {
        if (FindBash() is not { } bash) return;
        DatabaseTarget target = Target(kind) with { Database = null };
        string script = kind == DbKind.MariaDb ? MariaDbProbe.Command(target) : PostgresProbe.Command(target);
        string path = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".sh");
        try
        {
            File.WriteAllText(path, $"{client}(){{ printf '%s\\n' {DatabaseText.Q(answer)} >&2; return 1; }}\nexport -f {client}\n{script}", new UTF8Encoding(false));
            Assert.Contains("status=" + status, Run(bash, path));
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public void Probes_SignInAsTheContainerDoes()
    {
        DatabaseTarget postgres = Target(DbKind.Postgres, DatabaseSourceKind.Container, DatabaseRuntime.Docker) with { Database = null };
        Assert.Contains("POSTGRES_USER", PostgresProbe.Command(postgres));
        Assert.Contains("MYSQL_ROOT_PASSWORD", MariaDbProbe.Command(postgres with { Kind = DbKind.MariaDb }));
        Assert.Contains("REDIS_PASSWORD", RedisProbe.Command(postgres with { Kind = DbKind.Redis }));
        Assert.Contains("MONGO_INITDB_ROOT_USERNAME", MongoProbe.Command(postgres with { Kind = DbKind.Mongo }));
        Assert.DoesNotContain("POSTGRES_USER", PostgresProbe.Command(Target(DbKind.Postgres)));
    }

    private static string Run(string bash, string path)
    {
        using Process process = Process.Start(new ProcessStartInfo(bash, path.Replace('\\', '/')) { RedirectStandardOutput = true, UseShellExecute = false, CreateNoWindow = true })!;
        string output = process.StandardOutput.ReadToEnd();
        process.WaitForExit();
        return output;
    }

    [Fact]
    public void Build_SqliteRejectsSameSourceAndDestination()
    {
        string source = Root + "/example.sqlite";
        DatabaseTarget target = Target(DbKind.Sqlite, DatabaseSourceKind.File, filePath: source);
        Assert.Throws<ArgumentException>(() => DatabaseDumpCommands.Build(target, DatabaseDumpFormat.SqliteSnapshot, source));

        string script = DatabaseDumpCommands.Build(target, DatabaseDumpFormat.SqliteSnapshot, Root + "/copy.sqlite");
        Assert.Contains("SQLite source and destination are the same file.", script);
    }

    [Fact]
    public void Build_BashSyntaxIsValidForEveryEngineAndElevationMode()
    {
        string? bash = FindBash();
        if (bash is null) return;

        foreach ((DbKind kind, DatabaseDumpFormat format) in EngineCases())
        {
            DatabaseTarget target = Target(kind, kind == DbKind.Sqlite ? DatabaseSourceKind.File : DatabaseSourceKind.Host);
            string destination = DatabaseTargets.DumpFileName(target, format, Now);
            foreach (PrivilegeEscalationMode mode in Enum.GetValues<PrivilegeEscalationMode>())
            {
                string script = DatabaseDumpCommands.Build(target, format, destination, mode);
                string path = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".sh");
                try
                {
                    File.WriteAllText(path, script, new UTF8Encoding(false));
                    (int code, string error) = RunProcess(bash, ["-n", path.Replace('\\', '/')]);
                    Assert.True(code == 0, error);
                }
                finally
                {
                    File.Delete(path);
                }
            }
        }
    }

    [Fact]
    public void ParseResult_ReadsLastValidMarkerAndNormalizesHash()
    {
        string hash = new string('A', 64);
        string output = "noise\n" +
            "@@DBDUMP|" + Root + "/old.dump|10|" + new string('b', 64) + "|PostgresCustom\n" +
            "@@DBDUMP|" + Root + "/example-192.0.2.1.rdb|2048|" + hash + "|RedisRdb\r\n";

        DatabaseDumpResult result = DatabaseDumpCommands.ParseResult(output);
        Assert.True(result.Success);
        Assert.Equal(DatabaseDumpFormat.RedisRdb, result.Format);
        Assert.Equal(Root + "/example-192.0.2.1.rdb", result.RemotePath);
        Assert.Equal(2048, result.Bytes);
        Assert.Equal(hash.ToLowerInvariant(), result.Sha256);
        Assert.Null(result.Error);
    }

    [Theory]
    [InlineData("@@DBDUMP|/var/backups/opsdesk/databases/example.dump|0|aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa|PostgresCustom")]
    [InlineData("@@DBDUMP|/var/backups/opsdesk/databases/example.dump|-1|aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa|PostgresCustom")]
    [InlineData("@@DBDUMP|/var/backups/opsdesk/databases/../example.dump|12|aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa|PostgresCustom")]
    [InlineData("@@DBDUMP|/var/backups/opsdesk/databases/example.dump|12|not-a-hash|PostgresCustom")]
    [InlineData("@@DBDUMP|/var/backups/opsdesk/databases/example.dump|12|aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa|Unknown")]
    [InlineData("@@DBDUMP|/var/backups/opsdesk/databases/example.dump|12|aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa|PostgresCustom|extra")]
    public void ParseResult_RejectsMalformedMarkersWithoutThrowing(string output)
    {
        DatabaseDumpResult result = DatabaseDumpCommands.ParseResult("example-secret\n" + output);
        Assert.False(result.Success);
        Assert.Null(result.RemotePath);
        Assert.Null(result.Bytes);
        Assert.Null(result.Sha256);
        Assert.NotNull(result.Error);
        Assert.DoesNotContain("example-secret", result.Error ?? "", StringComparison.Ordinal);
    }

    [Fact]
    public void ParseResult_HandlesEmptyAndUnrelatedOutput()
    {
        Assert.False(DatabaseDumpCommands.ParseResult(null).Success);
        Assert.False(DatabaseDumpCommands.ParseResult("").Success);
        Assert.False(DatabaseDumpCommands.ParseResult("no marker").Success);
    }

    [Theory]
    [InlineData(DbKind.Postgres, 42)]
    [InlineData(DbKind.MariaDb, 43)]
    [InlineData(DbKind.Sqlite, 44)]
    [InlineData(DbKind.Redis, 45)]
    [InlineData(DbKind.Mongo, 46)]
    public void ProducerFailures_PropagateExitStatusAndCleanTemps(DbKind kind, int exitCode)
    {
        string? bash = FindBash();
        if (bash is null) return;
        using TempWorkspace workspace = new();
        string fakeCommand = kind switch
        {
            DbKind.Postgres => "pg_dump",
            DbKind.MariaDb => "mariadb-dump",
            DbKind.Sqlite => "sqlite3",
            DbKind.Redis => "redis-cli",
            DbKind.Mongo => "mongodump",
            _ => throw new ArgumentOutOfRangeException(nameof(kind))
        };
        workspace.Fake(fakeCommand, $"exit {exitCode}");

        DatabaseDumpFormat format = Format(kind);
        DatabaseTarget target = Target(kind, kind == DbKind.Sqlite ? DatabaseSourceKind.File : DatabaseSourceKind.Host);
        string remoteDestination = Destination(target, format);
        string localDestination = workspace.OutputPath("example-artifact");
        string script = Localize(DatabaseDumpCommands.Build(target, format, remoteDestination), remoteDestination, localDestination, target.FilePath, workspace.SourcePath);

        (int code, string output) = RunBash(bash, script, workspace);
        Assert.True(code == exitCode, output);
        Assert.Contains($"exit {exitCode}", output, StringComparison.Ordinal);
        Assert.DoesNotContain("@@DBDUMP|", output);
        Assert.False(File.Exists(localDestination));
        Assert.Empty(workspace.TempFiles);
    }

    [Fact]
    public void ExistingDestination_IsNotClobberedAndTempIsCleaned()
    {
        string? bash = FindBash();
        if (bash is null) return;
        using TempWorkspace workspace = new();
        workspace.Fake("pg_dump", "printf 'called' > \"$FAKE_CALLED\"\nprintf 'new dump'\n");
        workspace.Fake("pg_restore", "exit 0\n");
        File.WriteAllText(workspace.OutputPath("example.dump"), "keep-existing");

        DatabaseTarget target = Target(DbKind.Postgres);
        string remoteDestination = Destination(target, DatabaseDumpFormat.PostgresCustom);
        string localDestination = workspace.OutputPath("example.dump");
        string script = Localize(DatabaseDumpCommands.Build(target, DatabaseDumpFormat.PostgresCustom, remoteDestination), remoteDestination, localDestination);

        (int code, string output) = RunBash(bash, script, workspace);
        Assert.True(code == 1, output);
        Assert.Contains("Refusing to overwrite", output, StringComparison.Ordinal);
        Assert.Equal("keep-existing", File.ReadAllText(localDestination));
        Assert.False(File.Exists(workspace.CalledPath));
        Assert.Empty(workspace.TempFiles);
    }

    [Fact]
    public void DestinationCreatedDuringDump_IsNotClobbered()
    {
        string? bash = FindBash();
        if (bash is null) return;
        using TempWorkspace workspace = new();
        workspace.Fake("pg_dump", "printf 'raced' > \"$FAKE_CALLED\"\nprintf 'new dump'\n");
        workspace.Fake("pg_restore", "exit 0\n");

        DatabaseTarget target = Target(DbKind.Postgres);
        string remoteDestination = Destination(target, DatabaseDumpFormat.PostgresCustom);
        string localDestination = workspace.CalledPath;
        string script = Localize(DatabaseDumpCommands.Build(target, DatabaseDumpFormat.PostgresCustom, remoteDestination), remoteDestination, localDestination);

        (int code, string output) = RunBash(bash, script, workspace);
        Assert.True(code == 1, output);
        Assert.Contains("Refusing to overwrite", output, StringComparison.Ordinal);
        Assert.Equal("raced", File.ReadAllText(localDestination));
        Assert.Empty(workspace.TempFiles);
    }

    [Fact]
    public void PostgresSuccess_PublishesVerifiedArtifactAndCleansTemp()
    {
        string? bash = FindBash();
        if (bash is null) return;
        using TempWorkspace workspace = new();
        workspace.Fake("pg_dump", "printf 'PGDUMP\\000example\\n'\n");
        workspace.Fake("pg_restore", "[ \"$1\" = '--list' ] || exit 51\n[ -s \"$2\" ] || exit 52\ncat \"$2\" >/dev/null\n");

        DatabaseTarget target = Target(DbKind.Postgres);
        string remoteDestination = Destination(target, DatabaseDumpFormat.PostgresCustom);
        string localDestination = workspace.OutputPath("example.dump");
        string script = Localize(DatabaseDumpCommands.Build(target, DatabaseDumpFormat.PostgresCustom, remoteDestination), remoteDestination, localDestination);

        (int code, string output) = RunBash(bash, script, workspace);
        Assert.True(code == 0, output);
        AssertSuccessfulArtifact(workspace, localDestination, remoteDestination, output, DatabaseDumpFormat.PostgresCustom);
        Assert.Empty(workspace.TempFiles);
    }

    [Fact]
    public void PostgresVerificationFailure_PropagatesStatusAndDoesNotPublish()
    {
        string? bash = FindBash();
        if (bash is null) return;
        using TempWorkspace workspace = new();
        workspace.Fake("pg_dump", "printf 'partial dump'\n");
        workspace.Fake("pg_restore", "exit 53\n");

        DatabaseTarget target = Target(DbKind.Postgres);
        string remoteDestination = Destination(target, DatabaseDumpFormat.PostgresCustom);
        string localDestination = workspace.OutputPath("example.dump");
        string script = Localize(DatabaseDumpCommands.Build(target, DatabaseDumpFormat.PostgresCustom, remoteDestination), remoteDestination, localDestination);

        (int code, string output) = RunBash(bash, script, workspace);
        Assert.True(code == 53, output);
        Assert.Contains("pg_restore (exit 53)", output, StringComparison.Ordinal);
        Assert.False(File.Exists(localDestination));
        Assert.Empty(workspace.TempFiles);
    }

    [Fact]
    public void MariaSuccess_PublishesGzipWithMatchingMarker()
    {
        string? bash = FindBash();
        if (bash is null) return;
        using TempWorkspace workspace = new();
        workspace.Fake("mariadb-dump", "printf 'CREATE TABLE example (id INTEGER);\\n'\n");

        DatabaseTarget target = Target(DbKind.MariaDb);
        string remoteDestination = Destination(target, DatabaseDumpFormat.MariaSqlGzip);
        string localDestination = workspace.OutputPath("example.sql.gz");
        string script = Localize(DatabaseDumpCommands.Build(target, DatabaseDumpFormat.MariaSqlGzip, remoteDestination), remoteDestination, localDestination);

        (int code, string output) = RunBash(bash, script, workspace);
        Assert.True(code == 0, output);
        AssertSuccessfulArtifact(workspace, localDestination, remoteDestination, output, DatabaseDumpFormat.MariaSqlGzip);
        using FileStream stream = File.OpenRead(localDestination);
        using GZipStream gzip = new(stream, CompressionMode.Decompress);
        using StreamReader reader = new(gzip);
        Assert.Equal("CREATE TABLE example (id INTEGER);\n", reader.ReadToEnd());
        Assert.Empty(workspace.TempFiles);
    }

    [Fact]
    public void SqliteSuccess_EscapesSqlLiteralAndRunsQuickCheck()
    {
        string? bash = FindBash();
        if (bash is null) return;
        using TempWorkspace workspace = new();
        workspace.Fake("sqlite3", """
            if [ "$3" = 'PRAGMA quick_check;' ]; then
              [ -s "$2" ] || exit 54
              printf 'ok\n'
              exit 0
            fi
            CMD=$3
            PATH_VALUE=${CMD#".backup '"}
            PATH_VALUE=${PATH_VALUE%\'}
            PATH_VALUE=${PATH_VALUE//\'\'/\'}
            printf 'SQLite format 3\nexample\n' > "$PATH_VALUE"
            """);
        File.WriteAllText(workspace.SourcePath, "source");

        DatabaseTarget target = Target(DbKind.Sqlite, DatabaseSourceKind.File, filePath: "/var/lib/example.db");
        string remoteDestination = Destination(target, DatabaseDumpFormat.SqliteSnapshot);
        string localDestination = workspace.OutputPath("example's.sqlite");
        string script = Localize(DatabaseDumpCommands.Build(target, DatabaseDumpFormat.SqliteSnapshot, remoteDestination), remoteDestination, localDestination, target.FilePath, workspace.QuotedSourcePath);

        (int code, string output) = RunBash(bash, script, workspace);
        Assert.True(code == 0, output + "\n--- SCRIPT ---\n" + script);
        AssertSuccessfulArtifact(workspace, localDestination, remoteDestination, output, DatabaseDumpFormat.SqliteSnapshot);
        Assert.Equal("SQLite format 3\nexample\n", File.ReadAllText(localDestination));
        Assert.Empty(workspace.TempFiles);
    }

    [Fact]
    public void SqliteCanonicalAlias_IsRejectedWithoutDeletingEitherFile()
    {
        string? bash = FindBash();
        if (bash is null || OperatingSystem.IsWindows()) return; // Windows hardlinks need privileges; covered on Linux CI.
        using TempWorkspace workspace = new();
        workspace.Fake("sqlite3", "printf 'called' > \"$FAKE_CALLED\"\nexit 0\n");
        File.WriteAllText(workspace.SourcePath, "source");
        string alias = workspace.OutputPath("alias.sqlite");

        DatabaseTarget target = Target(DbKind.Sqlite, DatabaseSourceKind.File, filePath: "/var/lib/example.db");
        string remoteDestination = Destination(target, DatabaseDumpFormat.SqliteSnapshot);
        string script = Localize(DatabaseDumpCommands.Build(target, DatabaseDumpFormat.SqliteSnapshot, remoteDestination), remoteDestination, alias, target.FilePath, workspace.SourcePath);
        string link = $"ln -- {DatabaseText.Q(workspace.BashPath(workspace.SourcePath))} {DatabaseText.Q(workspace.BashPath(alias))}";

        (int code, string output) = RunBash(bash, script, workspace, link);
        Assert.True(code == 1, output);
        Assert.Contains("same file", output, StringComparison.Ordinal);
        Assert.Equal("source", File.ReadAllText(workspace.SourcePath));
        Assert.True(File.Exists(alias));
        Assert.False(File.Exists(workspace.CalledPath));
        Assert.Empty(workspace.TempFiles);
    }

    [Fact]
    public void SqliteQuickCheckFailure_DoesNotPublish()
    {
        string? bash = FindBash();
        if (bash is null) return;
        using TempWorkspace workspace = new();
        workspace.Fake("sqlite3", """
            if [ "$3" = 'PRAGMA quick_check;' ]; then
              printf 'not ok\n'
              exit 0
            fi
            CMD=$3
            PATH_VALUE=${CMD#".backup '"}
            PATH_VALUE=${PATH_VALUE%\'}
            PATH_VALUE=${PATH_VALUE//\'\'/\'}
            printf 'SQLite format 3\npartial\n' > "$PATH_VALUE"
            """);
        File.WriteAllText(workspace.SourcePath, "source");

        DatabaseTarget target = Target(DbKind.Sqlite, DatabaseSourceKind.File, filePath: "/var/lib/example.db");
        string remoteDestination = Destination(target, DatabaseDumpFormat.SqliteSnapshot);
        string localDestination = workspace.OutputPath("example.sqlite");
        string script = Localize(DatabaseDumpCommands.Build(target, DatabaseDumpFormat.SqliteSnapshot, remoteDestination), remoteDestination, localDestination, target.FilePath, workspace.SourcePath);

        (int code, string output) = RunBash(bash, script, workspace);
        Assert.True(code == 1, output);
        Assert.Contains("failed quick_check", output, StringComparison.Ordinal);
        Assert.False(File.Exists(localDestination));
        Assert.Empty(workspace.TempFiles);
    }

    [Theory]
    [InlineData("start")]
    [InlineData("finish")]
    public void RedisBgsaveFailure_DoesNotPublish(string failureStage)
    {
        string? bash = FindBash();
        if (bash is null) return;
        using TempWorkspace workspace = new();
        workspace.Fake("redis-cli", $$"""
            case "$1" in
              INFO)
                N=0
                if [ -f "$FAKE_COUNT" ]; then N=$(cat "$FAKE_COUNT"); fi
                N=$((N + 1))
                printf '%s\n' "$N" > "$FAKE_COUNT"
                if [ "{{failureStage}}" = 'finish' ] && [ "$N" -ge 2 ]; then
                  printf 'rdb_bgsave_in_progress:0\r\nrdb_last_bgsave_status:err\r\n'
                else
                  printf 'rdb_bgsave_in_progress:0\r\nrdb_last_bgsave_status:ok\r\n'
                fi
                ;;
              BGSAVE)
                if [ "{{failureStage}}" = 'start' ]; then
                  printf '(error) ERR background save unavailable\n'
                else
                  printf 'Background saving started\n'
                fi
                ;;
              *) exit 55;;
            esac
            """);

        DatabaseTarget target = Target(DbKind.Redis);
        string remoteDestination = Destination(target, DatabaseDumpFormat.RedisRdb);
        string localDestination = workspace.OutputPath("example.rdb");
        string script = Localize(DatabaseDumpCommands.Build(target, DatabaseDumpFormat.RedisRdb, remoteDestination), remoteDestination, localDestination);

        (int code, string output) = RunBash(bash, script, workspace);
        Assert.True(code == 1, output);
        Assert.DoesNotContain("@@DBDUMP|", output);
        Assert.False(File.Exists(localDestination));
        Assert.Empty(workspace.TempFiles);
    }

    [Fact]
    public void RedisBgsaveTimeout_StopsPolling()
    {
        string? bash = FindBash();
        if (bash is null) return;
        using TempWorkspace workspace = new();
        workspace.Fake("redis-cli", """
            case "$1" in
              INFO)
                N=0
                if [ -f "$FAKE_COUNT" ]; then read -r N < "$FAKE_COUNT"; fi
                N=$((N + 1))
                printf '%s\n' "$N" > "$FAKE_COUNT"
                if [ "$N" -eq 1 ]; then
                  printf 'rdb_bgsave_in_progress:0\r\nrdb_last_bgsave_status:ok\r\n'
                else
                  printf 'rdb_bgsave_in_progress:1\r\nrdb_last_bgsave_status:ok\r\n'
                fi
                ;;
              BGSAVE) printf 'Background saving started\n';;
              *) exit 59;;
            esac
            """);
        workspace.Fake("sleep", "exit 0\n");

        DatabaseTarget target = Target(DbKind.Redis);
        string remoteDestination = Destination(target, DatabaseDumpFormat.RedisRdb);
        string localDestination = workspace.OutputPath("example.rdb");
        string script = Localize(DatabaseDumpCommands.Build(target, DatabaseDumpFormat.RedisRdb, remoteDestination), remoteDestination, localDestination);
        // Exercise the timeout branch quickly; the production bound is asserted separately.
        script = script.Replace("[ \"$I\" -lt 120 ]", "[ \"$I\" -lt 2 ]", StringComparison.Ordinal);

        (int code, string output) = RunBash(bash, script, workspace);
        Assert.True(code == 1, output);
        Assert.Contains("timed out", output, StringComparison.Ordinal);
        Assert.Equal("3", File.ReadAllText(workspace.CountPath).Trim());
        Assert.False(File.Exists(localDestination));
        Assert.Empty(workspace.TempFiles);
    }

    [Fact]
    public void RedisSuccess_PollsAndCopiesServerManagedRdb()
    {
        string? bash = FindBash();
        if (bash is null) return;
        using TempWorkspace workspace = new();
        workspace.Fake("redis-cli", RedisClientFake);
        workspace.Fake("sleep", "exit 0\n");
        workspace.Fake("redis-check-rdb", "[ -s \"$1\" ] || exit 56\ngrep -q '^REDIS' \"$1\"\n");
        File.WriteAllText(workspace.RdbPath, "REDIS0011\nexample\n");

        DatabaseTarget target = Target(DbKind.Redis);
        string remoteDestination = Destination(target, DatabaseDumpFormat.RedisRdb);
        string localDestination = workspace.OutputPath("example.rdb");
        string script = Localize(DatabaseDumpCommands.Build(target, DatabaseDumpFormat.RedisRdb, remoteDestination), remoteDestination, localDestination);

        (int code, string output) = RunBash(bash, script, workspace);
        Assert.True(code == 0, output);
        AssertSuccessfulArtifact(workspace, localDestination, remoteDestination, output, DatabaseDumpFormat.RedisRdb);
        Assert.Equal("REDIS0011\nexample\n", File.ReadAllText(localDestination));
        Assert.Empty(workspace.TempFiles);
    }

    [Fact]
    public void RedisPodman_QuotesContainerAndCopiesFromConfiguredPath()
    {
        string? bash = FindBash();
        if (bash is null) return;
        using TempWorkspace workspace = new();
        const string container = "cache'; exit 91; #";
        workspace.ContainerRdbDirectory = "/data";
        workspace.Fake("redis-cli", RedisClientFake);
        workspace.Fake("sleep", "exit 0\n");
        workspace.Fake("redis-check-rdb", "[ -s \"$1\" ]\n");
        workspace.Fake("podman", """
            case "$1" in
              exec)
                shift
                [ "$1" = '--' ] && shift
                printf '%s\n' "$1" >> "$FAKE_LOG"
                shift
                [ "$1" = 'redis-cli' ] && shift
                "$FAKE_REDIS_CLI" "$@"
                ;;
              cp)
                shift
                [ "$1" = '--' ] && shift
                printf '%s\n' "$1" >> "$FAKE_LOG"
                for LAST do :; done
                printf 'REDIS0011\ncontainer example\n' > "$LAST"
                ;;
              *) exit 57;;
            esac
            """);

        DatabaseTarget target = Target(DbKind.Redis, DatabaseSourceKind.Container, DatabaseRuntime.Podman) with { ContainerId = container };
        string remoteDestination = Destination(target, DatabaseDumpFormat.RedisRdb);
        string localDestination = workspace.OutputPath("example.rdb");
        string script = Localize(DatabaseDumpCommands.Build(target, DatabaseDumpFormat.RedisRdb, remoteDestination), remoteDestination, localDestination);

        (int code, string output) = RunBash(bash, script, workspace);
        Assert.True(code == 0, output);
        AssertSuccessfulArtifact(workspace, localDestination, remoteDestination, output, DatabaseDumpFormat.RedisRdb);
        Assert.Equal("REDIS0011\ncontainer example\n", File.ReadAllText(localDestination));
        string log = File.ReadAllText(workspace.LogPath);
        Assert.Contains(container + "\n", log, StringComparison.Ordinal);
        Assert.Contains(container + ":/data/example.rdb\n", log, StringComparison.Ordinal);
        Assert.Empty(workspace.TempFiles);
    }

    [Fact]
    public void EmptyMongoArchive_IsRejectedAndCleaned()
    {
        string? bash = FindBash();
        if (bash is null) return;
        using TempWorkspace workspace = new();
        workspace.Fake("mongodump", "exit 0\n");

        DatabaseTarget target = Target(DbKind.Mongo);
        string remoteDestination = Destination(target, DatabaseDumpFormat.MongoArchive);
        string localDestination = workspace.OutputPath("example.archive.gz");
        string script = Localize(DatabaseDumpCommands.Build(target, DatabaseDumpFormat.MongoArchive, remoteDestination), remoteDestination, localDestination);

        (int code, string output) = RunBash(bash, script, workspace);
        Assert.True(code == 1, output);
        Assert.Contains("empty or invalid", output, StringComparison.Ordinal);
        Assert.False(File.Exists(localDestination));
        Assert.Empty(workspace.TempFiles);
    }

    private const string RedisClientFake = """
        case "$1" in
          INFO)
            N=0
            if [ -f "$FAKE_COUNT" ]; then N=$(cat "$FAKE_COUNT"); fi
            N=$((N + 1))
            printf '%s\n' "$N" > "$FAKE_COUNT"
            if [ "$N" -eq 2 ]; then
              printf 'rdb_bgsave_in_progress:1\r\nrdb_last_bgsave_status:ok\r\n'
            else
              printf 'rdb_bgsave_in_progress:0\r\nrdb_last_bgsave_status:ok\r\n'
            fi
            ;;
          BGSAVE) printf 'Background saving started\n';;
          --raw)
            if [ "$4" = 'dir' ]; then
              printf 'dir\n%s\n' "${FAKE_CONTAINER_DIR:-$FAKE_RDB_DIR}"
            else
              printf 'dbfilename\nexample.rdb\n'
            fi
            ;;
          *) exit 58;;
        esac
        """;

    private static (DbKind Kind, DatabaseDumpFormat Format)[] EngineCases() =>
    [
        (DbKind.Postgres, DatabaseDumpFormat.PostgresCustom),
        (DbKind.MariaDb, DatabaseDumpFormat.MariaSqlGzip),
        (DbKind.Sqlite, DatabaseDumpFormat.SqliteSnapshot),
        (DbKind.Redis, DatabaseDumpFormat.RedisRdb),
        (DbKind.Mongo, DatabaseDumpFormat.MongoArchive)
    ];

    private static DatabaseDumpFormat Format(DbKind kind) => kind switch
    {
        DbKind.Postgres => DatabaseDumpFormat.PostgresCustom,
        DbKind.MariaDb => DatabaseDumpFormat.MariaSqlGzip,
        DbKind.Sqlite => DatabaseDumpFormat.SqliteSnapshot,
        DbKind.Redis => DatabaseDumpFormat.RedisRdb,
        DbKind.Mongo => DatabaseDumpFormat.MongoArchive,
        _ => throw new ArgumentOutOfRangeException(nameof(kind))
    };

    private static DatabaseTarget Target(
        DbKind kind,
        DatabaseSourceKind source = DatabaseSourceKind.Host,
        DatabaseRuntime runtime = DatabaseRuntime.Native,
        string? filePath = null) => new(
            "example-id",
            kind,
            "example-192.0.2.1",
            source,
            runtime,
            ContainerId: source == DatabaseSourceKind.Container ? "example-container" : null,
            FilePath: kind == DbKind.Sqlite ? filePath ?? "/var/lib/example.db" : filePath,
            Database: kind is DbKind.Postgres or DbKind.MariaDb or DbKind.Mongo ? "example" : null);

    private static string Destination(DatabaseTarget target, DatabaseDumpFormat format) =>
        DatabaseTargets.DumpFileName(target, format, Now);

    private static string Localize(
        string script,
        string remoteDestination,
        string localDestination,
        string? remoteSource = null,
        string? localSource = null)
    {
        string localized = script.Replace(
            "D=" + DatabaseText.Q(remoteDestination),
            "D=" + DatabaseText.Q(PosixPath(localDestination)),
            StringComparison.Ordinal);
        if (remoteSource is not null && localSource is not null)
        {
            localized = localized.Replace(
                "S=" + DatabaseText.Q(remoteSource),
                "S=" + DatabaseText.Q(PosixPath(localSource)),
                StringComparison.Ordinal);
        }
        return localized;
    }

    private static string PosixPath(string path)
    {
        string normalized = path.Replace('\\', '/');
        return OperatingSystem.IsWindows() && normalized.Length > 2 && normalized[1] == ':' && normalized[2] == '/'
            ? "/" + char.ToLowerInvariant(normalized[0]) + normalized[2..]
            : normalized;
    }

    private static void AssertSuccessfulArtifact(
        TempWorkspace workspace,
        string localDestination,
        string remoteDestination,
        string output,
        DatabaseDumpFormat format)
    {
        byte[] bytes = File.ReadAllBytes(localDestination);
        string hash = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
        DatabaseDumpResult result = DatabaseDumpCommands.ParseResult(
            output.Replace(PosixPath(localDestination), remoteDestination, StringComparison.Ordinal));
        Assert.True(result.Success, (result.Error ?? "") + "\n" + output);
        Assert.Equal(format, result.Format);
        Assert.Equal(remoteDestination, result.RemotePath);
        Assert.Equal(bytes.LongLength, result.Bytes);
        Assert.Equal(hash, result.Sha256);
        Assert.Empty(workspace.TempFiles);
    }

    private static (int Code, string Output) RunBash(string bash, string script, TempWorkspace workspace, string? setup = null)
    {
        string wrapper = """
            export PATH="/usr/bin:/bin:$PATH"
            if command -v cygpath >/dev/null 2>&1; then
              FAKE_BIN=$(cygpath -u "$FAKE_BIN")
              FAKE_CALLED=$(cygpath -u "$FAKE_CALLED")
              FAKE_COUNT=$(cygpath -u "$FAKE_COUNT")
              FAKE_LOG=$(cygpath -u "$FAKE_LOG")
              FAKE_RDB_DIR=$(cygpath -u "$FAKE_RDB_DIR")
              FAKE_REDIS_CLI=$(cygpath -u "$FAKE_REDIS_CLI")
              export FAKE_BIN FAKE_CALLED FAKE_COUNT FAKE_LOG FAKE_RDB_DIR FAKE_REDIS_CLI
            fi
            export PATH="$FAKE_BIN:/usr/bin:/bin:$PATH"
            chmod +x "$FAKE_BIN"/* 2>/dev/null || true
            """;
        if (setup is not null) wrapper += "\n" + setup + "\n";
        wrapper += "\n" + DatabaseText.Q(bash.Replace('\\', '/')) + " " + DatabaseText.Q(workspace.BashPath(workspace.ScriptPath));
        workspace.WriteScript(script);
        return RunProcess(bash, ["-c", wrapper], workspace);
    }

    private static (int Code, string Output) RunProcess(
        string fileName,
        IEnumerable<string> arguments,
        TempWorkspace? workspace = null)
    {
        using Process process = new();
        process.StartInfo.FileName = fileName;
        process.StartInfo.UseShellExecute = false;
        process.StartInfo.RedirectStandardOutput = true;
        process.StartInfo.RedirectStandardError = true;
        foreach (string argument in arguments) process.StartInfo.ArgumentList.Add(argument);
        if (workspace is not null)
        {
            process.StartInfo.Environment["FAKE_BIN"] = workspace.BashPath(workspace.BinPath);
            process.StartInfo.Environment["FAKE_CALLED"] = workspace.BashPath(workspace.CalledPath);
            process.StartInfo.Environment["FAKE_COUNT"] = workspace.BashPath(workspace.CountPath);
            process.StartInfo.Environment["FAKE_LOG"] = workspace.BashPath(workspace.LogPath);
            process.StartInfo.Environment["FAKE_RDB_DIR"] = workspace.BashPath(workspace.RdbDirectory);
            process.StartInfo.Environment["FAKE_REDIS_CLI"] = workspace.BashPath(Path.Combine(workspace.BinPath, "redis-cli"));
            if (workspace.ContainerRdbDirectory.Length > 0)
                process.StartInfo.Environment["FAKE_CONTAINER_DIR"] = workspace.ContainerRdbDirectory;
        }
        process.Start();
        Task<string> stdout = process.StandardOutput.ReadToEndAsync();
        Task<string> stderr = process.StandardError.ReadToEndAsync();
        if (!process.WaitForExit(30_000))
        {
            process.Kill(entireProcessTree: true);
            throw new InvalidOperationException("Database dump safety test timed out.");
        }
        return (process.ExitCode, stdout.GetAwaiter().GetResult() + stderr.GetAwaiter().GetResult());
    }

    private static string? FindBash()
    {
        const string gitBash = @"C:\Program Files\Git\usr\bin\bash.exe";
        if (File.Exists(gitBash)) return gitBash;
        string? path = Environment.GetEnvironmentVariable("PATH");
        if (path is null) return null;
        foreach (string directory in path.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries))
        {
            string candidate = Path.Combine(directory, OperatingSystem.IsWindows() ? "bash.exe" : "bash");
            if (File.Exists(candidate)) return candidate;
        }
        return null;
    }

    private sealed class TempWorkspace : IDisposable
    {
        internal string DirectoryPath { get; } = Path.Combine(Path.GetTempPath(), "opsdesk-dump-tests-" + Guid.NewGuid().ToString("N"));
        internal string BinPath => Path.Combine(DirectoryPath, "bin");
        internal string OutputDirectory => Path.Combine(DirectoryPath, "output's");
        internal string ScriptPath => Path.Combine(DirectoryPath, "dump.sh");
        internal string CalledPath => Path.Combine(DirectoryPath, "called");
        internal string CountPath => Path.Combine(DirectoryPath, "count");
        internal string LogPath => Path.Combine(DirectoryPath, "runtime.log");
        internal string RdbDirectory => Path.Combine(DirectoryPath, "redis");
        internal string RdbPath => Path.Combine(RdbDirectory, "example.rdb");
        internal string ContainerRdbDirectory { get; set; } = "";
        internal string SourcePath => Path.Combine(DirectoryPath, "source.db");
        internal string QuotedSourcePath => Path.Combine(DirectoryPath, "source's.db");
        internal string[] TempFiles => Directory.Exists(OutputDirectory)
            ? Directory.GetFiles(OutputDirectory, ".opsdesk-dump.*")
            : [];

        internal TempWorkspace()
        {
            Directory.CreateDirectory(BinPath);
            Directory.CreateDirectory(OutputDirectory);
            Directory.CreateDirectory(RdbDirectory);
            File.WriteAllText(SourcePath, "source");
            File.WriteAllText(QuotedSourcePath, "source");
        }

        internal string OutputPath(string name) => Path.Combine(OutputDirectory, name);
        internal string BashPath(string path) => PosixPath(path);
        internal void WriteScript(string script) => File.WriteAllText(ScriptPath, script, new UTF8Encoding(false));
        internal void Fake(string name, string body) =>
            File.WriteAllText(Path.Combine(BinPath, name), "#!/bin/sh\n" + body, new UTF8Encoding(false));

        public void Dispose()
        {
            Directory.Delete(DirectoryPath, recursive: true);
            GC.SuppressFinalize(this);
        }
    }
}
