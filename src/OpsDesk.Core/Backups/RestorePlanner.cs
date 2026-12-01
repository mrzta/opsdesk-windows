using System.Buffers;
using System.Globalization;
using OpsDesk.Core.Connectors;

namespace OpsDesk.Core.Backups;

public sealed record RestoreStep(string Title, string Command, bool Destructive);

/// <summary>A plan the UI shows before anything runs: source, target, exact commands and safety requirements.</summary>
public sealed record RestorePlan(
    RestoreMode Mode,
    BackupSourceKind Kind,
    string SourceName,
    string SnapshotId,
    string Target,
    bool RequiresSafetySnapshot,
    bool CanRun,
    IReadOnlyList<RestoreStep> Steps,
    IReadOnlyList<string> Warnings,
    long? EstimatedBytes,
    DateTimeOffset CreatedUtc)
{
    public bool IsDestructive => Mode == RestoreMode.InPlace;
    public string ConfirmationToken => Mode == RestoreMode.InPlace ? Target : "";
}

/// <summary>Builds test, new-target and in-place restore plans. In-place always demands a fresh safety snapshot first.</summary>
public static class RestorePlanner
{
    public const string RestoreRoot = "/var/restore";
    public const long SampleLimitBytes = 500L * 1024 * 1024;
    private static readonly SearchValues<char> UnsafeTarget = SearchValues.Create("'\"`$\\;&|<> \n\r");

    public static RestorePlan Build(
        BackupSet set,
        BackupRepository repo,
        BackupSource source,
        string snapshotId,
        RestoreMode mode,
        string target,
        long? freeBytes,
        DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(set);
        ArgumentNullException.ThrowIfNull(repo);
        ArgumentNullException.ThrowIfNull(source);
        if (snapshotId.Length == 0) throw new ArgumentException("A snapshot id is required.", nameof(snapshotId));

        List<RestoreStep> steps = [];
        List<string> warnings = [];
        bool canRun = true;
        long? size = source.SizeBytes;
        string temp = "opsdesk-restore-" + Slug(source.DisplayName);

        if (mode == RestoreMode.Test)
        {
            target = source.Kind switch
            {
                BackupSourceKind.Volume => RestoreRoot + "/" + temp,
                BackupSourceKind.Path or BackupSourceKind.HostConfig => RestoreRoot + "/" + temp,
                _ => "verify_" + Slug(source.DisplayName).Replace('-', '_')
            };
            if (freeBytes is { } free && size is { } required && free < required * 3)
            {
                canRun = false;
                warnings.Add($"Only {Free(free)} free; a test restore needs at least 3× {Free(required)}. It is skipped, not failed.");
            }

            if (source.Kind is BackupSourceKind.Postgres or BackupSourceKind.MariaDb or BackupSourceKind.MySql or BackupSourceKind.Mongo or BackupSourceKind.Redis or BackupSourceKind.Sqlite)
                steps.AddRange(TestDatabaseSteps(set, repo, source, snapshotId, temp, target, now));
            else
                steps.AddRange(TestPathSteps(set, repo, source, snapshotId, target, now));
        }
        else if (mode == RestoreMode.NewTarget)
        {
            if (string.IsNullOrWhiteSpace(target) || target.AsSpan().IndexOfAny(UnsafeTarget) >= 0)
            {
                warnings.Add("Choose a new database name or an absolute directory. Quotes and shell characters are not allowed.");
                canRun = false;
            }

            if (source.Kind is BackupSourceKind.Postgres or BackupSourceKind.MariaDb or BackupSourceKind.MySql or BackupSourceKind.Mongo)
                steps.AddRange(NewDatabaseSteps(set, repo, source, snapshotId, target, now));
            else if (source.Kind == BackupSourceKind.Sqlite)
                steps.AddRange(NewFileSteps(set, repo, source, snapshotId, target, now));
            else
                steps.AddRange(NewDirectorySteps(set, repo, source, snapshotId, target, now));
        }
        else
        {
            if (!string.Equals(target, source.Name, StringComparison.Ordinal) && !string.Equals(target, source.Path, StringComparison.Ordinal)
                && !string.Equals(target, source.Database, StringComparison.Ordinal) && !string.Equals(target, source.Volume, StringComparison.Ordinal))
            {
                warnings.Add("In-place restore requires typing the exact target name. It was not entered, so the plan cannot run.");
                canRun = false;
            }

            warnings.Add("In-place restore overwrites live data. A fresh safety snapshot is taken first; if it fails, the restore aborts.");
            warnings.Add("Stop dependent containers before restoring and start them afterwards.");
            steps.Add(new("Safety snapshot", SafetySnapshotCommand(set, repo, source, now), false));
            if (source.Container.Length > 0)
                steps.Add(new("Stop the dependent container", $"docker stop {Q(source.Container)}", true));
            steps.AddRange(InPlaceSteps(set, repo, source, snapshotId, now));
            if (source.Container.Length > 0)
                steps.Add(new("Start the container again", $"docker start {Q(source.Container)}", false));
        }

        return new(mode, source.Kind, source.DisplayName, snapshotId, target,
            RequiresSafetySnapshot: mode == RestoreMode.InPlace,
            CanRun: canRun,
            Steps: steps,
            Warnings: warnings,
            EstimatedBytes: size,
            CreatedUtc: now);
    }

    private static string Q(string value) => RemoteActionCommands.ShellQuote(value);

    private static string Slug(string value)
    {
        string s = new(value.Select(c => char.IsAsciiLetterOrDigit(c) ? char.ToLowerInvariant(c) : '-').ToArray());
        while (s.Contains("--", StringComparison.Ordinal)) s = s.Replace("--", "-", StringComparison.Ordinal);
        return s.Trim('-') is { Length: > 0 } trimmed ? trimmed[..Math.Min(40, trimmed.Length)] : "db";
    }

    private static string Free(long bytes) => OpsDesk.Core.Models.DiskMetric.FormatBytes(bytes);

    private static string Env(BackupSet set, BackupRepository repo) =>
        $"set -a; . {Q(BackupSetCommands.EnvPath(set, repo))}; set +a; export HOME=/root; ";

    private static string ArchiveFile(BackupSource source, BackupSet set) =>
        BackupSetCommands.DumpPipelines(source, set).FirstOrDefault()?.FileName ?? "";

    private static IEnumerable<RestoreStep> TestDatabaseSteps(BackupSet set, BackupRepository repo, BackupSource source, string snapshotId, string temp, string target, DateTimeOffset now)
    {
        string env = Env(set, repo);
        string file = ArchiveFile(source, set);
        string extract = repo.Engine == BackupEngine.Restic
            ? $"{env}restic dump {Q(snapshotId)} {Q(file)}"
            : $"{env}borg extract --stdout ::{Q(snapshotId)} {Q(file.TrimStart('/'))}";

        if (source.Kind == BackupSourceKind.Postgres)
        {
            string image = "postgres:16-alpine";
            yield return new("Start a temporary PostgreSQL", $"docker run -d --rm --name {temp} -e POSTGRES_PASSWORD=$(openssl rand -hex 20) -e POSTGRES_DB={Q(target)} {image}", false);
            yield return new("Wait for readiness", $"for i in $(seq 1 60); do docker exec {temp} pg_isready -U postgres >/dev/null 2>&1 && exit 0; sleep 2; done; exit 1", false);
            yield return new("Restore the dump", $"{extract} | docker exec -i {temp} pg_restore -U postgres -d {Q(target)} --clean --if-exists", false);
            yield return new("Verify tables and rows", $"docker exec {temp} psql -U postgres -d {Q(target)} -Atc \"select count(*) from information_schema.tables where table_schema='public'\"", false);
            yield return new("Remove the temporary container and volume", $"docker rm -f {temp} >/dev/null 2>&1 || true", false);
        }
        else if (source.Kind is BackupSourceKind.MariaDb or BackupSourceKind.MySql)
        {
            string image = "mariadb:11";
            yield return new("Start a temporary MariaDB", $"docker run -d --rm --name {temp} -e MARIADB_ROOT_PASSWORD=$(openssl rand -hex 20) -e MARIADB_DATABASE={Q(target)} {image}", false);
            yield return new("Wait for readiness", $"for i in $(seq 1 60); do docker exec {temp} mariadb-admin ping -uroot -p\"$MARIADB_ROOT_PASSWORD\" >/dev/null 2>&1 && exit 0; sleep 2; done; exit 1", false);
            yield return new("Restore the SQL stream", $"{extract} | docker exec -i {temp} mariadb -uroot {Q(target)}", false);
            yield return new("Verify table count", $"docker exec {temp} mariadb -uroot -N -e \"select count(*) from information_schema.tables where table_schema={Q(target)}\"", false);
            yield return new("Remove the temporary container", $"docker rm -f {temp} >/dev/null 2>&1 || true", false);
        }
        else if (source.Kind == BackupSourceKind.Mongo)
        {
            yield return new("Start a temporary MongoDB", $"docker run -d --rm --name {temp} mongo:7", false);
            yield return new("Restore the archive", $"{extract} | docker exec -i {temp} mongorestore --archive --gzip", false);
            yield return new("Verify databases", $"docker exec {temp} mongosh --quiet --eval 'db.adminCommand({{listDatabases:1}}).databases.length'", false);
            yield return new("Remove the temporary container", $"docker rm -f {temp} >/dev/null 2>&1 || true", false);
        }
        else if (source.Kind == BackupSourceKind.Redis)
        {
            string dir = $"{RestoreRoot}/{temp}";
            yield return new("Create a temporary directory", $"install -d -m 700 {Q(dir)}", false);
            yield return new("Restore the RDB", $"{extract} > {Q(dir + "/dump.rdb")}", false);
            yield return new("Validate the RDB", $"docker run --rm -v {Q(dir)}:/data redis:7 redis-check-rdb /data/dump.rdb", false);
            yield return new("Remove the temporary directory", $"rm -rf {Q(dir)}", false);
        }
        else
        {
            string dir = $"{RestoreRoot}/{temp}";
            yield return new("Create a temporary directory", $"install -d -m 700 {Q(dir)}", false);
            yield return new("Restore the database", $"{extract} > {Q(dir + "/restored.sqlite")}", false);
            yield return new("Run an integrity check", $"sqlite3 {Q(dir + "/restored.sqlite")} \"PRAGMA quick_check;\"", false);
            yield return new("Remove the temporary directory", $"rm -rf {Q(dir)}", false);
        }

        _ = now;
    }

    private static IEnumerable<RestoreStep> TestPathSteps(BackupSet set, BackupRepository repo, BackupSource source, string snapshotId, string target, DateTimeOffset now)
    {
        string env = Env(set, repo);
        string path = source.Kind == BackupSourceKind.Volume ? $"/volumes/{source.Volume}/_data" : source.Path;
        string restore = repo.Engine == BackupEngine.Restic
            ? $"{env}restic restore {Q(snapshotId)} --target {Q(target)} --include {Q(path)}"
            : $"{env}mkdir -p {Q(target)} && borg extract --strip-components 1 --target {Q(target)} ::{Q(snapshotId)} {Q(path.TrimStart('/'))}";
        yield return new("Create a temporary directory", $"install -d -m 700 {Q(target)}", false);
        yield return new("Restore a sample", restore, false);
        yield return new("Verify the restored files are readable", $"find {Q(target)} -type f -print0 | xargs -0 -r sha256sum >/dev/null", false);
        yield return new("Record the test restore", $"date -u +%Y-%m-%dT%H:%M:%SZ > {Q(BackupSetCommands.StateRoot + "/" + set.Name + "-restore-verified")}", false);
        yield return new("Remove the temporary directory", $"rm -rf {Q(target)}", false);
        _ = now;
    }

    private static IEnumerable<RestoreStep> NewDatabaseSteps(BackupSet set, BackupRepository repo, BackupSource source, string snapshotId, string target, DateTimeOffset now)
    {
        string env = Env(set, repo);
        string file = ArchiveFile(source, set);
        string extract = repo.Engine == BackupEngine.Restic
            ? $"{env}restic dump {Q(snapshotId)} {Q(file)}"
            : $"{env}borg extract --stdout ::{Q(snapshotId)} {Q(file.TrimStart('/'))}";
        if (source.Kind == BackupSourceKind.Postgres)
        {
            yield return new("Create the new database", $"docker exec {Q(source.Container)} psql -U \"$POSTGRES_USER\" -d postgres -c \"create database \\\"{target}\\\"\"", false);
            yield return new("Restore into the new database", $"{extract} | docker exec -i {Q(source.Container)} pg_restore -U \"$POSTGRES_USER\" -d {Q(target)} --no-owner", false);
        }
        else if (source.Kind is BackupSourceKind.MariaDb or BackupSourceKind.MySql)
        {
            yield return new("Create the new database", $"docker exec {Q(source.Container)} mariadb -uroot -e \"create database \\\"{target}\\\"\"", false);
            yield return new("Restore into the new database", $"{extract} | docker exec -i {Q(source.Container)} mariadb -uroot {Q(target)}", false);
        }
        else if (source.Kind == BackupSourceKind.Mongo)
        {
            yield return new("Restore into a new database", $"{extract} | docker exec -i {Q(source.Container)} mongorestore --archive --gzip --nsFrom '{source.Database}.*' --nsTo '{target}.*'", false);
        }

        yield return new("Record the restore", $"date -u +%Y-%m-%dT%H:%M:%SZ > {Q(BackupSetCommands.StateRoot + "/" + set.Name + "-restore")}", false);
        _ = now;
    }

    private static IEnumerable<RestoreStep> NewDirectorySteps(BackupSet set, BackupRepository repo, BackupSource source, string snapshotId, string target, DateTimeOffset now)
    {
        string env = Env(set, repo);
        string path = source.Kind == BackupSourceKind.Volume ? $"/volumes/{source.Volume}/_data" : source.Path;
        yield return new("Create the new directory", $"install -d -m 700 {Q(target)}", false);
        if (repo.Engine == BackupEngine.Restic)
            yield return new("Restore into the new directory", $"{env}restic restore {Q(snapshotId)} --target {Q(target)} --include {Q(path)}", false);
        else
            yield return new("Restore into the new directory", $"{env}borg extract --target {Q(target)} ::{Q(snapshotId)} {Q(path.TrimStart('/'))}", false);
        yield return new("Record the restore", $"date -u +%Y-%m-%dT%H:%M:%SZ > {Q(BackupSetCommands.StateRoot + "/" + set.Name + "-restore")}", false);
        _ = now;
    }

    private static IEnumerable<RestoreStep> NewFileSteps(BackupSet set, BackupRepository repo, BackupSource source, string snapshotId, string target, DateTimeOffset now)
    {
        string env = Env(set, repo);
        string file = ArchiveFile(source, set);
        string extract = repo.Engine == BackupEngine.Restic
            ? $"{env}restic dump {Q(snapshotId)} {Q(file)}"
            : $"{env}borg extract --stdout ::{Q(snapshotId)} {Q(file.TrimStart('/'))}";
        yield return new("Restore the SQLite file", $"{extract} > {Q(target)}", false);
        yield return new("Verify the copy", $"sqlite3 {Q(target)} \"PRAGMA quick_check;\"", false);
        _ = now;
    }

    private static IEnumerable<RestoreStep> InPlaceSteps(BackupSet set, BackupRepository repo, BackupSource source, string snapshotId, DateTimeOffset now)
    {
        string env = Env(set, repo);
        string file = ArchiveFile(source, set);
        if (source.Kind is BackupSourceKind.Postgres or BackupSourceKind.MariaDb or BackupSourceKind.MySql or BackupSourceKind.Mongo or BackupSourceKind.Sqlite)
        {
            string extract = repo.Engine == BackupEngine.Restic
                ? $"{env}restic dump {Q(snapshotId)} {Q(file)}"
                : $"{env}borg extract --stdout ::{Q(snapshotId)} {Q(file.TrimStart('/'))}";
            yield return new("Restore over the live database", $"{extract} | docker exec -i {Q(source.Container)} sh -c 'pg_restore -U \"$POSTGRES_USER\" -d \"$POSTGRES_DB\" --clean --if-exists'", true);
        }
        else
        {
            string path = source.Kind == BackupSourceKind.Volume ? $"/volumes/{source.Volume}/_data" : source.Path;
            if (repo.Engine == BackupEngine.Restic)
                yield return new("Restore over the live path", $"{env}restic restore {Q(snapshotId)} --target / --include {Q(path)}", true);
            else
                yield return new("Restore over the live path", $"{env}borg extract --target / ::{Q(snapshotId)} {Q(path.TrimStart('/'))}", true);
        }

        _ = now;
    }

    /// <summary>Fresh snapshot of the live source into the primary repository. In-place restore aborts when this fails.</summary>
    public static string SafetySnapshotCommand(BackupSet set, BackupRepository repo, BackupSource source, DateTimeOffset now)
    {
        string env = Env(set, repo);
        string tag = Q("opsdesk-safety-" + set.Name);
        string stamp = now.UtcDateTime.ToString("yyyyMMddTHHmmssZ", CultureInfo.InvariantCulture);
        if (BackupSetCommands.IsStreamed(source))
        {
            DumpPipeline first = BackupSetCommands.DumpPipelines(source, set)[0];
            return repo.Engine == BackupEngine.Restic
                ? $"{env}{{ {first.Command}; }} | restic backup --stdin --stdin-filename {Q("safety-" + first.FileName)} --tag {tag} || exit 1"
                : $"{env}{{ {first.Command}; }} | borg create --compression zstd,6 --stdin-name {Q("safety-" + first.FileName)} ::{Q("safety-" + stamp)} - || exit 1";
        }

        string path = source.Kind == BackupSourceKind.Volume ? $"/volumes/{source.Volume}/_data" : source.Path;
        return repo.Engine == BackupEngine.Restic
            ? $"{env}restic backup --tag {tag} {Q(path)} || exit 1"
            : $"{env}borg create --compression zstd,6 ::" + Q("safety-" + stamp) + " " + Q(path) + " || exit 1";
    }
}
