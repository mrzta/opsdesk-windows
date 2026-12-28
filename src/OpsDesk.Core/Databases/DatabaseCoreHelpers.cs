using OpsDesk.Core.Connectors;
using OpsDesk.Core.Models;

namespace OpsDesk.Core.Databases;

internal static class DatabaseText
{
    internal const string DefaultDumpRoot = "/var/backups/opsdesk/databases";

    internal static string Lf(string value) => value.Replace("\r\n", "\n");

    internal static string Q(string value) => RemoteActionCommands.ShellQuote(value);

    internal static string Wrap(string script, PrivilegeEscalationMode mode) => PrivilegeElevation.Wrap(script, mode);

    internal static string Field(string value) =>
        value.Replace("\r", " ").Replace("\n", " ").Replace('|', '/').Trim();
}

public static class DatabaseTargets
{
    public const string DefaultDumpRoot = DatabaseText.DefaultDumpRoot;

    internal static DatabaseTarget Validate(DatabaseTarget target)
    {
        if (string.IsNullOrWhiteSpace(target.Id) || target.Id.Length > 160 || target.Id.Any(char.IsControl))
            throw new ArgumentException("Invalid database target id.", nameof(target));
        if (string.IsNullOrWhiteSpace(target.Name) || target.Name.Length > 160 || target.Name.Any(char.IsControl))
            throw new ArgumentException("Invalid database target name.", nameof(target));
        if (target.Source == DatabaseSourceKind.Container)
        {
            string container = target.ContainerId ?? target.Name;
            if (string.IsNullOrWhiteSpace(container) || container.Length > 160 || container.Any(char.IsControl))
                throw new ArgumentException("Invalid container target.", nameof(target));
            if (target.Runtime is not (DatabaseRuntime.Docker or DatabaseRuntime.Podman))
                throw new ArgumentException("Container targets require Docker or Podman.", nameof(target));
        }
        if (target.Source == DatabaseSourceKind.File)
            ValidateFilePath(target.FilePath);
        return target;
    }

    internal static string ValidateFilePath(string? path)
    {
        string p = (path ?? "").Trim();
        if (p.Length == 0 || !p.StartsWith('/') || p.Contains("..", StringComparison.Ordinal) || p.Any(char.IsControl))
            throw new ArgumentException("Database file must be an absolute path without traversal or control characters.", nameof(path));
        return p;
    }

    internal static string ValidateDumpPath(string? path)
    {
        string p = (path ?? "").Trim();
        if (p.Length == 0 || !p.StartsWith(DefaultDumpRoot + "/", StringComparison.Ordinal)
            || p.Contains("..", StringComparison.Ordinal) || p.Any(char.IsControl))
            throw new ArgumentException($"Dump path must be under {DefaultDumpRoot}/.", nameof(path));
        return p;
    }

    internal static string Command(DatabaseTarget target, string command, PrivilegeEscalationMode elevation)
    {
        Validate(target);
        string wrapped;
        if (target.Source == DatabaseSourceKind.Container)
        {
            string runtime = target.Runtime == DatabaseRuntime.Podman ? "podman" : "docker";
            string container = target.ContainerId ?? target.Name;
            wrapped = $"{runtime} exec {DatabaseText.Q(container)} sh -c {DatabaseText.Q(command)} </dev/null";
        }
        else
        {
            wrapped = command;
        }
        return DatabaseText.Wrap(wrapped, elevation);
    }

    public static string DumpFileName(DatabaseTarget target, DatabaseDumpFormat format, DateTimeOffset now)
    {
        string safeName = new string(target.Name.Select(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' ? c : '-').ToArray()).Trim('-');
        if (safeName.Length == 0) safeName = "database";
        if (safeName.Length > 48) safeName = safeName[..48];
        string extension = format switch
        {
            DatabaseDumpFormat.PostgresCustom => ".dump",
            DatabaseDumpFormat.MariaSqlGzip => ".sql.gz",
            DatabaseDumpFormat.SqliteSnapshot => ".sqlite",
            DatabaseDumpFormat.RedisRdb => ".rdb",
            DatabaseDumpFormat.MongoArchive => ".archive.gz",
            _ => ".bak"
        };
        return $"{DefaultDumpRoot}/{safeName}-{now.UtcDateTime:yyyyMMdd-HHmmss}-{Guid.NewGuid():N}" + extension;
    }
}
