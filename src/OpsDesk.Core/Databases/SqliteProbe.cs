using System.Globalization;
using OpsDesk.Core.NativeInterop;
using OpsDesk.Core.Models;

namespace OpsDesk.Core.Databases;

/// <summary>Read-only SQLite file integrity and storage probe.</summary>
public static class SqliteProbe
{
    private const int MaxOutputChars = 512 * 1024;
    private const string BeginMarker = "@@OPSDESK_SQLITE_BEGIN";
    private const string EndMarker = "@@OPSDESK_SQLITE_END";
    private const string QuickCheckMarker = "@@OPSDESK_SQLITE_QUICK_CHECK";
    private const string DbStatMarker = "@@OPSDESK_SQLITE_DBSTAT";
    private const string StatusMarker = "@@OPSDESK_SQLITE_STATUS|";

    public static string Command(DatabaseTarget target, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        if (target is null || target.Kind != DbKind.Sqlite) throw new ArgumentException("SqliteProbe requires a SQLite target.", nameof(target));
        DatabaseTargets.Validate(target);
        string file = DatabaseTargets.ValidateFilePath(target.FilePath);
        string script = DatabaseText.Lf($"""
            if ! command -v sqlite3 >/dev/null 2>&1; then
                printf '%s\n' '@@OPSDESK_SQLITE_STATUS|unsupported|sqlite3 not found'
                exit 0
            fi
            if ! command -v timeout >/dev/null 2>&1; then
                printf '%s\n' '@@OPSDESK_SQLITE_STATUS|unsupported|timeout utility not found'
                exit 0
            fi
            F={DatabaseText.Q(file)}
            if [ ! -e "$F" ]; then
                printf '%s\n' '@@OPSDESK_SQLITE_STATUS|missing|database file not found'
                exit 0
            fi
            if [ ! -f "$F" ]; then
                printf '%s\n' '@@OPSDESK_SQLITE_STATUS|missing|database path is not a regular file'
                exit 0
            fi
            if [ ! -r "$F" ]; then
                printf '%s\n' '@@OPSDESK_SQLITE_STATUS|permission|database file is not readable'
                exit 0
            fi
            printf '%s\n' '@@OPSDESK_SQLITE_BEGIN'
            timeout 10s sqlite3 -readonly -batch -init /dev/null "$F" 2>&1 <<'SQL' | head -c 262144
            .bail on
            .mode list
            .headers off
            .timeout 2000
            PRAGMA busy_timeout=2000;
            PRAGMA query_only=ON;
            SELECT 'sqlite_version=' || sqlite_version();
            SELECT 'page_count=' || page_count FROM pragma_page_count;
            SELECT 'page_size=' || page_size FROM pragma_page_size;
            SELECT 'freelist_count=' || freelist_count FROM pragma_freelist_count;
            SELECT 'journal_mode=' || journal_mode FROM pragma_journal_mode;
            SELECT 'busy_timeout=' || busy_timeout FROM pragma_busy_timeout;
            SELECT 'query_only=' || query_only FROM pragma_query_only;
            .print @@OPSDESK_SQLITE_QUICK_CHECK
            PRAGMA quick_check;
            .print @@OPSDESK_SQLITE_DBSTAT
            SELECT 'dbstat|' || replace(name, '|', '/') || '|' || SUM(pgsize) FROM dbstat GROUP BY name ORDER BY SUM(pgsize) DESC LIMIT 5;
            SQL
            printf '\n%s\n' '@@OPSDESK_SQLITE_END'
            """);
        return DatabaseTargets.Command(target, script, elevation);
    }

    public static DatabaseProbeResult Parse(string? output, DatabaseTarget target)
    {
        target = target ?? UnknownTarget();
        try{if(RustCore.TryParseSqliteProbe(output,target,out DatabaseProbeResult native))return native;}catch{}
        string text = Bound(output);
        var fields = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var errors = new List<string>();
        var quickCheck = new List<string>();
        var items = new List<DatabaseStorageItem>();
        bool beginSeen = false;
        bool endSeen = false;
        bool inQuickCheck = false;
        bool unsupported = false;
        bool missing = false;
        bool permission = false;
        bool hasTaggedStatus = false;
        DatabaseProbeStatus taggedStatus = DatabaseProbeStatus.Unknown;
        long? taggedDatabaseBytes = null;
        long? taggedFreeBytes = null;

        foreach (string raw in text.Split('\n'))
        {
            string line = raw.Trim('\r').Trim();
            if (line.Length == 0) continue;
            if (line == BeginMarker)
            {
                beginSeen = true;
                continue;
            }
            if (line == EndMarker)
            {
                endSeen = true;
                inQuickCheck = false;
                continue;
            }
            if (line.StartsWith("@@DBPROBE|", StringComparison.Ordinal))
            {
                string[] parts = line.Split('|', 3);
                if (parts.Length == 3 && parts[1].Equals("sqlite", StringComparison.OrdinalIgnoreCase))
                {
                    foreach ((string key, string value) in DbParser.ParsePairs(parts[2]))
                    {
                        if (key == "status")
                        {
                            hasTaggedStatus = true;
                            taggedStatus = StatusOf(value);
                        }
                        else if (key == "error") errors.Add(Limit(DatabaseText.Field(value), 500));
                        else if (IsFieldKey(key)) fields[key] = value;
                    }
                }
                continue;
            }
            if (line.StartsWith("@@DBSTORAGE|", StringComparison.Ordinal))
            {
                string[] parts = line.Split('|');
                if (parts.Length >= 3 && parts[1].Equals("total", StringComparison.OrdinalIgnoreCase))
                {
                    taggedDatabaseBytes = NonNegativeLong(parts[2]);
                    if (parts.Length >= 5) taggedFreeBytes = NonNegativeLong(parts[4]);
                }
                else if (parts.Length >= 4 && parts[1].Equals("table", StringComparison.OrdinalIgnoreCase)
                    && NonNegativeLong(parts[3]) is long bytes)
                    items.Add(new DatabaseStorageItem(Limit(DatabaseText.Field(parts[2]), 160), bytes));
                continue;
            }
            if (line == QuickCheckMarker)
            {
                inQuickCheck = true;
                continue;
            }
            if (line == DbStatMarker)
            {
                inQuickCheck = false;
                continue;
            }
            if (line.StartsWith(StatusMarker, StringComparison.Ordinal))
            {
                string[] parts = line.Split('|', 3);
                if (parts.Length >= 2)
                {
                    unsupported |= parts[1].Equals("unsupported", StringComparison.OrdinalIgnoreCase);
                    missing |= parts[1].Equals("missing", StringComparison.OrdinalIgnoreCase);
                    permission |= parts[1].Equals("permission", StringComparison.OrdinalIgnoreCase);
                }
                if (parts.Length == 3 && parts[2].Length > 0) errors.Add(DatabaseText.Field(parts[2]));
                continue;
            }
            if (line.StartsWith("dbstat|", StringComparison.Ordinal))
            {
                string[] parts = line.Split('|');
                if (parts.Length == 3 && long.TryParse(parts[2], NumberStyles.Integer, CultureInfo.InvariantCulture, out long bytes) && bytes >= 0)
                    items.Add(new DatabaseStorageItem(Limit(DatabaseText.Field(parts[1]), 160), bytes));
                continue;
            }
            if (inQuickCheck)
            {
                quickCheck.Add(Limit(DatabaseText.Field(line), 1000));
                continue;
            }
            int equals = line.IndexOf('=');
            if (equals > 0 && IsFieldKey(line[..equals]))
            {
                fields[line[..equals].Trim()] = line[(equals + 1)..].Trim();
                continue;
            }
            if (line.Equals("ok", StringComparison.OrdinalIgnoreCase))
            {
                quickCheck.Add("ok");
                continue;
            }
            if (line.Contains("no such table", StringComparison.OrdinalIgnoreCase)
                && line.Contains("dbstat", StringComparison.OrdinalIgnoreCase))
                continue;
            if (LooksLikeError(line)) errors.Add(Limit(DatabaseText.Field(line), 1000));
        }

        string combined = string.Join("\n", errors);
        bool corrupt = IsCorruption(combined) || quickCheck.Any(line => !line.Equals("ok", StringComparison.OrdinalIgnoreCase));
        bool busy = combined.Contains("database is locked", StringComparison.OrdinalIgnoreCase)
            || combined.Contains("database is busy", StringComparison.OrdinalIgnoreCase);
        DatabaseProbeStatus status;
        string? error;
        if (unsupported || IsMissingTool(text))
        {
            status = DatabaseProbeStatus.Unsupported;
            error = FirstError(errors) ?? "sqlite3 is not installed.";
        }
        else if (permission || IsPermissionError(combined))
        {
            status = DatabaseProbeStatus.PermissionDenied;
            error = FirstError(errors) ?? "SQLite file access was denied.";
        }
        else if (missing)
        {
            status = DatabaseProbeStatus.Unreachable;
            error = FirstError(errors) ?? "SQLite database file is missing.";
        }
        else if (IsTimeout(combined) || (beginSeen && !endSeen))
        {
            status = DatabaseProbeStatus.Unreachable;
            error = FirstError(errors) ?? "SQLite probe timed out or returned incomplete output.";
        }
        else if (corrupt)
        {
            status = DatabaseProbeStatus.Degraded;
            error = FirstError(errors) ?? quickCheck.LastOrDefault(line => !line.Equals("ok", StringComparison.OrdinalIgnoreCase))
                ?? "SQLite integrity check failed.";
        }
        else if (busy)
        {
            status = DatabaseProbeStatus.Degraded;
            error = FirstError(errors) ?? "SQLite database is busy.";
        }
        else if (errors.Count > 0)
        {
            status = fields.Count > 0 ? DatabaseProbeStatus.Degraded : DatabaseProbeStatus.Unreachable;
            error = FirstError(errors) ?? "SQLite probe returned an error.";
        }
        else if (hasTaggedStatus)
        {
            status = taggedStatus;
            error = status == DatabaseProbeStatus.Healthy ? null : FirstError(errors) ?? "SQLite probe reported " + status + ".";
        }
        else
        {
            bool complete = fields.ContainsKey("sqlite_version") && NonNegativeLong(fields, "page_count").HasValue
                && NonNegativeLong(fields, "page_size") is > 0 && NonNegativeLong(fields, "freelist_count").HasValue
                && Field(fields, "journal_mode", 40).Length > 0;
            status = complete && quickCheck.Any(line => line.Equals("ok", StringComparison.OrdinalIgnoreCase))
                ? DatabaseProbeStatus.Healthy
                : fields.Count > 0 || quickCheck.Count > 0 ? DatabaseProbeStatus.Degraded : DatabaseProbeStatus.Unknown;
            error = status == DatabaseProbeStatus.Healthy ? null : "SQLite probe data is incomplete.";
        }

        long? pages = NonNegativeLong(fields, "page_count");
        long? pageSize = NonNegativeLong(fields, "page_size");
        long? freePages = NonNegativeLong(fields, "freelist_count");
        long? databaseBytes = pages.HasValue && pageSize.HasValue && pages.Value <= long.MaxValue / Math.Max(1, pageSize.Value)
            ? pages.Value * pageSize.Value : null;
        long? freeBytes = freePages.HasValue && pageSize.HasValue && freePages.Value <= long.MaxValue / Math.Max(1, pageSize.Value)
            ? freePages.Value * pageSize.Value : null;
        double? freeRatio = pages is > 0 && freePages.HasValue ? freePages.Value / (double)pages.Value : null;
        var storage = new StorageMetrics(databaseBytes ?? taggedDatabaseBytes, FreeBytes: freeBytes ?? taggedFreeBytes,
            Items: items.Count > 0 ? items.Take(5).ToList() : null);
        string notes = "busy_timeout=" + Field(fields, "busy_timeout", 20)
            + ";query_only=" + Field(fields, "query_only", 20)
            + ";dbstat=" + (items.Count > 0 ? "available" : "unavailable");

        return new DatabaseProbeResult(target, status, DateTimeOffset.UtcNow, Field(fields, "sqlite_version", 80), error)
        {
            Connections = new ConnectionMetrics(),
            Replication = new ReplicationMetrics("n/a", "n/a"),
            Storage = storage,
            Maintenance = new MaintenanceMetrics(FreePageRatio: freeRatio, Notes: notes)
        };
    }

    private static bool IsFieldKey(string key)
    {
        if (key.Length is 0 or > 64) return false;
        foreach (char c in key) if (!char.IsAsciiLetterOrDigit(c) && c != '_') return false;
        return true;
    }

    private static bool LooksLikeError(string line)
    {
        string lower = line.ToLowerInvariant();
        return lower.StartsWith("error", StringComparison.Ordinal) || lower.StartsWith("runtime error", StringComparison.Ordinal)
            || lower.StartsWith("parse error", StringComparison.Ordinal) || lower.StartsWith("*** in database", StringComparison.Ordinal)
            || lower.Contains("unable to open database", StringComparison.OrdinalIgnoreCase)
            || lower.Contains("database disk image", StringComparison.OrdinalIgnoreCase) || lower.Contains("permission denied", StringComparison.OrdinalIgnoreCase)
            || lower.Contains("btreeinitpage", StringComparison.Ordinal) || lower.Contains("integrity check", StringComparison.Ordinal)
            || lower.Contains("timed out", StringComparison.Ordinal) || lower.Contains("database is locked", StringComparison.Ordinal)
            || lower.Contains("database is busy", StringComparison.Ordinal);
    }

    private static bool IsMissingTool(string text)
    {
        string lower = text.ToLowerInvariant();
        return lower.Contains("sqlite3", StringComparison.Ordinal)
            && (lower.Contains("command not found", StringComparison.Ordinal) || lower.Contains("not installed", StringComparison.Ordinal));
    }

    private static bool IsPermissionError(string text)
    {
        string lower = text.ToLowerInvariant();
        return lower.Contains("permission denied", StringComparison.Ordinal) || lower.Contains("access denied", StringComparison.Ordinal)
            || lower.Contains("not authorized", StringComparison.Ordinal) || lower.Contains("unable to open database file", StringComparison.Ordinal)
            || lower.Contains("readonly database", StringComparison.Ordinal);
    }

    private static bool IsCorruption(string text)
    {
        string lower = text.ToLowerInvariant();
        return lower.Contains("malformed", StringComparison.Ordinal) || lower.Contains("corrupt", StringComparison.Ordinal)
            || lower.Contains("database disk image", StringComparison.Ordinal) || lower.Contains("integrity check", StringComparison.Ordinal);
    }

    private static bool IsTimeout(string text) => text.Contains("timed out", StringComparison.OrdinalIgnoreCase)
        || text.Contains("timeout", StringComparison.OrdinalIgnoreCase);

    private static string? FirstError(IReadOnlyList<string> errors)
    {
        foreach (string error in errors) if (error.Length > 0) return error.Length > 500 ? error[..500] : error;
        return null;
    }

    private static string Bound(string? output)
    {
        if (string.IsNullOrEmpty(output)) return "";
        return output.Length <= MaxOutputChars ? output : output[..MaxOutputChars];
    }

    private static string Limit(string value, int maximum) => value.Length <= maximum ? value : value[..maximum];

    private static string Field(IReadOnlyDictionary<string, string> fields, string key, int maximum) =>
        fields.TryGetValue(key, out string? value) ? Limit(DatabaseText.Field(value), maximum) : "";

    private static long? NonNegativeLong(IReadOnlyDictionary<string, string> fields, string key) =>
        fields.TryGetValue(key, out string? value) && long.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out long number) && number >= 0
            ? number : null;

    private static long? NonNegativeLong(string value) =>
        long.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out long number) && number >= 0 ? number : null;

    private static DatabaseProbeStatus StatusOf(string value) => value.Trim().ToLowerInvariant() switch
    {
        "healthy" => DatabaseProbeStatus.Healthy,
        "degraded" => DatabaseProbeStatus.Degraded,
        "unreachable" => DatabaseProbeStatus.Unreachable,
        "permission" or "permission-denied" or "permission_denied" or "denied" => DatabaseProbeStatus.PermissionDenied,
        "unsupported" => DatabaseProbeStatus.Unsupported,
        _ => DatabaseProbeStatus.Unknown
    };

    private static DatabaseTarget UnknownTarget() => new("unknown", DbKind.Sqlite, "unknown", DatabaseSourceKind.File, DatabaseRuntime.Native, FilePath: "/fake/database.sqlite");
}
