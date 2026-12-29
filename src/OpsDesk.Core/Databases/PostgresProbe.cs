using System.Globalization;
using OpsDesk.Core.NativeInterop;
using OpsDesk.Core.Models;

namespace OpsDesk.Core.Databases;

/// <summary>Bounded, read-only PostgreSQL posture probe.</summary>
/// <remarks>
/// Output tags are <c>@@DBPROBE|postgres|k=v;...</c>, <c>@@DBCACHE|k=v;...</c>,
/// <c>@@DBREPLICATION|k=v;...</c>, <c>@@DBSTORAGE|table|name|bytes|index|dead|vacuum_age|analyze_age|ratio</c>,
/// <c>@@DBSTORAGE|index|name|bytes|index||||</c>, and
/// <c>@@DBQUERY|pid|user|state|age_seconds|wait_event|blocker_pids</c>.
/// Query text is never selected or emitted. psql uses no password prompt, a read-only
/// transaction, short statement/lock/connect timeouts, and peer auth via runuser when root.
/// </remarks>
public static class PostgresProbe
{
    private const string Script = """
        PGU=''
        if [ "$(id -u)" -eq 0 ] && command -v runuser >/dev/null 2>&1 && id postgres >/dev/null 2>&1; then
          PGU='runuser -u postgres --'
        fi
        if ! command -v psql >/dev/null 2>&1; then
          printf '%s\n' '@@DBPROBE|postgres|status=unsupported;error=client-not-found'
          exit 0
        fi
        export PGCONNECT_TIMEOUT=3
        DB='postgres'
        raw=$($PGU psql -X -w -qAt -v ON_ERROR_STOP=1 --dbname="$DB" 2>&1 <<'SQL'
        BEGIN READ ONLY;
        SET LOCAL statement_timeout = '5s';
        SET LOCAL lock_timeout = '1s';
        SELECT '@@DBPROBE|postgres|status=healthy;version=' || replace(current_setting('server_version'), '|', '/') ||
               ';uptime=' || GREATEST(0, EXTRACT(EPOCH FROM clock_timestamp() - pg_postmaster_start_time()))::bigint::text ||
               ';connected=' || (SELECT count(*) FROM pg_stat_activity)::text ||
               ';active=' || (SELECT count(*) FROM pg_stat_activity WHERE state = 'active')::text ||
               ';maximum=' || current_setting('max_connections')::text ||
               ';database_bytes=' || pg_database_size(current_database())::text;
        SELECT '@@DBCACHE|source=pg_stat_database;hits=' || blks_hit::text || ';misses=' || blks_read::text
          FROM pg_stat_database WHERE datname = current_database();
        WITH r AS (
          SELECT to_jsonb(s) AS j FROM pg_stat_replication s ORDER BY pid LIMIT 1
        ), x AS (
          SELECT pg_is_in_recovery() AS recovery, pg_last_wal_receive_lsn() AS receive_lsn,
                 pg_last_wal_replay_lsn() AS replay_lsn, pg_last_xact_replay_timestamp() AS replay_time
        )
        SELECT '@@DBREPLICATION|role=' || CASE WHEN x.recovery THEN 'standby' ELSE 'primary' END ||
               ';state=' || replace(COALESCE(r.j->>'state', CASE WHEN x.recovery THEN 'recovery' ELSE 'none' END), '|', '/') ||
               ';lag_bytes=' || CASE
                 WHEN x.recovery THEN pg_wal_lsn_diff(x.receive_lsn, x.replay_lsn)
                 WHEN r.j IS NOT NULL THEN pg_wal_lsn_diff(pg_current_wal_lsn(), (r.j->>'write_lsn')::pg_lsn)
                 ELSE NULL END::text ||
               ';lag_seconds=' || CASE
                 WHEN x.recovery AND x.replay_time IS NOT NULL THEN GREATEST(0, EXTRACT(EPOCH FROM clock_timestamp() - x.replay_time))
                 WHEN NOT x.recovery AND r.j IS NOT NULL THEN GREATEST(0, EXTRACT(EPOCH FROM COALESCE((r.j->>'write_lag')::interval, (r.j->>'replay_lag')::interval)))
                 ELSE NULL END::numeric(20,3)::text
          FROM x LEFT JOIN r ON true;
        SELECT '@@DBSTORAGE|table|' || replace(schemaname, '|', '/') || '.' || replace(relname, '|', '/') ||
               '|' || pg_total_relation_size(relid)::text ||
               '|' || pg_indexes_size(relid)::text ||
               '|' || n_dead_tup::text ||
               '|' || COALESCE(EXTRACT(EPOCH FROM clock_timestamp() - GREATEST(last_autovacuum, last_vacuum))::bigint::text, '') ||
               '|' || COALESCE(EXTRACT(EPOCH FROM clock_timestamp() - last_analyze)::bigint::text, '') ||
               '|' || CASE WHEN n_live_tup + n_dead_tup > 0
                          THEN round(1.0 * n_dead_tup / (n_live_tup + n_dead_tup), 4)::text ELSE '' END
          FROM pg_stat_user_tables
         ORDER BY pg_total_relation_size(relid) DESC NULLS LAST, schemaname, relname
         LIMIT 8;
        SELECT '@@DBSTORAGE|index|' || replace(schemaname, '|', '/') || '.' || replace(indexrelname, '|', '/') ||
               '|' || pg_relation_size(indexrelid)::text || '|' || pg_relation_size(indexrelid)::text || '||||'
          FROM pg_stat_user_indexes
         ORDER BY pg_relation_size(indexrelid) DESC NULLS LAST, schemaname, indexrelname
         LIMIT 8;
        SELECT '@@DBQUERY|' || pid::text ||
               '|' || replace(COALESCE(usename, ''), '|', '/') ||
               '|' || replace(COALESCE(state, ''), '|', '/') ||
               '|' || COALESCE(GREATEST(0, EXTRACT(EPOCH FROM clock_timestamp() - query_start))::bigint::text, '0') ||
               '|' || replace(COALESCE(wait_event_type || ':' || wait_event, ''), '|', '/') ||
               '|' || COALESCE(array_to_string(pg_blocking_pids(pid), ','), '')
          FROM pg_stat_activity
         WHERE pid <> pg_backend_pid() AND state IS DISTINCT FROM 'idle'
           AND query_start < clock_timestamp() - interval '60 seconds'
         ORDER BY query_start NULLS LAST
         LIMIT 8;
        COMMIT;
        SQL
        )
        rc=$?
        if [ "$rc" -eq 0 ] && printf '%s\n' "$raw" | grep -q '^@@DBPROBE|postgres|status=healthy'; then
          printf '%s\n' "$raw" | grep '^@@DB'
          exit 0
        fi
        low=$(printf '%s' "$raw" | tr '[:upper:]' '[:lower:]')
        if printf '%s\n' "$raw" | grep -q '^@@DBPROBE|postgres|status=healthy'; then
          printf '%s\n' "$raw" | grep '^@@DB'
          case "$low" in
            *"undefined function"*|*"undefined column"*|*"does not exist"*)
              printf '%s\n' '@@DBPROBE|postgres|status=unsupported;error=server-feature-unavailable';;
            *"permission denied"*|*"authentication failed"*|*"no pg_hba.conf"*)
              printf '%s\n' '@@DBPROBE|postgres|status=permission-denied;error=authentication-or-permission';;
            *)
              printf '%s\n' '@@DBPROBE|postgres|status=degraded;error=probe-partial-failure';;
          esac
          exit 0
        fi
        case "$low" in
          *"permission denied"*|*"authentication failed"*|*"no pg_hba.conf"*|*"peer authentication failed"*|*"password authentication"*|*"role "*" does not exist"*)
            printf '%s\n' '@@DBPROBE|postgres|status=permission-denied;error=authentication-or-permission';;
          *"connection refused"*|*"could not connect"*|*"connection timed out"*|*"timeout expired"*|*"network is unreachable"*|*"could not translate host"*|*"no such file or directory"*|*"database "*" does not exist"*)
            printf '%s\n' '@@DBPROBE|postgres|status=unreachable;error=connection-unavailable';;
          *"does not exist"*|*"undefined function"*|*"undefined column"*|*"syntax error"*|*"unsupported"*)
            printf '%s\n' '@@DBPROBE|postgres|status=unsupported;error=server-feature-unavailable';;
          *)
            printf '%s\n' '@@DBPROBE|postgres|status=unknown;error=probe-failed';;
        esac
        """;

    /// <summary>Builds a host or container probe command using the shared validated execution wrapper.</summary>
    public static string Command(DatabaseTarget target, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        if (target.Kind != DbKind.Postgres) throw new ArgumentException("PostgresProbe requires a PostgreSQL target.", nameof(target));
        bool container = target.Source == DatabaseSourceKind.Container;
        // A container names its own user and database; they are read there.
        string database = !string.IsNullOrWhiteSpace(target.Database) ? DatabaseText.Q(target.Database) : container ? "${POSTGRES_DB:-${POSTGRES_USER:-postgres}}" : "'postgres'";
        string login = container ? "export PGUSER=\"${PGUSER:-${POSTGRES_USER:-postgres}}\" PGPASSWORD=\"${PGPASSWORD:-${POSTGRES_PASSWORD:-}}\"\n" : "";
        string script = login + PortSetup(target) + DatabaseText.Lf(Script).Replace("DB='postgres'", "DB=" + database, StringComparison.Ordinal);
        return DatabaseTargets.Command(target, script, elevation);
    }

    /// <summary>Parses probe tags without throwing on noise, truncation or malformed host output.</summary>
    public static DatabaseProbeResult Parse(string? output, DatabaseTarget target)
    {
        target ??= new DatabaseTarget("unknown",DbKind.Postgres,"unknown",DatabaseSourceKind.Host,DatabaseRuntime.Native);
        try{if(RustCore.TryParsePostgresProbe(output,target,out DatabaseProbeResult native))return native;}catch{}
        DateTimeOffset now = DateTimeOffset.UtcNow;
        try
        {
            string text = output ?? "";
            string version = "";
            string? error = null;
            TimeSpan? uptime = null;
            int? connected = null;
            int? active = null;
            int? maximum = null;
            long? databaseBytes = null;
            long? cacheHits = null;
            long? cacheMisses = null;
            double? cacheRatio = null;
            string cacheSource = "";
            var replication = new ReplicationMetrics();
            var items = new List<DatabaseStorageItem>();
            var maintenance = new List<(DatabaseStorageItem Item, double? Ratio, long? VacuumAge, long? AnalyzeAge)>();
            var queries = new List<QueryActivityItem>();
            long tableBytes = 0;
            long tableIndexBytes = 0;
            long indexBytes = 0;
            bool hasTable = false;
            bool hasIndex = false;
            bool hasStatus = false;
            DatabaseProbeStatus status = DatabaseProbeStatus.Unknown;
            int lineCount = 0;

            foreach (string raw in text.Split('\n'))
            {
                if (++lineCount > 4096) break;
                string line = raw.Trim('\r', ' ', '\t');
                if (line.Length == 0 || !line.StartsWith("@@DB", StringComparison.Ordinal)) continue;
                if (line.StartsWith("@@DBPROBE|", StringComparison.Ordinal))
                {
                    IReadOnlyDictionary<string, string> values = ProbeValues(line);
                    if (values.Count == 0) continue;
                    if (values.TryGetValue("status", out string? value)) { status = StatusOf(value); hasStatus = true; }
                    version = Last(version, Clean(values.TryGetValue("version", out string? v) ? v : null, 80));
                    error = LastOptional(error, Clean(values.TryGetValue("error", out string? e) ? e : null, 240));
                    uptime = NullableSeconds(uptime, values, "uptime");
                    connected = NullableInt(connected, values, "connected");
                    active = NullableInt(active, values, "active");
                    maximum = NullableInt(maximum, values, "maximum") ?? NullableInt(maximum, values, "max_connections")
                        ?? NullableInt(maximum, values, "maxc") ?? NullableInt(maximum, values, "max");
                    databaseBytes = NullableLong(databaseBytes, values, "database_bytes")
                        ?? NullableLong(databaseBytes, values, "size_bytes") ?? NullableLong(databaseBytes, values, "size");
                }
                else if (line.StartsWith("@@DBCACHE|", StringComparison.Ordinal))
                {
                    IReadOnlyDictionary<string, string> values = Pairs(Payload(line));
                    cacheHits = NullableLong(cacheHits, values, "hits");
                    cacheMisses = NullableLong(cacheMisses, values, "misses");
                    cacheRatio = NullableDouble(cacheRatio, values, "ratio");
                    cacheSource = Last(cacheSource, Clean(values.TryGetValue("source", out string? source) ? source : null, 80));
                }
                else if (line.StartsWith("@@DBREPLICATION|", StringComparison.Ordinal))
                {
                    IReadOnlyDictionary<string, string> values = Pairs(Payload(line));
                    replication = replication with
                    {
                        Role = Last(replication.Role, Clean(values.TryGetValue("role", out string? role) ? role : null, 40)) is { Length: > 0 } r ? r : "unknown",
                        State = Last(replication.State, Clean(values.TryGetValue("state", out string? state) ? state : null, 80)) is { Length: > 0 } s ? s : "unknown",
                        LagBytes = NullableLong(replication.LagBytes, values, "lag_bytes"),
                        LagSeconds = NullableDouble(replication.LagSeconds, values, "lag_seconds"),
                        Source = LastOptional(replication.Source, Clean(values.TryGetValue("source", out string? source) ? source : null, 160)),
                        LastError = LastOptional(replication.LastError, Clean(values.TryGetValue("last_error", out string? lastError) ? lastError : null, 240))
                    };
                }
                else if (line.StartsWith("@@DBSTORAGE|", StringComparison.Ordinal))
                {
                    string[] f = line.Split('|');
                    if (f.Length < 4) continue;
                    string type = f[1].Trim().ToLowerInvariant();
                    string name = Clean(Field(f, 2), 240);
                    long? bytes = Long(Field(f, 3));
                    if (name.Length == 0 || bytes is null) continue;
                    long? index = Long(Field(f, 4));
                    if (type == "table")
                    {
                        var item = new DatabaseStorageItem(name, bytes.Value, index, Long(Field(f, 5)));
                        items.Add(item);
                        tableBytes = AddTotal(tableBytes, bytes.Value);
                        tableIndexBytes = AddTotal(tableIndexBytes, index ?? 0);
                        hasTable = true;
                        maintenance.Add((item, Double(Field(f, 8)), Long(Field(f, 6)), Long(Field(f, 7))));
                    }
                    else if (type == "index")
                    {
                        items.Add(new DatabaseStorageItem(name, bytes.Value, index ?? bytes.Value));
                        indexBytes = AddTotal(indexBytes, index ?? bytes.Value);
                        hasIndex = true;
                    }
                    if (items.Count >= 32) break;
                }
                else if (line.StartsWith("@@DBQUERY|", StringComparison.Ordinal))
                {
                    string[] f = line.Split('|');
                    if (f.Length < 4) continue;
                    string id = Clean(Field(f, 1), 80);
                    if (id.Length == 0) continue;
                    var blockers = Field(f, 6).Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                        .Where(b => b.All(char.IsAsciiDigit)).Select(b => b[..Math.Min(b.Length, 32)]).Distinct(StringComparer.Ordinal).Take(16).ToArray();
                    queries.Add(new QueryActivityItem(id, Clean(Field(f, 2), 160) is { Length: > 0 } user ? user : null,
                        Clean(Field(f, 3), 80) is { Length: > 0 } state ? state : "unknown",
                        Double(Field(f, 4)), Clean(Field(f, 5), 160) is { Length: > 0 } wait ? wait : null, blockers));
                    if (queries.Count >= 20) break;
                }
            }

            if (!hasStatus && (version.Length > 0 || uptime.HasValue || connected.HasValue || databaseBytes.HasValue
                || cacheHits.HasValue || items.Count > 0 || replication.State != "unknown"))
                status = DatabaseProbeStatus.Healthy;
            if (!hasStatus) status = Classify(text);
            double? ratio = cacheRatio ?? (cacheHits.HasValue && cacheMisses is >= 0 && cacheHits.Value + (double)cacheMisses.Value > 0
                ? cacheHits.Value / (cacheHits.Value + (double)cacheMisses.Value)
                : null);
            var storage = new StorageMetrics
            {
                DatabaseBytes = databaseBytes,
                TableBytes = hasTable ? tableBytes : null,
                IndexBytes = hasTable ? tableIndexBytes : (hasIndex ? indexBytes : null),
                Items = items.ToArray()
            };
            var chosen = maintenance.OrderByDescending(m => m.Ratio ?? double.NegativeInfinity)
                .ThenByDescending(m => m.Item.DeadTuples ?? long.MinValue).FirstOrDefault();
            var notes = new List<string>();
            if (chosen.Item is not null)
            {
                notes.Add("table=" + Clean(chosen.Item.Name, 240));
                if (chosen.VacuumAge.HasValue) notes.Add("vacuum_age_seconds=" + chosen.VacuumAge.Value.ToString(CultureInfo.InvariantCulture));
                if (chosen.AnalyzeAge.HasValue) notes.Add("analyze_age_seconds=" + chosen.AnalyzeAge.Value.ToString(CultureInfo.InvariantCulture));
                if (chosen.Ratio.HasValue) notes.Add("dead_tuple_ratio=" + chosen.Ratio.Value.ToString("0.##", CultureInfo.InvariantCulture));
            }
            var maintenanceMetrics = new MaintenanceMetrics
            {
                DeadTuples = chosen.Item?.DeadTuples,
                DeadTupleRatio = chosen.Ratio,
                LastVacuum = UnixDate(chosen.VacuumAge, now),
                LastAnalyze = UnixDate(chosen.AnalyzeAge, now),
                Notes = string.Join(';', notes)
            };
            return new DatabaseProbeResult(target, status, now, version, error)
            {
                Uptime = uptime,
                Connections = new ConnectionMetrics(connected, active, maximum,
                    maximum.HasValue && connected.HasValue ? Math.Max(0, maximum.Value - connected.Value) : null),
                Replication = replication,
                Cache = new CacheMetrics(cacheHits, cacheMisses, ratio, cacheSource),
                Storage = storage,
                Maintenance = maintenanceMetrics,
                LongQueries = queries.ToArray()
            };
        }
        catch
        {
            return new DatabaseProbeResult(target, DatabaseProbeStatus.Unknown, now, "", "malformed-probe-output");
        }
    }

    private static string PortSetup(DatabaseTarget target)
    {
        if (target.Source != DatabaseSourceKind.Host || string.IsNullOrWhiteSpace(target.Endpoint)) return "";
        int colon = target.Endpoint.LastIndexOf(':');
        if (colon < 0 || colon == target.Endpoint.Length - 1 || target.Endpoint.Contains('@', StringComparison.Ordinal)) return "";
        string port = target.Endpoint[(colon + 1)..];
        return port.Length <= 5 && port.All(char.IsAsciiDigit) && int.TryParse(port, out int number) && number is > 0 and <= 65535
            ? "export PGPORT=" + number.ToString(CultureInfo.InvariantCulture) + "\n"
            : "";
    }

    private static IReadOnlyDictionary<string, string> ProbeValues(string line)
    {
        string[] f = line.Split('|');
        if (f.Length >= 3 && f[1].Trim().Equals("postgres", StringComparison.OrdinalIgnoreCase))
            return Pairs(f[2]);
        return Pairs(Payload(line));
    }

    private static string Payload(string line)
    {
        int pipe = line.IndexOf('|');
        return pipe >= 0 ? line[(pipe + 1)..] : "";
    }

    private static IReadOnlyDictionary<string, string> Pairs(string payload)
    {
        var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (string segment in payload.Split(';'))
        {
            int eq = segment.IndexOf('=');
            if (eq <= 0) continue;
            string key = segment[..eq].Trim();
            if (key.Length > 0 && key.All(c => char.IsAsciiLetterOrDigit(c) || c == '_'))
                values[key] = segment[(eq + 1)..].Trim();
        }
        return values;
    }

    private static DatabaseProbeStatus StatusOf(string value) => value.Trim().ToLowerInvariant() switch
    {
        "healthy" => DatabaseProbeStatus.Healthy,
        "degraded" => DatabaseProbeStatus.Degraded,
        "unreachable" => DatabaseProbeStatus.Unreachable,
        "permission" or "permission-denied" or "permission_denied" => DatabaseProbeStatus.PermissionDenied,
        "unsupported" => DatabaseProbeStatus.Unsupported,
        _ => DatabaseProbeStatus.Unknown
    };

    private static DatabaseProbeStatus Classify(string output)
    {
        string text = output.ToLowerInvariant();
        if (text.Contains("permission denied", StringComparison.Ordinal) || text.Contains("authentication failed", StringComparison.Ordinal)
            || text.Contains("no pg_hba.conf", StringComparison.Ordinal) || text.Contains("peer authentication failed", StringComparison.Ordinal)
            || (text.Contains("role", StringComparison.Ordinal) && text.Contains("does not exist", StringComparison.Ordinal)))
            return DatabaseProbeStatus.PermissionDenied;
        if (text.Contains("connection refused", StringComparison.Ordinal) || text.Contains("could not connect", StringComparison.Ordinal)
            || text.Contains("timed out", StringComparison.Ordinal) || text.Contains("timeout expired", StringComparison.Ordinal)
            || text.Contains("network is unreachable", StringComparison.Ordinal) || text.Contains("no such file or directory", StringComparison.Ordinal)
            || text.Contains("server closed the connection", StringComparison.Ordinal)
            || (text.Contains("database", StringComparison.Ordinal) && text.Contains("does not exist", StringComparison.Ordinal)))
            return DatabaseProbeStatus.Unreachable;
        if (text.Contains("command not found", StringComparison.Ordinal) || text.Contains("not supported", StringComparison.Ordinal)
            || text.Contains("unsupported", StringComparison.Ordinal) || text.Contains("does not exist", StringComparison.Ordinal)
            || text.Contains("undefined function", StringComparison.Ordinal))
            return DatabaseProbeStatus.Unsupported;
        return DatabaseProbeStatus.Unknown;
    }

    private static int? NullableInt(int? current, IReadOnlyDictionary<string, string> values, string key) =>
        values.TryGetValue(key, out string? text) ? Int(text) ?? current : current;

    private static long? NullableLong(long? current, IReadOnlyDictionary<string, string> values, string key) =>
        values.TryGetValue(key, out string? text) ? Long(text) ?? current : current;

    private static double? NullableDouble(double? current, IReadOnlyDictionary<string, string> values, string key) =>
        values.TryGetValue(key, out string? text) ? Double(text) ?? current : current;

    private static TimeSpan? NullableSeconds(TimeSpan? current, IReadOnlyDictionary<string, string> values, string key)
    {
        if (!values.TryGetValue(key, out string? text)) return current;
        double? seconds = Double(text);
        if (seconds is null || seconds < 0 || seconds > TimeSpan.MaxValue.TotalSeconds) return current;
        return TimeSpan.FromSeconds(seconds.Value);
    }

    private static long AddTotal(long current, long value) =>
        current > long.MaxValue - value ? long.MaxValue : current + value;

    private static int? Int(string? value) =>
        int.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out int number) && number >= 0 ? number : null;

    private static long? Long(string? value) =>
        long.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out long number) && number >= 0 ? number : null;

    private static double? Double(string? value) =>
        double.TryParse(value, NumberStyles.Float, CultureInfo.InvariantCulture, out double number) && double.IsFinite(number) && number >= 0 ? number : null;

    private static DateTimeOffset? UnixDate(long? ageSeconds, DateTimeOffset now)
    {
        if (ageSeconds is null || ageSeconds < 0) return null;
        double unix = now.ToUnixTimeSeconds() - ageSeconds.Value;
        return unix >= 0 && unix <= 253402300799 ? DateTimeOffset.FromUnixTimeSeconds((long)unix) : null;
    }

    private static string Clean(string? value, int maximum)
    {
        string text = DatabaseText.Field(value ?? "");
        return text.Length == 0 ? "" : text[..Math.Min(text.Length, maximum)];
    }

    private static string Last(string current, string value) => value.Length > 0 ? value : current;

    private static string? LastOptional(string? current, string? value) => string.IsNullOrEmpty(value) ? current : value;

    private static string Field(string[] fields, int index) => index < fields.Length ? fields[index] : "";
}
