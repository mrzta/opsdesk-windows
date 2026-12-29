using System.Globalization;
using OpsDesk.Core.NativeInterop;
using OpsDesk.Core.Models;

namespace OpsDesk.Core.Databases;

/// <summary>Bounded, read-only MariaDB/MySQL posture probe.</summary>
/// <remarks>
/// Output tags are <c>@@DBPROBE|mariadb|k=v;...</c>, <c>@@DBMYSTATUS|name|value</c>,
/// <c>@@DBREPLICATION|k=v;...</c>, <c>@@DBSTORAGE|table|name|bytes|index|free</c>,
/// <c>@@DBSTORAGE|total|bytes|index|free</c>, <c>@@DBQUERY|id|user|state|seconds||</c>,
/// <c>@@DBLOCK|request=id;blocker=id</c>, and <c>@@DBNOTE|section=name;status=state</c>.
/// No password is placed in argv and PROCESSLIST query text is never selected.
/// </remarks>
public static class MariaDbProbe
{
    private const string Script = """
        M=''
        if command -v mariadb >/dev/null 2>&1; then M=mariadb
        elif command -v mysql >/dev/null 2>&1; then M=mysql
        else
          printf '%s\n' '@@DBPROBE|mariadb|status=unsupported;error=client-not-found'
          exit 0
        fi
        DB=''
        my() {
          sql=$1
          if [ "$M" = mariadb ]; then sql="SET SESSION max_statement_time=5; $sql"; fi
          if [ -n "$DB" ]; then
            $M --connect-timeout=3 --batch --skip-column-names --raw --database="$DB" --execute="$sql" "$@" </dev/null
          else
            $M --connect-timeout=3 --batch --skip-column-names --raw --execute="$sql" "$@" </dev/null
          fi
        }
        emit_vars() {
          printf '%s\n' "$1" | tr '\t' '|' | awk -F'|' '$1 ~ /^[A-Za-z0-9_]+$/ && NF >= 2 {gsub(/\r/, "", $2); print "@@DBMYSTATUS|" $1 "|" $2}'
        }
        repl_value() {
          printf '%s\n' "$REPL" | awk -F: -v a="$1" -v b="$2" '
            { key=$1; gsub(/^[ \t]+|[ \t\r]+$/, "", key)
              if ((key==a || key==b) && !found) {
                value=substr($0, index($0, ":")+1); sub(/^[ \t]+/, "", value); sub(/[ \t\r]+$/, "", value)
                print value; found=1
              }
            }'
        }
        clean_repl() { printf '%s' "$1" | tr '\r\n|' '   ' | cut -c1-200; }

        core=$(my "SET SESSION lock_wait_timeout=1; START TRANSACTION READ ONLY; SELECT CONCAT('@@DBPROBE|mariadb|status=healthy;version=', REPLACE(VERSION(), '|', '/'), ';maximum=', @@global.max_connections); COMMIT;" 2>&1)
        rc=$?
        if [ "$rc" -ne 0 ] || ! printf '%s\n' "$core" | grep -q '^@@DBPROBE|mariadb|status=healthy'; then
          case "$(printf '%s' "$core" | tr '[:upper:]' '[:lower:]')" in
            *"access denied"*|*"permission denied"*|*"authentication"*|*"using password: yes"*)
              printf '%s\n' '@@DBPROBE|mariadb|status=permission-denied;error=authentication-or-permission';;
            *"can't connect"*|*"connection refused"*|*"lost connection"*|*"timed out"*|*"no such file"*|*"unknown database"*)
              printf '%s\n' '@@DBPROBE|mariadb|status=unreachable;error=connection-unavailable';;
            *"unknown variable"*|*"doesn't exist"*|*"does not exist"*|*"not supported"*|*"command not found"*)
              printf '%s\n' '@@DBPROBE|mariadb|status=unsupported;error=server-feature-unavailable';;
            *)
              printf '%s\n' '@@DBPROBE|mariadb|status=unknown;error=probe-failed';;
          esac
          exit 0
        fi
        printf '%s\n' "$core" | grep '^@@DB'

        status=$(my "SHOW GLOBAL STATUS WHERE Variable_name IN ('Uptime', 'Threads_connected', 'Threads_running', 'Innodb_buffer_pool_read_requests', 'Innodb_buffer_pool_reads');" 2>&1)
        if [ $? -eq 0 ]; then emit_vars "$status"
        else printf '%s\n' '@@DBNOTE|section=status;status=unavailable'; fi

        gtid=$(my "SHOW GLOBAL VARIABLES WHERE Variable_name IN ('gtid_mode', 'gtid_current_pos');" 2>&1)
        if [ $? -eq 0 ]; then emit_vars "$gtid"
        else printf '%s\n' '@@DBNOTE|section=gtid;status=unavailable'; fi

        REPL=$(my 'SHOW SLAVE STATUS\G' 2>&1)
        rrc=$?
        if [ "$rrc" -ne 0 ]; then REPL=$(my 'SHOW REPLICA STATUS\G' 2>&1); rrc=$?; fi
        io=$(repl_value Slave_IO_Running Replica_IO_Running)
        sql=$(repl_value Slave_SQL_Running Replica_SQL_Running)
        behind=$(repl_value Seconds_Behind_Master Seconds_Behind_Source)
        using_gtid=$(repl_value Using_GTID '')
        if [ "$rrc" -eq 0 ] && [ -n "$io$sql" ]; then
          role=standby
          if [ "$io" = Yes ] && [ "$sql" = Yes ]; then state=connected
          elif [ "$io" = Yes ] || [ "$sql" = Yes ]; then state=connecting
          else state=disconnected; fi
          printf '@@DBREPLICATION|role=%s;state=%s;io=%s;sql=%s;behind=%s;gtid=%s\n' \
            "$role" "$state" "$(clean_repl "$io")" "$(clean_repl "$sql")" "$(clean_repl "$behind")" "$(clean_repl "$using_gtid")"
        elif [ "$rrc" -eq 0 ]; then
          printf '%s\n' '@@DBREPLICATION|role=primary;state=not-configured'
        else
          case "$(printf '%s' "$REPL" | tr '[:upper:]' '[:lower:]')" in
            *"access denied"*|*"permission denied"*) rs=permission;;
            *) rs=unsupported;;
          esac
          printf '@@DBNOTE|section=replication;status=%s\n' "$rs"
        fi

        STORAGE_FILTER="TABLE_SCHEMA NOT IN ('mysql', 'information_schema', 'performance_schema', 'sys')"
        STORAGE_NAME="CONCAT(TABLE_SCHEMA, '.', TABLE_NAME)"
        """;

    /// <summary>Builds a host or container probe command using the shared validated execution wrapper.</summary>
    public static string Command(DatabaseTarget target, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        if (target.Kind != DbKind.MariaDb) throw new ArgumentException("MariaDbProbe requires a MariaDB target.", nameof(target));
        string script = DatabaseText.Lf(Script).Replace("DB=''", "DB=" + DatabaseText.Q(target.Database ?? ""), StringComparison.Ordinal);
        if (!string.IsNullOrWhiteSpace(target.Database))
        {
            script = script.Replace("STORAGE_FILTER=\"TABLE_SCHEMA NOT IN ('mysql', 'information_schema', 'performance_schema', 'sys')\"",
                "STORAGE_FILTER=\"TABLE_SCHEMA=DATABASE()\"", StringComparison.Ordinal)
                .Replace("STORAGE_NAME=\"CONCAT(TABLE_SCHEMA, '.', TABLE_NAME)\"", "STORAGE_NAME=\"TABLE_NAME\"", StringComparison.Ordinal);
        }
        script += "\n" + DatabaseText.Lf("""
            storage=$(my "START TRANSACTION READ ONLY; SELECT CONCAT('@@DBSTORAGE|table|', REPLACE($STORAGE_NAME, '|', '/'), '|', COALESCE(DATA_LENGTH+INDEX_LENGTH,0), '|', COALESCE(INDEX_LENGTH,0), '|', COALESCE(DATA_FREE,0)) FROM INFORMATION_SCHEMA.TABLES WHERE $STORAGE_FILTER ORDER BY DATA_LENGTH+INDEX_LENGTH DESC LIMIT 8; SELECT CONCAT('@@DBSTORAGE|total|', COALESCE(SUM(DATA_LENGTH+INDEX_LENGTH),0), '|', COALESCE(SUM(INDEX_LENGTH),0), '|', COALESCE(SUM(DATA_FREE),0)) FROM INFORMATION_SCHEMA.TABLES WHERE $STORAGE_FILTER; COMMIT;" 2>&1)
            if [ $? -eq 0 ]; then printf '%s\n' "$storage" | grep '^@@DBSTORAGE'
            else printf '%s\n' '@@DBNOTE|section=storage;status=unavailable'; fi

            queries=$(my "SELECT CONCAT('@@DBQUERY|', ID, '|', REPLACE(COALESCE(USER,''), '|', '/'), '|', REPLACE(COALESCE(STATE,''), '|', '/'), '|', GREATEST(TIME,0), '||') FROM INFORMATION_SCHEMA.PROCESSLIST WHERE COMMAND <> 'Sleep' AND TIME > 60 ORDER BY TIME DESC LIMIT 8;" 2>&1)
            if [ $? -eq 0 ]; then printf '%s\n' "$queries" | grep '^@@DBQUERY'
            else printf '%s\n' '@@DBNOTE|section=queries;status=unavailable'; fi

            locks=$(my "SELECT CONCAT('@@DBLOCK|request=', REQUESTING_THREAD_ID, ';blocker=', BLOCKING_THREAD_ID) FROM performance_schema.data_lock_waits LIMIT 8;" 2>&1)
            lrc=$?
            if [ "$lrc" -ne 0 ]; then
              locks=$(my "SELECT CONCAT('@@DBLOCK|request=', requesting_trx_id, ';blocker=', blocking_trx_id) FROM INFORMATION_SCHEMA.INNODB_LOCK_WAITS LIMIT 8;" 2>&1)
              lrc=$?
            fi
            if [ "$lrc" -eq 0 ]; then printf '%s\n' "$locks" | grep '^@@DBLOCK' || true
            else printf '%s\n' '@@DBNOTE|section=locks;status=unavailable'; fi
            """);
        // A container knows its own root password. It is read there and never leaves it.
        if (target.Source == DatabaseSourceKind.Container)
            script = "P=${MYSQL_ROOT_PASSWORD:-${MARIADB_ROOT_PASSWORD:-}}\n[ -z \"$P\" ] || export MYSQL_PWD=\"$P\"\n" + script;
        return DatabaseTargets.Command(target, script, elevation);
    }

    /// <summary>Parses probe tags without throwing on noise, truncation or malformed host output.</summary>
    public static DatabaseProbeResult Parse(string? output, DatabaseTarget target)
    {
        target ??= new DatabaseTarget("unknown",DbKind.MariaDb,"unknown",DatabaseSourceKind.Host,DatabaseRuntime.Native);
        try{if(RustCore.TryParseMariaDbProbe(output,target,out DatabaseProbeResult native))return native;}catch{}
        DateTimeOffset now = DateTimeOffset.UtcNow;
        try
        {
            string text = output ?? "";
            string version = "";
            string? error = null;
            TimeSpan? uptime = null;
            int? connected = null;
            int? running = null;
            int? maximum = null;
            long? hits = null;
            long? misses = null;
            string cacheSource = "Innodb_buffer_pool";
            var replication = new ReplicationMetrics();
            var items = new List<DatabaseStorageItem>();
            var queries = new List<QueryActivityItem>();
            var notes = new List<string>();
            long? databaseBytes = null;
            long? indexBytes = null;
            long? freeBytes = null;
            long tableBytes = 0;
            bool hasTable = false;
            bool hasStatus = false;
            DatabaseProbeStatus status = DatabaseProbeStatus.Unknown;
            string gtidMode = "";
            string gtidPosition = "";
            string replicationGtid = "";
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
                    if (values.TryGetValue("status", out string? state)) { status = StatusOf(state); hasStatus = true; }
                    version = Last(version, Clean(values.TryGetValue("version", out string? value) ? value : null, 100));
                    error = LastOptional(error, Clean(values.TryGetValue("error", out string? value2) ? value2 : null, 240));
                    uptime = NullableSeconds(uptime, values, "uptime");
                    connected = NullableInt(connected, values, "connected") ?? NullableInt(connected, values, "threads_connected");
                    running = NullableInt(running, values, "running") ?? NullableInt(running, values, "threads_running");
                    maximum = NullableInt(maximum, values, "maximum") ?? NullableInt(maximum, values, "max_connections")
                        ?? NullableInt(maximum, values, "maxc") ?? NullableInt(maximum, values, "max");
                    hits = NullableLong(hits, values, "hits");
                    misses = NullableLong(misses, values, "misses");
                }
                else if (line.StartsWith("@@DBMYSTATUS|", StringComparison.Ordinal))
                {
                    string[] f = line.Split('|');
                    if (f.Length < 3) continue;
                    string key = f[1].Trim().ToLowerInvariant();
                    string value = Clean(Field(f, 2), 200);
                    switch (key)
                    {
                        case "uptime": uptime = NullableSeconds(uptime, value); break;
                        case "threads_connected": connected = Int(value) ?? connected; break;
                        case "threads_running": running = Int(value) ?? running; break;
                        case "innodb_buffer_pool_read_requests": hits = Long(value) ?? hits; break;
                        case "innodb_buffer_pool_reads": misses = Long(value) ?? misses; break;
                        case "gtid_mode": gtidMode = value; break;
                        case "gtid_current_pos": gtidPosition = value; break;
                    }
                }
                else if (line.StartsWith("@@DBREPLICATION|", StringComparison.Ordinal))
                {
                    IReadOnlyDictionary<string, string> values = Pairs(Payload(line));
                    string? io = Clean(values.TryGetValue("io", out string? ioValue) ? ioValue : null, 40);
                    string? sql = Clean(values.TryGetValue("sql", out string? sqlValue) ? sqlValue : null, 40);
                    string role = Last(replication.Role, Clean(values.TryGetValue("role", out string? roleValue) ? roleValue : null, 40));
                    string state = Last(replication.State, Clean(values.TryGetValue("state", out string? stateValue) ? stateValue : null, 80));
                    if ((state.Length == 0 || state == "unknown") && (io is not null || sql is not null))
                        state = string.Equals(io, "Yes", StringComparison.OrdinalIgnoreCase) && string.Equals(sql, "Yes", StringComparison.OrdinalIgnoreCase)
                            ? "connected" : (string.Equals(io, "Yes", StringComparison.OrdinalIgnoreCase) || string.Equals(sql, "Yes", StringComparison.OrdinalIgnoreCase) ? "connecting" : "disconnected");
                    if (role == "unknown" && (io is not null || sql is not null)) role = "standby";
                    replicationGtid = Last(replicationGtid, Clean(values.TryGetValue("gtid", out string? gtidValue) ? gtidValue : null, 160));
                    replication = replication with
                    {
                        Role = role,
                        State = state.Length > 0 ? state : "unknown",
                        LagSeconds = NullableDouble(replication.LagSeconds, values, "behind")
                            ?? NullableDouble(replication.LagSeconds, values, "seconds_behind")
                            ?? NullableDouble(replication.LagSeconds, values, "lag_seconds"),
                        Source = LastOptional(replication.Source, Clean(values.TryGetValue("source", out string? source) ? source : null, 160)),
                        LastError = LastOptional(replication.LastError, Clean(values.TryGetValue("last_error", out string? lastError) ? lastError : null, 240))
                    };
                }
                else if (line.StartsWith("@@DBSTORAGE|", StringComparison.Ordinal))
                {
                    string[] f = line.Split('|');
                    if (f.Length < 4) continue;
                    string type = f[1].Trim().ToLowerInvariant();
                    if (type == "total")
                    {
                        databaseBytes = Long(Field(f, 2)) ?? databaseBytes;
                        indexBytes = Long(Field(f, 3)) ?? indexBytes;
                        freeBytes = Long(Field(f, 4)) ?? freeBytes;
                    }
                    else if (type == "table")
                    {
                        string name = Clean(Field(f, 2), 240);
                        long? bytes = Long(Field(f, 3));
                        if (name.Length == 0 || bytes is null) continue;
                        items.Add(new DatabaseStorageItem(name, bytes.Value, Long(Field(f, 4))));
                        tableBytes = AddTotal(tableBytes, bytes.Value);
                        hasTable = true;
                    }
                    if (items.Count >= 32) break;
                }
                else if (line.StartsWith("@@DBQUERY|", StringComparison.Ordinal))
                {
                    string[] f = line.Split('|');
                    if (f.Length < 4) continue;
                    string id = Clean(Field(f, 1), 80);
                    if (id.Length == 0) continue;
                    queries.Add(new QueryActivityItem(id, Clean(Field(f, 2), 160) is { Length: > 0 } user ? user : null,
                        Clean(Field(f, 3), 80) is { Length: > 0 } state ? state : "unknown", Double(Field(f, 4)),
                        Clean(Field(f, 5), 160) is { Length: > 0 } wait ? wait : null, []));
                    if (queries.Count >= 20) break;
                }
                else if (line.StartsWith("@@DBLOCK|", StringComparison.Ordinal))
                {
                    IReadOnlyDictionary<string, string> values = Pairs(Payload(line));
                    string? request = Clean(values.TryGetValue("request", out string? requestValue) ? requestValue : null, 80);
                    string? blocker = Clean(values.TryGetValue("blocker", out string? blockerValue) ? blockerValue : null, 80);
                    if (string.IsNullOrEmpty(request)) continue;
                    queries.Add(new QueryActivityItem(request, null, "lock-wait", null, "innodb-lock-wait",
                        blocker is null ? [] : new[] { blocker }));
                    if (queries.Count >= 20) break;
                }
                else if (line.StartsWith("@@DBNOTE|", StringComparison.Ordinal))
                {
                    IReadOnlyDictionary<string, string> values = Pairs(Payload(line));
                    string section = Clean(values.TryGetValue("section", out string? sectionValue) ? sectionValue : null, 80);
                    string state = Clean(values.TryGetValue("status", out string? stateValue) ? stateValue : null, 80);
                    if (section.Length > 0 && state.Length > 0) notes.Add(section + "=" + state);
                }
            }

            string gtid = replicationGtid;
            if (gtidMode.Length > 0 && gtidPosition.Length > 0) gtid = gtidMode + ":" + gtidPosition;
            else if (gtid.Length == 0) gtid = Last(gtidPosition, gtidMode);
            if (gtid.Length > 0)
            {
                replication = replication with { State = AppendState(replication.State, "gtid=" + Clean(gtid, 160)) };
                notes.Add("gtid=" + Clean(gtid, 160));
            }
            if (!hasStatus && (version.Length > 0 || uptime.HasValue || connected.HasValue || hits.HasValue
                || items.Count > 0 || replication.State != "unknown"))
                status = DatabaseProbeStatus.Healthy;
            if (!hasStatus) status = Classify(text);
            double? ratio = hits.HasValue && misses is >= 0 && hits.Value + (double)misses.Value > 0
                ? hits.Value / (hits.Value + (double)misses.Value)
                : null;
            return new DatabaseProbeResult(target, status, now, version, error)
            {
                Uptime = uptime,
                Connections = new ConnectionMetrics(connected, running, maximum,
                    maximum.HasValue && connected.HasValue ? Math.Max(0, maximum.Value - connected.Value) : null),
                Replication = replication,
                Cache = new CacheMetrics(hits, misses, ratio, cacheSource),
                Storage = new StorageMetrics
                {
                    DatabaseBytes = databaseBytes,
                    TableBytes = hasTable ? tableBytes : null,
                    IndexBytes = indexBytes ?? (hasTable ? SumIndexes(items) : null),
                    FreeBytes = freeBytes,
                    Items = items.ToArray()
                },
                Maintenance = new MaintenanceMetrics { Notes = string.Join(';', notes) },
                LongQueries = queries.ToArray()
            };
        }
        catch
        {
            return new DatabaseProbeResult(target, DatabaseProbeStatus.Unknown, now, "", "malformed-probe-output");
        }
    }

    private static IReadOnlyDictionary<string, string> ProbeValues(string line)
    {
        string[] f = line.Split('|');
        if (f.Length >= 3 && f[1].Trim().Equals("mariadb", StringComparison.OrdinalIgnoreCase)) return Pairs(f[2]);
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
        if (text.Contains("access denied", StringComparison.Ordinal) || text.Contains("permission denied", StringComparison.Ordinal)
            || text.Contains("authentication", StringComparison.Ordinal)) return DatabaseProbeStatus.PermissionDenied;
        if (text.Contains("can't connect", StringComparison.Ordinal) || text.Contains("connection refused", StringComparison.Ordinal)
            || text.Contains("lost connection", StringComparison.Ordinal) || text.Contains("timed out", StringComparison.Ordinal)
            || text.Contains("no such file", StringComparison.Ordinal) || text.Contains("unknown database", StringComparison.Ordinal))
            return DatabaseProbeStatus.Unreachable;
        if (text.Contains("command not found", StringComparison.Ordinal) || text.Contains("not supported", StringComparison.Ordinal)
            || text.Contains("unsupported", StringComparison.Ordinal) || text.Contains("does not exist", StringComparison.Ordinal)
            || text.Contains("doesn't exist", StringComparison.Ordinal) || text.Contains("unknown variable", StringComparison.Ordinal))
            return DatabaseProbeStatus.Unsupported;
        return DatabaseProbeStatus.Unknown;
    }

    private static int? NullableInt(int? current, IReadOnlyDictionary<string, string> values, string key) =>
        values.TryGetValue(key, out string? text) ? Int(text) ?? current : current;

    private static long? NullableLong(long? current, IReadOnlyDictionary<string, string> values, string key) =>
        values.TryGetValue(key, out string? text) ? Long(text) ?? current : current;

    private static double? NullableDouble(double? current, IReadOnlyDictionary<string, string> values, string key) =>
        values.TryGetValue(key, out string? text) ? Double(text) ?? current : current;

    private static TimeSpan? NullableSeconds(TimeSpan? current, IReadOnlyDictionary<string, string> values, string key) =>
        values.TryGetValue(key, out string? text) ? NullableSeconds(current, text) : current;

    private static TimeSpan? NullableSeconds(TimeSpan? current, string value)
    {
        double? seconds = Double(value);
        if (seconds is null || seconds < 0 || seconds > TimeSpan.MaxValue.TotalSeconds) return current;
        return TimeSpan.FromSeconds(seconds.Value);
    }

    private static long AddTotal(long current, long value) =>
        current > long.MaxValue - value ? long.MaxValue : current + value;

    private static long SumIndexes(IEnumerable<DatabaseStorageItem> items)
    {
        long total = 0;
        foreach (DatabaseStorageItem item in items) total = AddTotal(total, item.IndexBytes ?? 0);
        return total;
    }

    private static int? Int(string? value) =>
        int.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out int number) && number >= 0 ? number : null;

    private static long? Long(string? value) =>
        long.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out long number) && number >= 0 ? number : null;

    private static double? Double(string? value) =>
        double.TryParse(value, NumberStyles.Float, CultureInfo.InvariantCulture, out double number) && double.IsFinite(number) && number >= 0 ? number : null;

    private static string Clean(string? value, int maximum)
    {
        string text = DatabaseText.Field(value ?? "");
        return text.Length == 0 ? "" : text[..Math.Min(text.Length, maximum)];
    }

    private static string Last(string current, string value) => value.Length > 0 ? value : current;

    private static string? LastOptional(string? current, string? value) => string.IsNullOrEmpty(value) ? current : value;

    private static string AppendState(string state, string value) => state is "unknown" or "" ? value : state + ";" + value;

    private static string Field(string[] fields, int index) => index < fields.Length ? fields[index] : "";
}
