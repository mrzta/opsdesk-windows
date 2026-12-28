using System.Globalization;
using System.Text.RegularExpressions;
using System.Text.Json;
using OpsDesk.Core.NativeInterop;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.Models;

namespace OpsDesk.Core.Databases;

/// <summary>Database engines OpsDesk can probe without agents.</summary>
public enum DbKind
{
    Postgres,
    MariaDb,
    Redis,
    Sqlite,
    Mongo
}

/// <summary>Health of one database, parsed from a <c>@@DB</c> probe line.</summary>
public sealed record DbHealth(
    string Name,
    DbKind Kind,
    bool Reachable,
    string Version,
    int? ActiveConnections,
    int? MaxConnections,
    long? SizeBytes,
    string? Replication,
    string? Extra);

/// <summary>All databases reported by a host probe.</summary>
public sealed record DbSnapshot(IReadOnlyList<DbHealth> Databases);

/// <summary>One <c>@@DBKIND</c> detection hint (client binary or container).</summary>
public sealed record DbKindHint(string Engine, string Source, string Detail);

/// <summary>
/// Agentless database discovery, read-only health probes and logical-dump builders.
/// Every probe emits <c>@@DB|kind|name|k=v;k=v</c> lines parsed by <see cref="DbParser"/>.
/// </summary>
/// <remarks>
/// Commands take no passwords and embed none: Postgres relies on peer auth (or a
/// <c>PGPASSWORD</c> env file prepared separately), MariaDB on <c>.my.cnf</c>,
/// Redis/Mongo on local sockets. Health statements are read-only.
/// </remarks>
public static class DbProbe
{
    private static readonly Regex DbNameRx = new("^[A-Za-z0-9_]+\\z", RegexOptions.Compiled | RegexOptions.CultureInvariant);

    private static readonly string Detect = Lf("""
        command -v psql >/dev/null 2>&1 && echo "@@DBKIND|postgres|client|psql" || true
        command -v mariadb >/dev/null 2>&1 && echo "@@DBKIND|mariadb|client|mariadb" || { command -v mysql >/dev/null 2>&1 && echo "@@DBKIND|mariadb|client|mysql"; } || true
        command -v redis-cli >/dev/null 2>&1 && echo "@@DBKIND|redis|client|redis-cli" || true
        command -v mongosh >/dev/null 2>&1 && echo "@@DBKIND|mongo|client|mongosh" || { command -v mongo >/dev/null 2>&1 && echo "@@DBKIND|mongo|client|mongo"; } || true
        command -v sqlite3 >/dev/null 2>&1 && echo "@@DBKIND|sqlite|client|sqlite3" || true
        if command -v docker >/dev/null 2>&1; then docker ps --format '{{.Names}}|{{.Image}}' 2>/dev/null </dev/null | grep -Ei 'postgres|mariadb|mysql|redis|valkey|mongo' | while IFS='|' read -r n i; do printf '%s|%s|%s|%s\n' "@@DBKIND" "docker" "$n" "$i"; done; fi
        """);

    private static string Lf(string s) => s.Replace("\r\n", "\n");

    private static string Q(string value) => RemoteActionCommands.ShellQuote(value);

    private static string Elevate(string command, PrivilegeEscalationMode mode) => PrivilegeElevation.Wrap(command, mode);

    /// <summary>Validates a database/instance name (never interpolated raw into shell or SQL).</summary>
    public static string ValidateDbName(string value, string label = "Database name")
    {
        string name = (value ?? "").Trim();
        if (name.Length == 0 || name.Length > 63 || !DbNameRx.IsMatch(name))
            throw new ArgumentException($"{label} must match ^[A-Za-z0-9_]+$ (1-63 chars).", nameof(value));
        return name;
    }

    /// <summary>Validates a dump destination: absolute, no control chars, no leading dash, no quotes.</summary>
    /// <remarks>Quotes are rejected because the SQLite path embeds the destination inside a <c>.backup '...'</c> argument as well as the shell.</remarks>
    public static string ValidateOutPath(string value, string label = "Output path")
    {
        string path = (value ?? "").Trim();
        if (path.Length == 0)
            throw new ArgumentException($"{label} cannot be empty.", nameof(value));
        if (path.Any(char.IsControl))
            throw new ArgumentException($"{label} contains invalid control characters.", nameof(value));
        if (path.StartsWith('-'))
            throw new ArgumentException($"{label} cannot start with '-'.", nameof(value));
        if (!path.StartsWith('/'))
            throw new ArgumentException($"{label} must be an absolute path.", nameof(value));
        if (path.Contains('\'') || path.Contains('"'))
            throw new ArgumentException($"{label} cannot contain quotes.", nameof(value));
        if (path.Contains('$') || path.Contains('`') || path.Contains('\\'))
            throw new ArgumentException($"{label} cannot contain '$', backticks or backslashes.", nameof(value));
        return path;
    }


    /// <summary>Reports installed clients and matching container names as <c>@@DBKIND</c> lines.</summary>
    public static string DetectCommand(PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        Elevate(Detect, elevation);

    /// <summary>Read-only Postgres health: version, activity count, max_connections, db size, replication state.</summary>
    public static string PostgresHealth(string db, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        string name = ValidateDbName(db);
        string script = PgUserSetup + Lf("""
            psql_(){ $PGU psql -tAX -d @Q@ "$@"; }
            ver=$(psql_ -c "SHOW server_version;" 2>/dev/null | head -n 1 | tr -d '\r' | tr ';|' '  ')
            active=$(psql_ -c "SELECT count(*) FROM pg_stat_activity;" 2>/dev/null | head -n 1 | tr -cd '0-9')
            maxc=$(psql_ -c "SELECT setting FROM pg_settings WHERE name='max_connections';" 2>/dev/null | head -n 1 | tr -cd '0-9')
            size=$(psql_ -c "SELECT pg_database_size(current_database());" 2>/dev/null | head -n 1 | tr -cd '0-9')
            repl=$(psql_ -c "SELECT state FROM pg_stat_replication LIMIT 1;" 2>/dev/null | head -n 1 | tr -d '\r' | tr ';|' '  ')
            if [ -z "$ver$active$maxc$size" ]; then echo "@@DB|postgres|@NAME@|reachable=0"; else printf '%s\n' "@@DB|postgres|@NAME@|reachable=1;version=$ver;active=$active;maxc=$maxc;size=$size;replication=$repl"; fi
            """).Replace("@Q@", Q(name)).Replace("@NAME@", name);
        return Elevate(script, elevation);
    }

    /// <summary>Read-only MariaDB/MySQL health: threads, max_connections, schema size, long-running queries.</summary>
    public static string MariaDbHealth(string db, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        string name = ValidateDbName(db);
        string script = Lf("""
            C=mariadb; command -v mariadb >/dev/null 2>&1 || C=mysql
            ver=$($C -NBe "SELECT VERSION();" '@NAME@' 2>/dev/null | head -n 1 | tr -d '\r' | tr ';|' '  ')
            active=$($C -NBe "SHOW STATUS LIKE 'Threads_connected';" '@NAME@' 2>/dev/null | cut -f2 | tr -cd '0-9')
            maxc=$($C -NBe "SHOW VARIABLES LIKE 'max_connections';" '@NAME@' 2>/dev/null | cut -f2 | tr -cd '0-9')
            size=$($C -NBe "SELECT IFNULL(SUM(DATA_LENGTH+INDEX_LENGTH),0) FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_SCHEMA='@NAME@';" '@NAME@' 2>/dev/null | head -n 1 | tr -cd '0-9')
            blocked=$($C -NBe "SELECT COUNT(*) FROM INFORMATION_SCHEMA.PROCESSLIST WHERE COMMAND<>'Sleep' AND TIME>60;" '@NAME@' 2>/dev/null | head -n 1 | tr -cd '0-9')
            if [ -z "$ver$active" ]; then echo "@@DB|mariadb|@NAME@|reachable=0"; else printf '%s\n' "@@DB|mariadb|@NAME@|reachable=1;version=$ver;active=$active;maxc=$maxc;size=$size;extra=long_running_queries=$blocked"; fi
            """).Replace("@NAME@", name);
        return Elevate(script, elevation);
    }

    /// <summary>Read-only Redis/Valkey health from INFO memory/replication/clients.</summary>
    /// <param name="name">Instance label for the <c>@@DB</c> tag (e.g. redis).</param>
    public static string RedisHealth(string name, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        string label = ValidateDbName(name, "Instance label");
        string script = Lf("""
            info=$(redis-cli INFO memory 2>/dev/null; redis-cli INFO replication 2>/dev/null; redis-cli INFO clients 2>/dev/null)
            ver=$(redis-cli --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -n 1)
            if [ -z "$info" ]; then echo "@@DB|redis|@NAME@|reachable=0"; else
              get(){ printf '%s\n' "$info" | grep -m1 "^$1:" | cut -d: -f2- | tr -d '\r' | tr ';|' '  '; }
              printf '%s\n' "@@DB|redis|@NAME@|reachable=1;version=$ver;active=$(get connected_clients);role=$(get role);used_memory=$(get used_memory);maxmemory_policy=$(get maxmemory_policy);evicted_keys=$(get evicted_keys);master_link_status=$(get master_link_status)"
            fi
            """).Replace("@NAME@", label);
        return Elevate(script, elevation);
    }

    /// <summary>SQLite health: file size plus <c>PRAGMA quick_check</c> (read-only).</summary>
    public static string SqliteHealth(string name, string filePath, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        string label = ValidateDbName(name, "Instance label");
        string file = ValidateOutPath(filePath, "Database file");
        string script = Lf("""
            F='@FILE@'
            if [ ! -r "$F" ]; then echo "@@DB|sqlite|@NAME@|reachable=0"; else
              size=$(stat -c %s "$F" 2>/dev/null || stat -f %z "$F" 2>/dev/null | tr -cd '0-9')
              chk=$(sqlite3 -readonly "$F" "PRAGMA quick_check;" 2>&1 | head -n 1 | tr -d '\r' | tr ';|' '  ')
              printf '%s\n' "@@DB|sqlite|@NAME@|reachable=1;size=$size;extra=quick_check=$chk;path=$F"
            fi
            """).Replace("@FILE@", file).Replace("@NAME@", label);
        return Elevate(script, elevation);
    }

    /// <summary>Best-effort Mongo health from db.serverStatus() connections plus version.</summary>
    public static string MongoHealth(string db, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        string name = ValidateDbName(db);
        string script = Lf("""
            M=mongosh; command -v mongosh >/dev/null 2>&1 || M=mongo
            raw=$($M --quiet '@NAME@' --eval 'try{var s=db.serverStatus(); print("version="+s.version+" active="+s.connections.current+" maxc="+(s.connections.current+s.connections.available));}catch(e){print("error="+e);}' 2>/dev/null | head -n 5 | tr '\n' ' ' | cut -c1-300 | tr ';|' '  ')
            if [ -z "$raw" ]; then echo "@@DB|mongo|@NAME@|reachable=0"; else printf '%s\n' "@@DB|mongo|@NAME@|reachable=1;extra=$raw"; fi
            """).Replace("@NAME@", name);
        return Elevate(script, elevation);
    }

    /// <summary>
    /// Guarded on-demand logical dump streamed to a host-side file for SFTP download.
    /// For SQLite <paramref name="db"/> is the source file (absolute path).
    /// </summary>
    public static string DumpCommand(DbKind kind, string db, string outPath, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        string dest = ValidateOutPath(outPath);
        string source = kind switch
        {
            DbKind.Sqlite => ValidateOutPath(db, "Database file"),
            DbKind.Postgres or DbKind.MariaDb or DbKind.Mongo => ValidateDbName(db),
            DbKind.Redis => "",
            _ => throw new ArgumentOutOfRangeException(nameof(kind))
        };
        return RustCore.BuildLegacyDatabaseDump(kind.ToString().ToLowerInvariant(), source, dest, (int)elevation)
            ?? throw new ArgumentException("The dump request was refused as unsafe.", nameof(db));
    }

    // Peer authentication: when running as root, talk to Postgres as the postgres OS user.
    private const string PgUserSetup = "PGU=''; if [ \"$(id -u)\" -eq 0 ] && command -v runuser >/dev/null 2>&1 && id postgres >/dev/null 2>&1; then PGU='runuser -u postgres --'; fi; ";
}

/// <summary>Tolerant parser for <c>@@DB</c> / <c>@@DBKIND</c> lines and Redis INFO blocks. Never throws on host output.</summary>
public static class DbParser
{
    private static readonly Regex MongoVersionRx = new(@"version\s*[=:\s]\s*([0-9][\w.\-+]*)", RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    private static readonly Regex MongoActiveRx = new(@"(?:active|current)\s*[=:\s]\s*(\d+)", RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    private static readonly Regex MongoMaxRx = new(@"(?:maxc|max_connections|available)\s*[=:\s]\s*(\d+)", RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    private static readonly HashSet<string> KnownKeys = new(StringComparer.Ordinal)
    {
        "reachable", "version", "active", "threads_connected", "connected_clients",
        "maxc", "max_connections", "maxconnections", "size", "size_bytes", "used_memory",
        "replication", "role", "master_link_status"
    };

    /// <summary>Parses <c>@@DB|kind|name|k=v;k=v</c> lines; skips noise, unknown kinds and malformed rows.</summary>
    public static DbSnapshot ParseSnapshot(string? output)
    {
        try
        {
            if(RustCore.TryParseDatabaseSnapshot(output,out string json))
            {
                using JsonDocument document=JsonDocument.Parse(json);var native=new List<DbHealth>();
                if(document.RootElement.TryGetProperty("databases",out JsonElement databases)&&databases.ValueKind==JsonValueKind.Array){foreach(JsonElement item in databases.EnumerateArray()){if(!item.TryGetProperty("kind",out JsonElement kindElement)||!TryKind(kindElement.GetString()??"",out DbKind kind))continue;string name=item.TryGetProperty("name",out JsonElement nameElement)?nameElement.GetString()??"":"";if(name.Length==0)continue;bool reachable=item.TryGetProperty("reachable",out JsonElement reachableElement)&&reachableElement.ValueKind==JsonValueKind.True;string version=item.TryGetProperty("version",out JsonElement versionElement)?versionElement.GetString()??"":"";int? active=item.TryGetProperty("active",out JsonElement activeElement)&&activeElement.ValueKind==JsonValueKind.Number&&activeElement.TryGetInt32(out int parsedActive)?parsedActive:null;int? maximum=item.TryGetProperty("max_connections",out JsonElement maximumElement)&&maximumElement.ValueKind==JsonValueKind.Number&&maximumElement.TryGetInt32(out int parsedMaximum)?parsedMaximum:null;long? size=item.TryGetProperty("size",out JsonElement sizeElement)&&sizeElement.ValueKind==JsonValueKind.Number&&sizeElement.TryGetInt64(out long parsedSize)?parsedSize:null;string? replication=item.TryGetProperty("replication",out JsonElement replicationElement)&&replicationElement.ValueKind==JsonValueKind.String?replicationElement.GetString():null;string? extra=item.TryGetProperty("extra",out JsonElement extraElement)&&extraElement.ValueKind==JsonValueKind.String?extraElement.GetString():null;native.Add(new DbHealth(name,kind,reachable,version,active,maximum,size,replication,extra));}}
                return new DbSnapshot(native);
            }
        }
        catch
        {
        }
        var list = new List<DbHealth>();
        if (string.IsNullOrEmpty(output)) return new DbSnapshot(list);
        foreach (string raw in output.Split('\n'))
        {
            string line = raw.TrimEnd('\r').Trim();
            if (!line.StartsWith("@@DB|", StringComparison.Ordinal)) continue;
            string[] f = line.Split('|', 4);
            if (f.Length < 3 || !TryKind(f[1], out DbKind kind)) continue;
            string name = f[2].Trim();
            if (name.Length == 0) continue;
            list.Add(BuildHealth(name, kind, ParsePairs(f.Length == 4 ? f[3] : "")));
        }

        return new DbSnapshot(list);
    }

    /// <summary>Splits a <c>k=v;k=v</c> payload on first '=' per segment; last duplicate wins.</summary>
    public static IReadOnlyDictionary<string, string> ParsePairs(string? payload)
    {
        try{if(RustCore.TryParseDatabasePairs(payload,out IReadOnlyDictionary<string,string> native))return native;}catch{}
        var d = new Dictionary<string, string>(StringComparer.Ordinal);
        if (string.IsNullOrEmpty(payload)) return d;
        foreach (string seg in payload.Split(';'))
        {
            int eq = seg.IndexOf('=');
            if (eq <= 0) continue;
            string key = seg[..eq].Trim().ToLowerInvariant();
            if (key.Length == 0 || key.Any(char.IsWhiteSpace)) continue;
            d[key] = seg[(eq + 1)..].Trim();
        }

        return d;
    }

    /// <summary>Parses a Redis INFO block (ignores '#' section headers); last duplicate wins.</summary>
    public static IReadOnlyDictionary<string, string> ParseRedisInfo(string? info)
    {
        try{if(RustCore.TryParseDatabaseRedisInfo(info,out IReadOnlyDictionary<string,string> native))return native;}catch{}
        var d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrEmpty(info)) return d;
        foreach (string raw in info.Split('\n'))
        {
            string line = raw.TrimEnd('\r').Trim();
            if (line.Length == 0 || line.StartsWith('#')) continue;
            int c = line.IndexOf(':');
            if (c <= 0) continue;
            d[line[..c].Trim()] = line[(c + 1)..].Trim();
        }

        return d;
    }

    /// <summary>Parses <c>@@DBKIND|engine|source|detail</c> detection hints.</summary>
    public static IReadOnlyList<DbKindHint> ParseDetected(string? output)
    {
        try
        {
            if(RustCore.TryParseDatabaseDetected(output,out string json)){using JsonDocument document=JsonDocument.Parse(json);var native=new List<DbKindHint>();foreach(JsonElement item in document.RootElement.EnumerateArray()){string engine=item.TryGetProperty("engine",out JsonElement engineElement)?engineElement.GetString()??"":"";string source=item.TryGetProperty("source",out JsonElement sourceElement)?sourceElement.GetString()??"":"";string detail=item.TryGetProperty("detail",out JsonElement detailElement)?detailElement.GetString()??"":"";if(engine.Length>0&&source.Length>0)native.Add(new DbKindHint(engine,source,detail));}return native;}
        }
        catch{}
        var list = new List<DbKindHint>();
        if (string.IsNullOrEmpty(output)) return list;
        foreach (string raw in output.Split('\n'))
        {
            string line = raw.TrimEnd('\r').Trim();
            if (!line.StartsWith("@@DBKIND|", StringComparison.Ordinal)) continue;
            string[] f = line.Split('|', 4);
            if (f.Length < 4 || f[1].Trim().Length == 0) continue;
            list.Add(new DbKindHint(f[1].Trim(), f[2].Trim(), f[3].Trim()));
        }

        return list;
    }

    private static DbHealth BuildHealth(string name, DbKind kind, IReadOnlyDictionary<string, string> p)
    {
        bool reachable = !p.TryGetValue("reachable", out string? rs) || IsTruthy(rs);
        string? Rv(string k) => p.TryGetValue(k, out string? v) && v.Length > 0 ? v : null;
        int? active = IntOf(p, "active") ?? IntOf(p, "threads_connected") ?? IntOf(p, "connected_clients");
        int? maxc = IntOf(p, "maxc") ?? IntOf(p, "max_connections") ?? IntOf(p, "maxconnections");
        long? size = LongOf(p, "size") ?? LongOf(p, "size_bytes") ?? LongOf(p, "used_memory");
        string? repl = Rv("replication") ?? RoleReplication(p);

        var extraParts = new List<string>();
        if (Rv("extra") is string ex) extraParts.Add(ex);
        foreach ((string k, string v) in p)
            if (!KnownKeys.Contains(k))
                extraParts.Add(v.Length > 0 ? $"{k}={v}" : k);

        var health = new DbHealth(name, kind, reachable, Rv("version") ?? "", active, maxc, size, repl,
            extraParts.Count > 0 ? string.Join(";", extraParts) : null);
        return kind == DbKind.Mongo ? MongoFallback(health) : health;
    }

    private static string? RoleReplication(IReadOnlyDictionary<string, string> p)
    {
        bool hasRole = p.TryGetValue("role", out string? role) && role.Length > 0;
        bool hasLink = p.TryGetValue("master_link_status", out string? link) && link.Length > 0;
        if (hasRole && hasLink) return $"role={role} link={link}";
        if (hasRole) return $"role={role}";
        return hasLink ? link : null;
    }

    // Best-effort: dig version/connections out of the raw serverStatus blob. Never throws.
    private static DbHealth MongoFallback(DbHealth h)
    {
        try
        {
            string blob = (h.Version.Length > 0 ? "version=" + h.Version + " " : "") + (h.Extra ?? "");
            if (blob.Length == 0) return h;
            string? ver = h.Version.Length > 0 ? h.Version : Match(MongoVersionRx, blob);
            int? act = h.ActiveConnections ?? MatchInt(MongoActiveRx, blob);
            int? max = h.MaxConnections ?? MatchInt(MongoMaxRx, blob);
            return h with { Version = ver ?? "", ActiveConnections = act, MaxConnections = max };
        }
        catch
        {
            return h;
        }
    }

    private static string? Match(Regex rx, string text)
    {
        System.Text.RegularExpressions.Match m = rx.Match(text);
        return m.Success ? m.Groups[1].Value : null;
    }

    private static int? MatchInt(Regex rx, string text)
    {
        string? s = Match(rx, text);
        return s is not null && int.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out int n) ? n : null;
    }

    private static bool IsTruthy(string v)
    {
        string t = v.Trim().ToLowerInvariant();
        return t is "1" or "true" or "yes" or "on";
    }

    private static int? IntOf(IReadOnlyDictionary<string, string> p, string key) =>
        p.TryGetValue(key, out string? v) && int.TryParse(v, NumberStyles.Integer, CultureInfo.InvariantCulture, out int n) ? n : null;

    private static long? LongOf(IReadOnlyDictionary<string, string> p, string key) =>
        p.TryGetValue(key, out string? v) && long.TryParse(v, NumberStyles.Integer, CultureInfo.InvariantCulture, out long n) ? n : null;

    private static bool TryKind(string value, out DbKind kind)
    {
        switch (value.Trim().ToLowerInvariant())
        {
            case "postgres":
            case "postgresql": kind = DbKind.Postgres; return true;
            case "mariadb":
            case "mysql": kind = DbKind.MariaDb; return true;
            case "redis":
            case "valkey": kind = DbKind.Redis; return true;
            case "sqlite": kind = DbKind.Sqlite; return true;
            case "mongo":
            case "mongodb": kind = DbKind.Mongo; return true;
            default: kind = default; return false;
        }
    }
}
