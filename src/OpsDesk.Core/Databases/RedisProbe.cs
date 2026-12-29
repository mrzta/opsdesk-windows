using System.Globalization;
using OpsDesk.Core.NativeInterop;
using OpsDesk.Core.Models;

namespace OpsDesk.Core.Databases;

/// <summary>Bounded, read-only Redis and Valkey posture probe.</summary>
public static class RedisProbe
{
    private const int MaxOutputChars = 512 * 1024;
    private const string BeginMarker = "@@OPSDESK_REDIS_BEGIN";
    private const string EndMarker = "@@OPSDESK_REDIS_END";
    private const string SectionMarker = "@@OPSDESK_REDIS_SECTION|";
    private const string StatusMarker = "@@OPSDESK_REDIS_STATUS|";

    public static string Command(DatabaseTarget target, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        if (target is null || target.Kind != DbKind.Redis) throw new ArgumentException("RedisProbe requires a Redis/Valkey target.", nameof(target));
        DatabaseTargets.Validate(target);
        string connection = ConnectionArguments(target);
        string script = DatabaseText.Lf($"""
            C=redis-cli
            if ! command -v "$C" >/dev/null 2>&1; then C=valkey-cli; fi
            if ! command -v "$C" >/dev/null 2>&1; then
                printf '%s\n' '@@OPSDESK_REDIS_STATUS|unsupported|redis-cli and valkey-cli not found'
                exit 0
            fi
            if ! command -v timeout >/dev/null 2>&1; then
                printf '%s\n' '@@OPSDESK_REDIS_STATUS|unsupported|timeout utility not found'
                exit 0
            fi
            printf '%s\n' '@@OPSDESK_REDIS_BEGIN'
            timeout 10s sh -c 'for section in server clients memory stats replication persistence keyspace; do printf "@@OPSDESK_REDIS_SECTION|%s\n" "$section"; "$@" --raw -e INFO "$section" 2>&1 | head -c 32768; printf "\n"; done; printf "%s\n" "@@OPSDESK_REDIS_END"' probe "$C" {connection} 2>&1 | head -c 262144
            """);
        if (target.Source == DatabaseSourceKind.Container)
            script = "[ -z \"${REDIS_PASSWORD:-}\" ] || export REDISCLI_AUTH=\"$REDIS_PASSWORD\"\n" + script;
        return DatabaseTargets.Command(target, script, elevation);
    }

    public static DatabaseProbeResult Parse(string? output, DatabaseTarget target)
    {
        target = target ?? UnknownTarget();
        try{if(RustCore.TryParseRedisProbe(output,target,out DatabaseProbeResult native))return native;}catch{}
        string text = Bound(output);
        var fields = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var errors = new List<string>();
        bool beginSeen = false;
        bool endSeen = false;
        bool sectionSeen = false;
        bool unsupported = false;
        bool hasTaggedStatus = false;
        DatabaseProbeStatus taggedStatus = DatabaseProbeStatus.Unknown;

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
                continue;
            }
            if (line.StartsWith(SectionMarker, StringComparison.Ordinal))
            {
                sectionSeen = true;
                continue;
            }
            if (line.StartsWith(StatusMarker, StringComparison.Ordinal))
            {
                string[] parts = line.Split('|', 3);
                if (parts.Length >= 2 && parts[1].Equals("unsupported", StringComparison.OrdinalIgnoreCase))
                    unsupported = true;
                if (parts.Length == 3 && parts[2].Length > 0) errors.Add(DatabaseText.Field(parts[2]));
                continue;
            }
            if (line.StartsWith("@@DBCACHE|", StringComparison.Ordinal))
            {
                foreach ((string key, string value) in DbParser.ParsePairs(line[("@@DBCACHE|".Length)..]))
                    MergeTaggedField(fields, key, value);
                continue;
            }
            if (line.StartsWith("@@DBREPLICATION|", StringComparison.Ordinal))
            {
                foreach ((string key, string value) in DbParser.ParsePairs(line[("@@DBREPLICATION|".Length)..]))
                    MergeTaggedField(fields, key, value);
                continue;
            }
            if (line.StartsWith("@@DBPROBE|", StringComparison.Ordinal))
            {
                string[] parts = line.Split('|', 3);
                if (parts.Length == 3 && (parts[1].Equals("redis", StringComparison.OrdinalIgnoreCase)
                    || parts[1].Equals("valkey", StringComparison.OrdinalIgnoreCase)))
                {
                    foreach ((string key, string value) in DbParser.ParsePairs(parts[2]))
                    {
                        if (key == "status")
                        {
                            hasTaggedStatus = true;
                            taggedStatus = StatusOf(value);
                        }
                        else if (key == "error") errors.Add(Limit(DatabaseText.Field(value), 500));
                        else MergeTaggedField(fields, key, value);
                    }
                }
                continue;
            }
            if (line.StartsWith('#')) continue;
            int colon = line.IndexOf(':');
            if (colon > 0 && IsInfoKey(line[..colon]))
            {
                fields[line[..colon].Trim()] = line[(colon + 1)..].Trim();
                continue;
            }
            if (IsCommandError(line)) errors.Add(DatabaseText.Field(line));
        }

        string combined = string.Join("\n", errors);
        string version = Field(fields, "redis_version", 80);
        DatabaseProbeStatus status;
        string? error = null;
        if (unsupported || IsMissingClient(text))
        {
            status = DatabaseProbeStatus.Unsupported;
            error = FirstError(errors) ?? "Redis/Valkey client is not installed.";
        }
        else if (IsPermissionError(combined) || IsPermissionError(text))
        {
            status = DatabaseProbeStatus.PermissionDenied;
            error = FirstError(errors) ?? "Redis/Valkey authentication or ACL permission was denied.";
        }
        else if (IsUnreachableError(combined) || IsUnreachableError(text) || ((beginSeen || sectionSeen) && !endSeen))
        {
            status = DatabaseProbeStatus.Unreachable;
            error = FirstError(errors) ?? "Redis/Valkey probe timed out or returned an error.";
        }
        else if (hasTaggedStatus)
        {
            status = taggedStatus;
            error = status == DatabaseProbeStatus.Healthy ? null : FirstError(errors) ?? "Redis/Valkey probe reported " + status + ".";
        }
        else
        {
            bool hasInfo = fields.Count > 0;
            bool core = version.Length > 0 && fields.ContainsKey("uptime_in_seconds")
                && fields.ContainsKey("connected_clients") && fields.ContainsKey("used_memory")
                && fields.ContainsKey("role");
            status = core ? DatabaseProbeStatus.Healthy : hasInfo ? DatabaseProbeStatus.Degraded : DatabaseProbeStatus.Unknown;
            if (status == DatabaseProbeStatus.Healthy && (Field(fields, "master_link_status", 40).Equals("down", StringComparison.OrdinalIgnoreCase)
                || Field(fields, "rdb_last_bgsave_status", 40).Equals("err", StringComparison.OrdinalIgnoreCase)
                || Long(fields, "loading") == 1))
                status = DatabaseProbeStatus.Degraded;
            error = status == DatabaseProbeStatus.Healthy ? null : "Redis/Valkey INFO data is incomplete or unhealthy.";
        }

        long? used = NonNegativeLong(fields, "used_memory");
        long? limit = NonNegativeLong(fields, "maxmemory");
        int? connected = NonNegativeInt(fields, "connected_clients");
        int? maximum = NonNegativeInt(fields, "maxclients");
        int? blocked = NonNegativeInt(fields, "blocked_clients");
        int? available = maximum is > 0 && connected.HasValue ? Math.Max(0, maximum.Value - connected.Value)
            : NonNegativeInt(fields, "available_clients");
        long? hits = NonNegativeLong(fields, "keyspace_hits");
        long? misses = NonNegativeLong(fields, "keyspace_misses");
        double totalCacheLookups = (double)(hits ?? 0) + (misses ?? 0);
        double? hitRatio = hits.HasValue && misses.HasValue && totalCacheLookups > 0
            ? hits.Value / totalCacheLookups : FiniteDouble(fields, "hit_ratio");

        string role = Field(fields, "role", 40).ToLowerInvariant();
        string link = Field(fields, "master_link_status", 40).ToLowerInvariant();
        string replicationState = ReplicationState(role, link, fields);
        long? lagBytes = ReplicationLagBytes(fields);
        double? lagSeconds = ReplicationLagSeconds(fields);
        string? source = ReplicationSource(fields);
        string? lastError = link.Length > 0 && link != "up" ? "Master link is " + link : null;
        bool persistence = Truthy(fields, "aof_enabled") || Truthy(fields, "persistence") || NonNegativeLong(fields, "rdb_last_save_time") > 0
            || Long(fields, "rdb_bgsave_in_progress") == 1
            || Field(fields, "rdb_last_bgsave_status", 40).Equals("err", StringComparison.OrdinalIgnoreCase);

        var redis = new RedisMemoryMetrics(
            used,
            NonNegativeLong(fields, "used_memory_rss"),
            NonNegativeLong(fields, "used_memory_peak"),
            limit,
            Field(fields, "maxmemory_policy", 80),
            FiniteDouble(fields, "mem_fragmentation_ratio"),
            NonNegativeLong(fields, "evicted_keys"),
            persistence);

        return new DatabaseProbeResult(target, status, DateTimeOffset.UtcNow, version, error)
        {
            Uptime = Uptime(fields),
            Connections = new ConnectionMetrics(connected, blocked, maximum, available),
            Replication = new ReplicationMetrics(role.Length > 0 ? role : "unknown", replicationState, lagBytes, lagSeconds, source, lastError),
            Cache = new CacheMetrics(hits, misses, hitRatio, "redis_info"),
            Storage = new StorageMetrics(used),
            Maintenance = new MaintenanceMetrics(Notes: Notes(fields, replicationState)),
            Redis = redis
        };
    }

    private static string ConnectionArguments(DatabaseTarget target)
    {
        string endpoint = (target.Endpoint ?? "").Trim();
        if (endpoint.Length == 0) return "";
        if (endpoint.Length > 512 || endpoint.Any(char.IsControl))
            throw new ArgumentException("Invalid Redis/Valkey endpoint.", nameof(target));
        if (endpoint.StartsWith('/'))
            return "-s " + DatabaseText.Q(endpoint);
        if (endpoint.Contains("://", StringComparison.Ordinal)
            || !Uri.TryCreate("tcp://" + endpoint, UriKind.Absolute, out Uri? uri)
            || uri.UserInfo.Length > 0 || uri.Query.Length > 0 || uri.Fragment.Length > 0
            || (uri.AbsolutePath.Length > 0 && uri.AbsolutePath != "/"))
            throw new ArgumentException("Redis/Valkey endpoint must be a socket path or host[:port] without credentials.", nameof(target));
        string host = uri.Host.Trim('[', ']');
        if (host.Length == 0) throw new ArgumentException("Invalid Redis/Valkey endpoint host.", nameof(target));
        string port = uri.Port > 0 ? uri.Port.ToString(CultureInfo.InvariantCulture) : "6379";
        return "-h " + DatabaseText.Q(host) + " -p " + port;
    }

    private static string ReplicationState(string role, string link, IReadOnlyDictionary<string, string> fields)
    {
        if (role == "slave" || role == "replica")
            return link.Length == 0 ? "unknown" : link == "up" ? "streaming" : link;
        string taggedState = Field(fields, "replication_state", 80);
        if (taggedState.Length > 0) return taggedState;
        if (role != "master") return "unknown";
        int? count = NonNegativeInt(fields, "connected_slaves");
        var replicas = ReplicaValues(fields);
        count ??= replicas.Count > 0 ? replicas.Count : null;
        if (count is null or 0) return "primary";
        return replicas.Count > 0 && replicas.All(r => Item(r, "state").Equals("online", StringComparison.OrdinalIgnoreCase))
            ? "streaming" : "degraded";
    }

    private static long? ReplicationLagBytes(IReadOnlyDictionary<string, string> fields)
    {
        if (NonNegativeLong(fields, "replication_lag_bytes") is long tagged) return tagged;
        long? master = NonNegativeLong(fields, "master_repl_offset");
        long? local = NonNegativeLong(fields, "slave_repl_offset");
        if (master.HasValue && local.HasValue) return Math.Max(0, master.Value - local.Value);
        if (!master.HasValue) return null;
        long? lag = null;
        foreach (string value in ReplicaValues(fields))
        {
            if (!Item(value, "state").Equals("online", StringComparison.OrdinalIgnoreCase)) continue;
            if (long.TryParse(Item(value, "offset"), NumberStyles.Integer, CultureInfo.InvariantCulture, out long offset) && offset >= 0)
                lag = Math.Max(lag ?? 0, master.Value - offset);
        }
        return lag is > 0 ? lag : master.HasValue && ReplicaValues(fields).Count > 0 ? 0 : null;
    }

    private static double? ReplicationLagSeconds(IReadOnlyDictionary<string, string> fields)
    {
        if (FiniteDouble(fields, "replication_lag_seconds") is double tagged) return tagged;
        double? lag = null;
        foreach (string value in ReplicaValues(fields))
        {
            if (!Item(value, "state").Equals("online", StringComparison.OrdinalIgnoreCase)) continue;
            if (double.TryParse(Item(value, "lag"), NumberStyles.Float, CultureInfo.InvariantCulture, out double seconds)
                && double.IsFinite(seconds) && seconds >= 0)
                lag = Math.Max(lag ?? 0, seconds);
        }
        return lag;
    }

    private static string? ReplicationSource(IReadOnlyDictionary<string, string> fields)
    {
        if (Field(fields, "replication_source", 160) is { Length: > 0 } tagged) return tagged;
        string host = Field(fields, "master_host", 160);
        string port = Field(fields, "master_port", 10);
        if (host.Length == 0) return null;
        if (host.Contains(':') && !host.StartsWith('[')) host = "[" + host + "]";
        return port.Length > 0 ? host + ":" + port : host;
    }

    private static List<string> ReplicaValues(IReadOnlyDictionary<string, string> fields) => fields
        .Where(p => IsReplicaKey(p.Key))
        .Select(p => p.Value)
        .ToList();

    private static bool IsReplicaKey(string key)
    {
        if (key.StartsWith("slave", StringComparison.OrdinalIgnoreCase))
            return key.Length >= 6 && key.Skip(6).All(char.IsAsciiDigit);
        return key.StartsWith("replica", StringComparison.OrdinalIgnoreCase)
            && key.Length >= 7 && key.Skip(7).All(char.IsAsciiDigit);
    }

    private static string Item(string pairs, string key)
    {
        foreach (string part in pairs.Split(','))
        {
            int equals = part.IndexOf('=');
            if (equals > 0 && part[..equals].Trim().Equals(key, StringComparison.OrdinalIgnoreCase))
                return part[(equals + 1)..].Trim();
        }
        return "";
    }

    private static string Notes(IReadOnlyDictionary<string, string> fields, string replicationState)
    {
        var parts = new List<string>();
        foreach (string key in new[] { "connected_clients", "blocked_clients", "maxclients", "master_link_status", "connected_slaves", "aof_enabled", "aof_rewrite_in_progress", "rdb_bgsave_in_progress", "rdb_last_save_time", "rdb_last_bgsave_status", "loading" })
            if (fields.TryGetValue(key, out string? value)) parts.Add(key + "=" + DatabaseText.Field(value));
        if (fields.TryGetValue("master_repl_offset", out string? masterOffset)) parts.Add("master_repl_offset=" + masterOffset);
        foreach (var replica in fields.Where(p => IsReplicaKey(p.Key)).Take(10))
            parts.Add(replica.Key + "=" + DatabaseText.Field(replica.Value));
        int keyspaces = 0;
        foreach (var pair in fields.Where(p => p.Key.StartsWith("db", StringComparison.Ordinal)
                     && p.Key.Length > 2 && p.Key.Skip(2).All(char.IsAsciiDigit)).Take(10))
        {
            parts.Add("keyspace " + pair.Key + " " + DatabaseText.Field(pair.Value));
            keyspaces++;
        }
        if (keyspaces == 0) parts.Add("replication_state=" + replicationState);
        string notes = string.Join(";", parts);
        return notes.Length > 4096 ? notes[..4096] : notes;
    }

    private static TimeSpan? Uptime(IReadOnlyDictionary<string, string> fields)
    {
        long? seconds = NonNegativeLong(fields, "uptime_in_seconds");
        return seconds.HasValue && seconds.Value <= (long)TimeSpan.MaxValue.TotalSeconds ? TimeSpan.FromSeconds(seconds.Value) : null;
    }

    private static void MergeTaggedField(IDictionary<string, string> fields, string key, string value)
    {
        string destination = key switch
        {
            "version" => "redis_version",
            "uptime" => "uptime_in_seconds",
            "connected" => "connected_clients",
            "blocked" => "blocked_clients",
            "active" => "blocked_clients",
            "maximum" or "max_connections" => "maxclients",
            "available" => "available_clients",
            "hits" => "keyspace_hits",
            "misses" => "keyspace_misses",
            "ratio" => "hit_ratio",
            "state" => "replication_state",
            "lag_bytes" => "replication_lag_bytes",
            "lag_seconds" => "replication_lag_seconds",
            "source" => "replication_source",
            _ => key
        };
        if (IsInfoKey(destination)) fields[destination] = value;
    }

    private static DatabaseProbeStatus StatusOf(string value) => value.Trim().ToLowerInvariant() switch
    {
        "healthy" => DatabaseProbeStatus.Healthy,
        "degraded" => DatabaseProbeStatus.Degraded,
        "unreachable" => DatabaseProbeStatus.Unreachable,
        "permission" or "permission-denied" or "permission_denied" or "denied" => DatabaseProbeStatus.PermissionDenied,
        "unsupported" => DatabaseProbeStatus.Unsupported,
        _ => DatabaseProbeStatus.Unknown
    };

    private static bool IsInfoKey(string key)
    {
        if (key.Length is 0 or > 96) return false;
        foreach (char c in key) if (!char.IsAsciiLetterOrDigit(c) && c != '_') return false;
        return true;
    }

    private static bool IsCommandError(string line)
    {
        string lower = line.ToLowerInvariant();
        return line.StartsWith("(error)", StringComparison.OrdinalIgnoreCase)
            || lower == "err" || lower.StartsWith("err ", StringComparison.Ordinal)
            || lower.StartsWith("error:", StringComparison.Ordinal) || lower.StartsWith("timeout", StringComparison.Ordinal)
            || lower.StartsWith("timed out", StringComparison.Ordinal) || lower.StartsWith("connection error", StringComparison.Ordinal)
            || lower.StartsWith("noauth", StringComparison.Ordinal)
            || lower.StartsWith("noperm", StringComparison.Ordinal)
            || lower.StartsWith("wrongpass", StringComparison.Ordinal)
            || lower.StartsWith("could not connect", StringComparison.Ordinal)
            || lower.StartsWith("connection refused", StringComparison.Ordinal)
            || lower.StartsWith("redis-cli:", StringComparison.Ordinal)
            || lower.StartsWith("valkey-cli:", StringComparison.Ordinal);
    }

    private static bool IsMissingClient(string text)
    {
        string lower = text.ToLowerInvariant();
        return (lower.Contains("redis-cli", StringComparison.Ordinal) || lower.Contains("valkey-cli", StringComparison.Ordinal))
            && (lower.Contains("command not found", StringComparison.Ordinal) || lower.Contains("not installed", StringComparison.Ordinal));
    }

    private static bool IsPermissionError(string text)
    {
        string lower = text.ToLowerInvariant();
        return lower.Contains("noauth", StringComparison.Ordinal) || lower.Contains("noperm", StringComparison.Ordinal)
            || lower.Contains("wrongpass", StringComparison.Ordinal) || lower.Contains("authentication required", StringComparison.Ordinal)
            || lower.Contains("invalid username-password", StringComparison.Ordinal)
            || lower.Contains("permission denied", StringComparison.Ordinal) || lower.Contains("acl permission", StringComparison.Ordinal);
    }

    private static bool IsUnreachableError(string text)
    {
        string lower = text.ToLowerInvariant();
        return lower.Contains("timed out", StringComparison.Ordinal) || lower.Contains("timeout", StringComparison.Ordinal)
            || lower.Contains("could not connect", StringComparison.Ordinal) || lower.Contains("connection refused", StringComparison.Ordinal)
            || lower.Contains("connection reset", StringComparison.Ordinal) || lower.Contains("network is unreachable", StringComparison.Ordinal)
            || lower.Contains("no route to host", StringComparison.Ordinal) || lower.Contains("i/o error", StringComparison.Ordinal)
            || lower.Contains("err ", StringComparison.Ordinal) || lower.StartsWith("error:", StringComparison.Ordinal);
    }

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

    private static string Field(IReadOnlyDictionary<string, string> fields, string key, int maximum) =>
        fields.TryGetValue(key, out string? value) ? Limit(DatabaseText.Field(value), maximum) : "";

    private static string Limit(string value, int maximum) => value.Length <= maximum ? value : value[..maximum];

    private static long? NonNegativeLong(IReadOnlyDictionary<string, string> fields, string key) =>
        fields.TryGetValue(key, out string? value) && long.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out long number) && number >= 0
            ? number : null;

    private static long? Long(IReadOnlyDictionary<string, string> fields, string key) =>
        fields.TryGetValue(key, out string? value) && long.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out long number) ? number : null;

    private static int? NonNegativeInt(IReadOnlyDictionary<string, string> fields, string key)
    {
        long? value = NonNegativeLong(fields, key);
        return value is <= int.MaxValue ? (int?)value : null;
    }

    private static double? FiniteDouble(IReadOnlyDictionary<string, string> fields, string key) =>
        fields.TryGetValue(key, out string? value) && double.TryParse(value, NumberStyles.Float, CultureInfo.InvariantCulture, out double number)
            && double.IsFinite(number) && number >= 0 ? number : null;

    private static bool Truthy(IReadOnlyDictionary<string, string> fields, string key) =>
        fields.TryGetValue(key, out string? value) && value.Trim() is "1" or "true" or "yes" or "on";

    private static DatabaseTarget UnknownTarget() => new("unknown", DbKind.Redis, "unknown", DatabaseSourceKind.Host, DatabaseRuntime.Native);
}
