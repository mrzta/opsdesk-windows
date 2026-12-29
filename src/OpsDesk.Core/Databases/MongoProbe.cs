using System.Globalization;
using System.Text.Json;
using OpsDesk.Core.NativeInterop;
using OpsDesk.Core.Models;

namespace OpsDesk.Core.Databases;

/// <summary>Bounded, read-only MongoDB posture probe.</summary>
public static class MongoProbe
{
    private const int MaxOutputChars = 1024 * 1024;
    private const string BeginMarker = "@@OPSDESK_MONGO_BEGIN";
    private const string EndMarker = "@@OPSDESK_MONGO_END";
    private const string JsonMarker = "@@OPSDESK_MONGO_JSON";
    private const string StatusMarker = "@@OPSDESK_MONGO_STATUS|";

    private const string Script = """
        (function () {
          const maxTimeMS = 4000;
          const output = { errors: [] };
          function clean(value, maximum) {
            const text = value == null ? "" : String(value);
            return text.replace(/[\r\n\t]+/g, " ").slice(0, maximum);
          }
          function number(value) {
            return typeof value === "number" && isFinite(value) ? value : null;
          }
          function run(name, action) {
            try {
              const value = action();
              if (!value || value.ok === 0) throw new Error(value && value.errmsg ? value.errmsg : "command returned no result");
              return value;
            } catch (error) {
              output.errors.push({ source: name, message: clean(error && error.message ? error.message : error, 300) });
              return null;
            }
          }
          function optimeMillis(member) {
            if (member.optimeDate instanceof Date) return member.optimeDate.getTime();
            if (member.optime && member.optime.ts && typeof member.optime.ts.getTime === "function")
              return member.optime.ts.getTime() * 1000;
            return null;
          }
          try {
            const admin = db.getSiblingDB("admin");
            const target = db.getSiblingDB(__OPSDESK_DB__);
            const status = run("serverStatus", function () {
              return admin.runCommand({ serverStatus: 1, maxTimeMS: maxTimeMS });
            });
            const hello = run("hello", function () {
              return admin.runCommand({ hello: 1, maxTimeMS: maxTimeMS });
            });
            const stats = run("dbStats", function () {
              return target.runCommand({ dbStats: 1, maxTimeMS: maxTimeMS });
            });
            const operations = run("currentOp", function () {
              return admin.aggregate([
                { $currentOp: { allUsers: true, idleConnections: false, localOps: false } },
                { $match: { $or: [{ waiting: true }, { secs_running: { $gte: 2 } }] } },
                { $sort: { secs_running: -1 } },
                { $limit: 20 },
                { $project: { _id: 0, opid: 1, op: 1, ns: 1, secs_running: 1, waiting: 1, waitState: 1 } }
              ], { maxTimeMS: maxTimeMS }).toArray();
            });
            let replication = null;
            if (hello && hello.setName) {
              replication = run("replication", function () {
                return admin.runCommand({ replSetGetStatus: 1, maxTimeMS: maxTimeMS });
              });
            }
            if (status) {
              output.version = clean(status.version, 80);
              output.uptime = number(status.uptime);
              output.connections = {
                current: number(status.connections && status.connections.current),
                active: number(status.connections && status.connections.active),
                available: number(status.connections && status.connections.available)
              };
              const cache = status.wiredTiger && status.wiredTiger.cache;
              if (cache) {
                output.wiredTiger = {
                  cacheBytes: number(cache["bytes currently in the cache"]),
                  cacheMaxBytes: number(cache["maximum bytes configured"]),
                  cacheDirtyBytes: number(cache["tracked dirty bytes in the cache"]),
                  cacheReads: number(cache["pages read into cache"]),
                  cacheWrites: number(cache["pages written from cache"]),
                  cacheEvictions: number(cache["pages evicted by application threads"])
                };
              }
            }
            if (hello) {
              output.hello = {
                setName: clean(hello.setName, 120),
                primary: clean(hello.primary, 200),
                me: clean(hello.me, 200),
                isWritablePrimary: typeof hello.isWritablePrimary === "boolean" ? hello.isWritablePrimary : null,
                hosts: Array.isArray(hello.hosts) ? hello.hosts.slice(0, 50).map(function (host) { return clean(host, 200); }) : []
              };
            }
            if (stats) {
              output.dbStats = {
                dataSize: number(stats.dataSize),
                storageSize: number(stats.storageSize),
                indexSize: number(stats.indexSize),
                totalSize: number(stats.totalSize),
                fsTotalSize: number(stats.fsTotalSize),
                fsUsedSize: number(stats.fsUsedSize),
                scale: number(stats.scale)
              };
            }
            if (operations) {
              output.operations = operations.slice(0, 20).map(function (operation) {
                return {
                  opid: clean(operation.opid, 120),
                  op: clean(operation.op, 80),
                  ns: clean(operation.ns, 200),
                  secs_running: number(operation.secs_running),
                  waiting: operation.waiting === true,
                  waitState: clean(operation.waitState, 160)
                };
              });
            }
            if (replication && Array.isArray(replication.members)) {
              const members = replication.members.slice(0, 50).map(function (member) {
                return {
                  name: clean(member.name, 200),
                  health: number(member.health),
                  state: clean(member.stateStr || member.state, 80),
                  self: member.self === true,
                  optimeMillis: optimeMillis(member)
                };
              });
              let primaryMillis = null;
              for (const member of members) {
                if (member.state === "PRIMARY" && typeof member.optimeMillis === "number" && isFinite(member.optimeMillis))
                  primaryMillis = member.optimeMillis;
              }
              if (primaryMillis == null && hello && hello.primary) {
                for (const member of members) {
                  if (member.name === hello.primary && typeof member.optimeMillis === "number")
                    primaryMillis = member.optimeMillis;
                }
              }
              let maximumLag = null;
              output.replication = {
                setName: clean(replication.setName, 120),
                primary: clean(hello && hello.primary ? hello.primary : "", 200),
                members: members.map(function (member) {
                  const lag = primaryMillis != null && typeof member.optimeMillis === "number"
                    ? Math.max(0, (primaryMillis - member.optimeMillis) / 1000) : null;
                  if (lag != null) maximumLag = maximumLag == null ? lag : Math.max(maximumLag, lag);
                  return {
                    name: member.name,
                    health: member.health,
                    state: member.state,
                    self: member.self,
                    lagSeconds: lag
                  };
                })
              };
              output.replicationLagSeconds = maximumLag;
              output.replicationHealthy = primaryMillis != null && members.every(function (member) { return member.health === 1; });
            } else if (hello) {
              output.replicationRole = hello.setName ? (hello.isWritablePrimary ? "primary" : "secondary") : "standalone";
            }
          } catch (error) {
            output.errors.push({ source: "probe", message: clean(error && error.message ? error.message : error, 300) });
          }
          print("@@OPSDESK_MONGO_JSON");
          print(JSON.stringify(output));
        })();
        """;

    public static string Command(DatabaseTarget target, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        if (target is null || target.Kind != DbKind.Mongo) throw new ArgumentException("MongoProbe requires a MongoDB target.", nameof(target));
        DatabaseTargets.Validate(target);
        string database = (target.Database ?? "admin").Trim();
        if (database.Length is 0 or > 128 || database.Any(char.IsControl) || database.StartsWith('-')
            || database.IndexOfAny(['/', '.', '\\', ' ', '"', '$', '*', '<', '>', ':', '|', '?']) >= 0)
            throw new ArgumentException("Invalid MongoDB database name.", nameof(target));
        string dbLiteral = JsonSerializer.Serialize(database);
        // Signs in with the account that the container was made with; its name and password are read in the container.
        const string login = """
            try {
              const read = typeof process === "undefined" ? function (n) { return _getEnv(n); } : function (n) { return process.env[n]; };
              if (read("MONGO_INITDB_ROOT_USERNAME")) db.getSiblingDB("admin").auth(read("MONGO_INITDB_ROOT_USERNAME"), read("MONGO_INITDB_ROOT_PASSWORD"));
            } catch (error) { }

            """;
        string javascript = (target.Source == DatabaseSourceKind.Container ? login : "") + Script.Replace("__OPSDESK_DB__", dbLiteral, StringComparison.Ordinal);
        string connection = ConnectionArguments(target);
        string script = DatabaseText.Lf($"""
            M=mongosh
            if ! command -v "$M" >/dev/null 2>&1; then M=mongo; fi
            if ! command -v "$M" >/dev/null 2>&1; then
                printf '%s\n' '@@OPSDESK_MONGO_STATUS|unsupported|mongosh and mongo not found'
                exit 0
            fi
            if ! command -v timeout >/dev/null 2>&1; then
                printf '%s\n' '@@OPSDESK_MONGO_STATUS|unsupported|timeout utility not found'
                exit 0
            fi
            printf '%s\n' '@@OPSDESK_MONGO_BEGIN'
            timeout 15s "$M" {connection} --quiet {DatabaseText.Q(database)} --eval {DatabaseText.Q(javascript)} 2>&1 | head -c 524288
            printf '\n%s\n' '@@OPSDESK_MONGO_END'
            """);
        return DatabaseTargets.Command(target, script, elevation);
    }

    public static DatabaseProbeResult Parse(string? output, DatabaseTarget target)
    {
        target = target ?? UnknownTarget();
        try{if(RustCore.TryParseMongoProbe(output,target,out DatabaseProbeResult native))return native;}catch{}
        string text = Bound(output);
        bool beginSeen = text.Contains(BeginMarker, StringComparison.Ordinal);
        bool endSeen = text.Contains(EndMarker, StringComparison.Ordinal);
        var tags = ProbeTags(text);
        bool hasTaggedStatus = tags.TryGetValue("status", out string? taggedStatusValue);
        DatabaseProbeStatus taggedStatus = hasTaggedStatus ? StatusOf(taggedStatusValue ?? "") : DatabaseProbeStatus.Unknown;
        bool unsupported = text.Contains(StatusMarker + "unsupported|", StringComparison.Ordinal)
            || IsMissingTool(text) || (hasTaggedStatus && taggedStatus == DatabaseProbeStatus.Unsupported);
        using JsonDocument? document = ExtractJson(text);
        JsonElement root = document?.RootElement ?? default;
        JsonElement? statusDocument = Object(root, "serverStatus", "status");
        JsonElement status = statusDocument ?? (root.ValueKind == JsonValueKind.Object ? root : default);
        JsonElement? hello = Object(root, "hello", "isMaster");
        JsonElement? stats = Object(root, "dbStats", "databaseStats");
        JsonElement? connections = Object(status, "connections") ?? Object(root, "connections");
        JsonElement? cache = Object(Object(status, "wiredTiger"), "cache") ?? Object(root, "wiredTiger");

        string version = First(Text(status, 80, "version"), Tag(tags, "version"));
        TimeSpan? uptime = Uptime(status) ?? Seconds(Tag(tags, "uptime"));
        int? current = NonNegativeInt(connections, "current") ?? NonNegativeInt(Tag(tags, "connected") ?? Tag(tags, "current"));
        int? active = NonNegativeInt(connections, "active") ?? NonNegativeInt(Tag(tags, "active"));
        int? available = NonNegativeInt(connections, "available") ?? NonNegativeInt(Tag(tags, "available"));
        long? dataSize = NonNegativeLong(stats, "dataSize") ?? NonNegativeLong(Tag(tags, "database_bytes") ?? Tag(tags, "data_size"));
        long? storageSize = NonNegativeLong(stats, "storageSize") ?? NonNegativeLong(Tag(tags, "storage_bytes"));
        long? indexSize = NonNegativeLong(stats, "indexSize") ?? NonNegativeLong(Tag(tags, "index_bytes"));
        long? fileTotal = NonNegativeLong(stats, "fsTotalSize");
        long? fileUsed = NonNegativeLong(stats, "fsUsedSize");
        long? freeBytes = fileTotal.HasValue && fileUsed.HasValue && fileUsed.Value <= fileTotal.Value
            ? fileTotal.Value - fileUsed.Value : null;
        freeBytes ??= NonNegativeLong(Tag(tags, "free_bytes"));

        var errorMessages = ErrorMessages(root, text, tags);
        string combined = string.Join("\n", errorMessages);
        string replicationRole = First(Text(root, 80, "replicationRole"), Tag(tags, "role"));
        ReplicationMetrics replication = Replication(root, hello, replicationRole);
        replication = TaggedReplication(replication, tags);
        bool replicaUnhealthy = replication.State.Equals("degraded", StringComparison.OrdinalIgnoreCase);
        string notes = Notes(root, cache, replication);
        var longQueries = LongQueries(root, text);

        DatabaseProbeStatus probeStatus;
        string? error;
        if (unsupported)
        {
            probeStatus = DatabaseProbeStatus.Unsupported;
            error = FirstError(errorMessages) ?? "mongosh/mongo is not installed.";
        }
        else if ((hasTaggedStatus && taggedStatus == DatabaseProbeStatus.PermissionDenied)
            || IsPermissionError(text) || IsPermissionError(combined))
        {
            probeStatus = DatabaseProbeStatus.PermissionDenied;
            error = FirstError(errorMessages) ?? "MongoDB authentication or permission was denied.";
        }
        else if ((hasTaggedStatus && taggedStatus == DatabaseProbeStatus.Unreachable)
            || IsUnreachableError(text) || IsUnreachableError(combined) || (beginSeen && !endSeen))
        {
            probeStatus = DatabaseProbeStatus.Unreachable;
            error = FirstError(errorMessages) ?? "MongoDB probe timed out or could not connect.";
        }
        else if (hasTaggedStatus)
        {
            probeStatus = taggedStatus;
            error = probeStatus == DatabaseProbeStatus.Healthy ? null : FirstError(errorMessages) ?? "MongoDB probe reported " + probeStatus + ".";
        }
        else if (status.ValueKind != JsonValueKind.Object)
        {
            probeStatus = DatabaseProbeStatus.Unknown;
            error = FirstError(errorMessages) ?? "MongoDB probe returned no server status.";
        }
        else if (replicaUnhealthy || errorMessages.Count > 0)
        {
            probeStatus = DatabaseProbeStatus.Degraded;
            error = FirstError(errorMessages) ?? (replicaUnhealthy ? replication.LastError : null);
        }
        else if (version.Length == 0 || !uptime.HasValue || !current.HasValue)
        {
            probeStatus = DatabaseProbeStatus.Degraded;
            error = "MongoDB server status is incomplete.";
        }
        else
        {
            probeStatus = DatabaseProbeStatus.Healthy;
            error = null;
        }

        var storage = new StorageMetrics(dataSize ?? storageSize, dataSize, indexSize, freeBytes);
        return new DatabaseProbeResult(target, probeStatus, DateTimeOffset.UtcNow, version, error)
        {
            Uptime = uptime,
            Connections = new ConnectionMetrics(current, active, null, available),
            Replication = replication,
            Storage = storage,
            Maintenance = new MaintenanceMetrics(Notes: notes),
            LongQueries = longQueries
        };
    }

    private static ReplicationMetrics Replication(JsonElement root, JsonElement? hello, string projectedRole)
    {
        JsonElement? replication = Object(root, "replication", "replSetGetStatus");
        JsonElement? membersValue = replication is not null ? Array(replication.Value, "members") : null;
        string setName = Text(replication, 120, "setName");
        if (setName.Length == 0) setName = Text(hello, 120, "setName");
        string primary = Text(replication, 200, "primary");
        if (primary.Length == 0) primary = Text(hello, 200, "primary");
        string role = projectedRole;
        if (role.Length == 0 && replication is not null)
        {
            bool? writable = Bool(hello, "isWritablePrimary");
            role = setName.Length > 0 ? writable == true ? "primary" : writable == false ? "secondary" : "replica" : "standalone";
        }
        if (role.Length == 0 && hello is not null)
        {
            bool? writable = Bool(hello.Value, "isWritablePrimary");
            role = setName.Length > 0 ? writable == true ? "primary" : writable == false ? "secondary" : "replica" : "standalone";
        }
        if (role.Length == 0) role = "unknown";

        if (membersValue is not null && membersValue.Value.ValueKind == JsonValueKind.Array)
        {
            var members = new List<(string Name, int? Health, string State, long? OptimeMillis)>();
            foreach (JsonElement member in membersValue.Value.EnumerateArray())
            {
                if (members.Count >= 50) break;
                if (member.ValueKind != JsonValueKind.Object) continue;
                long? optime = OptimeMillis(member);
                members.Add((Text(member, 200, "name"), NonNegativeInt(member, "health"), Text(member, 80, "state", "stateStr"), optime));
            }
            long? primaryMillis = members.Where(m => m.State.Equals("PRIMARY", StringComparison.OrdinalIgnoreCase))
                .Select(m => m.OptimeMillis).Where(v => v.HasValue).Max();
            if (!primaryMillis.HasValue && primary.Length > 0)
                primaryMillis = members.Where(m => m.Name.Equals(primary, StringComparison.Ordinal))
                    .Select(m => m.OptimeMillis).Where(v => v.HasValue).Max();
            double? maximumLag = null;
            var unhealthy = new List<string>();
            foreach (var member in members)
            {
                if (member.Health != 1) unhealthy.Add(member.Name.Length > 0 ? member.Name : "unknown member");
                if (primaryMillis.HasValue && member.OptimeMillis.HasValue)
                {
                    double lag = Math.Max(0, (primaryMillis.Value - member.OptimeMillis.Value) / 1000.0);
                    maximumLag = Math.Max(maximumLag ?? 0, lag);
                }
            }
            string memberState = unhealthy.Count > 0 || !primaryMillis.HasValue ? "degraded"
                : members.Count > 0 ? "healthy" : "unknown";
            if (memberState == "degraded" && unhealthy.Count == 0 && !primaryMillis.HasValue)
                return new ReplicationMetrics(role, memberState, LagSeconds: maximumLag, Source: primary,
                    LastError: "No primary member optime was available.");
            return new ReplicationMetrics(role, memberState, LagSeconds: maximumLag, Source: primary,
                LastError: unhealthy.Count > 0 ? "Unhealthy members: " + string.Join(",", unhealthy.Take(5)) : null);
        }

        string state = setName.Length > 0 ? "unknown" : StatusExists(root) ? "standalone" : "unknown";
        return new ReplicationMetrics(role, state, Source: primary.Length > 0 ? primary : null);
    }

    private static long? OptimeMillis(JsonElement member)
    {
        if (DateTimeOffset.TryParse(Text(member, 80, "optimeDate"), CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out DateTimeOffset date))
            return date.ToUnixTimeMilliseconds();
        JsonElement? optime = Object(member, "optime");
        if (optime is null) return null;
        long? seconds = NonNegativeLong(optime.Value, "ts", "t");
        if (seconds is null)
        {
            JsonElement? timestamp = Object(optime.Value, "$timestamp");
            if (timestamp is not null) seconds = NonNegativeLong(timestamp.Value, "t");
        }
        return seconds.HasValue && seconds.Value <= long.MaxValue / 1000 ? seconds.Value * 1000 : null;
    }

    private static string Notes(JsonElement root, JsonElement? cache, ReplicationMetrics replicationMetrics)
    {
        var parts = new List<string>();
        foreach ((string key, string projected, string raw) in new[]
                 {
                     ("wiredtiger_cache_bytes", "cacheBytes", "bytes currently in the cache"),
                     ("wiredtiger_cache_max", "cacheMaxBytes", "maximum bytes configured"),
                     ("wiredtiger_cache_dirty", "cacheDirtyBytes", "tracked dirty bytes in the cache"),
                     ("wiredtiger_cache_reads", "cacheReads", "pages read into cache"),
                     ("wiredtiger_cache_writes", "cacheWrites", "pages written from cache"),
                     ("wiredtiger_cache_evictions", "cacheEvictions", "pages evicted by application threads")
                 })
        {
            long? value = NonNegativeLong(cache, projected, raw);
            if (value.HasValue) parts.Add(key + "=" + value.Value.ToString(CultureInfo.InvariantCulture));
        }
        JsonElement? replication = Object(root, "replication", "replSetGetStatus");
        JsonElement? members = replication is not null ? Array(replication.Value, "members") : null;
        if (members is not null && members.Value.ValueKind == JsonValueKind.Array)
        {
            int count = 0;
            foreach (JsonElement member in members.Value.EnumerateArray())
            {
                if (count++ >= 20) break;
                string name = Text(member, 120, "name");
                string state = Text(member, 40, "state", "stateStr");
                string health = NonNegativeInt(member, "health")?.ToString(CultureInfo.InvariantCulture) ?? "?";
                double? lag = FiniteDouble(member, "lagSeconds");
                parts.Add("replica_member=" + (name.Length > 0 ? name : "unknown") + ":health=" + health
                    + ":state=" + state + ":lag=" + (lag?.ToString("0.###", CultureInfo.InvariantCulture) ?? "?"));
            }
        }
        if (replicationMetrics.LastError is string lastError) parts.Add("replication_error=" + DatabaseText.Field(lastError));
        string notes = string.Join(";", parts);
        return notes.Length > 4096 ? notes[..4096] : notes;
    }

    private static List<QueryActivityItem> LongQueries(JsonElement root, string text)
    {
        var result = new List<QueryActivityItem>();
        foreach (string raw in text.Split('\n'))
        {
            if (result.Count >= 20) break;
            string line = raw.Trim();
            if (!line.StartsWith("@@DBQUERY|", StringComparison.Ordinal)) continue;
            string[] fields = line.Split('|');
            if (fields.Length < 5) continue;
            string id = Limit(DatabaseText.Field(fields[1]), 120);
            if (id.Length == 0) continue;
            string user = Limit(DatabaseText.Field(fields[2]), 160);
            string state = Limit(DatabaseText.Field(fields[3]), 80);
            double? age = FiniteDouble(fields[4]);
            string wait = fields.Length > 5 ? Limit(DatabaseText.Field(fields[5]), 160) : "";
            string[] blockers = fields.Length > 6 && fields[6].Length > 0
                ? fields[6].Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                    .Where(value => value.All(char.IsAsciiDigit)).Select(value => value[..Math.Min(value.Length, 32)])
                    .Distinct(StringComparer.Ordinal).Take(16).ToArray() : [];
            result.Add(new QueryActivityItem(id, user.Length > 0 ? user : null, state.Length > 0 ? state : "active",
                age, wait.Length > 0 ? wait : null, blockers));
        }
        JsonElement? operations = Array(root, "operations", "longQueries", "inprog");
        if (operations is null)
        {
            JsonElement? currentOp = Object(root, "currentOp");
            operations = currentOp is not null ? Array(currentOp.Value, "inprog") : null;
        }
        if (operations is null || operations.Value.ValueKind != JsonValueKind.Array) return result;
        foreach (JsonElement operation in operations.Value.EnumerateArray())
        {
            if (result.Count >= 20) break;
            if (operation.ValueKind != JsonValueKind.Object) continue;
            string id = Text(operation, 120, "opid", "id");
            if (id.Length == 0) continue;
            bool waiting = Bool(operation, "waiting") == true;
            string op = Text(operation, 80, "op");
            double? age = FiniteDouble(operation, "secs_running", "ageSeconds");
            string? wait = Text(operation, 160, "waitState", "waitEvent");
            result.Add(new QueryActivityItem(id, null, waiting ? "waiting" : op.Length > 0 ? op : "active",
                age, wait.Length > 0 ? wait : null, []));
        }
        return result;
    }

    private static TimeSpan? Uptime(JsonElement status)
    {
        double? seconds = FiniteDouble(status, "uptime");
        if (!seconds.HasValue)
        {
            long? milliseconds = NonNegativeLong(status, "uptimeMillis");
            if (milliseconds.HasValue) seconds = milliseconds.Value / 1000.0;
        }
        if (!seconds.HasValue || seconds.Value > TimeSpan.MaxValue.TotalSeconds) return null;
        try
        {
            return TimeSpan.FromSeconds(seconds.Value);
        }
        catch (OverflowException)
        {
            return null;
        }
    }

    private static JsonDocument? ExtractJson(string text)
    {
        int marker = text.IndexOf(JsonMarker, StringComparison.Ordinal);
        if (marker >= 0)
        {
            int markedStart = marker + JsonMarker.Length;
            while (markedStart < text.Length && char.IsWhiteSpace(text[markedStart])) markedStart++;
            return markedStart < text.Length && text[markedStart] == '{' ? ParseJsonObject(text, markedStart) : null;
        }
        int start = text.IndexOf('{');
        int attempts = 0;
        while (start >= 0 && attempts++ < 16)
        {
            JsonDocument? document = ParseJsonObject(text, start);
            if (document is not null) return document;
            start = text.IndexOf('{', start + 1);
        }
        return null;
    }

    private static JsonDocument? ParseJsonObject(string text, int start)
    {
        int end = JsonObjectEnd(text, start);
        if (end < 0) return null;
        try
        {
            return JsonDocument.Parse(text[start..(end + 1)], new JsonDocumentOptions { MaxDepth = 64 });
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static int JsonObjectEnd(string text, int start)
    {
        int depth = 0;
        bool inString = false;
        bool escaped = false;
        for (int i = start; i < text.Length; i++)
        {
            char c = text[i];
            if (inString)
            {
                if (escaped) escaped = false;
                else if (c == '\\') escaped = true;
                else if (c == '"') inString = false;
                continue;
            }
            if (c == '"')
            {
                inString = true;
                continue;
            }
            if (c == '{')
            {
                depth++;
                if (depth > 128) return -1;
            }
            else if (c == '}' && --depth == 0)
            {
                return i;
            }
        }
        return -1;
    }

    private static List<string> ErrorMessages(JsonElement root, string text, IReadOnlyDictionary<string, string> tags)
    {
        var messages = new List<string>();
        if (Tag(tags, "error") is { Length: > 0 } taggedError) messages.Add(Limit(taggedError, 500));
        JsonElement? errors = Array(root, "errors");
        if (errors is not null && errors.Value.ValueKind == JsonValueKind.Array)
        {
            foreach (JsonElement error in errors.Value.EnumerateArray())
            {
                if (messages.Count >= 10) break;
                string source = Text(error, 80, "source");
                string message = Text(error, 300, "message", "errmsg");
                if (message.Length > 0) messages.Add((source.Length > 0 ? source + ": " : "") + message);
            }
        }
        foreach (string raw in text.Split('\n'))
        {
            if (messages.Count >= 10) break;
            string line = raw.Trim();
            if (LooksLikeError(line)) messages.Add(Limit(DatabaseText.Field(line), 500));
        }
        return messages;
    }

    private static bool LooksLikeError(string line)
    {
        string lower = line.ToLowerInvariant();
        return lower.StartsWith("mongoservererror:", StringComparison.Ordinal) || lower.StartsWith("mongonetworkerror:", StringComparison.Ordinal)
            || lower.StartsWith("mongoerror:", StringComparison.Ordinal) || lower.StartsWith("error:", StringComparison.Ordinal)
            || lower.StartsWith("uncaught ", StringComparison.Ordinal) || lower.Contains("econnrefused", StringComparison.Ordinal)
            || lower.Contains("authentication failed", StringComparison.Ordinal) || lower.Contains("not authorized", StringComparison.Ordinal)
            || lower.Contains("server selection timeout", StringComparison.Ordinal);
    }

    private static bool IsMissingTool(string text)
    {
        string lower = text.ToLowerInvariant();
        return (lower.Contains("mongosh", StringComparison.Ordinal) || lower.Contains("mongo", StringComparison.Ordinal))
            && (lower.Contains("command not found", StringComparison.Ordinal) || lower.Contains("not installed", StringComparison.Ordinal));
    }

    private static bool IsPermissionError(string text)
    {
        string lower = text.ToLowerInvariant();
        return lower.Contains("not authorized", StringComparison.Ordinal) || lower.Contains("unauthorized", StringComparison.Ordinal)
            || lower.Contains("authorization failed", StringComparison.Ordinal) || lower.Contains("authentication failed", StringComparison.Ordinal)
            || lower.Contains("authentication required", StringComparison.Ordinal) || lower.Contains("requires authentication", StringComparison.Ordinal)
            || lower.Contains("failed to authenticate", StringComparison.Ordinal) || lower.Contains("invalid credential", StringComparison.Ordinal)
            || lower.Contains("permission denied", StringComparison.Ordinal) || lower.Contains("not permitted", StringComparison.Ordinal)
            || lower.Contains("noauth", StringComparison.Ordinal) || lower.Contains("noperm", StringComparison.Ordinal);
    }

    private static bool IsUnreachableError(string text)
    {
        string lower = text.ToLowerInvariant();
        return lower.Contains("mongonetworkerror", StringComparison.Ordinal) || lower.Contains("econnrefused", StringComparison.Ordinal)
            || lower.Contains("enotfound", StringComparison.Ordinal) || lower.Contains("etimedout", StringComparison.Ordinal)
            || lower.Contains("timed out", StringComparison.Ordinal) || lower.Contains("server selection timeout", StringComparison.Ordinal)
            || lower.Contains("no route to host", StringComparison.Ordinal) || lower.Contains("connection refused", StringComparison.Ordinal)
            || lower.Contains("failed to connect", StringComparison.Ordinal) || lower.Contains("maxTimeMS", StringComparison.Ordinal);
    }

    private static bool StatusExists(JsonElement root) => root.ValueKind == JsonValueKind.Object
        && (Object(root, "serverStatus", "status") is not null || Property(root, "version") is not null);

    private static Dictionary<string, string> ProbeTags(string text)
    {
        var tags = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (string raw in text.Split('\n'))
        {
            string line = raw.Trim();
            if (line.StartsWith("@@DBPROBE|", StringComparison.Ordinal))
            {
                string[] fields = line.Split('|', 3);
                if (fields.Length != 3 || (!fields[1].Equals("mongo", StringComparison.OrdinalIgnoreCase)
                    && !fields[1].Equals("mongodb", StringComparison.OrdinalIgnoreCase))) continue;
                foreach ((string key, string value) in DbParser.ParsePairs(fields[2])) tags[key] = value;
            }
            else if (line.StartsWith("@@DBREPLICATION|", StringComparison.Ordinal))
            {
                foreach ((string key, string value) in DbParser.ParsePairs(line[("@@DBREPLICATION|".Length)..])) tags[key] = value;
            }
            else if (line.StartsWith("@@DBSTORAGE|total|", StringComparison.Ordinal))
            {
                string[] fields = line.Split('|');
                if (fields.Length >= 3) tags["database_bytes"] = fields[2];
                if (fields.Length >= 4) tags["index_bytes"] = fields[3];
                if (fields.Length >= 5) tags["free_bytes"] = fields[4];
            }
        }
        return tags;
    }

    private static string? Tag(IReadOnlyDictionary<string, string> tags, string key) =>
        tags.TryGetValue(key, out string? value) && value.Length > 0 ? value : null;

    private static string First(string first, string? second) => first.Length > 0 ? first : second ?? "";

    private static ReplicationMetrics TaggedReplication(ReplicationMetrics replication, IReadOnlyDictionary<string, string> tags)
    {
        string role = Tag(tags, "role") ?? replication.Role;
        string state = Tag(tags, "state") ?? replication.State;
        long? lagBytes = NonNegativeLong(Tag(tags, "lag_bytes")) ?? replication.LagBytes;
        double? lagSeconds = FiniteDouble(Tag(tags, "lag_seconds")) ?? replication.LagSeconds;
        string? source = Tag(tags, "source") ?? replication.Source;
        string? lastError = Tag(tags, "last_error") ?? replication.LastError;
        return replication with { Role = role, State = state, LagBytes = lagBytes, LagSeconds = lagSeconds, Source = source, LastError = lastError };
    }

    private static TimeSpan? Seconds(string? value)
    {
        double? seconds = FiniteDouble(value);
        if (!seconds.HasValue || seconds.Value > TimeSpan.MaxValue.TotalSeconds) return null;
        try
        {
            return TimeSpan.FromSeconds(seconds.Value);
        }
        catch (OverflowException)
        {
            return null;
        }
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

    private static string ConnectionArguments(DatabaseTarget target)
    {
        string endpoint = (target.Endpoint ?? "").Trim();
        if (endpoint.Length == 0) return "";
        if (endpoint.Length > 512 || endpoint.Any(char.IsControl) || endpoint.Contains("://", StringComparison.Ordinal)
            || !Uri.TryCreate("tcp://" + endpoint, UriKind.Absolute, out Uri? uri)
            || uri.UserInfo.Length > 0 || uri.Query.Length > 0 || uri.Fragment.Length > 0
            || (uri.AbsolutePath.Length > 0 && uri.AbsolutePath != "/"))
            throw new ArgumentException("MongoDB endpoint must be host[:port] without credentials.", nameof(target));
        string host = uri.Host.Trim('[', ']');
        if (host.Length == 0) throw new ArgumentException("Invalid MongoDB endpoint host.", nameof(target));
        string port = uri.Port > 0 ? uri.Port.ToString(CultureInfo.InvariantCulture) : "27017";
        return "--host " + DatabaseText.Q(host) + " --port " + port;
    }

    private static JsonElement? Object(JsonElement? element, params string[] names)
    {
        foreach (string name in names)
        {
            JsonElement? value = Property(element, name);
            if (value is not null && value.Value.ValueKind == JsonValueKind.Object) return value;
        }
        return null;
    }

    private static JsonElement? Array(JsonElement? element, params string[] names)
    {
        foreach (string name in names)
        {
            JsonElement? value = Property(element, name);
            if (value is not null && value.Value.ValueKind == JsonValueKind.Array) return value;
        }
        return null;
    }

    private static JsonElement? Property(JsonElement? element, string name)
    {
        if (element is null || element.Value.ValueKind != JsonValueKind.Object || !element.Value.TryGetProperty(name, out JsonElement value)) return null;
        return value;
    }

    private static string Text(JsonElement? element, int maximum, params string[] names)
    {
        foreach (string name in names)
        {
            JsonElement? value = Property(element, name);
            if (value is null) continue;
            if (value.Value.ValueKind == JsonValueKind.String)
                return Limit(DatabaseText.Field(value.Value.GetString() ?? ""), maximum);
            if (value.Value.ValueKind == JsonValueKind.Number)
                return Limit(value.Value.GetRawText(), maximum);
        }
        return "";
    }

    private static long? NonNegativeLong(JsonElement? element, params string[] names)
    {
        foreach (string name in names)
        {
            JsonElement? value = Property(element, name);
            if (value is null) continue;
            if (value.Value.ValueKind == JsonValueKind.Number && value.Value.TryGetInt64(out long number) && number >= 0) return number;
            if (value.Value.ValueKind == JsonValueKind.String && long.TryParse(value.Value.GetString(), NumberStyles.Integer,
                    CultureInfo.InvariantCulture, out number) && number >= 0) return number;
            JsonElement? extended = Property(value.Value, "$numberLong");
            if (extended is not null && extended.Value.ValueKind == JsonValueKind.String
                && long.TryParse(extended.Value.GetString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out number) && number >= 0)
                return number;
        }
        return null;
    }

    private static int? NonNegativeInt(JsonElement? element, params string[] names)
    {
        long? number = NonNegativeLong(element, names);
        return number is <= int.MaxValue ? (int?)number : null;
    }

    private static long? NonNegativeLong(string? value) =>
        long.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out long number) && number >= 0 ? number : null;

    private static int? NonNegativeInt(string? value)
    {
        long? number = NonNegativeLong(value);
        return number is <= int.MaxValue ? (int?)number : null;
    }

    private static double? FiniteDouble(JsonElement? element, params string[] names)
    {
        foreach (string name in names)
        {
            JsonElement? value = Property(element, name);
            if (value is null) continue;
            if (value.Value.ValueKind == JsonValueKind.Number && value.Value.TryGetDouble(out double number)
                && double.IsFinite(number) && number >= 0) return number;
            if (value.Value.ValueKind == JsonValueKind.String && double.TryParse(value.Value.GetString(), NumberStyles.Float,
                    CultureInfo.InvariantCulture, out number) && double.IsFinite(number) && number >= 0) return number;
        }
        return null;
    }

    private static double? FiniteDouble(string? value) =>
        double.TryParse(value, NumberStyles.Float, CultureInfo.InvariantCulture, out double number)
            && double.IsFinite(number) && number >= 0 ? number : null;

    private static bool? Bool(JsonElement? element, string name)
    {
        JsonElement? value = Property(element, name);
        if (value is null) return null;
        if (value.Value.ValueKind == JsonValueKind.True) return true;
        if (value.Value.ValueKind == JsonValueKind.False) return false;
        if (value.Value.ValueKind == JsonValueKind.Number && value.Value.TryGetDouble(out double number)) return number != 0;
        if (value.Value.ValueKind == JsonValueKind.String)
        {
            string text = value.Value.GetString()?.Trim().ToLowerInvariant() ?? "";
            if (text is "true" or "1") return true;
            if (text is "false" or "0") return false;
        }
        return null;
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

    private static string Limit(string value, int maximum) => value.Length <= maximum ? value : value[..maximum];

    private static DatabaseTarget UnknownTarget() => new("unknown", DbKind.Mongo, "unknown", DatabaseSourceKind.Host, DatabaseRuntime.Native, Database: "fake");
}
