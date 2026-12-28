using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using OpsDesk.Core.NativeInterop;
using OpsDesk.Core.Models;

namespace OpsDesk.Core.Databases;

/// <summary>
/// Bounded, read-only discovery of native PostgreSQL/MariaDB instances and matching
/// Docker/Podman containers. Discovery never scans the filesystem for SQLite files.
/// </summary>
/// <remarks>
/// The script emits one secret-free line per target:
/// <c>@@DBTARGET|kind|source|runtime|name|endpoint|service|container|database|file</c>.
/// Empty fields are empty strings. The parser also accepts the equivalent
/// <c>@@DBTARGET|kind=postgres;source=host;runtime=native;name=db;...</c> form.
/// IDs are derived by the parser from stable source metadata, never trusted from host output.
/// </remarks>
public static class DatabaseDiscovery
{
    private const string Script = """
        emit() {
          ek=$1; es=$2; er=$3; en=$4; ee=$5; ev=$6; ec=$7; ed=$8
          clean() { printf '%s' "$1" | tr '\r\n|' '   ' | cut -c1-160; }
          printf '@@DBTARGET|%s|%s|%s|%s|%s|%s|%s|%s|%s\n' "$ek" "$es" "$er" "$(clean "$en")" "$(clean "$ee")" "$(clean "$ev")" "$(clean "$ec")" "$(clean "$ed")" ""
        }
        bounded() {
          if command -v timeout >/dev/null 2>&1; then timeout 5s "$@" </dev/null; else "$@" </dev/null; fi
        }

        if command -v pg_lsclusters >/dev/null 2>&1; then
          bounded pg_lsclusters --no-header 2>/dev/null | head -n 32 |
          while read -r pv pc pp ps po prest; do
            [ -n "$pc" ] || continue
            case "$pp" in ''|*[!0-9]*) continue;; esac
            emit postgres host native "$pc" "local:$pp" "postgresql@$pv-$pc.service" "" "" ""
          done
        fi

        if command -v systemctl >/dev/null 2>&1; then
          bounded systemctl list-units --all --type=service --no-legend --plain 2>/dev/null |
          head -n 4096 | awk '{print $1}' |
          while read -r unit; do
            case "$unit" in
              postgresql.service|postgresql@*.service|postgresql-*.service)
                emit postgres host native "$unit" "local:5432" "$unit" "" "" "";;
              mariadb.service|mysql.service|mysqld.service|mariadb@*.service|mysql@*.service)
                emit mariadb host native "$unit" "local:3306" "$unit" "" "" "";;
              redis.service|redis-server.service|valkey.service|valkey-server.service|*redis*.service|*valkey*.service)
                emit redis host native "$unit" "local:6379" "$unit" "" "" "";;
              mongod.service|mongodb.service|mongos.service)
                emit mongo host native "$unit" "local:27017" "$unit" "" "" "";;
            esac
          done
        fi

        if command -v ss >/dev/null 2>&1; then
          bounded ss -H -lntp 2>/dev/null | head -n 512 |
          while read -r ls lr lt local peer process; do
            port=${local##*:}
            case "$port" in
              5432)
                case "$process" in
                  *'"postgres"'*|*'"postmaster"'*|'') emit postgres host native "postgres-$port" "local:$port" "" "" "" "";;
                esac;;
              3306)
                case "$process" in
                  *'"mariadbd"'*|*'"mysqld"'*|'') emit mariadb host native "mariadb-$port" "local:$port" "" "" "" "";;
                esac;;
              6379)
                case "$process" in
                  *'"redis-server"'*|*'"valkey-server"'*|'') emit redis host native "redis-$port" "local:$port" "" "" "" "";;
                esac;;
              27017)
                case "$process" in
                  *'"mongod"'*|*'"mongos"'*|'') emit mongo host native "mongo-$port" "local:$port" "" "" "" "";;
                esac;;
            esac
          done
        fi

        if command -v docker >/dev/null 2>&1; then
          bounded docker ps --all --no-trunc --format '{{.ID}}|{{.Names}}|{{.Image}}' 2>/dev/null | head -n 128 |
          awk -F'|' '
            function engine_of(image, name, n, parts, i, base) {
              base=tolower(image); sub(/^.*\//, "", base); sub(/[:@].*$/, "", base)
              if (base=="postgres" || base=="postgresql") return "postgres"
              if (base=="mariadb" || base=="mysql") return "mariadb"
              if (base=="redis" || base=="valkey" || base=="keydb") return "redis"
              if (base=="mongo" || base=="mongodb") return "mongo"
              n=split(tolower(name), parts, /[^a-z0-9]+/)
              for (i=1; i<=n; i++) {
                if (parts[i]=="postgres" || parts[i]=="postgresql") return "postgres"
                if (parts[i]=="mariadb" || parts[i]=="mysql") return "mariadb"
                if (parts[i]=="redis" || parts[i]=="valkey") return "redis"
                if (parts[i]=="mongo" || parts[i]=="mongodb") return "mongo"
              }
              return ""
            }
            { k=engine_of($3, $2); if (k!="") print k "|" $1 "|" $2 "|" $3 }
          ' |
          while IFS='|' read -r kind cid cname image; do
            [ -n "$cid$cname" ] || continue
            emit "$kind" container docker "$cname" "" "" "$cid" "" ""
          done
        fi

        if command -v podman >/dev/null 2>&1; then
          bounded podman ps --all --no-trunc --format '{{.ID}}|{{.Names}}|{{.Image}}' 2>/dev/null | head -n 128 |
          awk -F'|' '
            function engine_of(image, name, n, parts, i, base) {
              base=tolower(image); sub(/^.*\//, "", base); sub(/[:@].*$/, "", base)
              if (base=="postgres" || base=="postgresql") return "postgres"
              if (base=="mariadb" || base=="mysql") return "mariadb"
              if (base=="redis" || base=="valkey" || base=="keydb") return "redis"
              if (base=="mongo" || base=="mongodb") return "mongo"
              n=split(tolower(name), parts, /[^a-z0-9]+/)
              for (i=1; i<=n; i++) {
                if (parts[i]=="postgres" || parts[i]=="postgresql") return "postgres"
                if (parts[i]=="mariadb" || parts[i]=="mysql") return "mariadb"
                if (parts[i]=="redis" || parts[i]=="valkey") return "redis"
                if (parts[i]=="mongo" || parts[i]=="mongodb") return "mongo"
              }
              return ""
            }
            { k=engine_of($3, $2); if (k!="") print k "|" $1 "|" $2 "|" $3 }
          ' |
          while IFS='|' read -r kind cid cname image; do
            [ -n "$cid$cname" ] || continue
            emit "$kind" container podman "$cname" "" "" "$cid" "" ""
          done
        fi
        """;

    /// <summary>Builds the bounded discovery script with optional host privilege elevation.</summary>
    public static string Command(PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        string native = RustCore.DatabaseDiscoveryCommand((int)elevation);
        return !string.IsNullOrWhiteSpace(native) ? native : DatabaseText.Wrap(DatabaseText.Lf(Script), elevation);
    }

    /// <summary>Parses tagged discovery output, ignoring noise and malformed or unsafe rows.</summary>
    public static IReadOnlyList<DatabaseTarget> Parse(string? output)
    {
        try
        {
            if (RustCore.TryParseDatabaseDiscovery(output, out string json))
            {
                using JsonDocument document = JsonDocument.Parse(json);
                var native = new List<DatabaseTarget>();
                foreach (JsonElement item in document.RootElement.EnumerateArray())
                {
                    DbKind? kind = JsonKind(item);
                    DatabaseSourceKind? source = JsonSource(item);
                    DatabaseRuntime? runtime = JsonRuntime(item);
                    string id = item.TryGetProperty("id", out JsonElement idElement) ? idElement.GetString() ?? "" : "";
                    string name = item.TryGetProperty("name", out JsonElement nameElement) ? nameElement.GetString() ?? "" : "";
                    if (kind is null || source is null || runtime is null || id.Length == 0 || name.Length == 0) continue;
                    native.Add(new DatabaseTarget(id,kind.Value,name,source.Value,runtime.Value,
                        JsonOptional(item,"container_id"),JsonOptional(item,"service_unit"),JsonOptional(item,"endpoint"),
                        JsonOptional(item,"database"),JsonOptional(item,"file_path")));
                }
                return native;
            }
        }
        catch
        {
        }
        try
        {
            if (string.IsNullOrWhiteSpace(output)) return [];
            var bySource = new Dictionary<string, DatabaseTarget>(StringComparer.OrdinalIgnoreCase);
            foreach (string raw in output.Split('\n'))
            {
                string line = raw.Trim('\r', ' ', '\t');
                if (line.Length == 0 || !line.StartsWith("@@DBTARGET|", StringComparison.Ordinal)) continue;
                string[] fields = line.Split('|');
                DatabaseTarget? target = fields.Length >= 5 && !fields[1].Contains('=')
                    ? ParsePositional(fields)
                    : ParsePairs(fields);
                if (target is null) continue;
                string key = SourceKey(target);
                if (bySource.TryGetValue(key, out DatabaseTarget? prior))
                    bySource[key] = Merge(prior, target);
                else
                    bySource[key] = target;
            }

            return bySource.Values
                .Select(t => t with { Id = StableId(t) })
                .OrderBy(t => t.Kind).ThenBy(t => t.Source).ThenBy(t => t.Runtime)
                .ThenBy(t => t.Name, StringComparer.OrdinalIgnoreCase)
                .ThenBy(t => t.Id, StringComparer.Ordinal)
                .ToArray();
        }
        catch
        {
            return [];
        }
    }

    private static DatabaseTarget? ParsePositional(string[] fields)
    {
        if (fields.Length < 5 || !TryKind(fields[1], out DbKind kind)
            || !TrySource(fields[2], out DatabaseSourceKind source)
            || !TryRuntime(fields[3], out DatabaseRuntime runtime)) return null;
        string name = Clean(fields[4]);
        if (name.Length == 0) return null;
        string? endpoint = CleanEndpoint(Field(fields, 5));
        string? service = Optional(Field(fields, 6));
        string? container = Optional(Field(fields, 7));
        string? database = Optional(Field(fields, 8));
        string? file = Optional(Field(fields, 9));
        return Build(kind, source, runtime, name, endpoint, service, container, database, file);
    }

    private static DatabaseTarget? ParsePairs(string[] fields)
    {
        if (fields.Length < 2) return null;
        var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (string segment in string.Join('|', fields[1..]).Split(';'))
        {
            int eq = segment.IndexOf('=');
            if (eq <= 0) continue;
            values[segment[..eq].Trim()] = segment[(eq + 1)..].Trim();
        }

        if (!values.TryGetValue("kind", out string? kindText) || !TryKind(kindText, out DbKind kind)
            || !values.TryGetValue("source", out string? sourceText) || !TrySource(sourceText, out DatabaseSourceKind source)
            || !values.TryGetValue("runtime", out string? runtimeText) || !TryRuntime(runtimeText, out DatabaseRuntime runtime)
            || !values.TryGetValue("name", out string? nameText)) return null;
        string name = Clean(nameText ?? "");
        if (name.Length == 0) return null;
        return Build(kind, source, runtime, name,
            CleanEndpoint(values.TryGetValue("endpoint", out string? endpoint) ? endpoint : null),
            Optional(values.TryGetValue("service", out string? service) ? service : null),
            Optional(values.TryGetValue("container", out string? container) ? container : null),
            Optional(values.TryGetValue("database", out string? database) ? database : null),
            Optional(values.TryGetValue("file", out string? file) ? file : null));
    }

    private static DatabaseTarget? Build(DbKind kind, DatabaseSourceKind source, DatabaseRuntime runtime,
        string name, string? endpoint, string? service, string? container, string? database, string? file)
    {
        if (source == DatabaseSourceKind.Container)
        {
            if (runtime is not (DatabaseRuntime.Docker or DatabaseRuntime.Podman)) return null;
            container ??= name;
            if (container.Length == 0) return null;
        }
        else
        {
            if (runtime != DatabaseRuntime.Native || container is not null || file is not null) return null;
            endpoint ??= "local:" + DefaultPort(kind);
        }

        return new DatabaseTarget("", kind, name, source, runtime,
            Truncate(container, 160), Truncate(service, 200), Truncate(endpoint, 255),
            Truncate(database, 63), source == DatabaseSourceKind.File ? Truncate(file, 255) : null);
    }

    private static DatabaseTarget Merge(DatabaseTarget first, DatabaseTarget second) => first with
    {
        Name = first.Name.Length == 0 ? second.Name : first.Name,
        ContainerId = first.ContainerId ?? second.ContainerId,
        ServiceUnit = first.ServiceUnit ?? second.ServiceUnit,
        Endpoint = first.Endpoint ?? second.Endpoint,
        Database = first.Database ?? second.Database,
        FilePath = first.FilePath ?? second.FilePath
    };

    private static string SourceKey(DatabaseTarget target)
    {
        if (target.Source == DatabaseSourceKind.Container)
            return $"{target.Runtime}|container|{(target.ContainerId ?? target.Name).ToLowerInvariant()}";
        string port = PortOf(target.Endpoint) ?? DefaultPort(target.Kind);
        return $"{target.Kind}|host|{port}";
    }

    private static string StableId(DatabaseTarget target)
    {
        string discriminator = target.Source == DatabaseSourceKind.Container
            ? $"{target.Runtime}|container|{target.Name.ToLowerInvariant()}"
            : $"{target.Kind}|host|{(PortOf(target.Endpoint) ?? target.Endpoint ?? target.Name).ToLowerInvariant()}";
        string hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(discriminator)))[..16].ToLowerInvariant();
        string runtime = target.Source == DatabaseSourceKind.Container
            ? target.Runtime.ToString().ToLowerInvariant()
            : "host";
        return $"{target.Kind.ToString().ToLowerInvariant()}-{runtime}-{hash}";
    }

    private static string DefaultPort(DbKind kind) => kind switch
    {
        DbKind.Postgres => "5432",
        DbKind.MariaDb => "3306",
        DbKind.Redis => "6379",
        DbKind.Mongo => "27017",
        _ => "0"
    };

    private static string? PortOf(string? endpoint)
    {
        if (string.IsNullOrWhiteSpace(endpoint)) return null;
        int colon = endpoint.LastIndexOf(':');
        if (colon < 0 || colon == endpoint.Length - 1) return null;
        string port = endpoint[(colon + 1)..];
        return port.Length <= 5 && port.All(char.IsAsciiDigit) ? port : null;
    }

    private static DbKind? JsonKind(JsonElement item)
        => item.TryGetProperty("kind",out JsonElement value)&&value.ValueKind==JsonValueKind.String
            ? value.GetString()?.ToLowerInvariant() switch{"postgres"=>DbKind.Postgres,"mariadb"=>DbKind.MariaDb,"redis"=>DbKind.Redis,"sqlite"=>DbKind.Sqlite,"mongo"=>DbKind.Mongo,_=>null}:null;
    private static DatabaseSourceKind? JsonSource(JsonElement item)
        => item.TryGetProperty("source",out JsonElement value)&&value.ValueKind==JsonValueKind.String
            ? value.GetString()?.ToLowerInvariant() switch{"host"=>DatabaseSourceKind.Host,"container"=>DatabaseSourceKind.Container,"file"=>DatabaseSourceKind.File,_=>null}:null;
    private static DatabaseRuntime? JsonRuntime(JsonElement item)
        => item.TryGetProperty("runtime",out JsonElement value)&&value.ValueKind==JsonValueKind.String
            ? value.GetString()?.ToLowerInvariant() switch{"native"=>DatabaseRuntime.Native,"docker"=>DatabaseRuntime.Docker,"podman"=>DatabaseRuntime.Podman,_=>null}:null;
    private static string? JsonOptional(JsonElement item,string name)
        => item.TryGetProperty(name,out JsonElement value)&&value.ValueKind==JsonValueKind.String?value.GetString():null;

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
            case "mongo":
            case "mongodb": kind = DbKind.Mongo; return true;
            default: kind = default; return false;
        }
    }

    private static bool TrySource(string value, out DatabaseSourceKind source)
    {
        switch (value.Trim().ToLowerInvariant())
        {
            case "host": source = DatabaseSourceKind.Host; return true;
            case "container": source = DatabaseSourceKind.Container; return true;
            default: source = default; return false;
        }
    }

    private static bool TryRuntime(string value, out DatabaseRuntime runtime)
    {
        switch (value.Trim().ToLowerInvariant())
        {
            case "native": runtime = DatabaseRuntime.Native; return true;
            case "docker": runtime = DatabaseRuntime.Docker; return true;
            case "podman": runtime = DatabaseRuntime.Podman; return true;
            default: runtime = default; return false;
        }
    }

    private static string Clean(string value) => Truncate(DatabaseText.Field(value), 160);

    private static string? CleanEndpoint(string? value)
    {
        string endpoint = Truncate(DatabaseText.Field(value ?? ""), 255);
        if (endpoint.Length == 0 || endpoint == "-" || endpoint.Contains('@', StringComparison.Ordinal)) return null;
        return endpoint;
    }

    private static string? Optional(string? value)
    {
        string text = Truncate(DatabaseText.Field(value ?? ""), 200);
        return text.Length == 0 || text == "-" ? null : text;
    }

    private static string Field(string[] fields, int index) => index < fields.Length ? fields[index] : "";

    private static string Truncate(string? value, int maximum)
    {
        string text = (value ?? "").Trim();
        return text.Length == 0 ? "" : text[..Math.Min(text.Length, maximum)];
    }
}
