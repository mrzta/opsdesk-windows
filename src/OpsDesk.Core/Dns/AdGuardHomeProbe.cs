using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;
using OpsDesk.Core.Models;

namespace OpsDesk.Core.Dns;

/// <summary>Read-only AdGuard Home probe using the localhost API or an allowlisted config projection.</summary>
/// <remarks>
/// No authentication header or token is ever sent. Every JSON property is read individually;
/// only version, query/block counters and configured upstreams/rewrites are projected. Password
/// hashes, users, filters and the rest of AdGuardHome.yaml are never read into the result.
/// </remarks>
public static class AdGuardHomeProbe
{
    private const string Script = """
        printf '@@ADGUARD_STATUS|ok|\n'
        if command -v curl >/dev/null 2>&1; then
          timeout 8s curl -fsS --max-time 5 --connect-timeout 3 http://127.0.0.1:3000/control/status 2>&1 |
            head -c 65536 | sed 's/^/@@ADGUARD_STATUSJSON|/'
          timeout 8s curl -fsS --max-time 5 --connect-timeout 3 http://127.0.0.1:3000/control/stats 2>&1 |
            head -c 131072 | sed 's/^/@@ADGUARD_STATSJSON|/'
        else
          printf '@@ADGUARD_STATUS|unsupported|curl was not found\n'
        fi
        ADG=''
        for f in /opt/AdGuardHome/AdGuardHome.yaml /etc/AdGuardHome.yaml /opt/adguardhome/conf/AdGuardHome.yaml; do
          if [ -f "$f" ]; then ADG=$f; break; fi
        done
        if [ -n "$ADG" ]; then
          timeout 3s awk '
            function indent(s, i) { i=0; while (i < length(s) && substr(s, i+1, 1) == " ") i++; return i }
            function trim(s) { sub(/^[[:space:]]+/, "", s); sub(/[[:space:]]+$/, "", s); return s }
            function keyof(s, k) { k=s; sub(/^[[:space:]]+/, "", k); sub(/:.*/, "", k); return k }
            /^[[:space:]]*#/ { next }
            /^[[:space:]]*$/ { next }
            {
              ind=indent($0); k=keyof($0); val=$0; sub(/^[^:]*:[[:space:]]*/, "", val); sub(/[[:space:]]+#.*$/, "", val)
              if (ind==0) {
                top=k; subkey=""
                if (k=="version") print "@@ADGUARD_VERSION|" trim(val)
                next
              }
              if (top != "dns") next
              if (ind==2 && $0 !~ /^[[:space:]]*-/) { subkey=k; next }
              if (subkey=="upstream_dns" && $0 ~ /^[[:space:]]*-[[:space:]]+/) {
                v=$0; sub(/^[[:space:]]*-[[:space:]]+/, "", v); print "@@ADGUARD_UPSTREAM|" trim(v)
              }
              if (subkey=="rewrites") {
                if ($0 ~ /domain:/) { v=$0; sub(/^.*domain:[[:space:]]*/, "", v); domain=trim(v) }
                if ($0 ~ /answer:/) { v=$0; sub(/^.*answer:[[:space:]]*/, "", v); print "@@ADGUARD_REWRITE|" domain "|" trim(v) }
              }
            }
          ' "$ADG" 2>/dev/null | head -n 512
        fi
        """;

    public static string Command(DnsResolverTarget target, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        ArgumentNullException.ThrowIfNull(target);
        if (target.Kind != DnsResolverKind.AdGuardHome)
            throw new ArgumentException("AdGuardHomeProbe requires an AdGuard Home target.", nameof(target));
        return DnsResolverTargets.Command(target, Script, elevation);
    }

    public static DnsResolverProbeResult Parse(string? output, DnsResolverTarget target)
    {
        target ??= UnknownTarget();
        var statusJson = new StringBuilder();
        var statsJson = new StringBuilder();
        var errors = new List<string>();
        var rewrites = new List<DnsRewrite>();
        var upstreams = new List<DnsUpstream>();
        string? version = null;
        long? queries = null;
        long? blocked = null;
        double? blockedPercent = null;
        bool unsupported = false;
        bool permission = false;
        bool statusSeen = false;
        bool statsSeen = false;
        bool configSeen = false;
        bool running = true;

        foreach (string raw in DnsResolverText.Lines(output))
        {
            string line = raw.Trim();
            if (line.Length == 0) continue;

            string? statusTag = DnsResolverText.Tagged(line, "@@ADGUARD_STATUS|");
            if (statusTag is not null)
            {
                string[] fields = statusTag.Split('|', 2);
                string state = fields[0].Trim().ToLowerInvariant();
                if (state == "unsupported") unsupported = true;
                if (state.Contains("permission", StringComparison.Ordinal) || state.Contains("denied", StringComparison.Ordinal))
                    permission = true;
                if (fields.Length > 1 && fields[1].Length > 0) errors.Add(fields[1]);
                continue;
            }

            string? statusLine = DnsResolverText.Tagged(line, "@@ADGUARD_STATUSJSON|");
            if (statusLine is not null)
            {
                statusSeen = true;
                if (AddApiError(statusLine, errors, ref permission)) continue;
                statusJson.Append(statusLine).Append('\n');
                continue;
            }
            string? statsLine = DnsResolverText.Tagged(line, "@@ADGUARD_STATSJSON|");
            if (statsLine is not null)
            {
                statsSeen = true;
                if (AddApiError(statsLine, errors, ref permission)) continue;
                statsJson.Append(statsLine).Append('\n');
                continue;
            }

            string? configVersion = DnsResolverText.Tagged(line, "@@ADGUARD_VERSION|");
            if (configVersion is not null)
            {
                configSeen = true;
                version ??= DnsResolverText.Limit(configVersion, 80);
                continue;
            }

            string? upstream = DnsResolverText.Tagged(line, "@@ADGUARD_UPSTREAM|");
            if (upstream is not null)
            {
                configSeen = true;
                DnsUpstream? parsed = DnsResolverText.Upstream(upstream);
                if (parsed is not null && !upstreams.Any(u => u.Address == parsed.Address && u.Zone == parsed.Zone))
                    upstreams.Add(parsed);
                continue;
            }

            string? rewriteLine = DnsResolverText.Tagged(line, "@@ADGUARD_REWRITE|");
            if (rewriteLine is not null)
            {
                configSeen = true;
                string[] fields = rewriteLine.Split('|', 2);
                if (fields.Length != 2) continue;
                foreach (string answer in fields[1].Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
                {
                    string type = IPAddress.TryParse(answer.Trim('[', ']'), out IPAddress? address)
                        ? address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? "A" : "AAAA"
                        : "CNAME";
                    DnsRewrite? rewrite = DnsResolverText.Rewrite(fields[0], type, answer, "adguardhome");
                    if (rewrite is not null && !rewrites.Any(r => r == rewrite)) rewrites.Add(rewrite);
                }
                continue;
            }

            if (line.StartsWith("curl:", StringComparison.Ordinal) || line.Contains("returned error:", StringComparison.OrdinalIgnoreCase))
            {
                errors.Add(line);
                if (line.Contains(" 401", StringComparison.Ordinal) || line.Contains(" 403", StringComparison.Ordinal)) permission = true;
            }
        }

        if (statusSeen) ParseStatus(statusJson.ToString(), ref version, ref running, errors);
        if (statsSeen) ParseStats(statsJson.ToString(), ref queries, ref blocked, ref blockedPercent, errors);
        if (blockedPercent is null && queries is > 0 && blocked.HasValue)
            blockedPercent = Math.Clamp(100.0 * blocked.Value / queries.Value, 0, 100);
        if (blockedPercent is > 100) blockedPercent = 100;
        if (!running) errors.Add("AdGuard Home is not running.");

        string combined = string.Join("\n", errors);
        string? error = DnsProbeFields.FirstError(errors);
        DnsResolverStatus status;
        if (permission || IsPermission(combined))
        {
            status = DnsResolverStatus.PermissionDenied;
            error ??= "AdGuard Home API access was denied.";
        }
        else if (queries.HasValue)
        {
            status = running ? DnsResolverStatus.Healthy : DnsResolverStatus.Degraded;
            if (status == DnsResolverStatus.Healthy) error = null;
        }
        else if (unsupported && !configSeen)
        {
            status = DnsResolverStatus.Unsupported;
            error ??= "curl is not available.";
        }
        else if (!configSeen && (combined.Contains("failed to connect", StringComparison.OrdinalIgnoreCase)
                 || combined.Contains("connection refused", StringComparison.OrdinalIgnoreCase)))
        {
            status = DnsResolverStatus.Unreachable;
            error ??= "AdGuard Home API is unreachable.";
        }
        else if (statusSeen || statsSeen || configSeen || errors.Count > 0)
        {
            status = DnsResolverStatus.Degraded;
            error ??= "AdGuard Home statistics are incomplete.";
        }
        else
        {
            status = DnsResolverStatus.Unknown;
        }

        var health = new DnsResolverHealth
        {
            Version = version,
            Queries = queries,
            BlockedPercent = blockedPercent,
            QueryWindow = queries.HasValue ? "lifetime" : "unknown",
            Upstreams = upstreams,
            Rewrites = rewrites,
            Error = status == DnsResolverStatus.Healthy ? null : error
        };
        return new DnsResolverProbeResult(target, status, DateTimeOffset.UtcNow) { Health = health };
    }

    private static void ParseStatus(string text, ref string? version, ref bool running, List<string> errors)
    {
        if (string.IsNullOrWhiteSpace(text)) return;
        try
        {
            using JsonDocument document = JsonDocument.Parse(text);
            JsonElement root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object) return;
            if (TryString(root, "version", out string? textVersion) && !string.IsNullOrWhiteSpace(textVersion))
                version ??= DnsResolverText.Limit(textVersion.TrimStart('v', 'V'), 80);
            if (TryBool(root, "running", out bool isRunning)) running = isRunning;
        }
        catch (JsonException)
        {
            errors.Add("AdGuard Home status returned malformed JSON.");
        }
    }

    private static void ParseStats(string text, ref long? queries, ref long? blocked, ref double? blockedPercent, List<string> errors)
    {
        if (string.IsNullOrWhiteSpace(text)) return;
        try
        {
            using JsonDocument document = JsonDocument.Parse(text);
            JsonElement root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object) return;
            if (TryLong(root, out long q, "num_dns_queries", "dns_queries", "queries", "total_queries"))
                queries = q;
            if (TryLong(root, out long b, "num_blocked_filtering", "blocked_filtering", "blocked", "queries_blocked"))
                blocked = b;
            if (TryDouble(root, out double percent, "blocked_percentage", "percent_blocked"))
                blockedPercent = Math.Clamp(percent, 0, 100);
        }
        catch (JsonException)
        {
            errors.Add("AdGuard Home statistics returned malformed JSON.");
        }
    }

    private static bool TryString(JsonElement root, string name, out string? value)
    {
        foreach (JsonProperty property in root.EnumerateObject())
        {
            if (!property.Name.Equals(name, StringComparison.OrdinalIgnoreCase)) continue;
            if (property.Value.ValueKind == JsonValueKind.String)
            {
                value = property.Value.GetString();
                return true;
            }
        }
        value = null;
        return false;
    }

    private static bool TryBool(JsonElement root, string name, out bool value)
    {
        foreach (JsonProperty property in root.EnumerateObject())
        {
            if (!property.Name.Equals(name, StringComparison.OrdinalIgnoreCase)) continue;
            if (property.Value.ValueKind is JsonValueKind.True or JsonValueKind.False)
            {
                value = property.Value.GetBoolean();
                return true;
            }
        }
        value = false;
        return false;
    }

    private static bool TryLong(JsonElement root, out long value, params string[] names)
    {
        foreach (JsonProperty property in root.EnumerateObject())
        {
            if (!names.Any(name => property.Name.Equals(name, StringComparison.OrdinalIgnoreCase))) continue;
            if (property.Value.ValueKind == JsonValueKind.Number && property.Value.TryGetInt64(out value) && value >= 0)
                return true;
            if (property.Value.ValueKind == JsonValueKind.String
                && long.TryParse(property.Value.GetString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out value)
                && value >= 0) return true;
        }
        value = 0;
        return false;
    }

    private static bool TryDouble(JsonElement root, out double value, params string[] names)
    {
        foreach (JsonProperty property in root.EnumerateObject())
        {
            if (!names.Any(name => property.Name.Equals(name, StringComparison.OrdinalIgnoreCase))) continue;
            if (property.Value.ValueKind == JsonValueKind.Number && property.Value.TryGetDouble(out value)
                && double.IsFinite(value)) return true;
            if (property.Value.ValueKind == JsonValueKind.String
                && double.TryParse(property.Value.GetString(), NumberStyles.Float, CultureInfo.InvariantCulture, out value)
                && double.IsFinite(value)) return true;
        }
        value = 0;
        return false;
    }

    private static bool AddApiError(string text, List<string> errors, ref bool permission)
    {
        if (!text.StartsWith("curl:", StringComparison.OrdinalIgnoreCase)
            && !text.Contains("returned error:", StringComparison.OrdinalIgnoreCase)
            && !text.Contains("command not found", StringComparison.OrdinalIgnoreCase)) return false;
        errors.Add(text);
        if (text.Contains(" 401", StringComparison.Ordinal) || text.Contains(" 403", StringComparison.Ordinal)
            || text.Contains("unauthorized", StringComparison.OrdinalIgnoreCase)
            || text.Contains("forbidden", StringComparison.OrdinalIgnoreCase)) permission = true;
        return true;
    }

    private static bool IsPermission(string value) =>
        value.Contains("403", StringComparison.Ordinal) || value.Contains("401", StringComparison.Ordinal)
        || value.Contains("forbidden", StringComparison.OrdinalIgnoreCase)
        || value.Contains("unauthorized", StringComparison.OrdinalIgnoreCase);

    private static DnsResolverTarget UnknownTarget() =>
        new("unknown", DnsResolverKind.AdGuardHome, "unknown", DnsResolverSourceKind.Host, DnsResolverRuntime.Native,
            Endpoint: "local:53");
}
