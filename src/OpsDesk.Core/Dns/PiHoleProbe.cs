using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using OpsDesk.Core.Models;

namespace OpsDesk.Core.Dns;

/// <summary>Read-only Pi-hole posture from chronometer JSON, local DNS files and an optional FTL database.</summary>
/// <remarks>
/// No Tokens are used. The FTL database is opened with <c>-readonly</c> and only a bounded
/// aggregate is queried; custom.list and CNAME files are the only configuration files read.
/// </remarks>
public static class PiHoleProbe
{
    private static readonly Regex FtlVersionRx = new(@"FTL version is\s+v?([0-9][0-9A-Za-z._-]*)", RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    private static readonly Regex CoreVersionRx = new(@"Core version is\s+v?([0-9][0-9A-Za-z._-]*)", RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    private const string Script = """
        printf '@@PIHOLE_STATUS|ok|\n'
        if command -v pihole >/dev/null 2>&1; then
          timeout 8s pihole -c -j 2>&1 | head -c 131072 | sed 's/^/@@PIHOLE_JSON|/'
          timeout 5s pihole -v 2>&1 | head -n 20 | sed 's/^/@@PIHOLE_VERSIONLINE|/'
        else
          printf '@@PIHOLE_STATUS|unsupported|pihole was not found\n'
        fi
        if [ -f /etc/pihole/custom.list ]; then
          timeout 3s awk '
            /^[[:space:]]*#/ { next }
            NF >= 2 { for (i=2; i<=NF; i++) { if ($i ~ /^#/) break; print "@@PIHOLE_CUSTOM|" $1 "|" $i } }
          ' /etc/pihole/custom.list 2>/dev/null | head -n 512
        fi
        for f in /etc/pihole/dnsmasq.d/*.conf; do
          [ -f "$f" ] || continue
          timeout 3s sed -n 's/^[[:space:]]*cname=//p' "$f" 2>/dev/null | head -n 256 | sed 's/^/@@PIHOLE_CNAME|/'
        done
        if [ -f /etc/pihole/setupVars.conf ]; then
          timeout 3s grep -E '^PIHOLE_DNS_[0-9]+=' /etc/pihole/setupVars.conf 2>/dev/null |
            cut -d= -f2- | head -n 16 | sed 's/^/@@PIHOLE_UPSTREAM|/'
        fi
        if command -v sqlite3 >/dev/null 2>&1 && [ -r /etc/pihole/pihole-FTL.db ]; then
          timeout 5s sqlite3 -readonly -batch /etc/pihole/pihole-FTL.db "SELECT COUNT(*), COALESCE(SUM(CASE WHEN status IN (1,4,5,6,7,8,9,10,11) THEN 1 ELSE 0 END),0) FROM queries WHERE timestamp >= CAST(strftime('%s','now','start of day') AS INTEGER);" 2>/dev/null |
            head -n 1 | sed 's/^/@@PIHOLE_DB|/'
        fi
        """;

    public static string Command(DnsResolverTarget target, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        ArgumentNullException.ThrowIfNull(target);
        if (target.Kind != DnsResolverKind.PiHole)
            throw new ArgumentException("PiHoleProbe requires a Pi-hole target.", nameof(target));
        return DnsResolverTargets.Command(target, Script, elevation);
    }

    public static DnsResolverProbeResult Parse(string? output, DnsResolverTarget target)
    {
        target ??= UnknownTarget();
        var json = new StringBuilder();
        var errors = new List<string>();
        var rewrites = new List<DnsRewrite>();
        var upstreams = new List<DnsUpstream>();
        string? version = null;
        long? queries = null;
        long? blocked = null;
        double? blockedPercent = null;
        double? cachePercent = null;
        double? qpm = null;
        bool unsupported = false;
        bool permission = false;
        bool jsonSeen = false;
        bool configSeen = false;
        bool dbSeen = false;
        string queryWindow = "unknown";

        foreach (string raw in DnsResolverText.Lines(output))
        {
            string line = raw.Trim();
            if (line.Length == 0) continue;

            string? statusTag = DnsResolverText.Tagged(line, "@@PIHOLE_STATUS|");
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

            string? jsonLine = DnsResolverText.Tagged(line, "@@PIHOLE_JSON|");
            if (jsonLine is not null)
            {
                jsonSeen = true;
                if (jsonLine.StartsWith("command not found", StringComparison.OrdinalIgnoreCase)
                    || jsonLine.Contains("permission denied", StringComparison.OrdinalIgnoreCase)
                    || jsonLine.Contains("not installed", StringComparison.OrdinalIgnoreCase))
                {
                    errors.Add(jsonLine);
                    if (jsonLine.Contains("permission denied", StringComparison.OrdinalIgnoreCase)) permission = true;
                    continue;
                }
                json.Append(jsonLine).Append('\n');
                continue;
            }

            string? versionLine = DnsResolverText.Tagged(line, "@@PIHOLE_VERSIONLINE|");
            if (versionLine is not null)
            {
                Match ftl = FtlVersionRx.Match(versionLine);
                if (ftl.Success) version ??= DnsResolverText.Limit(ftl.Groups[1].Value, 80);
                else
                {
                    Match core = CoreVersionRx.Match(versionLine);
                    if (core.Success) version ??= DnsResolverText.Limit(core.Groups[1].Value, 80);
                }
                continue;
            }

            string? custom = DnsResolverText.Tagged(line, "@@PIHOLE_CUSTOM|");
            if (custom is not null)
            {
                configSeen = true;
                string[] fields = custom.Split('|');
                if (fields.Length < 2 || !IPAddress.TryParse(fields[0].Trim(), out IPAddress? address)) continue;
                string type = address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? "A" : "AAAA";
                for (int i = 1; i < fields.Length; i++)
                {
                    DnsRewrite? rewrite = DnsResolverText.Rewrite(fields[i], type, address.ToString(), "pihole");
                    if (rewrite is not null && !rewrites.Any(r => r == rewrite)) rewrites.Add(rewrite);
                }
                continue;
            }

            string? cname = DnsResolverText.Tagged(line, "@@PIHOLE_CNAME|");
            if (cname is not null)
            {
                configSeen = true;
                string[] parts = cname.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length < 2) continue;
                DnsRewrite? rewrite = DnsResolverText.Rewrite(parts[0], "CNAME", parts[1], "pihole");
                if (rewrite is not null && !rewrites.Any(r => r == rewrite)) rewrites.Add(rewrite);
                continue;
            }

            string? upstream = DnsResolverText.Tagged(line, "@@PIHOLE_UPSTREAM|");
            if (upstream is not null)
            {
                configSeen = true;
                DnsUpstream? parsed = DnsResolverText.Upstream(upstream, protocol: "udp");
                if (parsed is not null && !upstreams.Any(u => u.Address == parsed.Address && u.Zone == parsed.Zone))
                    upstreams.Add(parsed);
                continue;
            }

            string? db = DnsResolverText.Tagged(line, "@@PIHOLE_DB|");
            if (db is not null)
            {
                dbSeen = true;
                string[] fields = db.Split('|');
                if (fields.Length >= 2 && DnsResolverText.NonNegativeLong(fields[0]) is long total)
                {
                    queries ??= total;
                    blocked ??= DnsResolverText.NonNegativeLong(fields[1]);
                    queryWindow = "today";
                }
            }
        }

        if (jsonSeen)
            ParseJson(json.ToString(), ref version, ref queries, ref blocked, ref blockedPercent, ref cachePercent, ref qpm, ref queryWindow, errors);

        if (blockedPercent is null && queries is > 0 && blocked.HasValue)
            blockedPercent = Math.Clamp(100.0 * blocked.Value / queries.Value, 0, 100);
        if (blockedPercent is > 100) blockedPercent = 100;
        if (qpm is double rate && !double.IsFinite(rate)) qpm = null;

        string combined = string.Join("\n", errors);
        string? error = DnsProbeFields.FirstError(errors);
        bool protectionDisabled = errors.Any(line => line.Contains("blocking is disabled", StringComparison.OrdinalIgnoreCase));
        DnsResolverStatus status;
        if (permission || IsPermission(combined))
        {
            status = DnsResolverStatus.PermissionDenied;
            error ??= "Pi-hole data could not be read.";
        }
        else if (queries.HasValue)
        {
            status = protectionDisabled ? DnsResolverStatus.Degraded : DnsResolverStatus.Healthy;
            if (status == DnsResolverStatus.Healthy) error = null;
        }
        else if (unsupported && !configSeen)
        {
            status = DnsResolverStatus.Unsupported;
            error ??= "pihole is not installed.";
        }
        else if (jsonSeen || dbSeen || configSeen || errors.Count > 0)
        {
            status = DnsResolverStatus.Degraded;
            error ??= "Pi-hole statistics are incomplete.";
        }
        else
        {
            status = DnsResolverStatus.Unknown;
        }

        var health = new DnsResolverHealth
        {
            Version = version,
            Queries = queries,
            QueriesPerMinute = qpm,
            CacheHitPercent = cachePercent,
            BlockedPercent = blockedPercent,
            QueryWindow = queryWindow,
            Upstreams = upstreams,
            Rewrites = rewrites,
            Error = status == DnsResolverStatus.Healthy ? null : error
        };
        return new DnsResolverProbeResult(target, status, DateTimeOffset.UtcNow) { Health = health };
    }

    private static void ParseJson(
        string text,
        ref string? version,
        ref long? queries,
        ref long? blocked,
        ref double? blockedPercent,
        ref double? cachePercent,
        ref double? qpm,
        ref string queryWindow,
        List<string> errors)
    {
        if (string.IsNullOrWhiteSpace(text)) return;
        try
        {
            using JsonDocument document = JsonDocument.Parse(text);
            JsonElement root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object) return;

            if (TryString(root, out string? jsonVersion, "version") && !string.IsNullOrWhiteSpace(jsonVersion))
                version ??= DnsResolverText.Limit(jsonVersion, 80);

            if (TryLong(root, out long q, "dns_queries_today", "queries", "dns_queries", "total_queries", "num_dns_queries"))
            {
                queries ??= q;
                queryWindow = TryProperty(root, "dns_queries_today") ? "today" : "lifetime";
            }
            if (TryLong(root, out long b, "ads_blocked_today", "blocked", "queries_blocked", "num_blocked_filtering"))
                blocked ??= b;
            if (TryDouble(root, out double percent, "ads_percentage_today", "percent_blocked", "blocked_percentage"))
                blockedPercent ??= Math.Clamp(percent, 0, 100);
            if (TryDouble(root, out double ratio, "cache_hit_ratio", "cache_hit_percentage"))
                cachePercent ??= Math.Clamp(ratio <= 1 ? ratio * 100 : ratio, 0, 100);
            if (TryLong(root, out long cached, "queries_cached", "cache_hits"))
            {
                if (queries is > 0)
                    cachePercent ??= Math.Clamp(100.0 * cached / queries.Value, 0, 100);
            }
            if (TryDouble(root, out double rate, "queries_per_minute", "qpm", "dns_queries_per_minute"))
                qpm ??= Math.Max(0, rate);
            if (TryString(root, out string? state, "status", "protection_status")
                && state is not null
                && state.Contains("disabled", StringComparison.OrdinalIgnoreCase))
                errors.Add("Pi-hole blocking is disabled.");
        }
        catch (JsonException)
        {
            errors.Add("Pi-hole returned malformed JSON.");
        }
    }

    private static bool TryProperty(JsonElement root, string name)
    {
        foreach (JsonProperty property in root.EnumerateObject())
            if (property.Name.Equals(name, StringComparison.OrdinalIgnoreCase)) return true;
        return false;
    }

    private static bool TryString(JsonElement root, out string? value, params string[] names)
    {
        foreach (JsonProperty property in root.EnumerateObject())
        {
            if (!names.Any(name => property.Name.Equals(name, StringComparison.OrdinalIgnoreCase))) continue;
            if (property.Value.ValueKind == JsonValueKind.String)
            {
                value = property.Value.GetString();
                return true;
            }
        }
        value = null;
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

    private static bool IsPermission(string value) =>
        value.Contains("permission denied", StringComparison.OrdinalIgnoreCase)
        || value.Contains("access denied", StringComparison.OrdinalIgnoreCase)
        || value.Contains("not permitted", StringComparison.OrdinalIgnoreCase);

    private static DnsResolverTarget UnknownTarget() =>
        new("unknown", DnsResolverKind.PiHole, "unknown", DnsResolverSourceKind.Host, DnsResolverRuntime.Native,
            Endpoint: "local:53");
}
