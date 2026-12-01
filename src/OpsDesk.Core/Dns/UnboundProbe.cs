using System.Text.RegularExpressions;
using OpsDesk.Core.Models;

namespace OpsDesk.Core.Dns;

/// <summary>Read-only Unbound statistics and configuration projection.</summary>
/// <remarks>
/// Uses <c>unbound-control stats_noreset</c> so the daemon's counters are not reset, and only
/// allowlisted <c>local-data</c> and <c>forward-addr</c> directives are projected from configuration.
/// </remarks>
public static class UnboundProbe
{
    private const string StatsPrefix = "@@UNBOUND_STATSLINE|";
    private const string StatusPrefix = "@@UNBOUND_STATUSLINE|";
    private const string LocalPrefix = "@@UNBOUND_LOCALDATA|";
    private const string ConfigLocalPrefix = "@@UNBOUND_LOCAL|";
    private const string UpstreamPrefix = "@@UNBOUND_UPSTREAM|";
    private const string StatusTag = "@@UNBOUND_STATUS|";

    private static readonly Regex VersionLineRx = new(@"^\s*version:\s*(\S+)", RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    private static readonly Regex UptimeLineRx = new(@"^\s*uptime:\s*([0-9]+(?:\.[0-9]+)?)", RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    private const string Script = """
        printf '@@UNBOUND_STATUS|ok|\n'
        if command -v unbound-control >/dev/null 2>&1; then
          timeout 8s unbound-control status 2>&1 | head -n 80 | sed 's/^/@@UNBOUND_STATUSLINE|/'
          timeout 12s unbound-control stats_noreset 2>&1 | head -n 512 | sed 's/^/@@UNBOUND_STATSLINE|/'
          timeout 8s unbound-control list_local_data 2>&1 | head -n 256 | sed 's/^/@@UNBOUND_LOCALDATA|/'
        else
          printf '@@UNBOUND_STATUS|unsupported|unbound-control was not found\n'
        fi
        for f in /etc/unbound/unbound.conf /etc/unbound/unbound.conf.d/*.conf; do
          [ -f "$f" ] || continue
          timeout 3s awk '
            /^[[:space:]]*local-data:[[:space:]]*"/ {
              line=$0; sub(/^[^"]*"/, "", line); sub(/".*$/, "", line);
              print "@@UNBOUND_LOCAL|" line
            }
            /^[[:space:]]*forward-addr:[[:space:]]*/ {
              line=$0; sub(/^[[:space:]]*forward-addr:[[:space:]]*/, "", line); sub(/[[:space:]#].*$/, "", line);
              if (line != "") print "@@UNBOUND_UPSTREAM|" line
            }
          ' "$f" 2>/dev/null | head -n 512
        done
        """;

    public static string Command(DnsResolverTarget target, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        ArgumentNullException.ThrowIfNull(target);
        if (target.Kind != DnsResolverKind.Unbound)
            throw new ArgumentException("UnboundProbe requires an Unbound target.", nameof(target));
        return DnsResolverTargets.Command(target, Script, elevation);
    }

    public static DnsResolverProbeResult Parse(string? output, DnsResolverTarget target)
    {
        target ??= UnknownTarget();
        var stats = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var errors = new List<string>();
        var rewrites = new List<DnsRewrite>();
        var upstreams = new List<DnsUpstream>();
        bool unsupported = false;
        bool permission = false;
        bool statusError = false;
        string? version = null;
        TimeSpan? uptime = null;
        bool configSeen = false;

        foreach (string raw in DnsResolverText.Lines(output))
        {
            string line = raw.Trim();
            if (line.Length == 0) continue;

            string? statusTag = DnsResolverText.Tagged(line, StatusTag);
            if (statusTag is not null)
            {
                string[] fields = statusTag.Split('|', 2);
                string state = fields[0].Trim().ToLowerInvariant();
                if (state == "unsupported") unsupported = true;
                else if (state.Contains("permission", StringComparison.Ordinal) || state.Contains("denied", StringComparison.Ordinal)) permission = true;
                if (fields.Length > 1 && fields[1].Length > 0) errors.Add(fields[1]);
                continue;
            }

            string? statusLine = DnsResolverText.Tagged(line, StatusPrefix);
            if (statusLine is not null)
            {
                string text = statusLine.Trim();
                Match versionMatch = VersionLineRx.Match(text);
                if (versionMatch.Success) version = DnsResolverText.Limit(versionMatch.Groups[1].Value, 80);
                Match uptimeMatch = UptimeLineRx.Match(text);
                if (uptimeMatch.Success && DnsResolverText.NonNegativeDouble(uptimeMatch.Groups[1].Value) is double seconds)
                    uptime = TimeSpan.FromSeconds(Math.Min(seconds, TimeSpan.MaxValue.TotalSeconds / 2));
                if (LooksLikeError(text)) { errors.Add(text); statusError = true; }
                continue;
            }

            string? statLine = DnsResolverText.Tagged(line, StatsPrefix);
            if (statLine is not null)
            {
                string text = statLine.Trim();
                int equals = text.IndexOf('=');
                if (equals > 0 && equals < text.Length - 1)
                {
                    string key = text[..equals].Trim();
                    string value = text[(equals + 1)..].Trim();
                    if (key.Length > 0 && key.Length <= 80 && key.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-'))
                        stats[key] = value;
                }
                else if (LooksLikeError(text)) errors.Add(text);
                continue;
            }

            string? local = DnsResolverText.Tagged(line, LocalPrefix);
            if (local is null) local = DnsResolverText.Tagged(line, ConfigLocalPrefix);
            if (local is not null)
            {
                configSeen = true;
                DnsRewrite? rewrite = ParseLocalData(local);
                if (rewrite is not null && !rewrites.Any(r => r == rewrite)) rewrites.Add(rewrite);
                continue;
            }

            string? upstream = DnsResolverText.Tagged(line, UpstreamPrefix);
            if (upstream is not null)
            {
                configSeen = true;
                DnsUpstream? parsed = DnsResolverText.Upstream(upstream);
                if (parsed is not null && !upstreams.Any(u => u.Address == parsed.Address && u.Zone == parsed.Zone))
                    upstreams.Add(parsed);
                continue;
            }

            if (LooksLikeError(line)) errors.Add(line);
        }

        uptime ??= DnsResolverText.Seconds(Get(stats, "time.up"));
        long? queries = DnsResolverText.NonNegativeLong(Get(stats, "total.num.queries"));
        long? hits = DnsResolverText.NonNegativeLong(Get(stats, "total.num.cachehits"));
        long? misses = DnsResolverText.NonNegativeLong(Get(stats, "total.num.cachemiss"));
        double? cachePercent = hits.HasValue && misses.HasValue && hits.Value + misses.Value > 0
            ? Math.Clamp(100.0 * hits.Value / (hits.Value + misses.Value), 0, 100)
            : null;
        double? qpm = queries.HasValue && uptime is { TotalSeconds: > 0 }
            ? queries.Value / (uptime.Value.TotalSeconds / 60.0)
            : null;
        if (qpm is double rate && !double.IsFinite(rate)) qpm = null;

        bool hasStats = queries.HasValue;
        string combined = string.Join("\n", errors);
        string? error = DnsProbeFields.FirstError(errors);
        DnsResolverStatus status;
        if (permission || IsPermission(combined))
        {
            status = DnsResolverStatus.PermissionDenied;
            error ??= "unbound-control access was denied.";
        }
        else if (unsupported)
        {
            status = configSeen ? DnsResolverStatus.Degraded : DnsResolverStatus.Unsupported;
            error ??= "unbound-control is not available.";
        }
        else if (hasStats)
        {
            status = DnsResolverStatus.Healthy;
            error = null;
        }
        else if (statusError && !configSeen)
        {
            status = DnsResolverStatus.Unreachable;
            error ??= "Unbound did not return statistics.";
        }
        else if (configSeen || errors.Count > 0)
        {
            status = DnsResolverStatus.Degraded;
            error ??= "Unbound statistics are incomplete.";
        }
        else
        {
            status = DnsResolverStatus.Unknown;
        }

        var health = new DnsResolverHealth
        {
            Version = version,
            Uptime = uptime,
            Queries = queries,
            QueriesPerMinute = qpm,
            CacheHits = hits,
            CacheMisses = misses,
            CacheHitPercent = cachePercent,
            QueryWindow = "lifetime",
            Upstreams = upstreams,
            Rewrites = rewrites,
            Error = status == DnsResolverStatus.Healthy ? null : error
        };
        return new DnsResolverProbeResult(target, status, DateTimeOffset.UtcNow) { Health = health };
    }

    private static DnsRewrite? ParseLocalData(string value)
    {
        string text = value.Trim().Trim('"');
        if (text.Length == 0) return null;
        string[] fields = text.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        if (fields.Length < 3) return null;
        for (int i = 1; i < fields.Length - 1; i++)
        {
            string type = fields[i].ToUpperInvariant();
            if (type is not ("A" or "AAAA" or "CNAME")) continue;
            return DnsResolverText.Rewrite(fields[0], type, fields[i + 1], "unbound");
        }
        return null;
    }

    private static string? Get(IReadOnlyDictionary<string, string> values, string key) =>
        values.TryGetValue(key, out string? value) ? value : null;

    private static bool LooksLikeError(string value)
    {
        string lower = value.ToLowerInvariant();
        return lower.Contains("error", StringComparison.Ordinal)
            || lower.Contains("fatal", StringComparison.Ordinal)
            || lower.Contains("permission denied", StringComparison.Ordinal)
            || lower.Contains("unable to connect", StringComparison.Ordinal)
            || lower.Contains("connection refused", StringComparison.Ordinal)
            || lower.Contains("command not found", StringComparison.Ordinal);
    }

    private static bool IsPermission(string value) =>
        value.Contains("permission denied", StringComparison.OrdinalIgnoreCase)
        || value.Contains("access denied", StringComparison.OrdinalIgnoreCase)
        || value.Contains("not authorized", StringComparison.OrdinalIgnoreCase);

    private static DnsResolverTarget UnknownTarget() =>
        new("unknown", DnsResolverKind.Unbound, "unknown", DnsResolverSourceKind.Host, DnsResolverRuntime.Native,
            Endpoint: "local:53");
}
