using System.Globalization;
using System.Net;
using System.Text.RegularExpressions;
using OpsDesk.Core.Models;

namespace OpsDesk.Core.Dns;

/// <summary>Bounded read-only CoreDNS probe using the localhost metrics endpoint and config projection.</summary>
/// <remarks>
/// The only network request is <c>http://127.0.0.1:9153/metrics</c>. The Corefile projection reads
/// <c>forward</c> directives and the optional local hosts file; other plugins are ignored.
/// </remarks>
public static class CoreDnsProbe
{
    private static readonly Regex VersionLabelRx = new("version=\"([^\"]{1,80})\"", RegexOptions.Compiled | RegexOptions.CultureInvariant);
    private static readonly Regex NameLabelRx = new("__name__=\"([^\"]+)\"", RegexOptions.Compiled | RegexOptions.CultureInvariant);
    private static readonly Regex SimpleNameRx = new("^([A-Za-z_:][A-Za-z0-9_:]*)", RegexOptions.Compiled | RegexOptions.CultureInvariant);

    private const string Script = """
        printf '@@COREDNS_STATUS|ok|\n'
        if command -v curl >/dev/null 2>&1; then
          timeout 8s curl -fsS --max-time 5 --connect-timeout 3 http://127.0.0.1:9153/metrics 2>&1 |
            head -c 262144 | sed 's/^/@@COREDNS_METRIC|/'
          printf '@@COREDNS_METRICS|done|\n'
        else
          printf '@@COREDNS_STATUS|unsupported|curl was not found\n'
        fi
        if [ -f /etc/coredns/Corefile ]; then
          timeout 3s awk '
            /^[[:space:]]*forward[[:space:]]/ {
              line=$0; sub(/#.*/, "", line); sub(/^[[:space:]]*/, "", line);
              n=split(line, a, /[[:space:]]+/);
              for (i=3; i<=n; i++) { if (a[i] ~ /^\{/) break; print "@@COREDNS_UPSTREAM|" a[i] }
            }
          ' /etc/coredns/Corefile 2>/dev/null | head -n 128
        fi
        if [ -f /etc/coredns/hosts ]; then
          timeout 3s awk '
            /^[[:space:]]*#/ { next }
            NF >= 2 { ip=$1; for (i=2; i<=NF; i++) { if ($i ~ /^#/) break; print "@@COREDNS_HOSTS|" ip "|" $i } }
          ' /etc/coredns/hosts 2>/dev/null | head -n 512
        fi
        """;

    public static string Command(DnsResolverTarget target, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        ArgumentNullException.ThrowIfNull(target);
        if (target.Kind != DnsResolverKind.CoreDns)
            throw new ArgumentException("CoreDnsProbe requires a CoreDNS target.", nameof(target));
        return DnsResolverTargets.Command(target, Script, elevation);
    }

    public static DnsResolverProbeResult Parse(string? output, DnsResolverTarget target)
    {
        target ??= UnknownTarget();
        var rewrites = new List<DnsRewrite>();
        var upstreams = new List<DnsUpstream>();
        var errors = new List<string>();
        string? version = null;
        long? queries = null;
        long? hits = null;
        long? misses = null;
        double? startTime = null;
        bool unsupported = false;
        bool permission = false;
        bool metricsSeen = false;
        bool metricsDone = false;
        bool configSeen = false;
        bool httpError = false;
        bool connectionError = false;

        foreach (string raw in DnsResolverText.Lines(output))
        {
            string line = raw.Trim();
            if (line.Length == 0) continue;

            string? statusTag = DnsResolverText.Tagged(line, "@@COREDNS_STATUS|");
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

            if (line == "@@COREDNS_METRICS|done|")
            {
                metricsDone = true;
                continue;
            }

            string? metric = DnsResolverText.Tagged(line, "@@COREDNS_METRIC|");
            if (metric is not null)
            {
                string text = metric.Trim();
                if (text.Length == 0) continue;
                if (text.StartsWith('#')) { metricsSeen = true; continue; }
                if (LooksLikeHttpError(text))
                {
                    httpError = true;
                    if (text.Contains("failed to connect", StringComparison.OrdinalIgnoreCase)
                        || text.Contains("connection refused", StringComparison.OrdinalIgnoreCase))
                        connectionError = true;
                    errors.Add(text);
                    continue;
                }
                metricsSeen = true;
                ParseMetric(text, ref version, ref queries, ref hits, ref misses, ref startTime);
                continue;
            }

            string? upstream = DnsResolverText.Tagged(line, "@@COREDNS_UPSTREAM|");
            if (upstream is not null)
            {
                configSeen = true;
                DnsUpstream? parsed = DnsResolverText.Upstream(upstream);
                if (parsed is not null && !upstreams.Any(u => u.Address == parsed.Address && u.Zone == parsed.Zone))
                    upstreams.Add(parsed);
                continue;
            }

            string? hosts = DnsResolverText.Tagged(line, "@@COREDNS_HOSTS|");
            if (hosts is not null)
            {
                configSeen = true;
                string[] fields = hosts.Split('|', 2);
                if (fields.Length != 2 || !IPAddress.TryParse(fields[0].Trim(), out IPAddress? address)) continue;
                string type = address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? "A" : "AAAA";
                DnsRewrite? rewrite = DnsResolverText.Rewrite(fields[1], type, address.ToString(), "coredns");
                if (rewrite is not null && !rewrites.Any(r => r == rewrite)) rewrites.Add(rewrite);
            }
        }

        long? cacheTotal = hits.HasValue && misses.HasValue ? hits + misses : null;
        double? cachePercent = cacheTotal is > 0 ? Math.Clamp(100.0 * hits!.Value / cacheTotal.Value, 0, 100) : null;
        TimeSpan? uptime = null;
        if (startTime is > 0 && startTime.Value < DateTimeOffset.UtcNow.ToUnixTimeSeconds())
            uptime = TimeSpan.FromSeconds(Math.Min(DateTimeOffset.UtcNow.ToUnixTimeSeconds() - startTime.Value, TimeSpan.MaxValue.TotalSeconds / 2));
        double? qpm = queries.HasValue && uptime is { TotalSeconds: > 0 }
            ? queries.Value / (uptime.Value.TotalSeconds / 60.0)
            : null;
        if (qpm is double rate && !double.IsFinite(rate)) qpm = null;

        string combined = string.Join("\n", errors);
        string? error = DnsProbeFields.FirstError(errors);
        DnsResolverStatus status;
        if (permission || IsPermission(combined))
        {
            status = DnsResolverStatus.PermissionDenied;
            error ??= "CoreDNS metrics access was denied.";
        }
        else if (unsupported && !configSeen)
        {
            status = DnsResolverStatus.Unsupported;
            error ??= "curl is not available.";
        }
        else if (queries.HasValue)
        {
            status = DnsResolverStatus.Healthy;
            error = null;
        }
        else if (connectionError && !configSeen)
        {
            status = DnsResolverStatus.Unreachable;
            error ??= "CoreDNS metrics endpoint is unreachable.";
        }
        else if (metricsSeen || metricsDone || configSeen || httpError)
        {
            status = DnsResolverStatus.Degraded;
            error ??= httpError ? "CoreDNS metrics endpoint is unavailable." : "CoreDNS metrics are incomplete.";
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

    private static void ParseMetric(string line, ref string? version, ref long? queries, ref long? hits, ref long? misses, ref double? startTime)
    {
        int brace = line.IndexOf('{');
        int sampleEnd;
        if (brace >= 0)
        {
            int close = line.IndexOf('}', brace);
            if (close < 0) return;
            sampleEnd = close + 1;
        }
        else
        {
            sampleEnd = line.IndexOfAny([' ', '\t']);
            if (sampleEnd <= 0) return;
        }
        string sample = line[..sampleEnd].Trim();
        string rest = line[sampleEnd..].TrimStart();
        if (sample.Length == 0 || rest.Length == 0) return;
        int valueEnd = rest.IndexOfAny([' ', '\t']);
        string valueText = valueEnd < 0 ? rest : rest[..valueEnd];
        if (!double.TryParse(valueText, NumberStyles.Float, CultureInfo.InvariantCulture, out double value)
            || !double.IsFinite(value)) return;

        string name = sample;
        int labelBrace = sample.IndexOf('{');
        if (labelBrace > 0) name = sample[..labelBrace];
        else
        {
            Match match = SimpleNameRx.Match(sample);
            if (match.Success) name = match.Groups[1].Value;
        }
        if (labelBrace > 0)
        {
            Match nameLabel = NameLabelRx.Match(sample);
            if (nameLabel.Success) name = nameLabel.Groups[1].Value;
        }

        if (name == "coredns_build_info")
        {
            Match versionMatch = VersionLabelRx.Match(sample);
            if (versionMatch.Success) version ??= DnsResolverText.Limit(versionMatch.Groups[1].Value, 80);
        }
        else if (name == "coredns_dns_requests_total")
        {
            queries = Add(queries, value);
        }
        else if (name == "coredns_cache_hits_total")
        {
            hits = Add(hits, value);
        }
        else if (name == "coredns_cache_misses_total")
        {
            misses = Add(misses, value);
        }
        else if (name == "process_start_time_seconds")
        {
            startTime ??= value;
        }
    }

    private static long? Add(long? current, double value)
    {
        if (value < 0 || value >= long.MaxValue) return current;
        long add = (long)Math.Round(value);
        if (!current.HasValue) return add;
        return current.Value > long.MaxValue - add ? long.MaxValue : current.Value + add;
    }

    private static bool LooksLikeHttpError(string value)
    {
        string lower = value.ToLowerInvariant();
        return lower.StartsWith("curl:", StringComparison.Ordinal)
            || lower.Contains("returned error: 401", StringComparison.Ordinal)
            || lower.Contains("returned error: 403", StringComparison.Ordinal)
            || lower.Contains("failed to connect", StringComparison.Ordinal)
            || lower.Contains("connection refused", StringComparison.Ordinal);
    }

    private static bool IsPermission(string value) =>
        value.Contains("403", StringComparison.Ordinal) || value.Contains("401", StringComparison.Ordinal)
        || value.Contains("forbidden", StringComparison.OrdinalIgnoreCase)
        || value.Contains("unauthorized", StringComparison.OrdinalIgnoreCase);

    private static DnsResolverTarget UnknownTarget() =>
        new("unknown", DnsResolverKind.CoreDns, "unknown", DnsResolverSourceKind.Host, DnsResolverRuntime.Native,
            Endpoint: "local:53");
}
