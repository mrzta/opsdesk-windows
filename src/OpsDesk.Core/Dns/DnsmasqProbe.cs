using System.Net;
using System.Text.RegularExpressions;
using OpsDesk.Core.Models;

namespace OpsDesk.Core.Dns;

/// <summary>Read-only dnsmasq validation and configuration projection.</summary>
/// <remarks>
/// Runs <c>dnsmasq --test</c> only. Query counters are not exposed by dnsmasq, so they stay null.
/// Only <c>server</c>, <c>address</c>, <c>host-record</c>, <c>cname</c> and <c>local</c> lines are read.
/// </remarks>
public static class DnsmasqProbe
{
    private static readonly Regex VersionRx = new(@"version\s+([0-9][0-9A-Za-z._-]*)", RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    private static readonly Regex TestErrorRx = new(@"bad option|unknown option|syntax error|cannot|failed|error", RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    private const string Script = """
        printf '@@DNSMASQ_STATUS|ok|\n'
        if command -v dnsmasq >/dev/null 2>&1; then
          timeout 5s dnsmasq --version 2>&1 | head -n 1 | sed 's/^/@@DNSMASQ_VERSION|/'
          timeout 8s dnsmasq --test --conf-file=/etc/dnsmasq.conf 2>&1 | head -n 40 | sed 's/^/@@DNSMASQ_TEST|/'
        else
          printf '@@DNSMASQ_STATUS|unsupported|dnsmasq was not found\n'
        fi
        for f in /etc/dnsmasq.conf /etc/dnsmasq.d/*.conf; do
          [ -f "$f" ] || continue
          timeout 3s sed -n '/^[[:space:]]*\(server\|address\|host-record\|cname\|local\)[[:space:]]*=/p' "$f" 2>/dev/null |
            head -n 512 | sed 's/^/@@DNSMASQ_CONF|/'
        done
        """;

    public static string Command(DnsResolverTarget target, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        ArgumentNullException.ThrowIfNull(target);
        if (target.Kind != DnsResolverKind.Dnsmasq)
            throw new ArgumentException("DnsmasqProbe requires a dnsmasq target.", nameof(target));
        return DnsResolverTargets.Command(target, Script, elevation);
    }

    public static DnsResolverProbeResult Parse(string? output, DnsResolverTarget target)
    {
        target ??= UnknownTarget();
        var errors = new List<string>();
        var rewrites = new List<DnsRewrite>();
        var upstreams = new List<DnsUpstream>();
        string? version = null;
        bool unsupported = false;
        bool permission = false;
        bool syntaxOk = false;
        bool configSeen = false;

        foreach (string raw in DnsResolverText.Lines(output))
        {
            string line = raw.Trim();
            if (line.Length == 0) continue;

            string? statusTag = DnsResolverText.Tagged(line, "@@DNSMASQ_STATUS|");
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

            string? versionLine = DnsResolverText.Tagged(line, "@@DNSMASQ_VERSION|");
            if (versionLine is not null)
            {
                Match match = VersionRx.Match(versionLine);
                version ??= match.Success ? DnsResolverText.Limit(match.Groups[1].Value, 80) : null;
                continue;
            }

            string? testLine = DnsResolverText.Tagged(line, "@@DNSMASQ_TEST|");
            if (testLine is not null)
            {
                string text = testLine.Trim();
                if (text.Contains("syntax check OK", StringComparison.OrdinalIgnoreCase)) syntaxOk = true;
                else if (TestErrorRx.IsMatch(text)) errors.Add(text);
                continue;
            }

            string? config = DnsResolverText.Tagged(line, "@@DNSMASQ_CONF|");
            if (config is not null)
            {
                configSeen = true;
                ParseConfig(config, rewrites, upstreams);
                continue;
            }

            if (line.Contains("permission denied", StringComparison.OrdinalIgnoreCase)
                || line.Contains("access denied", StringComparison.OrdinalIgnoreCase)) errors.Add(line);
        }

        string combined = string.Join("\n", errors);
        string? error = DnsProbeFields.FirstError(errors);
        DnsResolverStatus status;
        if (permission || IsPermission(combined))
        {
            status = DnsResolverStatus.PermissionDenied;
            error ??= "dnsmasq configuration could not be read.";
        }
        else if (unsupported && !configSeen)
        {
            status = DnsResolverStatus.Unsupported;
            error ??= "dnsmasq is not installed.";
        }
        else if (syntaxOk)
        {
            status = DnsResolverStatus.Healthy;
            error = null;
        }
        else if (errors.Count > 0)
        {
            status = DnsResolverStatus.Degraded;
            error ??= "dnsmasq configuration test failed.";
        }
        else if (configSeen || unsupported)
        {
            status = DnsResolverStatus.Degraded;
            error ??= unsupported ? "dnsmasq is not available; configuration was read only." : "dnsmasq configuration test did not report a result.";
        }
        else
        {
            status = DnsResolverStatus.Unknown;
        }

        var health = new DnsResolverHealth
        {
            Version = version,
            QueryWindow = "unknown",
            Upstreams = upstreams,
            Rewrites = rewrites,
            Error = status == DnsResolverStatus.Healthy ? null : error
        };
        return new DnsResolverProbeResult(target, status, DateTimeOffset.UtcNow) { Health = health };
    }

    private static void ParseConfig(string line, List<DnsRewrite> rewrites, List<DnsUpstream> upstreams)
    {
        string text = line.Trim();
        if (text.StartsWith("server=", StringComparison.Ordinal))
        {
            DnsUpstream? upstream = ParseServer(text[7..]);
            if (upstream is not null && !upstreams.Any(u => u.Address == upstream.Address && u.Zone == upstream.Zone))
                upstreams.Add(upstream);
            return;
        }
        if (text.StartsWith("address=", StringComparison.Ordinal))
        {
            ParseAddress(text[8..], rewrites);
            return;
        }
        if (text.StartsWith("host-record=", StringComparison.Ordinal))
        {
            ParseHostRecord(text[12..], rewrites);
            return;
        }
        if (text.StartsWith("cname=", StringComparison.Ordinal))
        {
            ParseCname(text[6..], rewrites);
        }
    }

    private static DnsUpstream? ParseServer(string value)
    {
        string text = value.Trim();
        if (text.Length == 0) return null;
        string? zone = null;
        string address = text;
        if (text.StartsWith('/'))
        {
            int lastSlash = text.LastIndexOf('/');
            if (lastSlash <= 0) return null;
            string zoneText = text[1..lastSlash];
            address = text[(lastSlash + 1)..];
            if (zoneText.Length > 0 && zoneText != "#") zone = zoneText;
        }
        if (address.Length == 0 || address == "#") return null;
        return DnsResolverText.Upstream(address, zone);
    }

    private static void ParseAddress(string value, List<DnsRewrite> rewrites)
    {
        string text = value.Trim();
        string[] parts = text.Split('/');
        if (parts.Length < 3) return;
        string last = parts[^1].Trim();
        if (!IPAddress.TryParse(last.Trim('[', ']'), out IPAddress? address)) return;
        string type = address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? "A" : "AAAA";
        foreach (string part in parts[1..^1])
        {
            DnsRewrite? rewrite = DnsResolverText.Rewrite(part, type, address.ToString(), "dnsmasq");
            if (rewrite is not null && !rewrites.Any(r => r == rewrite)) rewrites.Add(rewrite);
        }
    }

    private static void ParseHostRecord(string value, List<DnsRewrite> rewrites)
    {
        string[] parts = value.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 2) return;
        int firstIp = -1;
        for (int i = 0; i < parts.Length; i++)
        {
            if (IPAddress.TryParse(parts[i].Trim('[', ']'), out _)) { firstIp = i; break; }
        }
        if (firstIp <= 0) return;
        var names = parts[..firstIp];
        for (int i = firstIp; i < parts.Length; i++)
        {
            if (!IPAddress.TryParse(parts[i].Trim('[', ']'), out IPAddress? address)) break;
            string type = address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? "A" : "AAAA";
            foreach (string name in names)
            {
                DnsRewrite? rewrite = DnsResolverText.Rewrite(name, type, address.ToString(), "dnsmasq");
                if (rewrite is not null && !rewrites.Any(r => r == rewrite)) rewrites.Add(rewrite);
            }
        }
    }

    private static void ParseCname(string value, List<DnsRewrite> rewrites)
    {
        string[] parts = value.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 2) return;
        DnsRewrite? rewrite = DnsResolverText.Rewrite(parts[0], "CNAME", parts[1], "dnsmasq");
        if (rewrite is not null && !rewrites.Any(r => r == rewrite)) rewrites.Add(rewrite);
    }

    private static bool IsPermission(string value) =>
        value.Contains("permission denied", StringComparison.OrdinalIgnoreCase)
        || value.Contains("access denied", StringComparison.OrdinalIgnoreCase);

    private static DnsResolverTarget UnknownTarget() =>
        new("unknown", DnsResolverKind.Dnsmasq, "unknown", DnsResolverSourceKind.Host, DnsResolverRuntime.Native,
            Endpoint: "local:53");
}
