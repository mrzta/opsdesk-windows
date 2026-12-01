using System.Text.RegularExpressions;
using OpsDesk.Core.Models;

namespace OpsDesk.Core.Dns;

/// <summary>Read-only Technitium DNS Server config and zone projection.</summary>
/// <remarks>
/// Never calls the authenticated API and never reads the full dns.config. Only a version tag,
/// the Forwarders block and A/CNAME records from local zone files are projected.
/// </remarks>
public static class TechnitiumProbe
{
    private static readonly Regex VersionTagRx = new(@"<(?<tag>DnsServerVersion|Version)>(?<value>[^<]{1,80})</", RegexOptions.Compiled | RegexOptions.CultureInvariant);

    private const string Script = """
        printf '@@TECHNITIUM_STATUS|ok|\n'
        CFG=''
        for f in /etc/dnsconfig/dns.config /opt/technitium/dns/config/dns.config; do
          if [ -f "$f" ]; then CFG=$f; break; fi
        done
        if [ -n "$CFG" ]; then
          printf '@@TECHNITIUM_CONFIG|present\n'
          timeout 3s sed -n 's:.*<DnsServerVersion>\([^<]*\)<.*:@@TECHNITIUM_VERSION|\1:p; s:.*<Version>\([^<]*\)<.*:@@TECHNITIUM_VERSION|\1:p' "$CFG" 2>/dev/null | head -n 4
          timeout 3s awk '
            /<Forwarders>/ { f=1; next }
            /<\/Forwarders>/ { f=0; next }
            f && /<Address>/ {
              line=$0; sub(/^.*<Address>/, "", line); sub(/<.*$/, "", line); addr=line
            }
            f && /<Protocol>/ {
              line=$0; sub(/^.*<Protocol>/, "", line); sub(/<.*$/, "", line);
              if (addr != "") print "@@TECHNITIUM_UPSTREAM|" addr "|" line
            }
          ' "$CFG" 2>/dev/null | head -n 64
        else
          printf '@@TECHNITIUM_STATUS|unsupported|Technitium config was not found\n'
        fi
        for d in /etc/dnsconfig/zones /opt/technitium/dns/zones; do
          [ -d "$d" ] || continue
          for f in "$d"/*.zone; do
            [ -f "$f" ] || continue
            timeout 3s awk '
              BEGIN { origin="" }
              /^[[:space:]]*[$]/ {
                if (toupper($1)=="$ORIGIN") { origin=$2; sub(/\.$/, "", origin) }
                next
              }
              /^[[:space:]]*[;#]/ { next }
              /^[[:space:]]*$/ { next }
              {
                name=$1; type=""; value=""
                for (i=2; i<=NF; i++) {
                  t=toupper($i)
                  if (t=="A" || t=="CNAME") { type=t; value=$(i+1); break }
                }
                if (type=="") next
                sub(/;.*$/, "", value)
                if (name=="@") { name=origin }
                else if (name !~ /\.$/) { if (origin=="") next; name=name "." origin }
                sub(/\.$/, "", name)
                if (type=="CNAME" && value !~ /\.$/ && origin != "") { value=value "." origin }
                sub(/\.$/, "", value)
                print "@@TECHNITIUM_ZONE|" name "|" type "|" value
              }
            ' "$f" 2>/dev/null | head -n 512
          done
        done
        """;

    public static string Command(DnsResolverTarget target, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        ArgumentNullException.ThrowIfNull(target);
        if (target.Kind != DnsResolverKind.Technitium)
            throw new ArgumentException("TechnitiumProbe requires a Technitium target.", nameof(target));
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
        bool configSeen = false;
        bool zoneSeen = false;

        foreach (string raw in DnsResolverText.Lines(output))
        {
            string line = raw.Trim();
            if (line.Length == 0) continue;

            string? statusTag = DnsResolverText.Tagged(line, "@@TECHNITIUM_STATUS|");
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

            if (line == "@@TECHNITIUM_CONFIG|present")
            {
                configSeen = true;
                continue;
            }

            string? versionLine = DnsResolverText.Tagged(line, "@@TECHNITIUM_VERSION|");
            if (versionLine is not null)
            {
                configSeen = true;
                Match match = VersionTagRx.Match(versionLine);
                version ??= match.Success
                    ? DnsResolverText.Limit(match.Groups["value"].Value, 80)
                    : DnsResolverText.Limit(versionLine, 80);
                continue;
            }

            string? upstream = DnsResolverText.Tagged(line, "@@TECHNITIUM_UPSTREAM|");
            if (upstream is not null)
            {
                configSeen = true;
                string[] fields = upstream.Split('|', 2);
                string? protocol = fields.Length > 1 ? fields[1].Trim().ToLowerInvariant() : null;
                DnsUpstream? parsed = DnsResolverText.Upstream(fields[0], protocol: protocol);
                if (parsed is not null && !upstreams.Any(u => u.Address == parsed.Address && u.Zone == parsed.Zone))
                    upstreams.Add(parsed);
                continue;
            }

            string? zone = DnsResolverText.Tagged(line, "@@TECHNITIUM_ZONE|");
            if (zone is not null)
            {
                zoneSeen = true;
                string[] fields = zone.Split('|', 3);
                if (fields.Length != 3) continue;
                DnsRewrite? rewrite = DnsResolverText.Rewrite(fields[0], fields[1], fields[2], "technitium");
                if (rewrite is not null && !rewrites.Any(r => r == rewrite)) rewrites.Add(rewrite);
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
            error ??= "Technitium configuration could not be read.";
        }
        else if (unsupported && !configSeen && !zoneSeen)
        {
            status = DnsResolverStatus.Unsupported;
            error ??= "Technitium DNS Server was not found.";
        }
        else if (configSeen || zoneSeen)
        {
            status = DnsResolverStatus.Degraded;
            error ??= "Technitium runtime statistics are not available.";
        }
        else if (unsupported || errors.Count > 0)
        {
            status = DnsResolverStatus.Degraded;
            error ??= "Technitium data is incomplete.";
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
            Error = error
        };
        return new DnsResolverProbeResult(target, status, DateTimeOffset.UtcNow) { Health = health };
    }

    private static bool IsPermission(string value) =>
        value.Contains("permission denied", StringComparison.OrdinalIgnoreCase)
        || value.Contains("access denied", StringComparison.OrdinalIgnoreCase);

    private static DnsResolverTarget UnknownTarget() =>
        new("unknown", DnsResolverKind.Technitium, "unknown", DnsResolverSourceKind.Host, DnsResolverRuntime.Native,
            Endpoint: "local:53");
}
