using System.Globalization;
using System.Net;
using System.Text.Json;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.Models;
using OpsDesk.Core.NativeInterop;

namespace OpsDesk.Core.Security;

/// <summary>One active CrowdSec decision (IP ban, captcha, ...).</summary>
public sealed record CrowdSecDecision(
    string Ip,
    string Scenario,
    string Type,
    string Expires,
    bool Expired,
    string Source);

/// <summary>One CrowdSec bouncer (the thing that actually blocks).</summary>
public sealed record CrowdSecBouncer(string Name, string Version, string LastPull, bool Active);

/// <summary>Central API state from local config only. Sharing sends (IP, scenario, timestamp) per alert; never logs.</summary>
public sealed record CrowdSecCapi(bool Enrolled, bool Sharing, bool PullCommunity, string Detail);

/// <summary>Live counters for the real-time view (computed client-side between refreshes).</summary>
public sealed record CrowdSecStats(int Active, int Community, int Local, int NewSinceOpen, int ExpiredSinceOpen)
{
    /// <summary>Counts active decisions by source; the caller supplies session deltas.</summary>
    public static CrowdSecStats From(IReadOnlyList<CrowdSecDecision> decisions, int newSinceOpen = 0, int expiredSinceOpen = 0)
    {
        int active = decisions.Count(d => !d.Expired);
        int community = decisions.Count(d => !d.Expired && string.Equals(d.Source, "Community", StringComparison.Ordinal));
        return new CrowdSecStats(active, community, active - community, newSinceOpen, expiredSinceOpen);
    }
}

/// <summary>One-shot live snapshot rendered by the Security page card.</summary>
public sealed record CrowdSecLive(
    bool Installed,
    string ServiceState,
    string BouncerServiceState,
    IReadOnlyList<CrowdSecDecision> Decisions,
    IReadOnlyList<CrowdSecBouncer> Bouncers,
    CrowdSecCapi Capi,
    IReadOnlyList<string> AllowlistFiles);

/// <summary>Read-only CrowdSec probes plus guarded mutating commands. Never fetches or logs secrets.</summary>
public static class CrowdSecProbe
{
    private static string Q(string value) => RemoteActionCommands.ShellQuote(value);

    private const int MaxOutputBytes = 1_000_000;

    private static string Cap(string script) => $"export LC_ALL=C LANG=C; {script} 2>&1 | head -c {MaxOutputBytes}";

    /// <summary>Full decision list as JSON (best-effort; older CLIs fall back to raw lines).</summary>
    public static string Decisions(PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        PrivilegeElevation.Wrap(Cap("command -v cscli >/dev/null 2>&1 && (cscli decisions list -o json --all || cscli decisions list --all)"), elevation);

    /// <summary>Bouncer inventory as JSON.</summary>
    public static string Bouncers(PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        PrivilegeElevation.Wrap(Cap("command -v cscli >/dev/null 2>&1 && (cscli bouncers list -o json || cscli bouncers list)"), elevation);

    /// <summary>Central API enrollment status (read-only).</summary>
    public static string CapiStatus(PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        PrivilegeElevation.Wrap(Cap("command -v cscli >/dev/null 2>&1 && cscli capi status || true"), elevation);

    /// <summary>
    /// One read-only round trip for the Security card: service states, decisions, bouncers, CAPI state and
    /// allowlist file candidates, separated by @@ markers so the parsers never guess.
    /// </summary>
    public static string Live(PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        PrivilegeElevation.Wrap(Cap("""
            if ! command -v cscli >/dev/null 2>&1; then printf '@@CS_INSTALLED|0\n'; exit 0; fi
            printf '@@CS_INSTALLED|1\n'
            printf '@@CS_SERVICE|%s\n' "$(systemctl is-active crowdsec 2>/dev/null)"
            printf '@@CS_BOUNCER_SERVICE|%s\n' "$(systemctl is-active crowdsec-firewall-bouncer 2>/dev/null)"
            printf '@@DECISIONS_BEGIN\n'
            cscli decisions list -o json --all 2>/dev/null || printf '[]\n'
            printf '\n@@DECISIONS_END\n'
            printf '@@BOUNCERS_BEGIN\n'
            cscli bouncers list -o json 2>/dev/null || printf '[]\n'
            printf '\n@@BOUNCERS_END\n'
            cred_path=$(cscli config show --key Config.API.Server.OnlineClient.CredentialsFilePath 2>/dev/null | head -n 1)
            case "$cred_path" in /*) ;; *) cred_path=/etc/crowdsec/online_api_credentials.yaml;; esac
            printf '@@CAPI_SHARING|%s\n' "$(cscli config show --key Config.API.Server.OnlineClient.Sharing 2>/dev/null | head -n 1)"
            printf '@@CAPI_CREDENTIALS|%s\n' "$cred_path"
            printf '@@CAPI_COMMUNITY|%s\n' "$(cscli config show --key Config.API.Server.OnlineClient.PullConfig.Community 2>/dev/null | head -n 1)"
            if [ -f "$cred_path" ]; then printf '@@CAPI_ENROLLED|1\n'; else printf '@@CAPI_ENROLLED|0\n'; fi
            for f in /etc/crowdsec/parsers/s02-enrich/*whitelist*.yaml /etc/crowdsec/parsers/s02-enrich/*allowlist*.yaml \
                     /etc/crowdsec/parsers/s02-enrich/*whitelist*.yml /etc/crowdsec/parsers/s02-enrich/*allowlist*.yml \
                     /etc/crowdsec/postoverflows/s01-whitelist/*.yaml /etc/crowdsec/postoverflows/s01-whitelist/*.yml \
                     /etc/crowdsec/*whitelist*.yaml /etc/crowdsec/*allowlist*.yaml; do
              [ -f "$f" ] && printf '@@ALLOWFILE|%s\n' "$f"
            done
            true
            """), elevation);

    /// <summary>Candidate allowlist files under /etc/crowdsec (tagged @@ALLOWFILE|path lines).</summary>
    public static string AllowlistCandidates(PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        PrivilegeElevation.Wrap(Cap("for f in /etc/crowdsec/parsers/s02-enrich/whitelists.yaml /etc/crowdsec/parsers/s02-enrich/*whitelist*.yaml /etc/crowdsec/*whitelist*.yaml; do [ -f \"$f\" ] && printf '@@ALLOWFILE|%s\\n' \"$f\"; done; true"), elevation);

    /// <summary>Raw contents of one allowlist file (displayed verbatim; edited through safe-save).</summary>
    public static string AllowlistRead(string path, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        PrivilegeElevation.Wrap($"cat -- {Q(ValidateAllowlistPath(path))}", elevation);

    /// <summary>
    /// Installs a staged allowlist over the target with a <c>.bak</c>, runs <c>crowdsec -t</c> and restores the
    /// previous file if the configuration is rejected. Reloads CrowdSec on success. Never carries file content.
    /// </summary>
    public static string BuildAllowlistInstallScript(string stagedPath, string targetPath, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        string stage = Q(stagedPath);
        string target = Q(ValidateAllowlistPath(targetPath));
        string script = $$"""
            set -e
            stage={{stage}}
            target={{target}}
            trap 'rm -f -- "$stage"' EXIT
            if [ -L "$target" ]; then printf '%s\n' 'Refusing to replace a symlink.' >&2; exit 4; fi
            mode=$(stat -L -c %a "$target" 2>/dev/null || stat -c %a "$target" 2>/dev/null || echo 644)
            own=$(stat -L -c %u:%g "$target" 2>/dev/null || stat -c %u:%g "$target" 2>/dev/null || echo 0:0)
            install -b -S .bak -m "$mode" -o "${own%%:*}" -g "${own##*:}" -- "$stage" "$target"
            if command -v crowdsec >/dev/null 2>&1 && ! crowdsec -t >/tmp/opsdesk-crowdsec-test.log 2>&1; then
              printf '%s\n' 'CrowdSec rejected the new configuration - restoring the previous allowlist.' >&2
              head -n 20 /tmp/opsdesk-crowdsec-test.log >&2 || true
              if [ -f "$target.bak" ]; then cp -p -- "$target.bak" "$target"; else rm -f -- "$target"; fi
              exit 5
            fi
            systemctl reload crowdsec 2>/dev/null || systemctl restart crowdsec 2>/dev/null || true
            printf 'ALLOWLIST-OK|%s\n' "$(systemctl is-active crowdsec 2>/dev/null)"
            """;
        return PrivilegeElevation.Wrap(script, elevation);
    }

    /// <summary>Absolute paths under /etc/crowdsec only (the allowlist lives with the CrowdSec config).</summary>
    public static string ValidateAllowlistPath(string path)
    {
        string p = (path ?? "").Trim();
        if (!p.StartsWith("/etc/crowdsec/", StringComparison.Ordinal) || p.Contains("..", StringComparison.Ordinal))
            throw new ArgumentException("Allowlist path must be an absolute path under /etc/crowdsec/.", nameof(path));
        if (p.Any(c => c == '\0' || char.IsControl(c) || c is '\r' or '\n'))
            throw new ArgumentException("Allowlist path contains invalid characters.", nameof(path));
        return p;
    }

    public static string ValidateIpOrCidr(string value)
    {
        if (RustCore.TryValidateIpOrCidr(value, out string native))
            return native;
        string v = (value ?? "").Trim();
        if (v.Length == 0 || v.Length > 64 || v.StartsWith('-') || v.Any(char.IsWhiteSpace) || v.Any(c => c is '\0' or '\r' or '\n'))
            throw new ArgumentException("Invalid IP or CIDR.", nameof(value));
        string addr = v;
        int slash = v.IndexOf('/');
        string? prefix = null;
        if (slash >= 0)
        {
            addr = v[..slash];
            prefix = v[(slash + 1)..];
        }
        if (!IPAddress.TryParse(addr, out IPAddress? parsed))
            throw new ArgumentException("Invalid IP address.", nameof(value));
        if (prefix is not null)
        {
            if (!int.TryParse(prefix, NumberStyles.None, CultureInfo.InvariantCulture, out int bits))
                throw new ArgumentException("Invalid CIDR prefix.", nameof(value));
            int max = parsed.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? 32 : 128;
            if (bits < 0 || bits > max)
                throw new ArgumentException("Invalid CIDR prefix.", nameof(value));
        }
        return v;
    }

    /// <summary>Removes one ban. The exact command is shown for confirmation first.</summary>
    public static string Unban(string ipOrCidr, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        PrivilegeElevation.Wrap($"cscli decisions delete -- {Q(ValidateIpOrCidr(ipOrCidr))}", elevation);

    /// <summary>Starts, stops or restarts the firewall bouncer (detection keeps running while stopped).</summary>
    public static string BouncerService(string action, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        string a = (action ?? "").Trim().ToLowerInvariant();
        if (a is not ("start" or "stop" or "restart"))
            throw new ArgumentException("Bouncer action must be start, stop or restart.", nameof(action));
        return PrivilegeElevation.Wrap($$"""
            systemctl {{a}} crowdsec-firewall-bouncer 2>&1 || exit $?
            printf 'BOUNCER-STATE|%s\n' "$(systemctl is-active crowdsec-firewall-bouncer 2>/dev/null)"
            true
            """, elevation);
    }

    /// <summary>Enrolls this machine in the community blocklist (shares IP + scenario + timestamp per alert).</summary>
    public static string CapiEnroll(PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        PrivilegeElevation.Wrap("cscli capi register 2>&1", elevation);

    /// <summary>Leaves the community blocklist (fully local afterwards).</summary>
    public static string CapiUnenroll(PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        PrivilegeElevation.Wrap("cscli capi unregister 2>&1", elevation);

    /// <summary>
    /// Enables or disables signal sharing in /etc/crowdsec/config.yaml, keeping enrollment and blocklist pull
    /// intact. The exact script is shown for confirmation; a backup and <c>crowdsec -t</c> protect the change.
    /// </summary>
    public static string SetSharing(bool enabled, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        string value = enabled ? "true" : "false";
        string target = "/etc/crowdsec/config.yaml";
        string script = $$"""
            set -e
            target={{Q(target)}}
            backup="$target.opsdesk-sharing.bak"
            cp -p -- "$target" "$backup"
            if awk -v enabled="{{value}}" '
              BEGIN { in_online=0; updated=0 }
              /^[[:space:]]*online_client:/ { in_online=1; print; next }
              in_online && /^[^[:space:]#]/ { in_online=0 }
              in_online && /^[[:space:]]*sharing:/ {
                match($0, /^[[:space:]]*/); print substr($0, 1, RLENGTH) "sharing: " enabled; updated=1; next
              }
              { print }
              END { if (!updated) exit 2 }
            ' "$target" > "$target.tmp"; then
              :
            else
              awk -v enabled="{{value}}" '
                { print }
                /^[[:space:]]*online_client:/ { print "      sharing: " enabled }
              ' "$target" > "$target.tmp"
            fi
            install -m "$(stat -c %a "$target")" -o "$(stat -c %u:%g "$target")" -- "$target.tmp" "$target"
            rm -f -- "$target.tmp"
            if command -v crowdsec >/dev/null 2>&1 && ! crowdsec -t >/tmp/opsdesk-crowdsec-test.log 2>&1; then
              cp -p -- "$backup" "$target"
              printf '%s\n' 'CrowdSec rejected the sharing change - restored the previous config.' >&2
              head -n 20 /tmp/opsdesk-crowdsec-test.log >&2 || true
              exit 5
            fi
            systemctl reload crowdsec 2>/dev/null || systemctl restart crowdsec 2>/dev/null || true
            printf 'SHARING-OK|%s\n' "$(cscli config show --key Config.API.Server.OnlineClient.Sharing 2>/dev/null | head -n 1)"
            """;
        return PrivilegeElevation.Wrap(script, elevation);
    }

    /// <summary>Reloads CrowdSec after an allowlist edit.</summary>
    public static string Reload(PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        PrivilegeElevation.Wrap("systemctl reload crowdsec 2>&1 || systemctl restart crowdsec 2>&1; systemctl is-active crowdsec", elevation);
}

/// <summary>Tolerant parsers for CrowdSec CLI output. Never throws.</summary>
public static class CrowdSecParser
{
    /// <summary>Parses <c>cscli decisions list -o json</c>. Unknown shapes yield []. Never throws.</summary>
    public static IReadOnlyList<CrowdSecDecision> ParseDecisions(string? output)
    {
        if (RustCore.TryParseCrowdSecDecisions(output, out string nativeJson))
        {
            try
            {
                using JsonDocument document = JsonDocument.Parse(nativeJson);
                var native = new List<CrowdSecDecision>();
                bool missingExpires = false;
                foreach (JsonElement e in document.RootElement.EnumerateArray())
                {
                    string expires = e.TryGetProperty("expires", out JsonElement expiresJson) ? expiresJson.GetString() ?? string.Empty : string.Empty;
                    if (string.IsNullOrEmpty(expires)) missingExpires = true;
                    native.Add(new CrowdSecDecision(
                        e.TryGetProperty("ip", out JsonElement ip) ? ip.GetString() ?? string.Empty : string.Empty,
                        e.TryGetProperty("scenario", out JsonElement scenario) ? scenario.GetString() ?? "(unknown)" : "(unknown)",
                        e.TryGetProperty("type", out JsonElement type) ? type.GetString() ?? "ban" : "ban",
                        expires,
                        e.TryGetProperty("expired", out JsonElement expired) && expired.ValueKind == JsonValueKind.True,
                        e.TryGetProperty("source", out JsonElement source) ? source.GetString() ?? "Local" : "Local"));
                }
                if (!missingExpires) return native;
            }
            catch (JsonException) { }
        }

        var list = new List<CrowdSecDecision>();
        string? trimmed = TrimJson(output);
        if (trimmed is null) return list;
        try
        {
            using JsonDocument doc = JsonDocument.Parse(trimmed);
            if (doc.RootElement.ValueKind != JsonValueKind.Array) return list;
            foreach (JsonElement e in doc.RootElement.EnumerateArray())
            {
                string createdAt = Str(e, "created_at");
                if (e.ValueKind == JsonValueKind.Object && e.TryGetProperty("decisions", out JsonElement nested) && nested.ValueKind == JsonValueKind.Array)
                {
                    foreach (JsonElement decision in nested.EnumerateArray())
                        AddDecision(decision, createdAt);
                }
                else
                {
                    AddDecision(e, createdAt);
                }
            }
        }
        catch (JsonException) { }
        return list.OrderByDescending(d => d.Expired ? 0 : 1).ThenBy(d => d.Ip, StringComparer.Ordinal).ToList();

        void AddDecision(JsonElement e, string createdAt)
        {
            string ip = Str(e, "value");
            if (ip.Length == 0) ip = Str(e, "ip");
            if (ip.Length == 0) return;
            string scenario = Str(e, "scenario");
            if (scenario.Length == 0) scenario = Str(e, "reason");
            string type = Str(e, "type");
            if (type.Length == 0) type = "ban";
            string expires = Str(e, "expiration");
            if (expires.Length == 0) expires = Str(e, "expires_at");
            if (expires.Length == 0 && createdAt.Length > 0 && TryParseDuration(Str(e, "duration"), out TimeSpan duration)
                && DateTimeOffset.TryParse(createdAt, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out DateTimeOffset created))
                expires = created.Add(duration).ToString("O", CultureInfo.InvariantCulture);
            bool expired = Bool(e, "expired");
            string origin = Str(e, "origin");
            if (origin.Length == 0) origin = Str(e, "source");
            list.Add(new CrowdSecDecision(ip, scenario.Length > 0 ? scenario : "(unknown)", type, expires, expired,
                origin.Contains("capi", StringComparison.OrdinalIgnoreCase) ? "Community" : "Local"));
        }
    }

    /// <summary>Parses <c>cscli bouncers list -o json</c>. Never throws.</summary>
    public static IReadOnlyList<CrowdSecBouncer> ParseBouncers(string? output)
    {
        if (RustCore.TryParseCrowdSecBouncers(output, out string nativeJson))
        {
            try
            {
                using JsonDocument document = JsonDocument.Parse(nativeJson);
                var native = new List<CrowdSecBouncer>();
                foreach (JsonElement e in document.RootElement.EnumerateArray())
                {
                    string name = e.TryGetProperty("name", out JsonElement nameJson) ? nameJson.GetString() ?? string.Empty : string.Empty;
                    if (name.Length == 0) continue;
                    native.Add(new CrowdSecBouncer(
                        name,
                        e.TryGetProperty("version", out JsonElement version) ? version.GetString() ?? string.Empty : string.Empty,
                        e.TryGetProperty("lastPull", out JsonElement lastPull) ? lastPull.GetString() ?? string.Empty : string.Empty,
                        e.TryGetProperty("active", out JsonElement active) && active.ValueKind == JsonValueKind.True));
                }
                return native;
            }
            catch (JsonException) { }
        }

        var list = new List<CrowdSecBouncer>();
        string? trimmed = TrimJson(output);
        if (trimmed is null) return list;
        try
        {
            using JsonDocument doc = JsonDocument.Parse(trimmed);
            if (doc.RootElement.ValueKind != JsonValueKind.Array) return list;
            foreach (JsonElement e in doc.RootElement.EnumerateArray())
            {
                string name = Str(e, "name");
                if (name.Length == 0) continue;
                string lastPull = Str(e, "last_pull");
                if (lastPull.Length == 0) lastPull = Str(e, "lastPull");
                bool revoked = Bool(e, "revoked");
                list.Add(new CrowdSecBouncer(name, Str(e, "version"), lastPull, Active: !revoked));
            }
        }
        catch (JsonException) { }
        return list.OrderBy(b => b.Name, StringComparer.Ordinal).ToList();
    }

    /// <summary>Best-effort CAPI enrollment detection from <c>cscli capi status</c>. Never used for polling.</summary>
    public static CrowdSecCapi ParseCapiStatus(string? output)
    {
        if (string.IsNullOrWhiteSpace(output)) return new CrowdSecCapi(false, false, false, "No output.");
        string t = output;
        bool enrolled =
            (t.Contains("enrolled", StringComparison.OrdinalIgnoreCase) || t.Contains("Machine ID", StringComparison.Ordinal) || t.Contains("last API pull", StringComparison.OrdinalIgnoreCase) || t.Contains("last successful pull", StringComparison.OrdinalIgnoreCase) || t.Contains("You can successfully interact with Central API (CAPI)", StringComparison.OrdinalIgnoreCase))
            && !t.Contains("not enrolled", StringComparison.OrdinalIgnoreCase)
            && !t.Contains("not registered", StringComparison.OrdinalIgnoreCase)
            && !t.Contains("no credentials", StringComparison.OrdinalIgnoreCase)
            && !t.Contains("no machine", StringComparison.OrdinalIgnoreCase)
            && !t.Contains("Forbidden", StringComparison.OrdinalIgnoreCase);
        bool sharing = t.Contains("Sharing signals is disabled", StringComparison.OrdinalIgnoreCase)
            ? false
            : t.Contains("Sharing signals is enabled", StringComparison.OrdinalIgnoreCase) || enrolled;
        bool pull = t.Contains("Pulling community blocklist is enabled", StringComparison.OrdinalIgnoreCase);
        string detail = string.Join(" | ", t.Split('\n').Select(l => l.Trim()).Where(l => l.Length > 0).Take(3));
        return new CrowdSecCapi(enrolled, sharing, pull, detail.Length > 0 ? detail : "No status details.");
    }

    /// <summary>
    /// Parses CAPI state from local config markers only. This deliberately never calls <c>cscli capi status</c>:
    /// that command authenticates remotely and CrowdSec rate-limits frequent calls.
    /// </summary>
    public static CrowdSecCapi ParseCapiLocal(string? output)
    {
        if (RustCore.TryParseCrowdSecCapiLocal(output, out string nativeJson))
        {
            try
            {
                using JsonDocument document = JsonDocument.Parse(nativeJson);
                JsonElement root = document.RootElement;
                bool nativeEnrolled = root.TryGetProperty("enrolled", out JsonElement enrolledJson) && enrolledJson.ValueKind == JsonValueKind.True;
                bool nativeSharing = root.TryGetProperty("sharing", out JsonElement sharingJson) && sharingJson.ValueKind == JsonValueKind.True;
                bool nativePull = root.TryGetProperty("pullCommunity", out JsonElement pullJson) && pullJson.ValueKind == JsonValueKind.True;
                string nativeDetail = root.TryGetProperty("detail", out JsonElement detailJson) ? detailJson.GetString() ?? string.Empty : string.Empty;
                return new CrowdSecCapi(nativeEnrolled, nativeSharing, nativePull, nativeDetail);
            }
            catch (JsonException) { }
        }

        string t = (output ?? "").Replace("\r\n", "\n");
        string sharingRaw = LineField(t, "@@CAPI_SHARING|");
        string credentials = LineField(t, "@@CAPI_CREDENTIALS|");
        string communityRaw = LineField(t, "@@CAPI_COMMUNITY|");
        string enrolledRaw = LineField(t, "@@CAPI_ENROLLED|");
        bool enrolled = enrolledRaw == "1" || (enrolledRaw.Length == 0 && credentials.StartsWith("/etc/crowdsec/", StringComparison.Ordinal));
        bool sharing = enrolled && !string.Equals(sharingRaw, "false", StringComparison.OrdinalIgnoreCase);
        bool pull = !string.Equals(communityRaw, "false", StringComparison.OrdinalIgnoreCase);
        string detail = !enrolled
            ? "Not enrolled - no CAPI credentials."
            : $"Enrolled - sharing {(sharing ? "on" : "off")} - community blocklist pull {(pull ? "on" : "off")} (local config).";
        return new CrowdSecCapi(enrolled, sharing, pull, detail);
    }

    /// <summary>Parses the @@ marker snapshot from <see cref="CrowdSecProbe.Live"/>. Never throws.</summary>
    public static CrowdSecLive ParseLive(string? output)
    {
        string t = (output ?? "").Replace("\r\n", "\n");
        bool installed = t.Contains("@@CS_INSTALLED|1", StringComparison.Ordinal);
        string service = LineField(t, "@@CS_SERVICE|");
        string bouncerService = LineField(t, "@@CS_BOUNCER_SERVICE|");
        string decisionsJson = Between(t, "@@DECISIONS_BEGIN", "@@DECISIONS_END");
        string bouncersJson = Between(t, "@@BOUNCERS_BEGIN", "@@BOUNCERS_END");
        return new CrowdSecLive(
            installed,
            service.Length > 0 ? service : "unknown",
            bouncerService.Length > 0 ? bouncerService : "unknown",
            ParseDecisions(decisionsJson),
            ParseBouncers(bouncersJson),
            ParseCapiLocal(t),
            ParseAllowlistFiles(t));
    }

    private static string LineField(string text, string tag)
    {
        foreach (string raw in text.Split('\n'))
        {
            string line = raw.Trim();
            if (line.StartsWith(tag, StringComparison.Ordinal)) return line[tag.Length..].Trim();
        }
        return string.Empty;
    }

    private static string Between(string text, string begin, string end)
    {
        int a = text.IndexOf(begin, StringComparison.Ordinal);
        if (a < 0) return string.Empty;
        a += begin.Length;
        int b = text.IndexOf(end, a, StringComparison.Ordinal);
        return b < 0 ? text[a..] : text[a..b];
    }

    /// <summary>Parses @@ALLOWFILE|path probe lines.</summary>
    public static IReadOnlyList<string> ParseAllowlistFiles(string? output)
    {
        var list = new List<string>();
        if (string.IsNullOrWhiteSpace(output)) return list;
        foreach (string raw in output.Replace("\r", "").Split('\n'))
        {
            string line = raw.Trim();
            const string tag = "@@ALLOWFILE|";
            if (line.StartsWith(tag, StringComparison.Ordinal))
            {
                string p = line[tag.Length..].Trim();
                if (p.StartsWith("/etc/crowdsec/", StringComparison.Ordinal) && !list.Contains(p))
                    list.Add(p);
            }
        }
        return list;
    }

    /// <summary>Extracts bare IP/CIDR entries from an allowlist file (quoted list items and bare lines).</summary>
    public static IReadOnlyList<(int Line, string Value)> ParseAllowlistEntries(string? text)
    {
        if (RustCore.TryParseAllowlistEntries(text, out string nativeJson))
        {
            try
            {
                using JsonDocument document = JsonDocument.Parse(nativeJson);
                var native = new List<(int Line, string Value)>();
                foreach (JsonElement item in document.RootElement.EnumerateArray())
                {
                    int line = item.TryGetProperty("line", out JsonElement lineJson) && lineJson.TryGetInt32(out int n) ? n : 0;
                    string value = item.TryGetProperty("value", out JsonElement valueJson) ? valueJson.GetString() ?? string.Empty : string.Empty;
                    if (value.Length > 0) native.Add((line, value));
                }
                return native;
            }
            catch (JsonException) { }
        }

        var list = new List<(int, string)>();
        if (string.IsNullOrEmpty(text)) return list;
        string[] lines = text.Replace("\r\n", "\n").Split('\n');
        for (int i = 0; i < lines.Length; i++)
        {
            string t = lines[i].Trim();
            if (t.Length == 0 || t.StartsWith('#')) continue;
            string v = t;
            if (v.StartsWith('-')) v = v[1..].Trim();
            v = v.Trim('\'', '"').Trim().TrimEnd(',').Trim().Trim('\'', '"').Trim();
            if (IsIpOrCidr(v)) list.Add((i, v));
        }
        return list;
    }

    /// <summary>Inserts an entry into an allowlist file: after the last entry of the last ip:/cidr: list, else appends a managed block.</summary>
    public static string InsertAllowlistEntry(string text, string value)
    {
        string v = CrowdSecProbe.ValidateIpOrCidr(value);
        if (RustCore.TryInsertAllowlistEntry(text ?? string.Empty, v, out string native))
            return native;
        string normalized = (text ?? "").Replace("\r\n", "\n");
        string[] lines = normalized.Split('\n');
        int insertAt = -1;
        string indent = "    - ";
        for (int i = 0; i < lines.Length; i++)
        {
            string t = lines[i].Trim();
            if (t is "ip:" or "cidr:" or "ips:" or "cidrs:")
            {
                string prefix = lines[i][..(lines[i].Length - lines[i].TrimStart().Length)];
                indent = prefix + "  - ";
                insertAt = i + 1;
                continue;
            }
            if (insertAt >= 0 && IsAllowlistEntryLine(lines[i]))
            {
                insertAt = i + 1;
                continue;
            }
            if (insertAt >= 0 && t.Length > 0 && !t.StartsWith('#') && !t.StartsWith('-')) insertAt = -1;
        }
        if (insertAt < 0)
        {
            if (!normalized.EndsWith('\n') && normalized.Length > 0) normalized += "\n";
            return normalized + "\n# Managed by OpsDesk\nwhitelist:\n  reason: \"managed by OpsDesk\"\n  ip:\n    - \"" + v + "\"\n";
        }
        var outLines = lines.ToList();
        outLines.Insert(insertAt, indent + "\"" + v + "\"");
        return string.Join("\n", outLines);
    }

    /// <summary>Removes the first entry line equal to <paramref name="value"/> (exact match after normalization).</summary>
    public static string RemoveAllowlistEntry(string text, string value)
    {
        string v = CrowdSecProbe.ValidateIpOrCidr(value);
        if (RustCore.TryRemoveAllowlistEntry(text ?? string.Empty, v, out string native))
            return native;
        string normalized = (text ?? "").Replace("\r\n", "\n");
        string[] lines = normalized.Split('\n');
        var outLines = new List<string>(lines.Length);
        bool removed = false;
        foreach (string line in lines)
        {
            if (!removed)
            {
                string t = line.Trim();
                if (t.StartsWith('-'))
                {
                    string cand = t[1..].Trim().Trim('\'', '"').Trim().TrimEnd(',').Trim().Trim('\'', '"').Trim();
                    if (string.Equals(cand, v, StringComparison.OrdinalIgnoreCase)) { removed = true; continue; }
                }
            }
            outLines.Add(line);
        }
        return string.Join("\n", outLines);
    }

    private static bool IsAllowlistEntryLine(string line)
    {
        string t = line.Trim();
        if (!t.StartsWith('-')) return false;
        string v = t[1..].Trim().Trim('\'', '"').Trim().TrimEnd(',').Trim().Trim('\'', '"').Trim();
        return IsIpOrCidr(v);
    }

    private static bool IsIpOrCidr(string value)
    {
        if (string.IsNullOrWhiteSpace(value)) return false;
        string v = value.Trim();
        int slash = v.IndexOf('/');
        string addr = slash >= 0 ? v[..slash] : v;
        if (!System.Net.IPAddress.TryParse(addr, out System.Net.IPAddress? parsed)) return false;
        if (slash >= 0)
        {
            if (!int.TryParse(v[(slash + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out int bits)) return false;
            int max = parsed.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? 32 : 128;
            if (bits < 0 || bits > max) return false;
        }
        return true;
    }

    private static bool TryParseDuration(string value, out TimeSpan duration)
    {
        duration = TimeSpan.Zero;
        if (string.IsNullOrWhiteSpace(value)) return false;
        string s = value.Trim();
        int i = 0;
        long ticks = 0;
        while (i < s.Length)
        {
            int start = i;
            while (i < s.Length && (char.IsAsciiDigit(s[i]) || s[i] == '.')) i++;
            if (start == i || !double.TryParse(s[start..i], NumberStyles.Float, CultureInfo.InvariantCulture, out double number)) return false;
            if (i >= s.Length) return false;
            char unit = s[i++];
            double seconds = unit switch
            {
                'd' => 86_400,
                'h' => 3_600,
                'm' => 60,
                's' => 1,
                _ => 0
            };
            if (seconds == 0) return false;
            ticks += (long)(number * seconds * TimeSpan.TicksPerSecond);
        }
        duration = TimeSpan.FromTicks(ticks);
        return true;
    }

    private static string? TrimJson(string? output)
    {
        if (string.IsNullOrWhiteSpace(output)) return null;
        string t = output.Trim();
        int start = t.IndexOf('[');
        int brace = t.IndexOf('{');
        if (start < 0 || (brace >= 0 && brace < start)) start = brace;
        if (start < 0) return null;
        int end = t.LastIndexOf(start == brace ? '}' : ']');
        if (end < start) return null;
        return t.Substring(start, end - start + 1);
    }

    private static string Str(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out JsonElement v) && v.ValueKind == JsonValueKind.String
            ? v.GetString()?.Trim() ?? string.Empty
            : string.Empty;

    private static bool Bool(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out JsonElement v)
        && ((v.ValueKind == JsonValueKind.True)
            || (v.ValueKind == JsonValueKind.String && bool.TryParse(v.GetString(), out bool b) && b));
}
