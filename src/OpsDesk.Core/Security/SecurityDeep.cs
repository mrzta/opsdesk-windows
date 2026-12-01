using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.Models;

namespace OpsDesk.Core.Security;

public sealed record LocalDecision(
    string Ip, string Scenario, string Type, string Origin, string Country, string As,
    int Hits, DateTimeOffset? FirstSeen, DateTimeOffset? LastSeen, DateTimeOffset? ExpiresAt);

public sealed record CsDeep(
    bool Installed, string Version, string ServiceState, string BouncerServiceState,
    IReadOnlyList<LocalDecision> Local, int CommunityCount, IReadOnlyList<(string Scenario, int Count)> CommunityByScenario,
    IReadOnlyList<CrowdSecAlert> Alerts, IReadOnlyList<CrowdSecBouncer> Bouncers, CrowdSecCapi Capi,
    int HubOutdated, int HubTainted)
{
    public static readonly CsDeep None = new(false, "", "", "", [], 0, [], [], [], new CrowdSecCapi(false, false, false, ""), 0, 0);

    /// <summary>The firewall bouncer service is installed but not running: detection continues, nothing is blocked.</summary>
    public bool EnforcementStopped => Installed && Bouncers.Count > 0 && BouncerServiceState is "inactive" or "failed";
}

public sealed record F2bJail(string Name, int Banned, int TotalBanned);

public sealed record F2bDeep(bool Installed, string State, IReadOnlyList<F2bJail> Jails, int Bans24h)
{
    public static readonly F2bDeep None = new(false, "", [], 0);
    public bool Active => Installed && State == "active";
    public int Banned => Jails.Sum(j => j.Banned);
}

public sealed record KeyEntry(AuthorizedKey Key, DateTimeOffset? Added, string? LastUsed);

public sealed record HostSecurityDeep(
    CsDeep Cs, F2bDeep F2b, SshdPosture? Sshd, IReadOnlyList<KeyEntry> Keys,
    IReadOnlyList<string> SudoGroups, IReadOnlyList<string> NoPasswd, string Firewall)
{
    public static readonly HostSecurityDeep Empty = new(CsDeep.None, F2bDeep.None, null, [], [], [], "");
}

/// <summary>One read-only round trip per host for everything the Security page needs beyond the scan.</summary>
public static class SecurityDeepProbe
{
    public static string Build(PrivilegeEscalationMode elevation) => PrivilegeElevation.Wrap("""
        export LC_ALL=C LANG=C
        if command -v cscli >/dev/null 2>&1; then
          printf '@@CS|1\n'
          printf '@@CSVER|%s\n' "$(cscli version 2>&1 | grep -i -m1 'version' | head -c 80)"
          printf '@@CSSVC|%s\n' "$(systemctl is-active crowdsec 2>/dev/null)"
          printf '@@CSBSVC|%s\n' "$(systemctl is-active crowdsec-firewall-bouncer 2>/dev/null)"
          printf '@@LOCAL_BEGIN\n'; cscli decisions list -o json --limit 0 2>/dev/null | head -c 2000000; printf '\n@@LOCAL_END\n'
          t="$(mktemp 2>/dev/null || echo /tmp/.opsdesk-cs.$$)"
          cscli decisions list -a -o json --limit 0 2>/dev/null | tr '{' '\n' | grep -E '"origin": ?"(CAPI|lists)"' > "$t"
          printf '@@COMM|%s\n' "$(wc -l < "$t" | tr -d ' ')"
          grep -o '"scenario": \?"[^"]*"' "$t" | sed 's/^"scenario": \?"//; s/"$//' | sort | uniq -c | sort -rn | head -n 12 | awk '{c=$1; $1=""; sub(/^ /,""); printf "@@COMMSC|%s|%s\n", c, $0}'
          rm -f "$t"
          printf '@@ALERTS_BEGIN\n'; cscli alerts list -o json --limit 200 --since 168h 2>/dev/null | head -c 4000000; printf '\n@@ALERTS_END\n'
          printf '@@BOUNCERS_BEGIN\n'; cscli bouncers list -o json 2>/dev/null; printf '\n@@BOUNCERS_END\n'
          printf '@@HUB_BEGIN\n'; cscli hub list -o json 2>/dev/null | head -c 1000000; printf '\n@@HUB_END\n'
          cred_path=$(cscli config show --key Config.API.Server.OnlineClient.CredentialsFilePath 2>/dev/null | head -n 1)
          case "$cred_path" in /*) ;; *) cred_path=/etc/crowdsec/online_api_credentials.yaml;; esac
          printf '@@CAPI_SHARING|%s\n' "$(cscli config show --key Config.API.Server.OnlineClient.Sharing 2>/dev/null | head -n 1)"
          printf '@@CAPI_CREDENTIALS|%s\n' "$cred_path"
          printf '@@CAPI_COMMUNITY|%s\n' "$(cscli config show --key Config.API.Server.OnlineClient.PullConfig.Community 2>/dev/null | head -n 1)"
          if [ -f "$cred_path" ]; then printf '@@CAPI_ENROLLED|1\n'; else printf '@@CAPI_ENROLLED|0\n'; fi
        else printf '@@CS|0\n'; fi
        if command -v fail2ban-client >/dev/null 2>&1; then
          printf '@@F2B|1|%s\n' "$(systemctl is-active fail2ban 2>/dev/null)"
          for j in $(fail2ban-client status 2>/dev/null | sed -n 's/.*Jail list:[[:space:]]*//p' | tr -d ','); do
            st="$(fail2ban-client status "$j" 2>/dev/null)"
            printf '@@F2BJ|%s|%s|%s\n' "$j" "$(printf '%s\n' "$st" | sed -n 's/.*Currently banned:[[:space:]]*//p')" "$(printf '%s\n' "$st" | sed -n 's/.*Total banned:[[:space:]]*//p')"
          done
          printf '@@F2B24|%s\n' "$(grep -h ' Ban ' /var/log/fail2ban.log 2>/dev/null | awk -v d="$(date -d '24 hours ago' '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" '($1" "$2)>=d' | wc -l | tr -d ' ')"
        fi
        printf '@@FW|ufw|%s\n' "$(ufw status 2>/dev/null | head -n1)"
        printf '@@FW|nft-tables|%s\n' "$(nft list tables 2>/dev/null | wc -l | tr -d ' ')"
        printf '@@FW|firewalld|%s\n' "$(systemctl is-active firewalld 2>/dev/null)"
        printf '@@SSHD_BEGIN\n'; (sshd -T 2>/dev/null || /usr/sbin/sshd -T 2>/dev/null); printf '@@SSHD_END\n'
        getent passwd 2>/dev/null | awk -F: '($3==0 || $3>=1000) && $7 !~ /(nologin|false|sync|shutdown|halt)$/ && $6 != "" {print $1":"$6}' | while IFS=: read -r u h; do
          f="$h/.ssh/authorized_keys"
          if [ -f "$f" ]; then
            printf '@@AKFILE|%s|%s\n' "$u" "$(stat -c %Y "$f" 2>/dev/null)"
            grep -vE '^[[:space:]]*(#|$)' "$f" 2>/dev/null | head -n 200 | sed "s/^/@@AK|$u|/"
          fi
        done
        ( journalctl -u ssh -u sshd --since '-30 days' -o short-iso --no-pager 2>/dev/null; cat /var/log/auth.log /var/log/secure 2>/dev/null ) | grep 'Accepted publickey' | awk '{u="";f=""; for(i=1;i<=NF;i++){ if($i=="for")u=$(i+1); if($i ~ /^SHA256:/)f=$i } if(u!=""&&f!=""){ts=($1 ~ /^[0-9][0-9][0-9][0-9]-/)?$1:$1" "$2" "$3; t[u"|"f]=ts}} END{for(k in t)printf "@@LASTUSE|%s|%s\n",k,t[k]}' | head -n 400
        printf '@@SUDOGRP|%s\n' "$(getent group sudo wheel admin 2>/dev/null | cut -d: -f1,4 | tr '\n' ';')"
        grep -rhE 'NOPASSWD' /etc/sudoers /etc/sudoers.d 2>/dev/null | grep -vE '^[[:space:]]*#' | head -n 30 | sed 's/^/@@NOPASSWD|/'
        exit 0
        """.Replace("\r\n", "\n"), elevation);
}

public static class SecurityDeepParser
{
    private static IEnumerable<string> Tagged(string output, string tag)
    {
        string prefix = "@@" + tag + "|";
        foreach (string raw in output.Split('\n'))
        {
            string l = raw.TrimEnd('\r');
            if (l.StartsWith(prefix, StringComparison.Ordinal)) yield return l[prefix.Length..];
        }
    }

    private static string Section(string output, string name)
    {
        int a = output.IndexOf($"@@{name}_BEGIN", StringComparison.Ordinal);
        if (a < 0) return "";
        a = output.IndexOf('\n', a);
        int b = output.IndexOf($"@@{name}_END", StringComparison.Ordinal);
        return a < 0 || b < a ? "" : output[(a + 1)..b];
    }

    public static bool IsCommunityOrigin(string origin) =>
        origin.Equals("CAPI", StringComparison.OrdinalIgnoreCase) || origin.Equals("lists", StringComparison.OrdinalIgnoreCase)
        || origin.StartsWith("lists:", StringComparison.OrdinalIgnoreCase);

    public static HostSecurityDeep Parse(string? output, DateTimeOffset? now = null)
    {
        string o = (output ?? "").Replace("\r\n", "\n");
        DateTimeOffset at = now ?? DateTimeOffset.UtcNow;

        CsDeep cs = CsDeep.None;
        if (Tagged(o, "CS").FirstOrDefault() == "1")
        {
            (int outdated, int tainted) = SecurityIntel.ParseHub(Section(o, "HUB"));
            var byScenario = Tagged(o, "COMMSC").Select(l => l.Split('|', 2)).Where(p => p.Length == 2 && int.TryParse(p[0], out _))
                .Select(p => (p[1], int.Parse(p[0], CultureInfo.InvariantCulture))).ToList();
            int.TryParse(Tagged(o, "COMM").FirstOrDefault(), NumberStyles.None, CultureInfo.InvariantCulture, out int community);
            cs = new CsDeep(true, Tagged(o, "CSVER").FirstOrDefault()?.Trim() ?? "", Tagged(o, "CSSVC").FirstOrDefault()?.Trim() ?? "",
                Tagged(o, "CSBSVC").FirstOrDefault()?.Trim() ?? "", ParseLocalDecisions(Section(o, "LOCAL"), at), community, byScenario,
                SecurityIntel.ParseAlerts(Section(o, "ALERTS")).Where(a => !a.Scenario.StartsWith("update", StringComparison.OrdinalIgnoreCase)).ToList(),
                CrowdSecParser.ParseBouncers(Section(o, "BOUNCERS")), CrowdSecParser.ParseCapiLocal(o), outdated, tainted);
        }

        F2bDeep f2b = F2bDeep.None;
        string? f2bHead = Tagged(o, "F2B").FirstOrDefault();
        if (f2bHead is not null)
        {
            var jails = Tagged(o, "F2BJ").Select(l => l.Split('|')).Where(p => p.Length >= 3)
                .Select(p => new F2bJail(p[0], Num(p[1]), Num(p[2]))).ToList();
            f2b = new F2bDeep(true, f2bHead.Split('|').ElementAtOrDefault(1)?.Trim() ?? "", jails, Num(Tagged(o, "F2B24").FirstOrDefault()));
        }

        string sshdText = Section(o, "SSHD");
        SshdPosture? sshd = sshdText.Trim().Length > 0 ? SecurityIntel.ParseSshd(sshdText) : null;

        var added = new Dictionary<string, DateTimeOffset>(StringComparer.Ordinal);
        foreach (string l in Tagged(o, "AKFILE"))
        {
            string[] p = l.Split('|');
            if (p.Length >= 2 && long.TryParse(p[1], out long unix)) added[p[0]] = DateTimeOffset.FromUnixTimeSeconds(unix);
        }
        var lastUse = new Dictionary<(string, string), string>();
        foreach (string l in Tagged(o, "LASTUSE"))
        {
            string[] p = l.Split('|', 3);
            if (p.Length == 3) lastUse[(p[0], p[1])] = p[2];
        }
        var keys = new List<KeyEntry>();
        foreach (IGrouping<string, string> g in Tagged(o, "AK").Select(l => l.Split('|', 2)).Where(p => p.Length == 2).GroupBy(p => p[0], p => p[1]))
            foreach (AuthorizedKey k in SecurityIntel.ParseAuthorizedKeys(g.Key, string.Join('\n', g)))
                keys.Add(new KeyEntry(k, added.TryGetValue(g.Key, out DateTimeOffset a) ? a : null, lastUse.GetValueOrDefault((g.Key, k.Fingerprint))));

        var sudo = Tagged(o, "SUDOGRP").FirstOrDefault()?.Split(';', StringSplitOptions.RemoveEmptyEntries).Select(s => s.Trim()).ToList() ?? [];
        var fw = Tagged(o, "FW").Select(l => l.Split('|', 2)).Where(p => p.Length == 2).ToDictionary(p => p[0], p => p[1].Trim());
        return new HostSecurityDeep(cs, f2b, sshd, keys, sudo, Tagged(o, "NOPASSWD").Select(s => s.Trim()).ToList(), FirewallSummary(fw));

        static int Num(string? s) => int.TryParse(s?.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out int n) ? n : 0;
    }

    public static string FirewallSummary(IReadOnlyDictionary<string, string> fw)
    {
        var parts = new List<string>();
        if (fw.TryGetValue("ufw", out string? ufw) && ufw.Contains("active", StringComparison.OrdinalIgnoreCase) && !ufw.Contains("inactive", StringComparison.OrdinalIgnoreCase)) parts.Add("ufw");
        if (fw.TryGetValue("firewalld", out string? fd) && fd == "active") parts.Add("firewalld");
        if (fw.TryGetValue("nft-tables", out string? n) && int.TryParse(n, out int tables) && tables > 0) parts.Add("nftables");
        return string.Join(" + ", parts);
    }

    public static IReadOnlyList<LocalDecision> ParseLocalDecisions(string? json, DateTimeOffset now)
    {
        var list = new List<LocalDecision>();
        if (string.IsNullOrWhiteSpace(json)) return list;
        string t = json.Trim();
        int s = t.IndexOf('[');
        int e = t.LastIndexOf(']');
        if (s < 0 || e < s) return list;
        try
        {
            using JsonDocument doc = JsonDocument.Parse(t[s..(e + 1)]);
            foreach (JsonElement a in doc.RootElement.EnumerateArray())
            {
                if (a.ValueKind != JsonValueKind.Object) continue;
                JsonElement src = a.TryGetProperty("source", out JsonElement sv) && sv.ValueKind == JsonValueKind.Object ? sv : default;
                string cn = Str(src, "cn"), asn = Str(src, "as_name");
                int hits = a.TryGetProperty("events_count", out JsonElement ev) && ev.TryGetInt32(out int n) ? n : 0;
                DateTimeOffset? first = Time(Str(a, "start_at")), last = Time(Str(a, "stop_at"));
                if (a.TryGetProperty("decisions", out JsonElement ds) && ds.ValueKind == JsonValueKind.Array)
                    foreach (JsonElement d in ds.EnumerateArray()) Add(d, cn, asn, hits, first, last, a);
                else Add(a, cn, asn, hits, first, last, a);
            }
        }
        catch (JsonException) { }
        return list.OrderByDescending(d => d.LastSeen ?? DateTimeOffset.MinValue).ToList();

        void Add(JsonElement d, string cn, string asn, int hits, DateTimeOffset? first, DateTimeOffset? last, JsonElement alert)
        {
            string ip = Str(d, "value");
            if (ip.Length == 0) ip = Str(d, "ip");
            if (ip.Length == 0) return;
            string origin = Str(d, "origin");
            if (IsCommunityOrigin(origin)) return;
            string scenario = Str(d, "scenario");
            if (scenario.Length == 0) scenario = Str(alert, "scenario");
            DateTimeOffset? exp = Time(Str(d, "until"));
            exp ??= Time(Str(d, "expiration"));
            if (exp is null && Duration(Str(d, "duration")) is { } dur) exp = now + dur;
            string type = Str(d, "type");
            list.Add(new LocalDecision(ip, scenario.Length > 0 ? scenario : "(unknown)", type.Length > 0 ? type : "ban", origin.Length > 0 ? origin : "crowdsec", cn, asn, hits, first, last, exp));
        }
    }

    private static string Str(JsonElement o, string name) =>
        o.ValueKind == JsonValueKind.Object && o.TryGetProperty(name, out JsonElement v) && v.ValueKind == JsonValueKind.String ? v.GetString()?.Trim() ?? "" : "";

    private static DateTimeOffset? Time(string s) =>
        s.Length > 0 && DateTimeOffset.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out DateTimeOffset t) ? t : null;

    /// <summary>Go-style duration such as 3h59m12.5s or 167h.</summary>
    public static TimeSpan? Duration(string s)
    {
        if (string.IsNullOrWhiteSpace(s)) return null;
        Match m = Regex.Match(s.Trim(), @"^(?:(\d+)d)?(?:(\d+)h)?(?:(\d+)m(?!s))?(?:([\d.]+)s)?$");
        if (!m.Success || m.Value.Length == 0) return null;
        double sec = m.Groups[4].Success ? double.Parse(m.Groups[4].Value, CultureInfo.InvariantCulture) : 0;
        return new TimeSpan(m.Groups[1].Success ? int.Parse(m.Groups[1].Value, CultureInfo.InvariantCulture) : 0,
            m.Groups[2].Success ? int.Parse(m.Groups[2].Value, CultureInfo.InvariantCulture) : 0,
            m.Groups[3].Success ? int.Parse(m.Groups[3].Value, CultureInfo.InvariantCulture) : 0, 0) + TimeSpan.FromSeconds(sec);
    }

    public static bool IsBouncerStale(CrowdSecBouncer b, DateTimeOffset now) =>
        Time(b.LastPull) is { } t ? now - t > TimeSpan.FromMinutes(5) : b.LastPull.Length > 0 ? false : true;
}

public enum ExposureLevel { Ok, Review, Warning, Critical }

/// <summary>Pause = stop the firewall bouncer + a transient systemd timer on the host that restarts it, so the resume survives OpsDesk closing.</summary>
public static class EnforcementPause
{
    public const string TimerUnit = "opsdesk-bouncer-resume";

    public static string PauseScript(TimeSpan duration, PrivilegeEscalationMode elevation)
    {
        int seconds = (int)Math.Clamp(duration.TotalSeconds, 60, PauseWindow.Max.TotalSeconds);
        return PrivilegeElevation.Wrap($$"""
            systemctl stop {{TimerUnit}}.timer 2>/dev/null || true
            systemd-run --quiet --unit={{TimerUnit}} --on-active={{seconds}}s systemctl start crowdsec-firewall-bouncer 2>&1 || exit $?
            systemctl stop crowdsec-firewall-bouncer 2>&1 || exit $?
            printf 'BOUNCER-STATE|%s\n' "$(systemctl is-active crowdsec-firewall-bouncer 2>/dev/null)"
            true
            """.Replace("\r\n", "\n"), elevation);
    }

    public static string ResumeScript(PrivilegeEscalationMode elevation) => PrivilegeElevation.Wrap($$"""
        systemctl stop {{TimerUnit}}.timer 2>/dev/null || true
        systemctl start crowdsec-firewall-bouncer 2>&1 || exit $?
        printf 'BOUNCER-STATE|%s\n' "$(systemctl is-active crowdsec-firewall-bouncer 2>/dev/null)"
        true
        """.Replace("\r\n", "\n"), elevation);
}

public sealed record ExposureAssessment(ListeningPort Port, string Service, ExposureLevel Level, string Note, string Fix, bool Db);

/// <summary>Single source of truth for "is this public listener expected?".</summary>
public static class ExposureAssessor
{
    private static readonly Dictionary<int, string> Databases = new()
    {
        [3306] = "MySQL/MariaDB", [5432] = "PostgreSQL", [6379] = "Redis", [27017] = "MongoDB", [11211] = "Memcached",
        [9200] = "Elasticsearch", [5984] = "CouchDB", [1433] = "SQL Server", [9042] = "Cassandra", [2379] = "etcd"
    };

    private static readonly Dictionary<int, string> Admin = new()
    {
        [8080] = "Web admin/alt-HTTP", [8081] = "Web admin", [8888] = "Jupyter/admin", [9000] = "Portainer/admin", [9090] = "Prometheus/Cockpit",
        [3000] = "Grafana/dashboard", [8006] = "Proxmox", [9443] = "Portainer", [5601] = "Kibana", [15672] = "RabbitMQ admin",
        [10250] = "Kubelet", [8443] = "Web admin (TLS)", [19999] = "Netdata", [9100] = "node_exporter", [5900] = "VNC", [3389] = "RDP"
    };

    private static readonly Dictionary<int, string> Expected = new()
    {
        [80] = "HTTP", [443] = "HTTPS", [25] = "SMTP", [465] = "SMTPS", [587] = "Submission", [993] = "IMAPS", [995] = "POP3S",
        [143] = "IMAP", [110] = "POP3", [4190] = "ManageSieve", [53] = "DNS", [51820] = "WireGuard", [853] = "DNS over TLS"
    };

    public static ExposureAssessment Assess(ListeningPort p, IReadOnlyList<int> sshPorts)
    {
        string loopbackFix = "Bind it to 127.0.0.1 or add a firewall rule, and reach it through an SSH tunnel.";
        if (!p.Public) return new(p, "Local only", ExposureLevel.Ok, "Listening on a private address.", "", false);
        if (sshPorts.Contains(p.Port)) return new(p, "SSH", ExposureLevel.Ok, "SSH is expected to be reachable.", "", false);
        if (p.Port == 2375) return new(p, "Docker API (no TLS)", ExposureLevel.Critical, "Unauthenticated Docker API gives root on the host.", "Disable the TCP socket or bind it to 127.0.0.1.", false);
        if (Databases.TryGetValue(p.Port, out string? db)) return new(p, db, ExposureLevel.Critical, "A database port is reachable from every interface.", loopbackFix, true);
        if (Admin.TryGetValue(p.Port, out string? adm)) return new(p, adm, ExposureLevel.Warning, "An admin or dashboard port is public.", loopbackFix, false);
        if (Expected.TryGetValue(p.Port, out string? ok)) return new(p, ok, ExposureLevel.Ok, "Expected public service.", "", false);
        return new(p, "Unrecognised", ExposureLevel.Review, "Not a known public service. Confirm it should be reachable.", loopbackFix, false);
    }
}

public sealed record PassedCheck(string Name, bool Pass, string Detail);

public static class SecurityChecklist
{
    public static string GradeOf(int score) => score >= 90 ? "A" : score >= 80 ? "B" : score >= 65 ? "C" : score >= 50 ? "D" : "F";

    public static IReadOnlyList<PassedCheck> Build(SecurityFacts f, SshdPosture? deepSshd)
    {
        SshdPosture ssh = deepSshd ?? SecurityIntel.Evaluate(f.Sshd);
        bool sshKnown = deepSshd is not null || f.Sshd.Count > 0;
        string ips = f.CrowdSecActive ? "CrowdSec active" : f.Fail2banActive ? "fail2ban active" : "none running";
        return
        [
            new("Intrusion prevention", f.HasBruteForceProtection, ips),
            new("Firewall", f.HasFirewall, f.UfwActive ? "ufw active" : f.InputDropPolicies > 0 ? "default-deny policy" : "no firewall"),
            new("Automatic security updates", f.UnattendedUpgrades, f.UnattendedUpgrades ? "enabled" : "not enabled"),
            new("SSH hardening", sshKnown && SecurityIntel.SshHardened(ssh), !sshKnown ? "sshd settings not readable" : ssh.Problems.Count == 0 ? "no weak settings" : ssh.Problems[0]),
            new("No pending security updates", f.SecurityUpdates == 0, f.SecurityUpdates == 0 ? "up to date" : $"{f.SecurityUpdates} pending"),
            new("No reboot pending", !f.RebootRequired, f.RebootRequired ? "reboot required" : "none")
        ];
    }
}
