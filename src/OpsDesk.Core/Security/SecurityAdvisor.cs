using System.Text;
using System.Text.Json;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.NativeInterop;

namespace OpsDesk.Core.Security;

public enum FindingSeverity { Info = 0, Low = 1, Medium = 2, High = 3, Critical = 4 }

public sealed record Remediation(string Title, string Description, string Script, bool Risky = false);

public enum KeyGuard { None = 0, LoginUser = 1, Root = 2 }

public sealed record SecurityFinding(
    string Id,
    FindingSeverity Severity,
    string Title,
    string Detail,
    int Penalty,
    IReadOnlyList<Remediation> Fixes);

public sealed record ListeningPort(string Protocol, string Address, int Port, bool Public);

public sealed record SecurityFacts
{
    public string Os { get; init; } = "";
    public bool IsRoot { get; init; }
    public bool Fail2banInstalled { get; init; }
    public bool Fail2banActive { get; init; }
    public IReadOnlyList<string> Fail2banJails { get; init; } = [];
    public int Fail2banBanned { get; init; }
    public bool CrowdSecInstalled { get; init; }
    public bool CrowdSecActive { get; init; }
    public int CrowdSecDecisions { get; init; }
    public int CrowdSecBouncers { get; init; }
    public bool FirewallBouncerActive { get; init; }
    public bool UfwInstalled { get; init; }
    public bool UfwActive { get; init; }
    public int InputDropPolicies { get; init; }
    public Dictionary<string, string> Sshd { get; init; } = new(StringComparer.OrdinalIgnoreCase);
    public bool UnattendedUpgrades { get; init; }
    public int StaleServices { get; init; }
    public int SecurityUpdates { get; init; }
    public int PendingUpdates { get; init; }
    public bool RebootRequired { get; init; }
    public int FailedLogins24h { get; init; }
    public int AcceptedLogins24h { get; init; }
    public IReadOnlyList<(string Ip, int Count)> TopAttackers { get; init; } = [];
    public IReadOnlyList<ListeningPort> Ports { get; init; } = [];
    public IReadOnlyList<string> DockerPublished { get; init; } = [];
    public bool IsApt { get; init; } = true;
    public PackageManager PackageManager { get; init; } = PackageManager.Apt;

    public bool HasBruteForceProtection => Fail2banActive || CrowdSecActive;
    public bool HasFirewall => UfwActive || InputDropPolicies > 0;
    public bool PrivilegedChecks { get; init; } = true;
    public IReadOnlyList<int> SshPorts { get; init; } = [];
    public int SshPort => SshPorts.Count > 0 ? SshPorts[0] : int.TryParse(Sshd.GetValueOrDefault("port"), out int p) ? p : 22;
    public IReadOnlyList<int> AllSshPorts => SshPorts.Count > 0 ? SshPorts : [SshPort];
}

public sealed record SecurityReport(SecurityFacts Facts, IReadOnlyList<SecurityFinding> Findings, int Score, string Grade, DateTimeOffset ScannedAt);

public static class SecurityProbe
{
    public const string Command = """
        export LC_ALL=C
        kv(){ printf '%s=%s\n' "$1" "$2"; }
        has(){ command -v "$1" >/dev/null 2>&1 && echo 1 || echo 0; }
        kv os "$(. /etc/os-release 2>/dev/null; echo "$PRETTY_NAME")"
        kv root "$([ "$(id -u)" -eq 0 ] && echo 1 || echo 0)"
        kv apt "$(has apt-get)"
        pm="unknown"; if command -v apt-get >/dev/null 2>&1; then pm=apt; elif command -v dnf >/dev/null 2>&1; then pm=dnf; elif command -v yum >/dev/null 2>&1; then pm=yum; elif command -v pacman >/dev/null 2>&1; then pm=pacman; elif command -v apk >/dev/null 2>&1; then pm=apk; fi; kv pkgmgr "$pm"
        kv f2b_installed "$(has fail2ban-client)"
        kv f2b_active "$(systemctl is-active fail2ban 2>/dev/null)"
        if [ "$(has fail2ban-client)" = 1 ]; then
          for j in $(fail2ban-client status 2>/dev/null | sed -n 's/.*Jail list:[[:space:]]*//p' | tr -d ','); do
            c=$(fail2ban-client status "$j" 2>/dev/null | awk '/Currently banned/{print $NF}')
            kv f2b_jail "$j:${c:-0}"
          done
        fi
        kv cs_installed "$(has cscli)"
        kv cs_active "$(systemctl is-active crowdsec 2>/dev/null)"
        if [ "$(has cscli)" = 1 ]; then
          kv cs_decisions "$(cscli decisions list -o raw --all 2>/dev/null | tail -n +2 | wc -l)"
          kv cs_bouncers "$(cscli bouncers list -o raw 2>/dev/null | tail -n +2 | wc -l)"
        fi
        kv cs_fw_bouncer "$(systemctl is-active crowdsec-firewall-bouncer 2>/dev/null)"
        P=""
        if [ "$(id -u)" -eq 0 ]; then kv priv 1; elif sudo -n true >/dev/null 2>&1; then P="sudo -n"; kv priv 1; else kv priv 0; fi
        kv ufw_installed "$(has ufw)"
        kv ufw_state "$($P ufw status 2>/dev/null | head -1)"
        kv input_drop "$( { $P nft list ruleset 2>/dev/null | grep -E 'hook input.*policy drop'; $P iptables -S INPUT 2>/dev/null | grep -e '-P INPUT DROP'; systemctl is-active firewalld 2>/dev/null | grep -x active; } | wc -l)"
        if [ "$(has sshd)" = 1 ] || [ -x /usr/sbin/sshd ]; then
          $P /usr/sbin/sshd -T 2>/dev/null | grep -E '^(port|permitrootlogin|passwordauthentication|pubkeyauthentication|maxauthtries|permitemptypasswords|x11forwarding|kbdinteractiveauthentication) ' | while read k v; do kv "sshd_$k" "$v"; done
        fi
        kv unattended "$($P systemctl is-active unattended-upgrades dnf-automatic.timer dnf-automatic-install.timer 2>/dev/null | grep -cx active)"
        case "$pm" in
          apt)
            up=$(apt list --upgradable 2>/dev/null | tail -n +2)
            kv pending "$(printf '%s' "$up" | grep -c .)"
            kv sec_updates "$(printf '%s' "$up" | grep -ci security)";;
          dnf|yum)
            up=$($P "$pm" check-update -q 2>/dev/null | grep -cvE '^(Loaded|Update|Obsoleting|$| )')
            kv pending "$up"
            kv sec_updates "$($P "$pm" updateinfo list updates 2>/dev/null | grep -ciE '/Sec\.|/Secur|[[:space:]]security[[:space:]]')";;
          pacman)
            up=$(checkupdates 2>/dev/null | wc -l)
            kv pending "$up"
            kv sec_updates 0;;
          apk)
            up=$(apk -u list 2>/dev/null | wc -l)
            kv pending "$up"
            kv sec_updates 0;;
          *)
            kv pending 0
            kv sec_updates 0;;
        esac
        rb=0; if [ -f /var/run/reboot-required ]; then rb=1; bt=$(awk '/^btime/{print $2}' /proc/stat 2>/dev/null); mt=$(stat -c %Y /var/run/reboot-required 2>/dev/null); [ -n "$bt" ] && [ -n "$mt" ] && [ "$mt" -lt "$bt" ] && rb=0; fi
        if [ "$rb" = 0 ] && command -v needs-restarting >/dev/null 2>&1 && ! $P needs-restarting -r >/dev/null 2>&1; then rb=1; fi
        kv reboot "$rb"
        stale=0
        if command -v needrestart >/dev/null 2>&1; then stale=$(needrestart -b 2>/dev/null | grep -c '^NEEDRESTART-SVC'); fi
        kv stale "$stale"
        log=$(journalctl -u ssh -u sshd --since '24 hours ago' --no-pager 2>/dev/null)
        kv failed_logins "$(printf '%s\n' "$log" | grep -cE 'Failed password|Invalid user|authentication failure')"
        kv accepted_logins "$(printf '%s\n' "$log" | grep -c 'Accepted ')"
        printf '%s\n' "$log" | grep -E 'Failed password|Invalid user' | grep -oE 'from [0-9a-fA-F.:]+' | awk '{print $2}' | sort | uniq -c | sort -rn | head -5 | while read n ip; do kv attacker "$ip:$n"; done
        ss -H -lntu 2>/dev/null | awk '{print $1" "$5}' | while read p a; do kv listen "$p $a"; done
        if [ "$(has docker)" = 1 ]; then
          docker ps --format '{{.Names}} {{.Ports}}' 2>/dev/null | grep -E '0\.0\.0\.0|\[::\]' | while read n rest; do kv docker_public "$n $rest"; done
        fi
        echo "##END"
        """;

    public static string EndMarker(string? nonce = null) => string.IsNullOrEmpty(nonce) ? "##END" : $"{ProbeNonce.Validate(nonce)}:##END";

    /// <summary>Probe whose key=value lines are prefixed with <c>NONCE:</c>; parse with <c>SecurityParser.Parse(output, nonce)</c>.</summary>
    public static string BuildCommand(string? nonce = null)
    {
        string script = Command.Replace("\r\n", "\n");
        if (string.IsNullOrEmpty(nonce)) return script;
        const string legacy = "kv(){ printf '%s=%s\\n' \"$1\" \"$2\"; }";
        return script
            .Replace(legacy, $"kv(){{ printf '%s:%s=%s\\n' '{ProbeNonce.Validate(nonce)}' \"$1\" \"$2\"; }}", StringComparison.Ordinal)
            .Replace("echo \"##END\"", $"echo \"{EndMarker(nonce)}\"", StringComparison.Ordinal);
    }
}

public static class SecurityParser
{
    public static SecurityFacts Parse(string output, string? nonce = null)
    {
        if (RustCore.TryParseSecurityFacts(output ?? string.Empty, nonce, out string nativeJson)
            && TryParseNativeFacts(nativeJson, out SecurityFacts? nativeFacts)
            && nativeFacts is not null)
            return nativeFacts;

        var map = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        string text = output ?? string.Empty;
        string prefix = string.IsNullOrEmpty(nonce) ? "" : nonce + ":";
        foreach (string raw0 in text.Replace("\r", "").Split('\n'))
        {
            string raw = raw0;
            if (prefix.Length > 0)
            {
                if (!raw.StartsWith(prefix, StringComparison.Ordinal)) continue;
                raw = raw[prefix.Length..];
            }

            int eq = raw.IndexOf('=');
            if (eq <= 0) continue;
            string k = raw[..eq].Trim();
            if (k.Contains(' ')) continue;
            if (!map.TryGetValue(k, out var list)) map[k] = list = [];
            list.Add(raw[(eq + 1)..].Trim());
        }

        string One(string k) => map.TryGetValue(k, out var l) && l.Count > 0 ? l[0] : "";
        bool Flag(string k) => One(k) == "1";
        int Num(string k) => int.TryParse(One(k), out int n) ? n : 0;
        IReadOnlyList<string> Many(string k) => map.TryGetValue(k, out var l) ? l : [];

        var sshd = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (k, v) in map)
            if (k.StartsWith("sshd_", StringComparison.OrdinalIgnoreCase) && v.Count > 0)
                sshd[k[5..]] = v[0];

        var jails = new List<string>();
        int banned = 0;
        foreach (string j in Many("f2b_jail"))
        {
            string[] p = j.Split(':');
            jails.Add(p[0]);
            if (p.Length > 1 && int.TryParse(p[1], out int c)) banned += c;
        }

        var attackers = new List<(string, int)>();
        foreach (string a in Many("attacker"))
        {
            int i = a.LastIndexOf(':');
            if (i > 0 && int.TryParse(a[(i + 1)..], out int n)) attackers.Add((a[..i], n));
        }

        var ports = new List<ListeningPort>();
        foreach (string l in Many("listen"))
        {
            string[] p = l.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (p.Length < 2) continue;
            int colon = p[1].LastIndexOf(':');
            if (colon < 0 || !int.TryParse(p[1][(colon + 1)..], out int port)) continue;
            string addr = p[1][..colon].Trim('[', ']');
            bool isPublic = addr is "0.0.0.0" or "*" or "::" or "";
            if (isPublic || !(addr.StartsWith("127.") || addr == "::1"))
                ports.Add(new ListeningPort(p[0], addr, port, isPublic));
        }

        string ufw = One("ufw_state");
        return new SecurityFacts
        {
            Os = One("os"),
            IsRoot = Flag("root"),
            PrivilegedChecks = map.ContainsKey("priv") ? Flag("priv") : Flag("root"),
            SshPorts = Many("sshd_port").Select(s => int.TryParse(s, out int sp) ? sp : 0).Where(sp => sp is > 0 and <= 65535).Distinct().ToList(),
            IsApt = !map.ContainsKey("apt") || Flag("apt"),
            PackageManager = map.TryGetValue("pkgmgr", out var pml) && pml.Count > 0
                ? PackageManagers.Detect(pml[0])
                : (!map.ContainsKey("apt") || Flag("apt") ? PackageManager.Apt : PackageManager.Unknown),
            Fail2banInstalled = Flag("f2b_installed"),
            Fail2banActive = One("f2b_active") == "active",
            Fail2banJails = jails,
            Fail2banBanned = banned,
            CrowdSecInstalled = Flag("cs_installed"),
            CrowdSecActive = One("cs_active") == "active",
            CrowdSecDecisions = Num("cs_decisions"),
            CrowdSecBouncers = Num("cs_bouncers"),
            FirewallBouncerActive = One("cs_fw_bouncer") == "active",
            UfwInstalled = Flag("ufw_installed"),
            UfwActive = ufw.Contains("active", StringComparison.OrdinalIgnoreCase) && !ufw.Contains("inactive", StringComparison.OrdinalIgnoreCase),
            InputDropPolicies = Num("input_drop"),
            Sshd = sshd,
            UnattendedUpgrades = Num("unattended") > 0,
            StaleServices = Num("stale"),
            PendingUpdates = Num("pending"),
            SecurityUpdates = Num("sec_updates"),
            RebootRequired = Flag("reboot"),
            FailedLogins24h = Num("failed_logins"),
            AcceptedLogins24h = Num("accepted_logins"),
            TopAttackers = attackers,
            Ports = ports.DistinctBy(p => (p.Protocol, p.Port)).OrderBy(p => p.Port).ToList(),
            DockerPublished = Many("docker_public")
        };
    }

    private static bool TryParseNativeFacts(string json, out SecurityFacts? facts)
    {
        facts = null;
        try
        {
            using JsonDocument document = JsonDocument.Parse(json);
            JsonElement root = document.RootElement;
            static string Str(JsonElement root, string name) =>
                root.TryGetProperty(name, out JsonElement value) && value.ValueKind == JsonValueKind.String
                    ? value.GetString() ?? string.Empty
                    : string.Empty;
            static bool Bool(JsonElement root, string name) =>
                root.TryGetProperty(name, out JsonElement value) && value.ValueKind == JsonValueKind.True;
            static int Num(JsonElement root, string name) =>
                root.TryGetProperty(name, out JsonElement value) && value.TryGetInt32(out int number) ? number : 0;

            var sshd = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            if (root.TryGetProperty("sshd", out JsonElement sshdJson) && sshdJson.ValueKind == JsonValueKind.Object)
                foreach (JsonProperty property in sshdJson.EnumerateObject())
                    sshd[property.Name] = property.Value.GetString() ?? string.Empty;

            var sshPorts = new List<int>();
            if (root.TryGetProperty("ssh_ports", out JsonElement sshPortsJson) && sshPortsJson.ValueKind == JsonValueKind.Array)
                foreach (JsonElement item in sshPortsJson.EnumerateArray())
                    if (item.TryGetInt32(out int port) && port is > 0 and <= 65535)
                        sshPorts.Add(port);

            var attackers = new List<(string Ip, int Count)>();
            if (root.TryGetProperty("attackers", out JsonElement attackersJson) && attackersJson.ValueKind == JsonValueKind.Array)
                foreach (JsonElement item in attackersJson.EnumerateArray())
                    attackers.Add((
                        item.TryGetProperty("ip", out JsonElement ip) ? ip.GetString() ?? string.Empty : string.Empty,
                        item.TryGetProperty("count", out JsonElement count) && count.TryGetInt32(out int n) ? n : 0));

            var ports = new List<ListeningPort>();
            if (root.TryGetProperty("ports", out JsonElement portsJson) && portsJson.ValueKind == JsonValueKind.Array)
                foreach (JsonElement item in portsJson.EnumerateArray())
                    ports.Add(new ListeningPort(
                        item.TryGetProperty("protocol", out JsonElement protocol) ? protocol.GetString() ?? string.Empty : string.Empty,
                        item.TryGetProperty("address", out JsonElement address) ? address.GetString() ?? string.Empty : string.Empty,
                        item.TryGetProperty("port", out JsonElement port) && port.TryGetInt32(out int p) ? p : 0,
                        item.TryGetProperty("public", out JsonElement isPublic) && isPublic.ValueKind == JsonValueKind.True));

            var dockerPublished = new List<string>();
            if (root.TryGetProperty("docker_published", out JsonElement dockerJson) && dockerJson.ValueKind == JsonValueKind.Array)
                foreach (JsonElement item in dockerJson.EnumerateArray())
                    dockerPublished.Add(item.GetString() ?? string.Empty);

            var jails = new List<string>();
            if (root.TryGetProperty("f2b_jails", out JsonElement jailsJson) && jailsJson.ValueKind == JsonValueKind.Array)
                foreach (JsonElement item in jailsJson.EnumerateArray())
                    jails.Add(item.GetString() ?? string.Empty);

            PackageManager packageManager = Num(root, "package_manager") switch
            {
                1 => PackageManager.Apt,
                2 => PackageManager.Dnf,
                3 => PackageManager.Yum,
                4 => PackageManager.Pacman,
                5 => PackageManager.Apk,
                _ => PackageManager.Unknown
            };

            facts = new SecurityFacts
            {
                Os = Str(root, "os"),
                IsRoot = Bool(root, "is_root"),
                PrivilegedChecks = Bool(root, "privileged_checks"),
                SshPorts = sshPorts,
                IsApt = Bool(root, "is_apt"),
                PackageManager = packageManager,
                Fail2banInstalled = Bool(root, "f2b_installed"),
                Fail2banActive = Bool(root, "f2b_active"),
                Fail2banJails = jails,
                Fail2banBanned = Num(root, "f2b_banned"),
                CrowdSecInstalled = Bool(root, "crowdsec_installed"),
                CrowdSecActive = Bool(root, "crowdsec_active"),
                CrowdSecDecisions = Num(root, "crowdsec_decisions"),
                CrowdSecBouncers = Num(root, "crowdsec_bouncers"),
                FirewallBouncerActive = Bool(root, "firewall_bouncer_active"),
                UfwInstalled = Bool(root, "ufw_installed"),
                UfwActive = Bool(root, "ufw_active"),
                InputDropPolicies = Num(root, "input_drop_policies"),
                Sshd = sshd,
                UnattendedUpgrades = Bool(root, "unattended_upgrades"),
                StaleServices = Num(root, "stale_services"),
                PendingUpdates = Num(root, "pending_updates"),
                SecurityUpdates = Num(root, "security_updates"),
                RebootRequired = Bool(root, "reboot_required"),
                FailedLogins24h = Num(root, "failed_logins_24h"),
                AcceptedLogins24h = Num(root, "accepted_logins_24h"),
                TopAttackers = attackers,
                Ports = ports,
                DockerPublished = dockerPublished
            };
            return true;
        }
        catch (JsonException)
        {
            return false;
        }
    }
}

public static class SecurityAdvisor
{
    public static SecurityReport Evaluate(SecurityFacts f, DateTimeOffset? now = null)
    {
        var findings = new List<SecurityFinding>();
        string Sshd(string k) => f.Sshd.GetValueOrDefault(k) ?? "";

        if (!f.HasBruteForceProtection)
        {
            var fixes = new List<Remediation>();
            if (f.CrowdSecInstalled)
                fixes.Add(new("Start CrowdSec", "CrowdSec is installed but not running.", Fixes.EnableService("crowdsec")));
            else
                fixes.Add(Fixes.InstallCrowdSec());
            if (f.Fail2banInstalled)
                fixes.Add(new("Start fail2ban", "fail2ban is installed but not running.", Fixes.EnableService("fail2ban")));
            else
                fixes.Add(Fixes.InstallFail2ban());
            findings.Add(new("no-bruteforce", FindingSeverity.High, "No brute-force protection",
                $"Neither CrowdSec nor fail2ban is running. {f.FailedLogins24h} failed SSH logins in the last 24h.", 20, fixes));
        }

        if (f.CrowdSecActive && f.CrowdSecBouncers == 0 && !f.FirewallBouncerActive)
            findings.Add(new("cs-no-bouncer", FindingSeverity.Medium, "CrowdSec detects but does not block",
                "CrowdSec is running with no bouncer, so decisions are never enforced.", 10, [Fixes.InstallCrowdSecBouncer()]));

        if (!f.HasFirewall && f.PrivilegedChecks)
            findings.Add(new("no-firewall", FindingSeverity.High, "No host firewall active",
                "ufw is inactive and no nftables rules were found. Every listening service is reachable.", 15,
                [Fixes.EnableUfw(f.AllSshPorts, f.Ports.Where(p => p.Public && p.Protocol == "tcp" && p.Port is 80 or 443).Select(p => p.Port).Distinct())]));

        if (Sshd("permitemptypasswords") == "yes")
            findings.Add(new("ssh-empty-pw", FindingSeverity.Critical, "SSH allows empty passwords", "PermitEmptyPasswords is yes.", 25,
                [Fixes.SshdSetting("PermitEmptyPasswords", "no", "Disallow empty passwords")]));

        bool pubkeyOn = Sshd("pubkeyauthentication") != "no";
        if (Sshd("permitrootlogin") == "yes")
            findings.Add(new("ssh-root", FindingSeverity.Critical, "Root can log in with a password",
                "PermitRootLogin is yes. Key-only root login is safer; the fix refuses to run unless root has an authorized key.", 15,
                pubkeyOn
                    ? [Fixes.SshdSetting("PermitRootLogin", "prohibit-password", "Root login with keys only", risky: true, requireKeysFor: KeyGuard.Root)]
                    : []));

        if (Sshd("passwordauthentication") == "yes" && Sshd("pubkeyauthentication") != "no")
            findings.Add(new("ssh-password", FindingSeverity.Medium, "SSH password authentication is on",
                "Passwords can be guessed. The fix refuses to run unless the login user has an authorized key.", 10,
                [Fixes.SshdSetting("PasswordAuthentication", "no", "Disable SSH password login", risky: true, requireKeysFor: KeyGuard.LoginUser)]));

        if (Sshd("kbdinteractiveauthentication") == "yes")
            findings.Add(new("ssh-kbdint", FindingSeverity.Medium, "SSH keyboard-interactive authentication is on",
                "KbdInteractiveAuthentication yes lets PAM prompt for passwords even when PasswordAuthentication is no.", 8,
                pubkeyOn
                    ? [Fixes.SshdSetting("KbdInteractiveAuthentication", "no", "Disable keyboard-interactive login", risky: true, requireKeysFor: KeyGuard.LoginUser)]
                    : []));

        if (int.TryParse(Sshd("maxauthtries"), out int tries) && tries > 4)
            findings.Add(new("ssh-tries", FindingSeverity.Low, "High SSH MaxAuthTries", $"MaxAuthTries is {tries}.", 3,
                [Fixes.SshdSetting("MaxAuthTries", "3", "Limit auth attempts to 3")]));

        if (!f.UnattendedUpgrades)
            findings.Add(new("no-unattended", FindingSeverity.Medium, "Automatic security updates are off",
                Fixes.AutoUpdateDescription(f.PackageManager), 10, [Fixes.InstallAutoUpdates(f.PackageManager)]));

        if (f.SecurityUpdates > 0 || f.PendingUpdates > 0)
            findings.Add(new("sec-updates", f.SecurityUpdates >= 10 ? FindingSeverity.High : FindingSeverity.Medium,
                f.SecurityUpdates > 0
                    ? $"{f.SecurityUpdates} security updates pending"
                    : $"{f.PendingUpdates} package updates pending",
                $"{f.PendingUpdates} package updates available in total{(f.PackageManager is PackageManager.Pacman or PackageManager.Apk ? " (this distro has no security metadata, so every update is listed)" : "")}.",
                f.SecurityUpdates >= 10 ? 12 : 6, [Fixes.ApplySecurityUpdates(f.PackageManager)]));

        if (f.StaleServices > 0)
            findings.Add(new("stale-daemons", FindingSeverity.Medium, $"{f.StaleServices} service(s) run stale libraries",
                "Libraries were upgraded underneath running daemons (openssl, glibc, …). They keep the old code until restarted.",
                8, [Fixes.CheckStaleServices(), Fixes.RestartStaleServices()]));

        if (f.RebootRequired)
            findings.Add(new("reboot", FindingSeverity.Low, "Reboot required", "Updates are installed but need a reboot to take effect.", 3, []));

        var exposed = f.Ports.Where(p => p.Public && !f.AllSshPorts.Contains(p.Port) && p.Port is not (80 or 443)).ToList();
        if (exposed.Count > 0 && !f.HasFirewall && f.PrivilegedChecks)
            findings.Add(new("exposed-ports", FindingSeverity.Medium, $"{exposed.Count} extra public listeners",
                string.Join(", ", exposed.Take(10).Select(p => $"{p.Port}/{p.Protocol}")), 5, []));

        if (f.DockerPublished.Count > 0 && f.UfwActive)
            findings.Add(new("docker-ufw", FindingSeverity.Info, "Docker-published ports bypass ufw",
                $"{f.DockerPublished.Count} containers publish ports on all interfaces; ufw rules do not filter them. Bind to 127.0.0.1 or use DOCKER-USER rules.", 0, []));

        if (!f.IsRoot || !f.PrivilegedChecks)
            findings.Add(new("not-root", FindingSeverity.Info, "Scan ran as a non-root user",
                f.PrivilegedChecks
                    ? "Some checks (firewall, sshd config) ran through sudo. Fixes use sudo."
                    : "No root or passwordless sudo: firewall and sshd checks were skipped, so those results are unknown rather than clean.", 0, []));

        int score = Math.Max(0, 100 - findings.Sum(x => x.Penalty));
        string grade = score >= 90 ? "A" : score >= 80 ? "B" : score >= 65 ? "C" : score >= 50 ? "D" : "F";
        return new SecurityReport(f, findings.OrderByDescending(x => x.Severity).ToList(), score, grade, now ?? DateTimeOffset.Now);
    }
}

public static class Fixes
{
    private const string Header = "set -e\nSUDO=\"\"; [ \"$(id -u)\" -ne 0 ] && SUDO=\"sudo -n\"\nexport DEBIAN_FRONTEND=noninteractive\n";

    private const string AptOnlyGuard = "command -v apt-get >/dev/null 2>&1 || { echo \"This action supports apt-based distributions only (apt-get not found).\" >&2; exit 1; }\n";

    private static readonly System.Text.RegularExpressions.Regex UnitName = new(@"^[A-Za-z0-9][A-Za-z0-9@_.:\-]*\z", System.Text.RegularExpressions.RegexOptions.Compiled);
    private static readonly System.Text.RegularExpressions.Regex SettingKey = new(@"^[A-Za-z][A-Za-z0-9]*\z", System.Text.RegularExpressions.RegexOptions.Compiled);
    private static readonly System.Text.RegularExpressions.Regex SettingValue = new(@"^[A-Za-z0-9][A-Za-z0-9_.,:+\-]*\z", System.Text.RegularExpressions.RegexOptions.Compiled);

    public static string EnableService(string unit)
    {
        if (string.IsNullOrEmpty(unit) || unit.Length > 128 || !UnitName.IsMatch(unit))
            throw new ArgumentException($"Invalid unit name '{unit}'.", nameof(unit));
        return Header + $"$SUDO systemctl enable --now {unit}\nsystemctl is-active {unit}\n";
    }

    public static Remediation InstallFail2ban() => new("Install fail2ban",
        "Installs fail2ban and enables the sshd jail (5 failures in 10 minutes bans for 1 hour).",
        Header + PackageManagers.InstallAny("fail2ban") + "\n" + HeaderTailFail2ban);

    private const string HeaderTailFail2ban = """
        $SUDO mkdir -p /etc/fail2ban/jail.d
        printf '[sshd]\nenabled = true\nmaxretry = 5\nfindtime = 10m\nbantime = 1h\nbackend = systemd\n' | $SUDO tee /etc/fail2ban/jail.d/opsdesk-sshd.local >/dev/null
        $SUDO systemctl enable --now fail2ban
        $SUDO systemctl restart fail2ban
        sleep 2
        $SUDO fail2ban-client status
        """;

    public static Remediation InstallCrowdSec() => new("Install CrowdSec (recommended)",
        "Adds the signed CrowdSec package repository (repository key pinned by SHA-256; aborts if it differs), then installs CrowdSec, the SSH collection and the nftables firewall bouncer. Debian/Ubuntu only.",
        Header + $$"""
        . /etc/os-release
        case "${ID:-}" in debian|ubuntu) ;; *) echo "Unsupported distribution for the CrowdSec repository: ${ID:-unknown}" >&2; exit 1;; esac
        [ -n "${VERSION_CODENAME:-}" ] || { echo "Cannot determine the distribution codename." >&2; exit 1; }
        $SUDO apt-get update -qq
        $SUDO apt-get install -y curl gnupg ca-certificates
        KEYTMP="$(mktemp)"
        curl -fsSL https://packagecloud.io/crowdsec/crowdsec/gpgkey -o "$KEYTMP" || { echo "Failed to download the CrowdSec repository key." >&2; rm -f "$KEYTMP"; exit 1; }
        GOT="$(sha256sum "$KEYTMP" | cut -d' ' -f1)"
        if [ "$GOT" != "{{CrowdSecKeySha256}}" ]; then
          echo "CrowdSec repository key SHA-256 mismatch (got $GOT) - aborting." >&2
          rm -f "$KEYTMP"; exit 1
        fi
        $SUDO mkdir -p /etc/apt/keyrings
        $SUDO gpg --batch --yes --dearmor -o /etc/apt/keyrings/crowdsec.gpg "$KEYTMP"
        $SUDO chmod 644 /etc/apt/keyrings/crowdsec.gpg
        rm -f "$KEYTMP"
        printf 'deb [signed-by=/etc/apt/keyrings/crowdsec.gpg] https://packagecloud.io/crowdsec/crowdsec/%s/ %s main\n' "$ID" "$VERSION_CODENAME" | $SUDO tee /etc/apt/sources.list.d/crowdsec.list >/dev/null
        $SUDO apt-get update -qq
        $SUDO apt-get install -y crowdsec crowdsec-firewall-bouncer-nftables
        $SUDO cscli collections install crowdsecurity/sshd 2>&1 || true
        $SUDO systemctl enable --now crowdsec crowdsec-firewall-bouncer
        $SUDO systemctl restart crowdsec
        sleep 3
        $SUDO cscli bouncers list
        """, Risky: true);

    public const string CrowdSecKeySha256 = "cd5729fe6f95d29efc48f1cfe63e0d4a3088506cf99f3cf74b572c4b70429980";

    public static Remediation InstallCrowdSecBouncer() => new("Install firewall bouncer",
        "Installs the nftables bouncer so CrowdSec decisions are enforced.",
        Header + AptOnlyGuard + """
        $SUDO apt-get update -qq
        $SUDO apt-get install -y crowdsec-firewall-bouncer-nftables
        $SUDO systemctl enable --now crowdsec-firewall-bouncer
        sleep 2
        $SUDO cscli bouncers list
        """);

    public static Remediation EnableUfw(int sshPort, IEnumerable<int> webPorts) => EnableUfw([sshPort], webPorts);

    public static Remediation EnableUfw(IEnumerable<int> sshPorts, IEnumerable<int> webPorts)
    {
        int[] ssh = sshPorts.Where(p => p is > 0 and <= 65535).Distinct().ToArray();
        if (ssh.Length == 0) ssh = [22];
        int[] web = webPorts.ToArray();
        if (web.Any(p => p is < 1 or > 65535))
            throw new ArgumentOutOfRangeException(nameof(webPorts), "Web ports must be between 1 and 65535.");
        var sb = new StringBuilder(Header);
        sb.Append(AptOnlyGuard);
        sb.Append("$SUDO apt-get install -y ufw\n");
        foreach (int p in ssh) sb.Append($"$SUDO ufw allow {p}/tcp comment 'ssh'\n");
        // Also allow the port this very session is using and every port sshd reports, in case the parsed facts were stale.
        sb.Append("SSHP=\"${SSH_CONNECTION##* }\"\n");
        sb.Append("case \"$SSHP\" in ''|*[!0-9]*) ;; *) $SUDO ufw allow \"$SSHP/tcp\" comment 'ssh-session' ;; esac\n");
        sb.Append("for p in $($SUDO /usr/sbin/sshd -T 2>/dev/null | awk '$1==\"port\"{print $2}'); do $SUDO ufw allow \"$p/tcp\" comment 'ssh'; done\n");
        foreach (int p in web.Distinct()) sb.Append($"$SUDO ufw allow {p}/tcp\n");
        sb.Append("$SUDO ufw default deny incoming\n$SUDO ufw default allow outgoing\n$SUDO ufw --force enable\n$SUDO ufw status verbose\n");
        return new Remediation("Enable ufw firewall",
            $"Allows SSH ({string.Join(", ", ssh.Select(p => p + "/tcp"))}, the active session port) and detected web ports first, then denies other incoming traffic. WireGuard, VPN or other services you rely on may need extra rules.",
            sb.ToString(), Risky: true);
    }

    private const string LoginUserKeyGuard = """
        u="${SUDO_USER:-${DOAS_USER:-$(id -un)}}"
        h="$(getent passwd "$u" | cut -d: -f6)"
        if [ -z "$h" ] || ! $SUDO grep -qvE '^[[:space:]]*(#|$)' "$h/.ssh/authorized_keys" 2>/dev/null; then
          echo "Refusing: no authorized SSH key found for $u in $h/.ssh/authorized_keys. Install a key first or you may be locked out." >&2
          exit 1
        fi

        """;

    private const string RootKeyGuard = """
        if ! $SUDO grep -qvE '^[[:space:]]*(#|$)' /root/.ssh/authorized_keys 2>/dev/null; then
          echo "Refusing: no authorized SSH key found in /root/.ssh/authorized_keys. Install a key first or root will be locked out." >&2
          exit 1
        fi

        """;

    public static Remediation SshdSetting(string key, string value, string title, bool risky = false, KeyGuard requireKeysFor = KeyGuard.None)
    {
        if (string.IsNullOrEmpty(key) || !SettingKey.IsMatch(key))
            throw new ArgumentException($"Invalid sshd setting name '{key}'.", nameof(key));
        if (string.IsNullOrEmpty(value) || !SettingValue.IsMatch(value))
            throw new ArgumentException($"Invalid sshd setting value '{value}'.", nameof(value));
        return SshdSettingCore(key, value, title, risky, requireKeysFor);
    }

    private static Remediation SshdSettingCore(string key, string value, string title, bool risky, KeyGuard requireKeysFor) => new(title,
        $"Writes {key} {value} to /etc/ssh/sshd_config.d/00-opsdesk-hardening.conf, validates with sshd -t and reloads sshd (rolled back if invalid)."
            + (requireKeysFor == KeyGuard.None ? "" : " Aborts first if no authorized SSH key is present."),
        Header + (requireKeysFor switch { KeyGuard.LoginUser => LoginUserKeyGuard, KeyGuard.Root => RootKeyGuard, _ => "" }) + $$"""
        f=/etc/ssh/sshd_config.d/00-opsdesk-hardening.conf
        $SUDO mkdir -p /etc/ssh/sshd_config.d
        $SUDO touch "$f"
        $SUDO cp "$f" "$f.bak"
        $SUDO sed -i '/^{{key}} /d' "$f"
        echo "{{key}} {{value}}" | $SUDO tee -a "$f" >/dev/null
        if $SUDO /usr/sbin/sshd -t; then
          # The drop-in only applies when the main config includes the directory (first-match-wins, so it must be included).
          if ! $SUDO grep -qiE '^[[:space:]]*Include[[:space:]].*sshd_config\.d' /etc/ssh/sshd_config; then
            echo "WARNING: /etc/ssh/sshd_config has no Include for sshd_config.d; the setting in $f is NOT active. Add 'Include /etc/ssh/sshd_config.d/*.conf' at the top of sshd_config." >&2
            exit 1
          fi
          $SUDO systemctl reload ssh 2>/dev/null || $SUDO systemctl reload sshd
          echo "sshd reloaded with {{key}} {{value}}"
        else
          $SUDO cp "$f.bak" "$f"
          echo "sshd config invalid - change rolled back" >&2
          exit 1
        fi
        """, risky);

    public static Remediation InstallUnattendedUpgrades() => InstallAutoUpdates(PackageManager.Apt);

    /// <summary>Per-distro automatic security updates: unattended-upgrades (apt), dnf-automatic (dnf/yum), or a weekly OpsDesk timer (pacman/apk).</summary>
    public static string AutoUpdateDescription(PackageManager pm) => pm switch
    {
        PackageManager.Dnf or PackageManager.Yum => "dnf-automatic is not enabled.",
        PackageManager.Pacman or PackageManager.Apk => "No automatic update timer is installed.",
        _ => "unattended-upgrades is not installed."
    };

    public static Remediation InstallAutoUpdates(PackageManager pm) => pm switch
    {
        PackageManager.Dnf or PackageManager.Yum => new("Enable automatic security updates",
            "Installs dnf-automatic with the default security-only policy and enables its timer.",
            Header + PackageManagers.InstallAny(pm == PackageManager.Dnf ? "dnf-automatic" : "yum-cron") + "\n"
            + "$SUDO systemctl enable --now dnf-automatic.timer 2>/dev/null || $SUDO systemctl enable --now dnf-automatic-install.timer\n"
            + "systemctl is-active dnf-automatic.timer 2>/dev/null || systemctl is-active dnf-automatic-install.timer\n"),
        PackageManager.Pacman or PackageManager.Apk => new("Enable weekly automatic updates",
            "Installs a weekly OpsDesk systemd timer that refreshes and upgrades packages (pacman/apk have no security-only metadata, so all updates apply).",
            Header + PackageManagers.InstallAny(pm == PackageManager.Pacman ? "pacman-contrib" : "apk-cron") + "\n"
            + (pm == PackageManager.Pacman
                ? "$SUDO tee /usr/local/sbin/opsdesk-auto-update >/dev/null <<'EOF'\n#!/bin/sh\nset -e\npacman -Sy --noconfirm\npacman -Su --noconfirm\nEOF\n"
                : "$SUDO tee /usr/local/sbin/opsdesk-auto-update >/dev/null <<'EOF'\n#!/bin/sh\nset -e\napk update\napk upgrade\nEOF\n")
            + """
            $SUDO chmod 700 /usr/local/sbin/opsdesk-auto-update
            $SUDO tee /etc/systemd/system/opsdesk-auto-update.service >/dev/null <<'EOF'
            [Unit]
            Description=OpsDesk weekly automatic updates
            [Service]
            Type=oneshot
            ExecStart=/usr/local/sbin/opsdesk-auto-update
            EOF
            $SUDO tee /etc/systemd/system/opsdesk-auto-update.timer >/dev/null <<'EOF'
            [Unit]
            Description=OpsDesk weekly automatic updates
            [Timer]
            OnCalendar=weekly
            Persistent=true
            [Install]
            WantedBy=timers.target
            EOF
            $SUDO systemctl daemon-reload
            $SUDO systemctl enable --now opsdesk-auto-update.timer
            """),
        _ => new("Enable automatic security updates",
            "Installs unattended-upgrades with the default Debian security origins.",
            Header + """
            $SUDO apt-get update -qq
            $SUDO apt-get install -y unattended-upgrades apt-listchanges
            printf 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n' | $SUDO tee /etc/apt/apt.conf.d/20auto-upgrades >/dev/null
            $SUDO systemctl enable --now unattended-upgrades
            systemctl is-active unattended-upgrades
            """)
    };

    public static Remediation ApplySecurityUpdates(PackageManager pm = PackageManager.Apt)
    {
        string script = pm switch
        {
            PackageManager.Dnf or PackageManager.Yum =>
                (pm == PackageManager.Dnf ? "$SUDO dnf upgrade --security -y 2>&1" : "$SUDO yum update --security -y 2>&1"),
            PackageManager.Pacman => "$SUDO pacman -Su --noconfirm 2>&1",
            PackageManager.Apk => "$SUDO apk upgrade 2>&1",
            _ => """
                $SUDO apt-get update -qq
                pk=$(apt list --upgradable 2>/dev/null |                 grep -i -e '-security' -e security | cut -d/ -f1)
                                if [ -n "$pk" ]; then $SUDO apt-get install -y --only-upgrade $pk; else echo "Nothing to upgrade"; fi
                """
        };
        return new("Apply security updates now",
            pm is PackageManager.Pacman or PackageManager.Apk
                ? "Upgrades all packages (this distro publishes no security-only metadata). Services may restart; the server is not rebooted."
                : "Upgrades only packages flagged as security updates. Services may restart; the server is not rebooted.",
            Header + script + "\n");
    }

    public static Remediation CheckStaleServices() => new("List stale services",
        "Runs needrestart in batch mode: read-only, shows which daemons still use deleted libraries.",
        Header + """
        command -v needrestart >/dev/null 2>&1 || echo "needrestart is not installed (install it to scan for stale libraries)."
        needrestart -b 2>/dev/null | grep -E '^(NEEDRESTART-SVC|NEEDRESTART-KSTA)' || echo "No stale services reported."
        """);

    public static Remediation RestartStaleServices() => new("Restart stale services",
        "Restarts daemons that still use deleted shared libraries (needrestart -r a). Short per-service blips are expected.",
        Header + PackageManagers.InstallAny("needrestart") + "\n" + """
        $SUDO needrestart -r a 2>&1
        """, Risky: true);
}
