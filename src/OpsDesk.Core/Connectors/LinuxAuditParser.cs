using System.Globalization;
using System.Text.RegularExpressions;
using OpsDesk.Core.Models;

namespace OpsDesk.Core.Connectors;

public static partial class LinuxAuditParser
{
    public const string AuditCommand = """
        export LC_ALL=C LANG=C;
        set +e
        echo "===SYSTEM==="
        hostnamectl 2>/dev/null || (echo "Static hostname: $(hostname)"; echo "Kernel: $(uname -sr)"; echo "Architecture: $(uname -m)")
        grep -E '^PRETTY_NAME=' /etc/os-release 2>/dev/null || echo 'PRETTY_NAME="Linux"'
        echo "===HARDWARE==="
        lscpu 2>/dev/null | grep -E '^(Model name|CPU\(s\)|Thread\(s\) per core|Core\(s\) per socket|Socket\(s\)|Architecture):'
        echo "===UPDATES==="
        if [ -f /var/run/reboot-required ]; then
          bt=$(awk '/^btime/{print $2}' /proc/stat 2>/dev/null); mt=$(stat -c %Y /var/run/reboot-required 2>/dev/null)
          if [ -n "$bt" ] && [ -n "$mt" ] && [ "$mt" -lt "$bt" ]; then echo "REBOOT_REQUIRED=no"; else echo "REBOOT_REQUIRED=yes"; fi
          echo "REBOOT_PKGS=$(sort -u /var/run/reboot-required.pkgs 2>/dev/null | head -n 8 | paste -sd, -)"
        else echo "REBOOT_REQUIRED=no"; fi
        if command -v apt >/dev/null 2>&1; then
          echo "UPGRADABLE_PKGS=$(apt list --upgradable 2>/dev/null | grep -v '^Listing' | grep -c '/')"
        elif command -v dnf >/dev/null 2>&1; then
          echo "UPGRADABLE_PKGS=$(dnf check-update -q 2>/dev/null | grep -cE '^[a-zA-Z0-9]')"
        else
          echo "UPGRADABLE_PKGS=0"
        fi
        echo "===LSBLK==="
        lsblk -dnr -o NAME,SIZE,TYPE,FSTYPE,MOUNTPOINT,MODEL 2>/dev/null
        echo "===MDSTAT==="
        cat /proc/mdstat 2>/dev/null
        echo "===SMART==="
        if command -v smartctl >/dev/null 2>&1; then
          for d in $(lsblk -dn -o NAME,TYPE 2>/dev/null | awk '$2=="disk"{print "/dev/"$1}'); do
            h=$(smartctl -H "$d" 2>/dev/null | grep -iE 'overall-health|SMART Health Status' | head -n 1 | awk -F: '{print $2}' | xargs)
            attrs=$(smartctl -A "$d" 2>/dev/null)
            temp=$(echo "$attrs" | awk '/Temperature_Celsius|Airflow_Temperature|Temperature:/{for(i=1;i<=NF;i++) if($i~/^[0-9]+$/ && $i>5 && $i<110){v=$i}} END{print v}')
            poh=$(echo "$attrs" | awk '/Power_On_Hours/{print $10; exit}')
            realloc=$(echo "$attrs" | awk '/Reallocated_Sector_Ct/{print $10; exit}')
            pending=$(echo "$attrs" | awk '/Current_Pending_Sector/{print $10; exit}')
            [ -n "$h" ] && echo "$d|$h|${temp:-?}|${poh:-?}|${realloc:-0}|${pending:-0}"
          done
        fi
        echo "===DOCKER_PS==="
        if command -v docker >/dev/null 2>&1; then
          echo "DOCKER_AVAILABLE=yes"
          docker ps -a --format '{{.Names}}|{{.Image}}|{{.Status}}|{{.Ports}}' 2>/dev/null
        else
          echo "DOCKER_AVAILABLE=no"
        fi
        echo "===DOCKER_COMPOSE==="
        docker compose ls --all --format json 2>/dev/null || docker compose ls --all 2>/dev/null
        echo "===DOCKER_DF==="
        docker system df --format '{{.Type}}|{{.TotalCount}}|{{.Active}}|{{.Size}}|{{.Reclaimable}}' 2>/dev/null
        echo "===SYSTEMD_FAILED==="
        systemctl --failed --no-pager --no-legend --plain 2>/dev/null
        echo "===SYSTEMD_SERVICES==="
        systemctl list-units --type=service --state=running --no-pager --no-legend --plain 2>/dev/null | head -n 50
        echo "===SYSTEMD_TIMERS==="
        systemctl list-timers --all --no-pager --no-legend --plain 2>/dev/null
        echo "===CRON==="
        me=$(whoami 2>/dev/null || id -un)
        (crontab -l 2>/dev/null | grep -v '^\s*#' | grep -v '^\s*$' | while IFS= read -r l; do printf 'user:%s|%s\n' "$me" "$l"; done)
        for u in $(ls /var/spool/cron/crontabs 2>/dev/null); do
          [ "$u" = "root" ] && continue
          grep -v '^\s*#' "/var/spool/cron/crontabs/$u" 2>/dev/null | grep -v '^\s*$' | while IFS= read -r l; do echo "user:$u|$l"; done
        done
        grep -v '^\s*#' /etc/crontab 2>/dev/null | grep -v '^\s*$' | grep -v '^[A-Z_]*=' | while IFS= read -r l; do echo "/etc/crontab|$l"; done
        for f in /etc/cron.d/*; do
          [ -f "$f" ] || continue
          grep -v '^\s*#' "$f" 2>/dev/null | grep -v '^\s*$' | grep -v '^[A-Z_]*=' | while IFS= read -r l; do echo "$f|$l"; done
        done
        for dir in /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly; do
          [ -d "$dir" ] || continue
          for f in "$dir"/*; do
            [ -f "$f" ] || continue
            b=$(basename "$f")
            [ "$b" = ".placeholder" ] && continue
            echo "$dir|@periodic|$b"
          done
        done
        echo "===BACKUP_TOOLS==="
        for tool in restic borg rclone rsync kopia duplicity rsnapshot tar; do
          command -v "$tool" >/dev/null 2>&1 && echo "$tool"
        done
        echo "===BACKUP_UNITS==="
        for unit in $(systemctl list-unit-files --no-pager --no-legend 2>/dev/null | awk '{print $1}' | grep -iE '(backup|restic|borg|kopia|rclone)' | grep -E '\.(service|timer)$' | grep -v '@\.'); do
          props=$(systemctl show "$unit" --property=Id,Description,ActiveState,SubState,Result,ExecMainStartTimestamp,ExecMainExitTimestamp,NextElapseUSecRealtime,TimersCalendar --no-pager 2>/dev/null)
          id=$(echo "$props" | sed -n 's/^Id=//p')
          desc=$(echo "$props" | sed -n 's/^Description=//p')
          act=$(echo "$props" | sed -n 's/^ActiveState=//p')
          sub=$(echo "$props" | sed -n 's/^SubState=//p')
          res=$(echo "$props" | sed -n 's/^Result=//p')
          st=$(echo "$props" | sed -n 's/^ExecMainStartTimestamp=//p')
          ex=$(echo "$props" | sed -n 's/^ExecMainExitTimestamp=//p')
          nxt=$(echo "$props" | sed -n 's/^NextElapseUSecRealtime=//p')
          cal=$(echo "$props" | sed -n 's/^TimersCalendar=//p')
          echo "$id|$desc|$act|$sub|$res|$st|$ex|$nxt|$cal"
        done
        echo "===BACKUP_LOGS==="
        bunits=$(systemctl list-unit-files --no-pager --no-legend 2>/dev/null | awk '{print $1}' | grep -iE '(backup|restic|borg|kopia)' | grep -E '\.service$' | grep -v '@\.')
        if [ -n "$bunits" ]; then
          args=""
          for u in $bunits; do args="$args -u $u"; done
          journalctl $args -n 25 --no-pager -o short-iso 2>/dev/null
        fi
        echo "===NET_IFACES==="
        ip -brief addr 2>/dev/null | grep -vE '^(lo|veth)'
        echo "===NET_LISTEN==="
        ss -tulnpH 2>/dev/null | head -n 50
        echo "===FIREWALL==="
        if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi 'Status: active'; then
          echo "UFW active"
        elif command -v nft >/dev/null 2>&1 && [ -n "$(nft list tables 2>/dev/null)" ]; then
          echo "nftables active ($(nft list tables 2>/dev/null | wc -l) tables)"
        elif command -v iptables >/dev/null 2>&1; then
          echo "iptables ($(iptables -S 2>/dev/null | wc -l) rules)"
        else
          echo "No firewall detected"
        fi
        echo "===FAIL2BAN==="
        if command -v fail2ban-client >/dev/null 2>&1; then
          jails=$(fail2ban-client status 2>/dev/null | awk -F: '/Jail list/{print $2}' | xargs)
          if [ -n "$jails" ]; then echo "Active jails: $jails"; else echo "Installed (no active jails)"; fi
        else
          echo "Not installed"
        fi
        echo "===SSHD==="
        sshd -T 2>/dev/null | grep -iE '^(port|permitrootlogin|passwordauthentication|pubkeyauthentication|maxauthtries) '
        echo "===TOP_CPU==="
        ps -eo pid,user,%cpu,%mem,comm --no-headers --sort=-%cpu 2>/dev/null | head -n 10
        echo "===TOP_MEM==="
        ps -eo pid,user,%cpu,%mem,comm --no-headers --sort=-%mem 2>/dev/null | head -n 10
        """;

    public static string NormalizedAuditCommand => AuditCommand.Replace("\r\n", "\n");

    /// <summary>Audit script whose section headers carry <paramref name="nonce"/> (parse with the same nonce).</summary>
    public static string BuildAuditCommand(string? nonce = null) =>
        ProbeNonce.Apply(NormalizedAuditCommand, nonce);

    public static HostAuditSnapshot Parse(Guid hostId, string rawOutput, long durationMs, string? nonce = null)
    {
        Dictionary<string, List<string>> sections = SplitSections(rawOutput, nonce);

        Dictionary<string, string> sysKv = ParseColonKeyValues(GetLines(sections, "SYSTEM"));
        string osPretty = ParsePrettyName(GetLines(sections, "SYSTEM"), sysKv.GetValueOrDefault("Operating System", "Linux"));

        Dictionary<string, string> hwKv = ParseColonKeyValues(GetLines(sections, "HARDWARE"));
        int cpuCores = ParseInt(hwKv.GetValueOrDefault("CPU(s)"), 0);
        int coresPerSocket = ParseInt(hwKv.GetValueOrDefault("Core(s) per socket"), 0);
        int sockets = Math.Max(1, ParseInt(hwKv.GetValueOrDefault("Socket(s)"), 1));
        int threadsPerCore = Math.Max(1, ParseInt(hwKv.GetValueOrDefault("Thread(s) per core"), 1));
        int physicalCores = coresPerSocket > 0 ? coresPerSocket * sockets : cpuCores;

        Dictionary<string, string> updKv = ParseEqualsKeyValues(GetLines(sections, "UPDATES"));
        bool rebootRequired = updKv.GetValueOrDefault("REBOOT_REQUIRED", "no").Equals("yes", StringComparison.OrdinalIgnoreCase);
        string rebootPackages = updKv.GetValueOrDefault("REBOOT_PKGS", string.Empty).Trim();
        int upgradablePkgs = ParseInt(updKv.GetValueOrDefault("UPGRADABLE_PKGS"), 0);

        List<BlockDeviceInfo> blockDevices = ParseBlockDevices(GetLines(sections, "LSBLK"));
        List<RaidArrayInfo> raidArrays = ParseMdstat(GetLines(sections, "MDSTAT"));
        List<SmartDiskInfo> smartDisks = ParseSmart(GetLines(sections, "SMART"));

        (bool dockerAvailable, List<DockerContainerInfo> containers) = ParseDockerPs(GetLines(sections, "DOCKER_PS"));
        List<DockerComposeProjectInfo> composeProjects = ParseComposeProjects(GetLines(sections, "DOCKER_COMPOSE"));
        List<DockerDiskUsageInfo> dockerDf = ParseDockerDf(GetLines(sections, "DOCKER_DF"));

        List<SystemdServiceInfo> failedUnits = ParseSystemdUnits(GetLines(sections, "SYSTEMD_FAILED"));
        List<SystemdServiceInfo> runningServices = ParseSystemdUnits(GetLines(sections, "SYSTEMD_SERVICES"));
        List<SystemdTimerInfo> timers = ParseSystemdTimers(GetLines(sections, "SYSTEMD_TIMERS"));

        List<CronJobInfo> cronJobs = ParseCronJobs(GetLines(sections, "CRON"));
        List<string> backupTools = GetLines(sections, "BACKUP_TOOLS");
        List<BackupJobInfo> backupJobs = ParseBackupUnits(GetLines(sections, "BACKUP_UNITS"));
        List<string> backupLogs = GetLines(sections, "BACKUP_LOGS");

        List<NetworkInterfaceInfo> interfaces = ParseInterfaces(GetLines(sections, "NET_IFACES"));
        List<ListeningPortInfo> listeningPorts = ParseListeningPorts(GetLines(sections, "NET_LISTEN"));
        string firewall = FirstLine(sections, "FIREWALL", "Unknown");
        string fail2ban = FirstLine(sections, "FAIL2BAN", "Not installed");
        SshHardeningInfo sshInfo = ParseSshd(GetLines(sections, "SSHD"));

        List<ProcessInfo> topCpu = ParseProcesses(GetLines(sections, "TOP_CPU"));
        List<ProcessInfo> topMem = ParseProcesses(GetLines(sections, "TOP_MEM"));

        return new HostAuditSnapshot
        {
            HostId = hostId,
            CollectedAtUtc = DateTimeOffset.UtcNow,
            DurationMs = durationMs,
            Success = true,
            StaticHostname = sysKv.GetValueOrDefault("Static hostname", string.Empty),
            OsPrettyName = osPretty,
            KernelVersion = sysKv.GetValueOrDefault("Kernel", string.Empty),
            Architecture = hwKv.GetValueOrDefault("Architecture", sysKv.GetValueOrDefault("Architecture", string.Empty)),
            HardwareVendor = sysKv.GetValueOrDefault("Hardware Vendor", string.Empty),
            HardwareModel = sysKv.GetValueOrDefault("Hardware Model", string.Empty),
            FirmwareVersion = sysKv.GetValueOrDefault("Firmware Version", string.Empty),
            CpuModel = hwKv.GetValueOrDefault("Model name", string.Empty),
            CpuCores = cpuCores,
            PhysicalCores = physicalCores,
            ThreadsPerCore = threadsPerCore,
            RebootRequired = rebootRequired,
            RebootPackages = rebootPackages,
            UpgradablePackagesCount = upgradablePkgs,
            BlockDevices = blockDevices,
            RaidArrays = raidArrays,
            SmartDisks = smartDisks,
            DockerAvailable = dockerAvailable,
            Containers = containers,
            ComposeProjects = composeProjects,
            DockerDiskUsage = dockerDf,
            FailedUnits = failedUnits,
            RunningServices = runningServices,
            Timers = timers,
            CronJobs = cronJobs,
            BackupTools = backupTools,
            BackupJobs = backupJobs,
            RecentBackupLogs = backupLogs,
            Interfaces = interfaces,
            ListeningPorts = listeningPorts,
            SshConfig = sshInfo,
            FirewallSummary = firewall,
            Fail2BanStatus = fail2ban,
            TopCpuProcesses = topCpu,
            TopMemoryProcesses = topMem
        };
    }

    private const int MaxRawOutputChars = 8_000_000;
    private const int MaxLineChars = 2048;
    private const int MaxLinesPerSection = 5000;

    private static Dictionary<string, List<string>> SplitSections(string raw, string? nonce)
    {
        Dictionary<string, List<string>> result = new(StringComparer.OrdinalIgnoreCase);
        string? current = null;
        if (raw.Length > MaxRawOutputChars) raw = raw[..MaxRawOutputChars];

        foreach (string rawLine in raw.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            string line = rawLine.Trim();
            if (line.Length > MaxLineChars) line = line[..MaxLineChars];
            if (ProbeNonce.TryParseHeader(line, nonce, out string header))
            {
                current = header;
                result.TryAdd(current, []);
                continue;
            }

            if (current is not null && !string.IsNullOrWhiteSpace(line) && result[current].Count < MaxLinesPerSection)
                result[current].Add(line);
        }

        return result;
    }

    private static List<string> GetLines(Dictionary<string, List<string>> sections, string key) =>
        sections.TryGetValue(key, out List<string>? lines) ? lines : [];

    private static string FirstLine(Dictionary<string, List<string>> sections, string key, string fallback = "") =>
        sections.TryGetValue(key, out List<string>? lines) && lines.Count > 0 ? lines[0].Trim() : fallback;

    private static Dictionary<string, string> ParseColonKeyValues(List<string> lines)
    {
        Dictionary<string, string> kv = new(StringComparer.OrdinalIgnoreCase);
        foreach (string line in lines)
        {
            int idx = line.IndexOf(':');
            if (idx <= 0) continue;
            string k = line[..idx].Trim();
            string v = line[(idx + 1)..].Trim();
            if (!string.IsNullOrEmpty(k) && !kv.ContainsKey(k))
                kv[k] = v;
        }

        return kv;
    }

    private static Dictionary<string, string> ParseEqualsKeyValues(List<string> lines)
    {
        Dictionary<string, string> kv = new(StringComparer.OrdinalIgnoreCase);
        foreach (string line in lines)
        {
            int idx = line.IndexOf('=');
            if (idx <= 0) continue;
            kv[line[..idx].Trim()] = line[(idx + 1)..].Trim().Trim('"');
        }

        return kv;
    }

    private static string ParsePrettyName(List<string> lines, string fallback)
    {
        foreach (string line in lines)
        {
            if (line.StartsWith("PRETTY_NAME=", StringComparison.OrdinalIgnoreCase))
                return line["PRETTY_NAME=".Length..].Trim().Trim('"');
        }

        return fallback;
    }

    private static int ParseInt(string? text, int fallback) =>
        int.TryParse(text?.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int v) ? v : fallback;

    private static List<BlockDeviceInfo> ParseBlockDevices(List<string> lines)
    {
        List<BlockDeviceInfo> list = [];
        foreach (string line in lines)
        {
            // lsblk -dnr escapes spaces as \x20 in fields
            string[] parts = line.Split(' ');
            if (parts.Length < 3) continue;
            string Unescape(string s) => s.Replace(@"\x20", " ").Trim();
            string name = Unescape(parts[0]);
            string size = Unescape(parts[1]);
            string type = Unescape(parts[2]);
            string fstype = parts.Length > 3 ? Unescape(parts[3]) : string.Empty;
            string mount = parts.Length > 4 ? Unescape(parts[4]) : string.Empty;
            string model = parts.Length > 5 ? Unescape(string.Join(' ', parts[5..])) : string.Empty;
            list.Add(new BlockDeviceInfo(name, size, type, fstype, mount, model));
        }

        return list;
    }

    private static List<RaidArrayInfo> ParseMdstat(List<string> lines)
    {
        List<RaidArrayInfo> list = [];
        for (int i = 0; i < lines.Count; i++)
        {
            string line = lines[i];
            if (!line.StartsWith("md", StringComparison.OrdinalIgnoreCase) || !line.Contains(':'))
                continue;

            string[] head = line.Split(':', 2);
            string dev = "/dev/" + head[0].Trim();
            string[] tokens = head[1].Split(' ', StringSplitOptions.RemoveEmptyEntries);
            string state = tokens.Length > 0 ? tokens[0] : "unknown";
            string level = tokens.Length > 1 ? tokens[1] : "unknown";
            string members = tokens.Length > 2 ? string.Join(", ", tokens[2..]) : string.Empty;

            string health = string.Empty;
            if (i + 1 < lines.Count && !lines[i + 1].StartsWith("md", StringComparison.OrdinalIgnoreCase))
            {
                Match m = RaidHealthRegex().Match(lines[i + 1]);
                if (m.Success)
                    health = m.Value.Trim();
            }

            list.Add(new RaidArrayInfo(dev, state, level, members, health));
        }

        return list;
    }

    private static List<SmartDiskInfo> ParseSmart(List<string> lines)
    {
        List<SmartDiskInfo> list = [];
        foreach (string line in lines)
        {
            string[] p = line.Split('|');
            if (p.Length < 6) continue;
            list.Add(new SmartDiskInfo(p[0].Trim(), p[1].Trim(), p[2].Trim(), p[3].Trim(), p[4].Trim(), p[5].Trim()));
        }

        return list;
    }

    private static (bool Available, List<DockerContainerInfo> Containers) ParseDockerPs(List<string> lines)
    {
        bool available = false;
        List<DockerContainerInfo> containers = [];

        foreach (string line in lines)
        {
            if (line.StartsWith("DOCKER_AVAILABLE=", StringComparison.OrdinalIgnoreCase))
            {
                available = line.EndsWith("yes", StringComparison.OrdinalIgnoreCase);
                continue;
            }

            string[] p = line.Split('|');
            if (p.Length >= 3)
            {
                containers.Add(new DockerContainerInfo(
                    p[0].Trim(),
                    p[1].Trim(),
                    p[2].Trim(),
                    p.Length > 3 ? p[3].Trim() : string.Empty));
            }
        }

        return (available, containers.OrderBy(c => c.Name, StringComparer.OrdinalIgnoreCase).ToList());
    }

    private static List<DockerComposeProjectInfo> ParseComposeProjects(List<string> lines)
    {
        List<DockerComposeProjectInfo> list = [];
        string joined = string.Join('\n', lines).Trim();
        if (string.IsNullOrEmpty(joined)) return list;

        // Handle JSON output from modern docker compose ls --format json
        if (joined.StartsWith('['))
        {
            foreach (Match m in ComposeJsonItemRegex().Matches(joined))
            {
                string block = m.Value;
                string name = ExtractJsonField(block, "Name");
                string status = ExtractJsonField(block, "Status");
                string cfg = ExtractJsonField(block, "ConfigFiles");
                if (!string.IsNullOrEmpty(name))
                    list.Add(new DockerComposeProjectInfo(name, status, cfg));
            }

            if (list.Count > 0) return list.OrderBy(p => p.Name, StringComparer.OrdinalIgnoreCase).ToList();
        }

        // Fallback tabular docker compose ls
        foreach (string line in lines.Skip(1))
        {
            string[] cols = MultiSpaceRegex().Split(line.Trim());
            if (cols.Length >= 2)
                list.Add(new DockerComposeProjectInfo(cols[0], cols[1], cols.Length > 2 ? cols[2] : string.Empty));
        }

        return list.OrderBy(p => p.Name, StringComparer.OrdinalIgnoreCase).ToList();
    }

    private static List<DockerDiskUsageInfo> ParseDockerDf(List<string> lines)
    {
        List<DockerDiskUsageInfo> list = [];
        foreach (string line in lines)
        {
            string[] p = line.Split('|');
            if (p.Length >= 5)
                list.Add(new DockerDiskUsageInfo(p[0].Trim(), p[1].Trim(), p[2].Trim(), p[3].Trim(), p[4].Trim()));
        }

        return list;
    }

    private static List<SystemdServiceInfo> ParseSystemdUnits(List<string> lines)
    {
        List<SystemdServiceInfo> list = [];
        foreach (string line in lines)
        {
            string cleaned = line.TrimStart('●', '*', ' ');
            string[] parts = cleaned.Split(' ', 5, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 4) continue;
            list.Add(new SystemdServiceInfo(
                parts[0],
                parts[1],
                parts[2],
                parts[3],
                parts.Length > 4 ? parts[4] : string.Empty));
        }

        return list;
    }

    private static List<SystemdTimerInfo> ParseSystemdTimers(List<string> lines)
    {
        List<SystemdTimerInfo> list = [];
        foreach (string line in lines)
        {
            // Columns end with: <unit>.timer <activates>.service
            Match m = TimerUnitsRegex().Match(line);
            if (!m.Success) continue;

            string timerUnit = m.Groups[1].Value;
            string activatesUnit = m.Groups[2].Value;
            string prefix = line[..m.Index].Trim();

            // Extract timestamps like "Thu 2026-11-26 02:00:00 UTC"
            MatchCollection dates = SystemdTimestampRegex().Matches(prefix);
            string nextRun = dates.Count > 0 ? dates[0].Value : "—";
            string lastRun = dates.Count > 1 ? dates[1].Value : "—";

            string left = "—";
            string passed = "—";
            if (dates.Count >= 2)
            {
                int betweenStart = dates[0].Index + dates[0].Length;
                int betweenLen = dates[1].Index - betweenStart;
                if (betweenLen > 0) left = prefix.Substring(betweenStart, betweenLen).Trim();
                int afterStart = dates[1].Index + dates[1].Length;
                if (afterStart < prefix.Length) passed = prefix[afterStart..].Trim();
            }
            else if (dates.Count == 1)
            {
                int afterStart = dates[0].Index + dates[0].Length;
                if (afterStart < prefix.Length) left = prefix[afterStart..].Trim();
            }

            list.Add(new SystemdTimerInfo(timerUnit, activatesUnit, nextRun, left, lastRun, passed));
        }

        return list;
    }

    private static List<CronJobInfo> ParseCronJobs(List<string> lines)
    {
        List<CronJobInfo> list = [];
        foreach (string line in lines)
        {
            string[] parts = line.Split('|');
            if (parts.Length == 3 && parts[1] == "@periodic")
            {
                string period = Path.GetFileName(parts[0]).Replace("cron.", "@");
                list.Add(new CronJobInfo(parts[0], period, "root", parts[2]));
                continue;
            }

            if (parts.Length < 2) continue;
            string source = parts[0].Trim();
            string entry = string.Join('|', parts[1..]).Trim();
            string[] tokens = entry.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
            if (tokens.Length < 2) continue;

            if (tokens[0].StartsWith('@'))
            {
                bool hasUser = source.StartsWith("/etc/", StringComparison.Ordinal);
                string user = hasUser && tokens.Length > 2 ? tokens[1] : (source.StartsWith("user:", StringComparison.Ordinal) ? source[5..] : "root");
                string cmd = hasUser && tokens.Length > 2 ? string.Join(' ', tokens[2..]) : string.Join(' ', tokens[1..]);
                list.Add(new CronJobInfo(source, tokens[0], user, cmd));
            }
            else if (tokens.Length >= 6)
            {
                string schedule = string.Join(' ', tokens[..5]);
                bool hasUser = source.StartsWith("/etc/", StringComparison.Ordinal);
                string user = hasUser && tokens.Length > 6 ? tokens[5] : (source.StartsWith("user:", StringComparison.Ordinal) ? source[5..] : "root");
                string cmd = hasUser && tokens.Length > 6 ? string.Join(' ', tokens[6..]) : string.Join(' ', tokens[5..]);
                list.Add(new CronJobInfo(source, schedule, user, cmd));
            }
        }

        return list;
    }

    private static List<BackupJobInfo> ParseBackupUnits(List<string> lines)
    {
        List<BackupJobInfo> list = [];
        foreach (string line in lines)
        {
            string[] p = line.Split('|');
            if (p.Length < 9) continue;
            string schedule = p[8].Trim();
            Match calMatch = CalendarSpecRegex().Match(schedule);
            if (calMatch.Success)
                schedule = calMatch.Groups[1].Value.Trim();

            list.Add(new BackupJobInfo(
                p[0].Trim(),
                p[1].Trim(),
                p[2].Trim(),
                p[3].Trim(),
                p[4].Trim(),
                p[5].Trim(),
                p[6].Trim(),
                p[7].Trim(),
                schedule));
        }

        return list.OrderBy(b => b.Name, StringComparer.OrdinalIgnoreCase).ToList();
    }

    private static List<NetworkInterfaceInfo> ParseInterfaces(List<string> lines)
    {
        List<NetworkInterfaceInfo> list = [];
        foreach (string line in lines)
        {
            string[] parts = line.Split(' ', 3, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 2) continue;
            list.Add(new NetworkInterfaceInfo(parts[0], parts[1], parts.Length > 2 ? parts[2].Trim() : string.Empty));
        }

        return list;
    }

    private static List<ListeningPortInfo> ParseListeningPorts(List<string> lines)
    {
        List<ListeningPortInfo> list = [];
        HashSet<string> seen = new(StringComparer.OrdinalIgnoreCase);

        foreach (string line in lines)
        {
            string[] parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 5) continue;

            string proto = parts[0].ToUpperInvariant();
            string local = parts[4];
            string proc = string.Empty;
            if (parts.Length > 6)
            {
                Match m = ProcessNameRegex().Match(string.Join(' ', parts[6..]));
                proc = m.Success ? m.Groups[1].Value : parts[6];
            }

            string key = $"{proto}|{local}";
            if (seen.Add(key))
                list.Add(new ListeningPortInfo(proto, local, string.IsNullOrEmpty(proc) ? "kernel/other" : proc));
        }

        return list;
    }

    private static SshHardeningInfo ParseSshd(List<string> lines)
    {
        Dictionary<string, string> kv = new(StringComparer.OrdinalIgnoreCase);
        foreach (string line in lines)
        {
            string[] parts = line.Split(' ', 2, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length == 2)
                kv[parts[0]] = parts[1];
        }

        return new SshHardeningInfo(
            kv.GetValueOrDefault("port", "22"),
            kv.GetValueOrDefault("permitrootlogin", "unknown"),
            kv.GetValueOrDefault("passwordauthentication", "unknown"),
            kv.GetValueOrDefault("pubkeyauthentication", "unknown"),
            kv.GetValueOrDefault("maxauthtries", "—"));
    }

    private static List<ProcessInfo> ParseProcesses(List<string> lines)
    {
        List<ProcessInfo> list = [];
        foreach (string line in lines)
        {
            string[] parts = line.Split(' ', 5, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 5) continue;
            list.Add(new ProcessInfo(parts[0], parts[1], parts[2], parts[3], parts[4]));
        }

        return list;
    }

    private static string ExtractJsonField(string jsonObj, string fieldName)
    {
        Match m = Regex.Match(jsonObj, $"\"{Regex.Escape(fieldName)}\"\\s*:\\s*\"([^\"]*)\"", RegexOptions.None, TimeSpan.FromSeconds(1));
        return m.Success ? m.Groups[1].Value : string.Empty;
    }

    [GeneratedRegex(@"\[\d+/\d+\]\s*\[[U_]+\]")]
    private static partial Regex RaidHealthRegex();

    [GeneratedRegex(@"\{[^{}]+\}")]
    private static partial Regex ComposeJsonItemRegex();

    [GeneratedRegex(@"\s{2,}")]
    private static partial Regex MultiSpaceRegex();

    [GeneratedRegex(@"(\S+\.timer)\s+(\S+\.service)\s*$")]
    private static partial Regex TimerUnitsRegex();

    [GeneratedRegex(@"[A-Z][a-z]{2}\s+\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s+[A-Z]+")]
    private static partial Regex SystemdTimestampRegex();

    [GeneratedRegex(@"OnCalendar=([^;\}]+)")]
    private static partial Regex CalendarSpecRegex();

    [GeneratedRegex("\"([^\"]+)\"")]
    private static partial Regex ProcessNameRegex();
}
