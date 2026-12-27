using System.Text;
using OpsDesk.Core.Models;
using OpsDesk.Core.NativeInterop;

namespace OpsDesk.Core.Connectors;

/// <summary>
/// Builds POSIX shell-escaped commands for safe interactive host management.
/// </summary>
public static class RemoteActionCommands
{
    public static string ShellQuote(string value) =>
        RustCore.ShellQuote(value);

    public static string Elevate(string command, PrivilegeEscalationMode elevation) =>
        PrivilegeElevation.Wrap(command, elevation);

    public static string ValidateToken(string value, string label)
    {
        if (!RustCore.TryValidateToken(value, out string trimmed, out int status))
        {
            string detail = status == 2
                ? "contains invalid control characters"
                : "cannot be empty";
            throw new ArgumentException($"{label} {detail}.", nameof(value));
        }
        return trimmed;
    }

    public static string ValidateStrictIdentifier(string value, string label)
    {
        if (!RustCore.TryValidateStrictIdentifier(value, out string trimmed, out int status))
        {
            string detail = status == 2
                ? "contains invalid control characters"
                : status == 1
                    ? "cannot be empty"
                    : "contains unsupported characters";
            throw new ArgumentException($"{label} {detail}.", nameof(value));
        }
        return trimmed;
    }

    // --- Docker ---
    public static string DockerLogs(string containerName, int tailLines = 150, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        string safe = ShellQuote(ValidateStrictIdentifier(containerName, "Container name"));
        int lines = Math.Clamp(tailLines, 10, 1000);
        return Elevate($"docker logs --tail {lines} --timestamps {safe} 2>&1", elevation);
    }

    public static string DockerInspectSafe(string containerName, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        string safe = ShellQuote(ValidateStrictIdentifier(containerName, "Container name"));
        // Redacts Env values intentionally so secrets are never dumped into UI dialogs.
        string script = $$$"""
            echo "=== CONTAINER SUMMARY ==="
            docker inspect --format 'Name: {{.Name}}
            Image: {{.Config.Image}}
            Created: {{.Created}}
            Status: {{.State.Status}} (Running={{.State.Running}}, RestartCount={{.RestartCount}})
            StartedAt: {{.State.StartedAt}}
            RestartPolicy: {{.HostConfig.RestartPolicy.Name}}
            Networks: {{range $k, $v := .NetworkSettings.Networks}}{{$k}}={{$v.IPAddress}} {{end}}' {{{safe}}}
            echo ""
            echo "=== MOUNTS ==="
            docker inspect --format '{{range .Mounts}}{{.Type}}: {{.Source}} -> {{.Destination}} ({{.Mode}})
            {{end}}' {{{safe}}}
            echo "=== PORTS ==="
            docker port {{{safe}}} 2>/dev/null || echo "(no published host ports)"
            """.Replace("\r\n", "\n");
        return Elevate(script, elevation);
    }

    public static string DockerRestart(string containerName, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        Elevate($"docker restart {ShellQuote(ValidateStrictIdentifier(containerName, "Container name"))} 2>&1", elevation);

    public static string DockerStart(string containerName, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        Elevate($"docker start {ShellQuote(ValidateStrictIdentifier(containerName, "Container name"))} 2>&1", elevation);

    public static string DockerStop(string containerName, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        Elevate($"docker stop {ShellQuote(ValidateStrictIdentifier(containerName, "Container name"))} 2>&1", elevation);

    // --- Docker Compose stacks & server updates ---
    // Long jobs run as transient oneshot systemd units so a dropped SSH session cannot kill apt/docker midway,
    // and a second run of the same job is refused while the first is still going.
    private static string RunAsTransientUnit(string unit, string script, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        string safeUnit = ShellQuote(unit);
        string body = ShellQuote(script.Replace("\r\n", "\n"));
        string cmd = $"""
            if command -v systemd-run >/dev/null 2>&1; then
              systemd-run --quiet --wait --pipe --collect -p Type=oneshot --unit={safeUnit} bash -c {body}
            else
              bash -c {body}
            fi
            """.Replace("\r\n", "\n");
        return Elevate(cmd, elevation);
    }

    private static string UnitSafe(string value)
    {
        char[] chars = value.Select(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' ? c : '-').ToArray();
        return new string(chars).Trim('-');
    }

    private static string ComposeFlags(DockerComposeProjectInfo stack) =>
        OpsDesk.Core.Docker.DockerComposeCommands.Flags(stack.Name, stack.ConfigFile);

    private static string ComposeStepScript(DockerComposeProjectInfo stack, bool recreate)
    {
        string flags = ComposeFlags(stack);
        string up = recreate
            ? $"""
              printf '%s\n' {ShellQuote($"--- up -d: {stack.Name} ---")}
              docker compose {flags} up -d --remove-orphans 2>&1 || exit 1
              """
            : string.Empty;
        return $"""
            printf '%s\n' {ShellQuote($"=== {stack.Name}: pull ===")}
            docker compose {flags} pull 2>&1 || exit 1
            {up}
            """.Replace("\r\n", "\n");
    }

    /// <summary>Pulls new images for one stack; with <paramref name="recreate"/> also recreates changed containers.</summary>
    public static string ComposeStackUpdate(DockerComposeProjectInfo stack, bool recreate, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        string script = ComposeStepScript(stack, recreate) + "\nprintf '%s\\n' " + ShellQuote("Done: " + stack.Name) + "\n";
        return RunAsTransientUnit($"opsdesk-stack-{UnitSafe(stack.Name)}", script, elevation);
    }

    /// <summary>Pulls and recreates every stack in turn, continuing past failures and summarising at the end.</summary>
    public static string ComposeUpdateAll(IEnumerable<DockerComposeProjectInfo> stacks, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        StringBuilder sb = new("failed=''\n");
        foreach (DockerComposeProjectInfo stack in stacks)
        {
            string safeStack = ShellQuote(ValidateToken(stack.Name, "Stack name"));
            sb.Append("( ").Append(ComposeStepScript(stack, recreate: true).Replace("\n", "\n  "))
              .Append(" ) || failed=\"$failed \"$(printf '%s' ").Append(safeStack).Append(")\n");
        }

        sb.Append("echo\nif [ -n \"$failed\" ]; then echo \"FAILED stacks:$failed\"; exit 1; else echo 'All stacks updated.'; fi\n");
        return RunAsTransientUnit("opsdesk-stack-update-all", sb.ToString(), elevation);
    }

    public static string ServerCheckUpdates(PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) => Elevate("""
        if command -v apt-get >/dev/null 2>&1; then
          if ! apt-get update -qq 2>&1; then
            echo "!! apt-get update reported an error (package lists may be stale; check repository reachability)"
          fi
          echo "=== UPGRADABLE PACKAGES ==="
          apt list --upgradable 2>/dev/null | tail -n +2
          [ -f /var/run/reboot-required ] && echo "!! Reboot already required (pending from an earlier update)"
        elif command -v dnf >/dev/null 2>&1; then
          dnf check-update 2>&1 || true
        else
          echo "No supported package manager (apt/dnf) found."; exit 1
        fi
        true
        """.Replace("\r\n", "\n"), elevation);

    public static string ServerUpgrade(PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        const string script = """
            if command -v apt-get >/dev/null 2>&1; then
              export DEBIAN_FRONTEND=noninteractive
              apt-get update 2>&1 || exit 1
              apt-get -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold upgrade 2>&1 || exit 1
              apt-get -y autoremove 2>&1
              echo
              if [ -f /var/run/reboot-required ]; then echo "!! REBOOT REQUIRED to finish applying updates (not done automatically)"; else echo "No reboot needed."; fi
            elif command -v dnf >/dev/null 2>&1; then
              dnf -y upgrade 2>&1 || exit 1
              (needs-restarting -r 2>&1 || true)
            else
              echo "No supported package manager (apt/dnf) found."; exit 1
            fi
            """;
        return RunAsTransientUnit("opsdesk-server-update", script, elevation);
    }

    // --- Systemd Services, Timers & Backups ---
    public static string SystemdDetails(string unitName, int logLines = 80, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        string token = ValidateStrictIdentifier(unitName, "Unit name");
        string safe = ShellQuote(token);
        string targetService = token.EndsWith(".timer", StringComparison.OrdinalIgnoreCase)
            ? token[..^".timer".Length] + ".service"
            : token;
        string safeTarget = ShellQuote(targetService);
        int lines = Math.Clamp(logLines, 10, 500);

        return Elevate($"""
            printf '%s\n' {ShellQuote($"=== UNIT STATUS ({token}) ===")}
            systemctl status {safe} --no-pager -l 2>&1 || true
            echo ""
            echo "=== UNIT DEFINITION (secrets redacted) ==="
            systemctl cat {safe} --no-pager 2>&1 | grep -v -iE '(PASSWORD|SECRET|TOKEN|API_KEY)=' || true
            echo ""
            printf '%s\n' {ShellQuote($"=== RECENT LOGS ({targetService}) ===")}
            journalctl -u {safeTarget} -n {lines} --no-pager -o short-iso 2>&1 || true
            """.Replace("\r\n", "\n"), elevation);
    }

    public static string SystemdRestart(string unitName, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        Elevate($"systemctl restart {ShellQuote(ValidateStrictIdentifier(unitName, "Unit name"))} 2>&1 && systemctl status {ShellQuote(ValidateStrictIdentifier(unitName, "Unit name"))} --no-pager -n 10 2>&1", elevation);

    public static string SystemdTriggerServiceAsync(string unitOrTimerName, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        string token = ValidateStrictIdentifier(unitOrTimerName, "Unit name");
        string service = token.EndsWith(".timer", StringComparison.OrdinalIgnoreCase)
            ? token[..^".timer".Length] + ".service"
            : token;
        string safe = ShellQuote(service);
        return Elevate($"systemctl start --no-block {safe} 2>&1 && printf '%s\n' {ShellQuote($"Triggered {service} (async --no-block).")} && sleep 1 && systemctl status {safe} --no-pager -n 10 2>&1 || true", elevation);
    }

    public static string SystemdResetFailed(string? unitName = null, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        Elevate(string.IsNullOrWhiteSpace(unitName)
            ? "systemctl reset-failed 2>&1 && echo 'Cleared all failed systemd units.'"
            : $"systemctl reset-failed {ShellQuote(ValidateStrictIdentifier(unitName, "Unit name"))} 2>&1 && printf '%s\n' {ShellQuote($"Cleared failed state for {unitName}.")}", elevation);

    public static string SystemdControl(string unitName, string verb, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        string[] allowed = ["start", "stop", "enable", "disable", "enable --now", "disable --now"];
        if (!allowed.Contains(verb))
            throw new ArgumentException($"Unsupported systemctl verb '{verb}'.", nameof(verb));
        string safe = ShellQuote(ValidateStrictIdentifier(unitName, "Unit name"));
        return Elevate($"systemctl {verb} {safe} 2>&1; systemctl status {safe} --no-pager -n 8 2>&1 || true", elevation);
    }

    // --- Live logs (streaming; stderr merged into stdout) ---
    public static string JournalFollow(string? unitName = null, int tailLines = 200, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        int lines = Math.Clamp(tailLines, 10, 2000);
        string unit = string.IsNullOrWhiteSpace(unitName) ? "" : $" -u {ShellQuote(ValidateStrictIdentifier(unitName, "Unit name"))}";
        return Elevate($"exec 2>&1; journalctl{unit} -n {lines} -f --no-pager -o short-iso", elevation);
    }

    public static string DockerLogsFollow(string containerName, int tailLines = 200, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        int lines = Math.Clamp(tailLines, 10, 2000);
        return Elevate($"exec 2>&1; docker logs --tail {lines} --timestamps -f {ShellQuote(ValidateStrictIdentifier(containerName, "Container name"))}", elevation);
    }

    public static string FileTailFollow(string path, int tailLines = 200, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        int lines = Math.Clamp(tailLines, 10, 2000);
        string path0 = ValidateToken(path, "Path");
        if (path0.StartsWith('-'))
            throw new ArgumentException("Path cannot start with '-'.", nameof(path));
        return Elevate($"exec 2>&1; tail -n {lines} -F -- {ShellQuote(path0)}", elevation);
    }

    private static readonly System.Text.RegularExpressions.Regex PosixUserPattern =
        new(@"^[A-Za-z_][A-Za-z0-9_.-]{0,31}\$?$", System.Text.RegularExpressions.RegexOptions.CultureInvariant);

    public static string ValidatePosixUser(string value, string label)
    {
        string user = ValidateToken(value, label);
        if (!PosixUserPattern.IsMatch(user))
            throw new ArgumentException($"{label} is not a valid POSIX user name.", nameof(value));
        return user;
    }

    private static string ValidatePeriodicScriptName(string value)
    {
        string name = ValidateToken(value, "Cron script");
        if (name.Contains('/') || name.Contains('\\') || name.Contains("..", StringComparison.Ordinal) || name.StartsWith('-'))
            throw new ArgumentException("Cron script name is not a plain file name.", nameof(value));
        return name;
    }

    private static string ValidatePeriodicSource(string source)
    {
        if (source.Contains("..", StringComparison.Ordinal) || source.Contains('\\'))
            throw new ArgumentException("Cron source cannot contain '..'.", nameof(source));
        if (!source.StartsWith("/etc/", StringComparison.Ordinal) || source.Contains("//", StringComparison.Ordinal))
            throw new ArgumentException("Cron source must be a canonical path under /etc/.", nameof(source));
        return source;
    }

    /// <summary>Wraps a one-shot command so its output streams line by line with stderr merged.</summary>
    public static string StreamWrap(string command) => "exec 2>&1\n" + command;

    // --- Firewall ---
    public static string FirewallStatus(PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) => Elevate("""
        if command -v ufw >/dev/null 2>&1; then
          echo "=== UFW ==="; ufw status verbose 2>&1
        fi
        if command -v nft >/dev/null 2>&1; then
          echo; echo "=== NFTABLES ==="; nft list ruleset 2>&1 | head -n 200
        elif command -v iptables >/dev/null 2>&1; then
          echo; echo "=== IPTABLES ==="; iptables -L -n -v --line-numbers 2>&1 | head -n 200
        fi
        echo; echo "=== LISTENING PORTS ==="
        ss -tulpn 2>&1 | head -n 80
        """.Replace("\r\n", "\n"), elevation);

    // --- Cron Jobs ---
    public static string CronDaemonRestart(PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        Elevate("(systemctl restart cron 2>&1 || systemctl restart crond 2>&1) && (systemctl status cron --no-pager -n 8 2>&1 || systemctl status crond --no-pager -n 8 2>&1)", elevation);

    public static string CronDaemonLogs(int lines = 80, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        int n = Math.Clamp(lines, 10, 500);
        return Elevate($"journalctl -u cron -u crond -n {n} --no-pager -o short-iso 2>&1 || grep -i cron /var/log/syslog 2>/dev/null | tail -n {n}", elevation);
    }

    public static string CronJobDetails(CronJobInfo job, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        string source = ValidateToken(job.Source, "Cron source");
        if (source.StartsWith("/etc/cron.", StringComparison.Ordinal) && !source.StartsWith("/etc/cron.d/", StringComparison.Ordinal))
        {
            string scriptPath = $"{ValidatePeriodicSource(source).TrimEnd('/')}/{ValidatePeriodicScriptName(job.Command)}";
            string safeScript = ShellQuote(scriptPath);
            return Elevate($"""
                echo "=== PERIODIC CRON SCRIPT ==="
                printf '%s\n' {ShellQuote("Source: " + source)}
                printf '%s\n' {ShellQuote("Schedule: " + job.Schedule)}
                printf '%s\n' {ShellQuote("Script: " + scriptPath)}
                ls -lh {safeScript} 2>&1
                echo ""
                echo "=== SCRIPT CONTENT (first 120 lines) ==="
                head -n 120 {safeScript} 2>&1 | grep -v -iE '(PASSWORD|SECRET|TOKEN|API_KEY)='
                """.Replace("\r\n", "\n"), elevation);
        }

        if (source.StartsWith("/etc/", StringComparison.Ordinal))
        {
            string safeFile = ShellQuote(ValidatePeriodicSource(source));
            return Elevate($"""
                echo "=== CRON FILE DETAILS ==="
                printf '%s\n' {ShellQuote("Source: " + source)}
                printf '%s\n' {ShellQuote("Schedule: " + job.Schedule)}
                printf '%s\n' {ShellQuote("User: " + job.User)}
                printf '%s\n' {ShellQuote("Command: " + Logging.LogRedactor.Redact(job.Command ?? string.Empty))}
                echo ""
                echo "=== FILE CONTENT ==="
                cat {safeFile} 2>&1 | grep -v -iE '(PASSWORD|SECRET|TOKEN|API_KEY)='
                """.Replace("\r\n", "\n"), elevation);
        }

        string userArg = source.StartsWith("user:", StringComparison.Ordinal)
            ? $"-u {ShellQuote(ValidatePosixUser(source[5..], "Cron user"))}"
            : string.Empty;
        return Elevate($"""
            echo "=== USER CRONTAB DETAILS ==="
            printf '%s\n' {ShellQuote("Source: " + source)}
            printf '%s\n' {ShellQuote("Schedule: " + job.Schedule)}
            printf '%s\n' {ShellQuote("User: " + job.User)}
            printf '%s\n' {ShellQuote("Command: " + Logging.LogRedactor.Redact(job.Command ?? string.Empty))}
            echo ""
            echo "=== FULL CRONTAB ==="
            crontab {userArg} -l 2>&1 | grep -v -iE '(PASSWORD|SECRET|TOKEN|API_KEY)='
            """.Replace("\r\n", "\n"), elevation);
    }

    public static string CronJobRunNow(CronJobInfo job, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        string source = ValidateToken(job.Source, "Cron source");
        string command = ValidateToken(job.Command, "Cron command");

        if (source.StartsWith("/etc/cron.", StringComparison.Ordinal) && !source.StartsWith("/etc/cron.d/", StringComparison.Ordinal))
        {
            string scriptPath = $"{ValidatePeriodicSource(source).TrimEnd('/')}/{ValidatePeriodicScriptName(command)}";
            string safeScript = ShellQuote(scriptPath);
            return Elevate($"if [ -x {safeScript} ]; then {safeScript} 2>&1; else sh {safeScript} 2>&1; fi", elevation);
        }

        string user = string.IsNullOrWhiteSpace(job.User) ? "root" : ValidatePosixUser(job.User, "Cron user");
        if (user.Equals("root", StringComparison.OrdinalIgnoreCase))
        {
            return Elevate($"sh -c {ShellQuote(command)} 2>&1", elevation);
        }

        // Inside the elevated shell id -u is 0 under sudo/doas; su is unavailable to a plain non-root user.
        string suCmd = $"if [ \"$(id -u)\" -eq 0 ]; then su -s /bin/sh -c {ShellQuote(command)} -- {ShellQuote(user)} 2>&1; else printf '%s\\n' 'Running a job as another user needs root or sudo.' >&2; false; fi";
        return Elevate(suCmd, elevation);
    }
}
