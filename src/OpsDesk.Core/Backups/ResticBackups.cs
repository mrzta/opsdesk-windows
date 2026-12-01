using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using OpsDesk.Core.Connectors;

namespace OpsDesk.Core.Backups;

public enum ResticRepoKind
{
    Local,
    Sftp,
    S3,
    Rest,
    B2,
    Rclone
}

/// <summary>A restic backup job that OpsDesk can install onto a Linux host as a script plus a systemd timer.</summary>
public sealed class BackupPlan
{
    public string Name { get; set; } = "";
    public ResticRepoKind Kind { get; set; } = ResticRepoKind.Local;

    /// <summary>Local: directory. Sftp: user@host:/path. S3: bucket[/prefix]. Rest: host:port/path. B2: bucket:path. Rclone: remote:path.</summary>
    public string Location { get; set; } = "";

    /// <summary>S3 only: custom endpoint such as minio.lan:9000. Empty means AWS default.</summary>
    public string Endpoint { get; set; } = "";
    public string Region { get; set; } = "";
    public bool UseHttp { get; set; }

    /// <summary>S3 access key, B2 account id or REST username.</summary>
    public string AccessKey { get; set; } = "";
    /// <summary>S3 secret key, B2 account key or REST password.</summary>
    public string SecretKey { get; set; } = "";

    /// <summary>Repository password. Empty means generate one on the server when first installed.</summary>
    public string RepoPassword { get; set; } = "";

    public List<string> Paths { get; set; } = [];
    public List<string> Excludes { get; set; } = [];
    public string Tag { get; set; } = "";

    public int KeepDaily { get; set; } = 7;
    public int KeepWeekly { get; set; } = 4;
    public int KeepMonthly { get; set; } = 6;

    /// <summary>systemd OnCalendar expression.</summary>
    public string Schedule { get; set; } = "*-*-* 02:30:00";
    public bool InstallRestic { get; set; } = true;
    public bool RunFirstBackup { get; set; }
}

public sealed record BackupTimerInfo(
    string Timer,
    string Service,
    string Description,
    bool Active,
    DateTimeOffset? Next,
    DateTimeOffset? LastRun,
    string Result,
    int ExitStatus,
    bool Running)
{
    public bool IsOpsDesk => Timer.StartsWith(ResticBackupBuilder.UnitPrefix, StringComparison.Ordinal);
    public string PlanName => IsOpsDesk ? Timer[ResticBackupBuilder.UnitPrefix.Length..].Replace(".timer", "", StringComparison.Ordinal) : "";
    public bool Failed => !Running && ((Result.Length > 0 && !string.Equals(Result, "success", StringComparison.OrdinalIgnoreCase)) || ExitStatus != 0);
}

public sealed record ResticSnapshot(string Id, DateTimeOffset Time, string Host, IReadOnlyList<string> Paths, IReadOnlyList<string> Tags)
{
    public string ShortId => Id.Length > 8 ? Id[..8] : Id;
}

public static class ResticBackupBuilder
{
    public const string UnitPrefix = "opsdesk-backup-";
    public const string ConfigRoot = "/etc/opsdesk-backup";

    private static readonly Regex NameRx = new("^[a-z0-9][a-z0-9-]{0,31}\\z", RegexOptions.Compiled);
    private static readonly Regex CalendarRx = new(@"^[A-Za-z0-9 :*,.\-/~]{1,80}\z", RegexOptions.Compiled);
    private static readonly Regex TagRx = new("^[A-Za-z0-9._-]{1,48}\\z", RegexOptions.Compiled);

    private static bool Unsafe(char c) => char.IsControl(c) || c is '\'' or '"' or '`' or '$' or '\\' or ';' or '&' or '|' or ' ';

    public static string RepositoryUrl(BackupPlan p)
    {
        string loc = p.Location.Trim();
        return p.Kind switch
        {
            ResticRepoKind.Local => loc,
            ResticRepoKind.Sftp => "sftp:" + loc,
            ResticRepoKind.S3 => "s3:" + S3Prefix(p) + loc.TrimStart('/'),
            ResticRepoKind.Rest => "rest:" + (loc.Contains("://", StringComparison.Ordinal) ? loc : (p.UseHttp ? "http://" : "https://") + loc),
            ResticRepoKind.B2 => "b2:" + loc,
            ResticRepoKind.Rclone => "rclone:" + loc,
            _ => loc
        };
    }

    private static string S3Prefix(BackupPlan p)
    {
        string ep = p.Endpoint.Trim().TrimEnd('/');
        if (ep.Length == 0) return "s3.amazonaws.com/";
        if (!ep.Contains("://", StringComparison.Ordinal)) ep = (p.UseHttp ? "http://" : "https://") + ep;
        return ep + "/";
    }

    /// <summary>Returns human-readable problems; empty when the plan can be installed.</summary>
    public static IReadOnlyList<string> Validate(BackupPlan p)
    {
        List<string> errors = [];
        if (!NameRx.IsMatch(p.Name)) errors.Add("Name must be 1-32 chars: lowercase letters, digits and dashes.");
        if (string.IsNullOrWhiteSpace(p.Location)) errors.Add("Repository location is required.");
        else if (p.Location.Any(Unsafe)) errors.Add("Location contains unsupported characters (spaces, quotes, $ ; & | \\).");
        else if (p.Kind == ResticRepoKind.Local && !p.Location.StartsWith('/')) errors.Add("Local repository must be an absolute path.");
        else if (p.Kind == ResticRepoKind.Sftp && !p.Location.Contains(':', StringComparison.Ordinal)) errors.Add("SFTP location looks like user@host:/path.");

        if (p.Kind == ResticRepoKind.S3 && (p.AccessKey.Length == 0 || p.SecretKey.Length == 0)) errors.Add("S3 needs an access key and secret key.");
        if (p.Kind == ResticRepoKind.B2 && (p.AccessKey.Length == 0 || p.SecretKey.Length == 0)) errors.Add("B2 needs an account id and key.");
        if (p.Endpoint.Any(Unsafe)) errors.Add("Endpoint contains unsupported characters.");
        if (p.Region.Length > 0 && !Regex.IsMatch(p.Region, "^[a-z0-9-]{2,30}\\z")) errors.Add("Region looks like eu-west-2.");
        foreach (string secret in new[] { p.AccessKey, p.SecretKey, p.RepoPassword })
            if (secret.Any(c => char.IsControl(c) || c is '\'' or '\\')) errors.Add("Keys and passwords cannot contain quotes, backslashes or control characters.");

        if (p.Paths.Count == 0) errors.Add("Add at least one path to back up.");
        foreach (string path in p.Paths.Concat(p.Excludes))
            if (path.Length == 0 || path.Any(char.IsControl)) errors.Add($"Invalid path '{path}'.");
        foreach (string path in p.Paths)
            if (!path.StartsWith('/')) errors.Add($"Backup path '{path}' must be absolute.");
        if (p.Tag.Length > 0 && !TagRx.IsMatch(p.Tag)) errors.Add("Tag may contain letters, digits, . _ -");
        if (p.KeepDaily < 0 || p.KeepWeekly < 0 || p.KeepMonthly < 0 || p.KeepDaily + p.KeepWeekly + p.KeepMonthly == 0)
            errors.Add("Retention needs at least one keep value above zero.");
        if (!CalendarRx.IsMatch(p.Schedule)) errors.Add("Schedule must be a systemd OnCalendar expression, e.g. *-*-* 02:30:00.");
        return errors.Distinct().ToList();
    }

    private static void Require(BackupPlan p)
    {
        ArgumentNullException.ThrowIfNull(p);
        IReadOnlyList<string> errors = Validate(p);
        if (errors.Count > 0)
            throw new ArgumentException("Invalid backup plan: " + string.Join(" ", errors), nameof(p));
    }

    private static string Q(string value) => RemoteActionCommands.ShellQuote(value);

    /// <summary>Installs restic with the host's package manager (apt, dnf/yum, pacman, apk). No sudo prefix: the install script runs elevated as a whole when needed.</summary>
    public static string ResticInstallCommand() =>
        "{ if command -v apt-get >/dev/null 2>&1; then apt-get update -qq && apt-get install -y -qq restic; "
        + "elif command -v dnf >/dev/null 2>&1; then dnf install -y restic; "
        + "elif command -v yum >/dev/null 2>&1; then yum install -y restic; "
        + "elif command -v pacman >/dev/null 2>&1; then pacman -S --noconfirm --needed restic; "
        + "elif command -v apk >/dev/null 2>&1; then apk add restic; "
        + "else echo 'No supported package manager found' >&2; exit 1; fi; }";

    public static string UnitName(BackupPlan p) => UnitPrefix + p.Name;

    /// <summary>Environment file sourced by the backup script: repository, password file and cloud credentials.</summary>
    public static string BuildEnvFile(BackupPlan p)
    {
        Require(p);
        var sb = new StringBuilder();
        sb.Append("RESTIC_REPOSITORY=").Append(Q(RepositoryUrl(p))).Append('\n');
        sb.Append("RESTIC_PASSWORD_FILE=").Append(Q($"{ConfigRoot}/{p.Name}/password")).Append('\n');
        switch (p.Kind)
        {
            case ResticRepoKind.S3:
                sb.Append("AWS_ACCESS_KEY_ID=").Append(Q(p.AccessKey)).Append('\n');
                sb.Append("AWS_SECRET_ACCESS_KEY=").Append(Q(p.SecretKey)).Append('\n');
                if (p.Region.Length > 0) sb.Append("AWS_DEFAULT_REGION=").Append(Q(p.Region)).Append('\n');
                break;
            case ResticRepoKind.B2:
                sb.Append("B2_ACCOUNT_ID=").Append(Q(p.AccessKey)).Append('\n');
                sb.Append("B2_ACCOUNT_KEY=").Append(Q(p.SecretKey)).Append('\n');
                break;
            case ResticRepoKind.Rest when p.AccessKey.Length > 0:
                sb.Append("RESTIC_REST_USERNAME=").Append(Q(p.AccessKey)).Append('\n');
                sb.Append("RESTIC_REST_PASSWORD=").Append(Q(p.SecretKey)).Append('\n'); // allowlist: env var name, not a value
                break;
        }

        return sb.ToString();
    }

    public static string EffectiveTag(BackupPlan p) => p.Tag.Length > 0 ? p.Tag : "opsdesk-" + p.Name;

    public static string BuildBackupScript(BackupPlan p)
    {
        Require(p);
        string tag = RemoteActionCommands.ShellQuote(EffectiveTag(p));
        var sb = new StringBuilder();
        sb.Append("#!/bin/bash\n");
        sb.Append("# Managed by OpsDesk. Changes made here are overwritten when the plan is re-installed.\n");
        sb.Append("set -uo pipefail\n");
        sb.Append("set -a; . ").Append(ConfigRoot).Append('/').Append(p.Name).Append("/repo.env; set +a\n");
        sb.Append("export HOME=/root\n");
        sb.Append("args=(--tag ").Append(tag).Append(" --host \"$(hostname)\"");
        foreach (string ex in p.Excludes) sb.Append(" --exclude ").Append(RemoteActionCommands.ShellQuote(ex));
        sb.Append(")\n");
        sb.Append("restic backup \"${args[@]}\"");
        foreach (string path in p.Paths) sb.Append(' ').Append(RemoteActionCommands.ShellQuote(path));
        sb.Append('\n');
        sb.Append("rc=$?\n");
        sb.Append("case $rc in 0) ;; 3) echo 'some files were unreadable (snapshot written)';; *) echo \"backup FAILED rc=$rc\"; exit 1;; esac\n");
        sb.Append("restic forget --tag ").Append(tag).Append(" --group-by host,tags")
          .Append(" --keep-daily ").Append(p.KeepDaily.ToString(CultureInfo.InvariantCulture))
          .Append(" --keep-weekly ").Append(p.KeepWeekly.ToString(CultureInfo.InvariantCulture))
          .Append(" --keep-monthly ").Append(p.KeepMonthly.ToString(CultureInfo.InvariantCulture)).Append(" || exit 1\n");
        sb.Append("[ \"$(date +%u)\" != 7 ] || restic prune --max-unused 10% || { echo \"prune FAILED\"; exit 1; }\n");
        sb.Append("restic snapshots --compact --latest 1 --tag ").Append(tag).Append(" || true\n");
        sb.Append("exit 0\n");
        return sb.ToString();
    }

    public static string BuildServiceUnit(BackupPlan p)
    {
        Require(p);
        return "[Unit]\n" +
            $"Description=restic backup {p.Name} to {p.Kind} repository (OpsDesk)\n" +
            "Wants=network-online.target\nAfter=network-online.target\n\n" +
            "[Service]\nType=oneshot\n" +
            $"ExecStart={ConfigRoot}/{p.Name}/backup.sh\n" +
            "Nice=10\nIOSchedulingClass=idle\n";
    }

    public static string BuildTimerUnit(BackupPlan p)
    {
        Require(p);
        return "[Unit]\n" +
            $"Description=Schedule for restic backup {p.Name} (OpsDesk)\n\n" +
            "[Timer]\n" +
            $"OnCalendar={p.Schedule}\n" +
            "Persistent=true\nRandomizedDelaySec=120\n\n" +
            "[Install]\nWantedBy=timers.target\n";
    }

    private static string Write(string path, string content, string mode)
    {
        string b64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(content));
        return $"install -m {mode} /dev/null {path} && echo '{b64}' | base64 -d > {path}\n";
    }

    /// <summary>Idempotent install script. File contents travel as base64 so secrets need no quoting.</summary>
    public static string BuildInstallScript(BackupPlan p, Models.PrivilegeEscalationMode elevation = Models.PrivilegeEscalationMode.None)
    {
        Require(p);
        string dir = $"{ConfigRoot}/{p.Name}";
        string unit = UnitName(p);
        var sb = new StringBuilder();
        sb.Append("set -e\n");
        if (p.InstallRestic)
            sb.Append("command -v restic >/dev/null 2>&1 || { " + ResticInstallCommand() + "; }\n");
        else
            sb.Append("command -v restic >/dev/null 2>&1 || { echo 'restic is not installed on this host'; exit 1; }\n");
        sb.Append($"install -d -m 700 {ConfigRoot} {dir}\n");
        if (p.RepoPassword.Length > 0)
            sb.Append(Write($"{dir}/password", p.RepoPassword + "\n", "600"));
        else
            sb.Append($"if [ ! -s {dir}/password ]; then (umask 077; openssl rand -base64 33 > {dir}/password); echo '=== A NEW REPOSITORY PASSWORD WAS GENERATED ==='; echo 'It is stored (mode 600, root only) in {dir}/password. Copy it to a safe place: backups are unreadable without it.'; echo '==='; fi\n");
        sb.Append(Write($"{dir}/repo.env", BuildEnvFile(p), "600"));
        sb.Append(Write($"{dir}/backup.sh", BuildBackupScript(p), "700"));
        sb.Append(Write($"/etc/systemd/system/{unit}.service", BuildServiceUnit(p), "644"));
        sb.Append(Write($"/etc/systemd/system/{unit}.timer", BuildTimerUnit(p), "644"));
        sb.Append($"( set -a; . {dir}/repo.env; set +a; export HOME=/root; restic cat config >/dev/null 2>&1 && echo 'Repository already initialised.' || restic init )\n");
        sb.Append("systemctl daemon-reload\n");
        sb.Append($"systemctl enable --now {unit}.timer\n");
        if (p.RunFirstBackup) sb.Append($"systemctl start --no-block {unit}.service && echo 'First backup started in the background.'\n");
        sb.Append($"systemctl list-timers {unit}.timer --no-pager\n");
        sb.Append("echo 'Backup plan installed.'\n");
        return PrivilegeElevation.WrapStaged(sb.ToString(), elevation);
    }

    /// <summary>Secret-free summary for the confirmation dialog.</summary>
    public static string BuildPreview(BackupPlan p)
    {
        var sb = new StringBuilder();
        sb.Append("Repository : ").Append(RepositoryUrl(p)).Append('\n');
        sb.Append("Password   : ").Append(p.RepoPassword.Length > 0 ? "supplied, stored 0600 on host" : "generated on host (mode 600); never echoed - read it from the host").Append('\n');
        if (p.Kind is ResticRepoKind.S3 or ResticRepoKind.B2 || (p.Kind == ResticRepoKind.Rest && p.AccessKey.Length > 0))
            sb.Append("Credentials: stored in ").Append(ConfigRoot).Append('/').Append(p.Name).Append("/repo.env (0600)\n");
        sb.Append("Paths      : ").Append(string.Join(", ", p.Paths)).Append('\n');
        if (p.Excludes.Count > 0) sb.Append("Excludes   : ").Append(string.Join(", ", p.Excludes)).Append('\n');
        sb.Append("Tag        : ").Append(EffectiveTag(p)).Append('\n');
        sb.Append("Retention  : ").Append($"{p.KeepDaily} daily, {p.KeepWeekly} weekly, {p.KeepMonthly} monthly (prune Sundays)\n");
        sb.Append("Schedule   : OnCalendar=").Append(p.Schedule).Append('\n');
        sb.Append("Installs   : ").Append(ConfigRoot).Append('/').Append(p.Name).Append("/{backup.sh,repo.env,password}\n");
        sb.Append("             /etc/systemd/system/").Append(UnitName(p)).Append(".{service,timer}\n");
        sb.Append("Then       : restic init (if new), enable timer").Append(p.RunFirstBackup ? ", start first backup" : "").Append('\n');
        return sb.ToString();
    }

    public static string RemovePlan(string planName, Models.PrivilegeEscalationMode elevation = Models.PrivilegeEscalationMode.None)
    {
        if (!NameRx.IsMatch(planName)) throw new ArgumentException("Invalid plan name.", nameof(planName));
        string unit = UnitPrefix + planName;
        return PrivilegeElevation.Wrap($"systemctl disable --now {unit}.timer 2>&1; rm -f /etc/systemd/system/{unit}.service /etc/systemd/system/{unit}.timer; systemctl daemon-reload; echo 'Schedule removed. Config and repository data were kept ({ConfigRoot}/{planName} and the repository).'", elevation);
    }

    public static string GetTimerInventoryCommand(Models.PrivilegeEscalationMode elevation = Models.PrivilegeEscalationMode.None) =>
        PrivilegeElevation.Wrap(TimerInventory, elevation);

    public static string TimerInventory { get; } = """
        ts(){ v=$(systemctl --timestamp=unix show "$1" -p "$2" --value 2>/dev/null); case "$v" in @*) ;; *) v=$(systemctl show "$1" -p "$2" --value 2>/dev/null); e=$(date -d "$v" +%s 2>/dev/null); if [ -n "$e" ] && [ "$e" -gt 0 ] 2>/dev/null; then v="@$e"; else v=''; fi;; esac; printf '%s' "$v"; }
        for t in $(systemctl list-unit-files --type=timer --no-legend 2>/dev/null | awk '{print $1}' | grep -Ei 'backup|restic|borg|kopia'); do
          s=${t%.timer}.service
          next=$(ts "$t" NextElapseUSecRealtime)
          act=$(systemctl show "$t" -p ActiveState --value 2>/dev/null)
          res=$(systemctl show "$s" -p Result --value 2>/dev/null)
          last=$(ts "$s" ExecMainExitTimestamp)
          st=$(systemctl show "$s" -p ExecMainStatus --value 2>/dev/null)
          sact=$(systemctl show "$s" -p ActiveState --value 2>/dev/null)
          desc=$(systemctl show "$s" -p Description --value 2>/dev/null | tr '|' '/')
          echo "@@TIMER|$t|$s|$act|$next|$last|$res|$st|$sact|$desc"
        done
        echo "@@RESTIC|$(command -v restic >/dev/null 2>&1 && restic version 2>/dev/null | head -1 || echo missing)"
        ls -1 /etc/opsdesk-backup 2>/dev/null | sed 's/^/@@PLAN|/'
        """;

    public static string SnapshotsForPlan(string planName, Models.PrivilegeEscalationMode elevation = Models.PrivilegeEscalationMode.None)
    {
        if (!NameRx.IsMatch(planName)) throw new ArgumentException("Invalid plan name.", nameof(planName));
        return PrivilegeElevation.Wrap($"set -a; . {ConfigRoot}/{planName}/repo.env; set +a; export HOME=/root; restic snapshots --json 2>&1", elevation);
    }

    /// <summary>Lists snapshots for any repository using a password file already on the host.</summary>
    public static string SnapshotsForRepo(string repository, string passwordFile, string? envFile, Models.PrivilegeEscalationMode elevation = Models.PrivilegeEscalationMode.None)
    {
        string env = string.IsNullOrWhiteSpace(envFile) ? "" : $"set -a; . {RemoteActionCommands.ShellQuote(envFile.Trim())}; set +a; ";
        return PrivilegeElevation.Wrap($"{env}export HOME=/root RESTIC_REPOSITORY={RemoteActionCommands.ShellQuote(repository.Trim())} RESTIC_PASSWORD_FILE={RemoteActionCommands.ShellQuote(passwordFile.Trim())}; restic snapshots --json 2>&1", elevation);
    }

    public static string CheckRepo(string planName, Models.PrivilegeEscalationMode elevation = Models.PrivilegeEscalationMode.None)
    {
        if (!NameRx.IsMatch(planName)) throw new ArgumentException("Invalid plan name.", nameof(planName));
        return PrivilegeElevation.Wrap($"set -a; . {ConfigRoot}/{planName}/repo.env; set +a; export HOME=/root; restic check 2>&1 || {{ rc=$?; echo \"CHECK FAILED rc=$rc\"; exit $rc; }}; restic stats --mode raw-data --json 2>&1", elevation);
    }

    /// <summary>Structured repository statistics for one managed plan.</summary>
    public static string Stats(string planName, bool restoreSize, Models.PrivilegeEscalationMode elevation = Models.PrivilegeEscalationMode.None)
    {
        if (!NameRx.IsMatch(planName)) throw new ArgumentException("Invalid plan name.", nameof(planName));
        string mode = restoreSize ? "restore-size" : "raw-data";
        return PrivilegeElevation.Wrap($"set -a; . {ConfigRoot}/{planName}/repo.env; set +a; export HOME=/root; restic stats --mode {mode} --json 2>&1", elevation);
    }
}

public static class BackupParser
{
    public static (IReadOnlyList<BackupTimerInfo> Timers, string? ResticVersion) ParseInventory(string output)
    {
        List<BackupTimerInfo> timers = [];
        string? version = null;
        foreach (string raw in output.Split('\n'))
        {
            string line = raw.TrimEnd('\r');
            if (line.StartsWith("@@RESTIC|", StringComparison.Ordinal))
            {
                string v = line["@@RESTIC|".Length..].Trim();
                version = v == "missing" || v.Length == 0 ? null : v;
                continue;
            }

            if (!line.StartsWith("@@TIMER|", StringComparison.Ordinal)) continue;
            string[] f = line.Split('|', 10);
            if (f.Length < 10) continue;
            _ = int.TryParse(f[7], NumberStyles.Integer, CultureInfo.InvariantCulture, out int exit);
            timers.Add(new BackupTimerInfo(f[1], f[2], f[9].Trim(), f[3] == "active", ParseUnix(f[4]), ParseUnix(f[5]), f[6], exit, f[8] is "active" or "activating"));
        }

        return (timers, version);
    }

    public static IReadOnlyList<string> ParsePlans(string output) =>
        output.Split('\n').Select(l => l.TrimEnd('\r')).Where(l => l.StartsWith("@@PLAN|", StringComparison.Ordinal))
            .Select(l => l["@@PLAN|".Length..].Trim()).Where(l => l.Length > 0).ToList();

    private static DateTimeOffset? ParseUnix(string value)
    {
        value = value.Trim();
        if (value.StartsWith('@') && long.TryParse(value.AsSpan(1), NumberStyles.Integer, CultureInfo.InvariantCulture, out long s) && s > 0)
            return DateTimeOffset.FromUnixTimeSeconds(s);
        return null;
    }

    /// <summary>Parses `restic snapshots --json`, tolerating leading warning lines. Throws FormatException carrying restic's own message.</summary>
    public static IReadOnlyList<ResticSnapshot> ParseSnapshots(string? output)
    {
        output ??= "";
        string trimmedAll = output.Trim();
        if (trimmedAll.Length == 0) throw new FormatException("No output from restic.");

        int pos = 0;
        while (pos < output.Length)
        {
            int eol = output.IndexOf('\n', pos);
            int lineEnd = eol < 0 ? output.Length : eol;
            string line = output[pos..lineEnd].Trim();
            if (line == "null") return [];
            if (line.StartsWith('['))
            {
                try { return ParseArray(output[pos..]); }
                catch (JsonException) { }
            }

            if (eol < 0) break;
            pos = eol + 1;
        }

        throw new FormatException(trimmedAll.Length > 300 ? trimmedAll[..300] : trimmedAll);
    }

    private static IReadOnlyList<ResticSnapshot> ParseArray(string json)
    {
        List<ResticSnapshot> result = [];
        {
            using JsonDocument doc = JsonDocument.Parse(json, new JsonDocumentOptions { AllowTrailingCommas = true });
            if (doc.RootElement.ValueKind != JsonValueKind.Array)
                throw new JsonException("Not an array.");
            foreach (JsonElement e in doc.RootElement.EnumerateArray())
            {
                if (e.ValueKind != JsonValueKind.Object) continue;
                string id = StringProp(e, "id");
                DateTimeOffset time = e.TryGetProperty("time", out JsonElement t) && t.ValueKind == JsonValueKind.String && t.TryGetDateTimeOffset(out DateTimeOffset dt) ? dt : default;
                string host = StringProp(e, "hostname");
                result.Add(new ResticSnapshot(id, time, host, Strings(e, "paths"), Strings(e, "tags")));
            }
        }

        return result.OrderByDescending(s => s.Time).ToList();
    }

    private static string StringProp(JsonElement e, string name) =>
        e.TryGetProperty(name, out JsonElement v) && v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : "";

    private static IReadOnlyList<string> Strings(JsonElement e, string name) =>
        e.TryGetProperty(name, out JsonElement a) && a.ValueKind == JsonValueKind.Array
            ? a.EnumerateArray().Where(x => x.ValueKind == JsonValueKind.String).Select(x => x.GetString() ?? "").ToList()
            : [];
}
