using System.Globalization;
using System.Text;
using OpsDesk.Core.Connectors;
using OpsDesk.Core.Models;

namespace OpsDesk.Core.Backups;

/// <summary>Secrets supplied at install/run time. They are never stored in a <see cref="BackupSet"/> or written to logs.</summary>
public sealed record RepositoryCredentials(string Password, string AccessKey = "", string SecretKey = "");

/// <summary>One file the installer writes on the host. Content is shown as a preview when it contains no secret.</summary>
public sealed record BackupFilePreview(string Path, string Mode, string Description);

/// <summary>Pure command generation for restic and borg backup sets. No command ever contains a secret value.</summary>
public static class BackupSetCommands
{
    public const string ConfigRoot = "/etc/opsdesk/backup";
    public const string StateRoot = "/var/lib/opsdesk-backup";
    public const string UnitPrefix = "opsdesk-set-";
    public const string DefaultBorgCompression = "zstd,6";

    private static string Q(string value) => RemoteActionCommands.ShellQuote(value);
    private static string ShortId(Guid id) => id.ToString("N")[..8];

    public static string UnitName(BackupSet set) => UnitPrefix + set.Name;

    public static string PasswordPath(BackupSet set, BackupRepository repo) =>
        $"{ConfigRoot}/{set.Name}/{ShortId(repo.Id)}.pass";

    public static string EnvPath(BackupSet set, BackupRepository repo) =>
        $"{ConfigRoot}/{set.Name}/{ShortId(repo.Id)}.env";

    public static string ScriptPath(BackupSet set) => $"{ConfigRoot}/{set.Name}/backup.sh";

    public static string StatusPath(BackupSet set) => $"{StateRoot}/{set.Name}.json";

    public static string RepositoryUrl(BackupRepository repo)
    {
        string loc = repo.Location.Trim();
        return repo.Kind switch
        {
            BackupRepositoryKind.Local => loc,
            BackupRepositoryKind.Sftp => "sftp:" + loc,
            BackupRepositoryKind.BorgSsh => loc,
            BackupRepositoryKind.S3 => "s3:" + S3Prefix(repo) + loc.TrimStart('/'),
            BackupRepositoryKind.Azure => "azure:" + loc,
            BackupRepositoryKind.Gcs => "gs:" + loc,
            BackupRepositoryKind.Rest => "rest:" + (loc.Contains("://", StringComparison.Ordinal) ? loc : (repo.UseHttp ? "http://" : "https://") + loc),
            BackupRepositoryKind.Rclone => "rclone:" + loc,
            _ => loc
        };
    }

    private static string S3Prefix(BackupRepository repo)
    {
        string ep = repo.Endpoint.Trim().TrimEnd('/');
        if (ep.Length == 0) return "s3.amazonaws.com/";
        if (!ep.Contains("://", StringComparison.Ordinal)) ep = (repo.UseHttp ? "http://" : "https://") + ep;
        return ep + "/";
    }

    public static string EffectiveTag(BackupSet set) => "opsdesk-" + set.Name;

    public static string SourceTag(BackupSource source) => "src-" + source.Kind.ToString().ToLowerInvariant();

    /// <summary>Non-blocking design warnings: one repository, no off-site copy, same-host repository, no restore verification.</summary>
    public static IReadOnlyList<string> Warnings(BackupSet set)
    {
        List<string> warnings = [];
        if (set.Repositories.Count == 0) warnings.Add("No repository yet. A backup needs at least one.");
        if (set.Repositories.Count == 1) warnings.Add("Only one repository. 3-2-1 recommends two, with at least one off-site.");
        if (set.Repositories.Count > 0 && !set.HasOffsite) warnings.Add("No off-site repository: a fire, theft or ransomware event can take the source and the backup together.");
        if (set.Engine == BackupEngine.Borg && set.Repositories.Any(r => r.Kind == BackupRepositoryKind.Local && r.StorageHostId == set.HostId.ToString()))
            warnings.Add("The local repository is on the protected host.");
        if (!set.TestRestoreWeekly) warnings.Add("Test restores are off. Nobody will know the backups restore until it matters.");
        if (!set.CheckWeekly) warnings.Add("Repository checks are off. Bit rot and incomplete uploads can go unnoticed.");
        return warnings;
    }

    /// <summary>Commands that write one logical stream to stdout. The order is the order in the snapshot.</summary>
    public static IReadOnlyList<DumpPipeline> DumpPipelines(BackupSource source, BackupSet set)
    {
        string container = source.Container;
        string database = source.Database;
        List<DumpPipeline> result = [];
        switch (source.Kind)
        {
            case BackupSourceKind.Postgres:
            {
                string db = database.Length > 0 ? Q(database) : "\"$POSTGRES_DB\"";
                string dump = container.Length > 0
                    ? $"docker exec {Q(container)} sh -c {Q($"exec pg_dump -U \"$POSTGRES_USER\" -Fc -d {db}")}"
                    : $"pg_dump -Fc -d {db}";
                result.Add(new(DumpName(set, source, "dump"), dump, "PostgreSQL logical dump (custom format)"));
                string globals = container.Length > 0
                    ? $"docker exec {Q(container)} sh -c {Q("exec pg_dumpall --globals-only")}"
                    : "pg_dumpall --globals-only";
                result.Add(new(DumpName(set, source, "globals.sql"), globals, "PostgreSQL roles and tablespaces"));
                break;
            }

            case BackupSourceKind.MariaDb:
            case BackupSourceKind.MySql:
            {
                string db = database.Length > 0 ? Q(database) : "\"$MYSQL_DATABASE\"";
                string inner =
                    "pw=\"${MYSQL_ROOT_PASSWORD:-${MARIADB_ROOT_PASSWORD:-}}\"; " +
                    $"MYSQL_PWD=\"$pw\" exec mysqldump -uroot --single-transaction --quick --routines --triggers --events --databases {db}";
                string dump = container.Length > 0
                    ? $"docker exec {Q(container)} sh -c {Q(inner)}"
                    : "pw=\"${MYSQL_ROOT_PASSWORD:-${MARIADB_ROOT_PASSWORD:-}}\"; " + $"MYSQL_PWD=\"$pw\" mysqldump -uroot --single-transaction --quick --routines --triggers --events --databases {db}";
                result.Add(new(DumpName(set, source, "sql"), dump, "MySQL/MariaDB logical dump"));
                break;
            }

            case BackupSourceKind.Mongo:
            {
                const string inner =
                    "if [ -n \"${MONGO_INITDB_ROOT_USERNAME:-}\" ]; then " +
                    "umask 077; cfg=$(mktemp); printf 'password: %s\\n' \"$MONGO_INITDB_ROOT_PASSWORD\" > \"$cfg\"; trap 'rm -f \"$cfg\"' EXIT; " +
                    "mongodump --archive --gzip --username \"$MONGO_INITDB_ROOT_USERNAME\" --config \"$cfg\" --authenticationDatabase admin; " +
                    "else mongodump --archive --gzip; fi";
                string dump = container.Length > 0 ? $"docker exec {Q(container)} sh -c {Q(inner)}" : inner;
                result.Add(new(DumpName(set, source, "archive.gz"), dump, "MongoDB archive"));
                break;
            }

            case BackupSourceKind.Redis:
            {
                const string inner =
                    "redis-cli BGSAVE >/dev/null || exit 1; i=0; " +
                    "while redis-cli INFO persistence 2>/dev/null | tr -d \"\\r\" | grep -q \"^rdb_bgsave_in_progress:1\"; do " +
                    "i=$((i+1)); [ \"$i\" -lt 300 ] || { echo 'Redis BGSAVE timed out' >&2; exit 1; }; sleep 1; done; " +
                    "redis-cli --rdb /dev/stdout";
                string dump = container.Length > 0 ? $"docker exec {Q(container)} sh -c {Q(inner)}" : inner;
                result.Add(new(DumpName(set, source, "dump.rdb"), dump, "Redis RDB snapshot"));
                break;
            }

            case BackupSourceKind.Sqlite:
            {
                string path = Q(source.Path);
                string dump = container.Length > 0
                    ? $"docker exec {Q(container)} sh -c {Q($"exec sqlite3 {path} \".backup /dev/stdout\"")}"
                    : $"sqlite3 {path} \".backup /dev/stdout\"";
                result.Add(new(DumpName(set, source, "sqlite"), dump, "SQLite online backup"));
                break;
            }

            case BackupSourceKind.HostConfig:
            {
                result.Add(new(DumpName(set, source, "etc.tar.gz"),
                    "tar -C / --warning=no-file-changed -czf - etc var/spool/cron crontabs 2>/dev/null || { rc=$?; [ \"$rc\" -eq 1 ] || exit \"$rc\"; }",
                    "Host configuration (/etc, cron, systemd drop-ins)"));
                result.Add(new(DumpName(set, source, "packages.txt"),
                    "(dpkg --get-selections 2>/dev/null || rpm -qa 2>/dev/null || apk info 2>/dev/null) | sort",
                    "Installed package list"));
                break;
            }
        }

        return result;
    }

    private static string DumpName(BackupSet set, BackupSource source, string suffix)
    {
        string kind = source.Kind.ToString().ToLowerInvariant();
        string name = source.Name.Length > 0 ? Slug(source.Name) : kind;
        // restic 0.18 cannot create parent directories for --stdin-filename; keep the snapshot name flat.
        return $"db-{Slug(set.Name)}-{Slug(set.HostName)}-{kind}-{name}.{suffix}";
    }

    private static string Slug(string value)
    {
        var sb = new StringBuilder(value.Length);
        foreach (char c in value)
            sb.Append(char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-' ? c : '-');
        string result = sb.ToString().Trim('-');
        return result.Length == 0 ? "item" : result;
    }

    /// <summary>True when this source is streamed through stdin rather than backed up as a path.</summary>
    public static bool IsStreamed(BackupSource source) =>
        source.Kind is BackupSourceKind.Postgres or BackupSourceKind.MariaDb or BackupSourceKind.MySql
            or BackupSourceKind.Mongo or BackupSourceKind.Redis or BackupSourceKind.Sqlite or BackupSourceKind.HostConfig;

    /// <summary>Shell snippet that resolves a volume mountpoint into <c>$OPSDESK_PATH</c>.</summary>
    public static string VolumeResolve(BackupSource source) =>
        $"OPSDESK_PATH=$(docker volume inspect --format '{{{{.Mountpoint}}}}' {Q(source.Volume)}) || {{ echo 'Volume not found: {source.Volume}' >&2; exit 1; }}";

    public static string RestoreTempContainer(string sourceName) => "opsdesk-restore-" + Slug(sourceName).ToLowerInvariant();

    public static string BuildBackupScript(BackupSet set)
    {
        IReadOnlyList<string> errors = BackupSets.Validate(set);
        if (errors.Count > 0) throw new ArgumentException("Invalid backup set: " + string.Join(" ", errors), nameof(set));

        var sb = new StringBuilder();
        sb.Append("#!/bin/bash\n");
        sb.Append("# Managed by OpsDesk. Changes are overwritten when the set is re-installed.\n");
        sb.Append("set -uo pipefail\n");
        sb.Append("umask 077\n");
        sb.Append("export HOME=/root\n");
        sb.Append("STARTED=$(date +%s)\n");
        sb.Append("RESULT=success\n");
        sb.Append("REPO_JSON=\"\"\n");
        sb.Append("STATE=").Append(Q(StatusPath(set))).Append('\n');
        sb.Append("mkdir -p ").Append(Q(StateRoot)).Append('\n');
        sb.Append("save_status(){ local fin; fin=$(date +%s); printf '{\"set\":\"%s\",\"started\":%s,\"finished\":%s,\"result\":\"%s\",\"repositories\":[%s]}\\n' ")
          .Append(Q(set.Name)).Append(" \"$STARTED\" \"$fin\" \"$RESULT\" \"$REPO_JSON\" > \"$STATE.tmp\" && mv \"$STATE.tmp\" \"$STATE\"; }\n");
        sb.Append("trap save_status EXIT\n");

        foreach (BackupSetHook hook in set.Hooks.Where(h => h.When == BackupHookWhen.PreBackup))
            sb.Append("bash -c ").Append(Q(hook.Command)).Append(" || { echo 'pre-backup hook failed' >&2; RESULT=failed; exit 1; }\n");

        int repoIndex = 0;
        foreach (BackupRepository repo in set.Repositories)
        {
            repoIndex++;
            string fn = "repo_" + repoIndex;
            sb.Append("run_").Append(fn).Append("(){\n");
            sb.Append("  set -a; . ").Append(Q(EnvPath(set, repo))).Append("; set +a\n");
            sb.Append("  local repo_ok=1\n");
            foreach (BackupSource source in set.Sources.Where(s => s.Enabled))
            {
                sb.Append("  echo ").Append(Q($"== {source.DisplayName} → {repo.DisplayName} ==")).Append('\n');
                AppendSourceToRepo(sb, set, source, repo, "  ");
            }

            AppendMaintenance(sb, set, repo, "  ");
            sb.Append("  if [ \"$repo_ok\" -eq 0 ]; then RESULT=partial; fi\n");
            sb.Append("  REPO_JSON=\"${REPO_JSON}{\"name\":\"")
              .Append(set.Repositories.IndexOf(repo) == 0 ? "" : ",")
              .Append(EscapeJson(repo.DisplayName)).Append("\",\"ok\":$([ \"$repo_ok\" -eq 1 ] && echo true || echo false)}\"\n");
            sb.Append("  [ \"$repo_ok\" -eq 1 ]\n");
            sb.Append("}\n");
        }

        for (int i = 1; i <= repoIndex; i++)
            sb.Append("run_repo_").Append(i).Append(" || { RESULT=partial; }\n");

        foreach (BackupSetHook hook in set.Hooks.Where(h => h.When == BackupHookWhen.PostBackup))
            sb.Append("bash -c ").Append(Q(hook.Command)).Append(" || { echo 'post-backup hook failed' >&2; RESULT=partial; }\n");

        sb.Append("[ \"$RESULT\" = success ] || exit 1\n");
        sb.Append("exit 0\n");
        return sb.ToString();
    }

    private static string EscapeJson(string value) =>
        value.Replace("\\", "\\\\", StringComparison.Ordinal).Replace("\"", "\\\"", StringComparison.Ordinal);

    private static void AppendSourceToRepo(StringBuilder sb, BackupSet set, BackupSource source, BackupRepository repo, string indent)
    {
        string tag = Q(EffectiveTag(set));
        string srcTag = Q(SourceTag(source));
        if (IsStreamed(source))
        {
            foreach (DumpPipeline pipeline in DumpPipelines(source, set))
            {
                if (repo.Engine == BackupEngine.Restic)
                {
                    sb.Append(indent).Append("{ ").Append(pipeline.Command).Append("; } | restic backup --stdin --stdin-filename ")
                      .Append(Q(pipeline.FileName)).Append(" --tag ").Append(tag).Append(" --tag ").Append(srcTag)
                      .Append(" --host ").Append(Q(set.HostName)).Append(" --compression auto || repo_ok=0\n");
                }
                else
                {
                    sb.Append(indent).Append("ARCHIVE=\"$(date -u +%Y%m%dT%H%M%SZ)\"\n");
                    sb.Append(indent).Append("{ ").Append(pipeline.Command).Append("; } | borg create --stats --compression ")
                      .Append(Q(EffectiveCompression(set))).Append(" --stdin-name ").Append(Q(pipeline.FileName))
                      .Append(" ::").Append(Q(set.Name + "-" + Slug(source.DisplayName) + "-" + "\"$ARCHIVE\""))
                      .Append(" - || repo_ok=0\n");
                }
            }

            return;
        }

        string pathExpr;
        if (source.Kind == BackupSourceKind.Volume)
        {
            sb.Append(indent).Append(VolumeResolve(source)).Append('\n');
            pathExpr = "\"$OPSDESK_PATH\"";
            if (source.VolumeHook != BackupVolumeHook.None && source.Container.Length > 0)
            {
                string hookCmd = source.VolumeHook == BackupVolumeHook.Pause ? "pause" : "stop";
                string undo = source.VolumeHook == BackupVolumeHook.Pause ? "unpause" : "start";
                sb.Append(indent).Append("docker ").Append(hookCmd).Append(' ').Append(Q(source.Container))
                  .Append(" >/dev/null 2>&1 || true\n");
                sb.Append(indent).Append("trap 'docker ").Append(undo).Append(' ').Append(Q(source.Container)).Append(" >/dev/null 2>&1 || true' EXIT\n");
            }
        }
        else
        {
            pathExpr = Q(source.Path);
        }

        string excludes = string.Concat(source.ExcludeList().Select(e => " --exclude " + Q(e)));
        if (repo.Engine == BackupEngine.Restic)
        {
            sb.Append(indent).Append("restic backup --tag ").Append(tag).Append(" --tag ").Append(srcTag)
              .Append(" --host ").Append(Q(set.HostName)).Append(" --compression auto").Append(excludes)
              .Append(' ').Append(pathExpr).Append(" || repo_ok=0\n");
        }
        else
        {
            sb.Append(indent).Append("ARCHIVE=\"$(date -u +%Y%m%dT%H%M%SZ)\"\n");
            sb.Append(indent).Append("borg create --stats --compression ").Append(Q(EffectiveCompression(set))).Append(excludes)
              .Append(" ::").Append(Q(set.Name + "-" + Slug(source.DisplayName) + "-" + "\"$ARCHIVE\""))
              .Append(' ').Append(pathExpr).Append(" || repo_ok=0\n");
        }
    }

    private static void AppendMaintenance(StringBuilder sb, BackupSet set, BackupRepository repo, string indent)
    {
        string tag = Q(EffectiveTag(set));
        string retention = repo.Engine == BackupEngine.Restic
            ? "--keep-daily " + set.KeepDaily.ToString(CultureInfo.InvariantCulture)
              + " --keep-weekly " + set.KeepWeekly.ToString(CultureInfo.InvariantCulture)
              + " --keep-monthly " + set.KeepMonthly.ToString(CultureInfo.InvariantCulture)
              + " --keep-yearly " + set.KeepYearly.ToString(CultureInfo.InvariantCulture)
            : "--keep-daily " + set.KeepDaily.ToString(CultureInfo.InvariantCulture)
              + " --keep-weekly " + set.KeepWeekly.ToString(CultureInfo.InvariantCulture)
              + " --keep-monthly " + set.KeepMonthly.ToString(CultureInfo.InvariantCulture)
              + " --keep-yearly " + set.KeepYearly.ToString(CultureInfo.InvariantCulture);

        if (repo.Engine == BackupEngine.Restic)
        {
            sb.Append(indent).Append("restic forget --tag ").Append(tag).Append(" --group-by host,tags ")
              .Append(retention).Append(" || repo_ok=0\n");
            if (set.PruneWeekly)
                sb.Append(indent).Append("[ \"$(date +%u)\" != 7 ] || restic prune --max-unused 10% || repo_ok=0\n");
            if (set.CheckWeekly)
                sb.Append(indent).Append("[ \"$(date +%u)\" != 6 ] || restic check --read-data-subset=5% || repo_ok=0\n");
            if (set.FullCheckMonthly)
                sb.Append(indent).Append("[ \"$(date +%d)\" != 01 ] || restic check --read-data || repo_ok=0\n");
        }
        else
        {
            sb.Append(indent).Append("if [ \"$(date +%u)\" = 7 ]; then borg prune ").Append(retention)
              .Append(" || repo_ok=0; borg compact || repo_ok=0; fi\n");
            if (set.CheckWeekly)
                sb.Append(indent).Append("[ \"$(date +%u)\" != 6 ] || borg check || repo_ok=0\n");
            if (set.FullCheckMonthly)
                sb.Append(indent).Append("[ \"$(date +%d)\" != 01 ] || borg check --verify-data || repo_ok=0\n");
        }
    }

    public static string EffectiveCompression(BackupSet set) =>
        set.Compression.Length > 0 ? set.Compression : set.Engine == BackupEngine.Borg ? DefaultBorgCompression : "auto";

    public static string BuildEnvFile(BackupSet set, BackupRepository repo, RepositoryCredentials credentials)
    {
        var sb = new StringBuilder();
        if (repo.Engine == BackupEngine.Restic)
        {
            sb.Append("RESTIC_REPOSITORY=").Append(Q(RepositoryUrl(repo))).Append('\n');
            sb.Append("RESTIC_PASSWORD_FILE=").Append(Q(PasswordPath(set, repo))).Append('\n');
            switch (repo.Kind)
            {
                case BackupRepositoryKind.S3:
                    sb.Append("AWS_ACCESS_KEY_ID=").Append(Q(credentials.AccessKey)).Append('\n');
                    sb.Append("AWS_SECRET_ACCESS_KEY=").Append(Q(credentials.SecretKey)).Append('\n');
                    if (repo.Region.Length > 0) sb.Append("AWS_DEFAULT_REGION=").Append(Q(repo.Region)).Append('\n');
                    break;
                case BackupRepositoryKind.Azure:
                    sb.Append("AZURE_ACCOUNT_NAME=").Append(Q(credentials.AccessKey)).Append('\n');
                    sb.Append("AZURE_ACCOUNT_KEY=").Append(Q(credentials.SecretKey)).Append('\n'); // allowlist: env var name
                    break;
                case BackupRepositoryKind.Gcs:
                    sb.Append("GOOGLE_PROJECT_ID=").Append(Q(credentials.AccessKey)).Append('\n');
                    sb.Append("GOOGLE_APPLICATION_CREDENTIALS=").Append(Q(credentials.SecretKey)).Append('\n');
                    break;
                case BackupRepositoryKind.Rest when credentials.AccessKey.Length > 0:
                    sb.Append("RESTIC_REST_USERNAME=").Append(Q(credentials.AccessKey)).Append('\n');
                    sb.Append("RESTIC_REST_PASSWORD=").Append(Q(credentials.SecretKey)).Append('\n'); // allowlist: env var name
                    break;
            }
        }
        else
        {
            sb.Append("BORG_REPO=").Append(Q(repo.Location.Trim())).Append('\n');
            sb.Append("BORG_PASSCOMMAND=").Append(Q("cat " + Q(PasswordPath(set, repo)))).Append('\n');
            sb.Append("BORG_RELOCATED_REPO_ACCESS_IS_OK=no\n");
            sb.Append("BORG_UNKNOWN_UNENCRYPTED_REPO_ACCESS_IS_OK=no\n");
        }

        return sb.ToString();
    }

    public static string BuildServiceUnit(BackupSet set)
    {
        string engine = set.Engine == BackupEngine.Restic ? "restic" : "borg";
        return "[Unit]\n" +
            $"Description={engine} backup set {set.Name} (OpsDesk)\n" +
            "Wants=network-online.target\nAfter=network-online.target docker.service\n\n" +
            "[Service]\nType=oneshot\n" +
            $"ExecStart={ScriptPath(set)}\n" +
            "Nice=10\nIOSchedulingClass=idle\nTimeoutStartSec=12h\n";
    }

    public static string BuildTimerUnit(BackupSet set) =>
        "[Unit]\n" +
        $"Description=Schedule for OpsDesk backup set {set.Name}\n\n" +
        "[Timer]\n" +
        $"OnCalendar={set.Schedule}\n" +
        "Persistent=true\nRandomizedDelaySec=300\n\n" +
        "[Install]\nWantedBy=timers.target\n";

    public static IReadOnlyList<BackupFilePreview> BuildFiles(BackupSet set)
    {
        List<BackupFilePreview> files =
        [
            new(ScriptPath(set), "700", "Backup script (sources, retention, checks)"),
            new($"{ConfigRoot}/{set.Name}/", "700", "Config directory"),
            new($"/etc/systemd/system/{UnitName(set)}.service", "644", "systemd service"),
            new($"/etc/systemd/system/{UnitName(set)}.timer", "644", "systemd timer"),
            new(StatusPath(set), "644", "Last-run status (read by OpsDesk)")
        ];
        foreach (BackupRepository repo in set.Repositories)
        {
            files.Add(new(PasswordPath(set, repo), "600", $"Repository password for {repo.DisplayName}"));
            files.Add(new(EnvPath(set, repo), "600", $"Repository environment and cloud credentials for {repo.DisplayName}"));
        }

        return files;
    }

    /// <summary>Secret-free install preview for the confirmation screen.</summary>
    public static string BuildPreview(BackupSet set)
    {
        var sb = new StringBuilder();
        sb.Append("Engine      : ").Append(set.Engine).Append('\n');
        sb.Append("Where       : ").Append(set.RunLocation == BackupRunLocation.Host ? "Scheduled on the host (systemd timer)" : "Run from OpsDesk").Append('\n');
        sb.Append("Schedule    : OnCalendar=").Append(set.Schedule).Append('\n');
        sb.Append("Sources     : ").Append(string.Join(", ", set.Sources.Where(s => s.Enabled).Select(s => s.DisplayName))).Append('\n');
        sb.Append("Repositories:\n");
        foreach (BackupRepository repo in set.Repositories)
            sb.Append("  - ").Append(repo.DisplayName).Append(" · ").Append(RepositoryUrl(repo))
              .Append(repo.Offsite ? " · off-site" : " · local").Append('\n');
        sb.Append("Retention   : ").Append(BackupSets.FormatRetention(set)).Append('\n');
        sb.Append("Checks      : ").Append(set.CheckWeekly ? "weekly 5% data subset" : "off")
          .Append(set.FullCheckMonthly ? " + monthly full" : "").Append('\n');
        sb.Append("Test restore: ").Append(set.TestRestoreWeekly ? "weekly" : "off").Append('\n');
        sb.Append("Compression : ").Append(EffectiveCompression(set)).Append('\n');
        sb.Append("Files       :\n");
        foreach (BackupFilePreview file in BuildFiles(set)) sb.Append("  ").Append(file.Mode).Append(' ').Append(file.Path).Append(" — ").Append(file.Description).Append('\n');
        foreach (string warning in Warnings(set)) sb.Append("WARNING: ").Append(warning).Append('\n');
        return sb.ToString();
    }

    private static string WriteFile(string path, string content, string mode)
    {
        string b64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(content));
        return $"install -m {mode} /dev/null {Q(path)} && printf '%s' '{b64}' | base64 -d > {Q(path)}\n";
    }

    /// <summary>Installer. Secrets are passed separately and written as root-only files; they never enter OpsDesk logs.</summary>
    public static string BuildInstallScript(
        BackupSet set,
        IReadOnlyDictionary<Guid, RepositoryCredentials>? credentials = null,
        PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None,
        bool installTool = false,
        bool preserveExistingCredentials = false)
    {
        IReadOnlyList<string> errors = BackupSets.Validate(set);
        if (errors.Count > 0) throw new ArgumentException("Invalid backup set: " + string.Join(" ", errors), nameof(set));
        credentials ??= new Dictionary<Guid, RepositoryCredentials>();

        var sb = new StringBuilder();
        sb.Append("set -e\n");
        string tool = set.Engine == BackupEngine.Restic ? "restic" : "borg";
        if (installTool)
            sb.Append($"command -v {tool} >/dev/null 2>&1 || {{ {InstallCommand(set.Engine)}; }}\n");
        else
            sb.Append($"command -v {tool} >/dev/null 2>&1 || {{ echo '{tool} is not installed on this host'; exit 1; }}\n");
        sb.Append($"install -d -m 700 {Q(ConfigRoot)} {Q(ConfigRoot + "/" + set.Name)} {Q(StateRoot)}\n");

        foreach (BackupRepository repo in set.Repositories)
        {
            credentials.TryGetValue(repo.Id, out RepositoryCredentials? secret);
            // An update that does not supply a new credential must never overwrite the working env/password pair.
            if (preserveExistingCredentials && !credentials.ContainsKey(repo.Id)) continue;
            string pass = PasswordPath(set, repo);
            if (secret is { Password.Length: > 0 })
                sb.Append(WriteFile(pass, secret.Password + "\n", "600"));
            else if (!preserveExistingCredentials)
                sb.Append($"if [ ! -s {Q(pass)} ]; then (umask 077; openssl rand -base64 33 > {Q(pass)}); echo '=== NEW REPOSITORY PASSWORD: {EscapeEcho(repo.DisplayName)} ==='; echo 'Stored root-only in {EscapeEcho(pass)}. Copy it somewhere safe: without it the backups cannot be restored.'; fi\n");
            sb.Append(WriteFile(EnvPath(set, repo), BuildEnvFile(set, repo, secret ?? new RepositoryCredentials("")), "600"));
        }

        sb.Append(WriteFile(ScriptPath(set), BuildBackupScript(set), "700"));
        sb.Append(WriteFile($"/etc/systemd/system/{UnitName(set)}.service", BuildServiceUnit(set), "644"));
        sb.Append(WriteFile($"/etc/systemd/system/{UnitName(set)}.timer", BuildTimerUnit(set), "644"));
        sb.Append("systemctl daemon-reload\n");

        foreach (BackupRepository repo in set.Repositories)
        {
            string env = EnvPath(set, repo);
            if (repo.Engine == BackupEngine.Restic)
                sb.Append($"( set -a; . {Q(env)}; set +a; export HOME=/root; restic cat config >/dev/null 2>&1 && echo 'Repository {EscapeEcho(repo.DisplayName)} already initialised.' || restic init )\n");
            else
                sb.Append($"( set -a; . {Q(env)}; set +a; export HOME=/root; borg list >/dev/null 2>&1 && echo 'Repository {EscapeEcho(repo.DisplayName)} already initialised.' || borg init --encryption=repokey-blake2 )\n");
        }

        sb.Append($"systemctl enable --now {Q(UnitName(set))}.timer\n");
        sb.Append($"echo 'Backup set installed. The first run starts at the next schedule; use “Back up now” to run it immediately.'\n");
        return PrivilegeElevation.WrapStaged(sb.ToString(), elevation);
    }

    private static string EscapeEcho(string value) => value.Replace("'", "'\\''", StringComparison.Ordinal);

    public static string InstallCommand(BackupEngine engine)
    {
        string pkg = engine == BackupEngine.Restic ? "restic" : "borgbackup";
        return "{ if command -v apt-get >/dev/null 2>&1; then apt-get update -qq && apt-get install -y -qq " + pkg + "; "
            + "elif command -v dnf >/dev/null 2>&1; then dnf install -y " + pkg + "; "
            + "elif command -v yum >/dev/null 2>&1; then yum install -y " + pkg + "; "
            + "elif command -v pacman >/dev/null 2>&1; then pacman -S --noconfirm --needed " + pkg + "; "
            + "elif command -v apk >/dev/null 2>&1; then apk add " + pkg + "; "
            + "elif command -v zypper >/dev/null 2>&1; then zypper --non-interactive install " + pkg + "; "
            + "else echo 'No supported package manager found' >&2; exit 1; fi; }";
    }

    public static string BuildRemoveScript(BackupSet set, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        string unit = UnitName(set);
        return PrivilegeElevation.Wrap(
            $"systemctl disable --now {Q(unit)}.timer 2>&1; rm -f /etc/systemd/system/{unit}.service /etc/systemd/system/{unit}.timer; systemctl daemon-reload; " +
            $"echo 'Schedule removed. Repository data, passwords and config in {ConfigRoot}/{set.Name} were kept.'",
            elevation);
    }

    public static string RunNowScript(BackupSet set, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None) =>
        PrivilegeElevation.Wrap($"systemctl start {Q(UnitName(set))}.service && journalctl -u {Q(UnitName(set))}.service -n 30 --no-pager", elevation);

    public static string BuildSnapshotsScript(BackupSet set, BackupRepository repo)
    {
        string env = $"set -a; . {Q(EnvPath(set, repo))}; set +a; export HOME=/root; ";
        return repo.Engine == BackupEngine.Restic
            ? PrivilegeElevation.Wrap($"{env}restic snapshots --json 2>&1", PrivilegeEscalationMode.None)
            : PrivilegeElevation.Wrap($"{env}borg list --json 2>&1", PrivilegeEscalationMode.None);
    }

    public static string BuildCheckScript(BackupSet set, BackupRepository repo, bool full = false)
    {
        string env = $"set -a; . {Q(EnvPath(set, repo))}; set +a; export HOME=/root; ";
        string command = repo.Engine == BackupEngine.Restic
            ? "restic check" + (full ? " --read-data" : " --read-data-subset=5%")
            : "borg check" + (full ? " --verify-data" : "");
        return PrivilegeElevation.Wrap(env + command, PrivilegeEscalationMode.None);
    }

    public static string BuildUnlockScript(BackupSet set, BackupRepository repo, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        string env = $"set -a; . {Q(EnvPath(set, repo))}; set +a; export HOME=/root; ";
        string command = repo.Engine == BackupEngine.Restic ? "restic unlock" : "borg break-lock";
        return PrivilegeElevation.Wrap(env + command, elevation);
    }

    public static string BuildForgetScript(BackupSet set, BackupRepository repo, string snapshotId, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        if (snapshotId.Length == 0) throw new ArgumentException("Snapshot id is required.", nameof(snapshotId));
        string env = $"set -a; . {Q(EnvPath(set, repo))}; set +a; export HOME=/root; ";
        string command = repo.Engine == BackupEngine.Restic
            ? $"restic forget {Q(snapshotId)} && restic prune"
            : $"borg delete ::{Q(snapshotId)} && borg compact";
        return PrivilegeElevation.Wrap(env + command, elevation);
    }

    public static string BuildDiffScript(BackupSet set, BackupRepository repo, string fromId, string toId)
    {
        string env = $"set -a; . {Q(EnvPath(set, repo))}; set +a; export HOME=/root; ";
        string command = repo.Engine == BackupEngine.Restic
            ? $"restic diff {Q(fromId)} {Q(toId)}"
            : $"borg diff ::{Q(fromId)} ::{Q(toId)}";
        return PrivilegeElevation.Wrap(env + command, PrivilegeEscalationMode.None);
    }

    public static string BuildListScript(BackupSet set, BackupRepository repo, string snapshotId, string path = "/")
    {
        string env = $"set -a; . {Q(EnvPath(set, repo))}; set +a; export HOME=/root; ";
        string command = repo.Engine == BackupEngine.Restic
            ? $"restic ls {Q(snapshotId)} --json {Q(path)}"
            : $"borg list ::{Q(snapshotId)} --json-lines";
        return PrivilegeElevation.Wrap(env + command, PrivilegeEscalationMode.None);
    }

    public static string BuildDumpFileScript(BackupSet set, BackupRepository repo, string snapshotId, string path, string destination)
    {
        string env = $"set -a; . {Q(EnvPath(set, repo))}; set +a; export HOME=/root; ";
        string command = repo.Engine == BackupEngine.Restic
            ? $"restic dump {Q(snapshotId)} {Q(path)} > {Q(destination)}"
            : $"borg extract --stdout ::{Q(snapshotId)} {Q(path.TrimStart('/'))} > {Q(destination)}";
        return PrivilegeElevation.Wrap(env + command, PrivilegeEscalationMode.None);
    }

    /// <summary>Dry run for the set editor: shows what would be included without writing a snapshot.</summary>
    public static string BuildDryRunScript(BackupSet set, PrivilegeEscalationMode elevation = PrivilegeEscalationMode.None)
    {
        var sb = new StringBuilder();
        sb.Append("set -e\n");
        foreach (BackupRepository repo in set.Repositories)
        {
            sb.Append("set -a; . ").Append(Q(EnvPath(set, repo))).Append("; set +a; export HOME=/root\n");
            foreach (BackupSource source in set.Sources.Where(s => s.Enabled))
            {
                if (IsStreamed(source))
                {
                    DumpPipeline first = DumpPipelines(source, set)[0];
                    if (repo.Engine == BackupEngine.Restic)
                        sb.Append("{ ").Append(first.Command).Append("; } | restic backup --dry-run --stdin --stdin-filename ").Append(Q(first.FileName)).Append(" --tag ").Append(Q(EffectiveTag(set))).Append('\n');
                    else
                        sb.Append("{ ").Append(first.Command).Append("; } | borg create --dry-run --list --stdin-name ").Append(Q(first.FileName)).Append(" ::").Append(Q(set.Name + "-dryrun")).Append(" - 2>&1 || true\n");
                }
                else
                {
                    string pathExpr = source.Kind == BackupSourceKind.Volume ? "$(docker volume inspect --format '{{.Mountpoint}}' " + Q(source.Volume) + ")" : Q(source.Path);
                    if (repo.Engine == BackupEngine.Restic)
                        sb.Append("restic backup --dry-run --tag ").Append(Q(EffectiveTag(set))).Append(' ').Append(pathExpr).Append('\n');
                    else
                        sb.Append("borg create --dry-run --list ::").Append(Q(set.Name + "-dryrun")).Append(' ').Append(pathExpr).Append(" 2>&1 || true\n");
                }
            }
        }

        return PrivilegeElevation.WrapStaged(sb.ToString(), elevation);
    }
}

/// <summary>A streamed source dumped to stdout: file name inside the snapshot and the producing command.</summary>
public sealed record DumpPipeline(string FileName, string Command, string Description);

/// <summary>A parsed snapshot from either engine.</summary>
public sealed record BackupSnapshot(
    string Id,
    DateTimeOffset Time,
    string Host,
    IReadOnlyList<string> Tags,
    long? SizeBytes = null,
    long? FilesNew = null,
    long? FilesChanged = null,
    long? DataAdded = null)
{
    public string ShortId => Id.Length > 8 ? Id[..8] : Id;
}
