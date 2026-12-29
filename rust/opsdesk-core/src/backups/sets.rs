//! Backup sets: validation, warnings, dump commands and the scripts for restic and borg.

use serde_json::{Value, json};

use super::plans::{env_lines, package_install, repository_url};
use super::rules::{distinct, is_database, is_identifier, is_name, is_region, is_schedule, is_unsafe};
use super::{Failure, Result, elevated, int, items, text_of};
use crate::elevation::staged;
use crate::shell_quote;
use crate::text::{base64, has_control, lower};

/// Raise this when scripts that are already on servers have to be replaced. 2: clean-up per source, no cut-off dumps, and
/// containers by name. 3: no empty snapshots of a database that is down, Redis, runs after a crash, and old restic versions.
pub const REVISION: i64 = 3;

const ROOT: &str = "/etc/opsdesk/backup";
pub const STATE: &str = "/var/lib/opsdesk-backup";

/// The credentials of a repository. They stay on the host, so an update without new ones keeps the old lines.
const CREDENTIALS: [&str; 8] = [
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AZURE_ACCOUNT_NAME",
    "AZURE_ACCOUNT_KEY",
    "GOOGLE_PROJECT_ID",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "RESTIC_REST_USERNAME",
    "RESTIC_REST_PASSWORD",
];

pub fn is_restic(value: &Value) -> bool {
    text_of(value, "engine") == "Restic"
}

pub fn has_offsite(set: &Value) -> bool {
    items(set, "repositories").iter().any(|repo| repo["offsite"] == true)
}

pub fn source_name(source: &Value) -> &str {
    match (text_of(source, "name"), text_of(source, "kind")) {
        ("", "Postgres") => "PostgreSQL",
        ("", "MariaDb") => "MariaDB",
        ("", "MySql") => "MySQL",
        ("", "Mongo") => "MongoDB",
        ("", "Redis") => "Redis",
        ("", "Sqlite") => "SQLite",
        ("", "Volume") => text_of(source, "volume"),
        ("", "HostConfig") => "Host configuration",
        ("", _) => text_of(source, "path"),
        (name, _) => name,
    }
}

pub fn repository_name(repo: &Value) -> String {
    match text_of(repo, "name") {
        "" => format!("{} {}", text_of(repo, "kind"), text_of(repo, "location")),
        name => name.to_owned(),
    }
}

fn enabled(set: &Value) -> impl Iterator<Item = &Value> {
    items(set, "sources").iter().filter(|source| source["enabled"] == true)
}

fn retention(set: &Value) -> [i64; 4] {
    ["keepDaily", "keepWeekly", "keepMonthly", "keepYearly"].map(|name| int(set, name))
}

pub fn retention_text(set: &Value) -> String {
    let [daily, weekly, monthly, yearly] = retention(set);
    format!("{daily} daily · {weekly} weekly · {monthly} monthly · {yearly} yearly")
}

fn is_unsafe_here(value: &str) -> bool {
    is_unsafe(value) || value.contains(['<', '>'])
}

pub fn problems(set: &Value) -> Vec<String> {
    let mut errors: Vec<String> = Vec::new();
    let mut check = |valid: bool, message: &str| {
        if !valid {
            errors.push(message.to_owned());
        }
    };
    check(is_name(text_of(set, "name")), "Name must be 1-32 chars: lowercase letters, digits and dashes.");
    check(!text_of(set, "hostName").is_empty(), "Select a host.");
    check(!items(set, "sources").is_empty(), "Add at least one source.");
    check(!items(set, "repositories").is_empty(), "Add at least one repository.");
    check(is_schedule(text_of(set, "schedule")), "Schedule must be a systemd OnCalendar expression, e.g. *-*-* 02:30:00.");
    let keep = retention(set);
    check(keep.iter().all(|count| *count >= 0), "Retention values cannot be negative.");
    check(keep.iter().sum::<i64>() != 0, "Retention needs at least one keep value above zero.");
    check(
        items(set, "repositories").iter().all(|repo| repo["engine"] == set["engine"]),
        "All repositories in a set must use the same engine.",
    );
    items(set, "repositories").iter().for_each(|repo| check_repository(repo, &mut check));
    items(set, "sources").iter().for_each(|source| check_source(source, &mut check));
    for hook in items(set, "hooks") {
        check(!text_of(hook, "command").is_empty(), "A hook has an empty command.");
        check(!has_control(text_of(hook, "command")), "Hook commands cannot contain control characters.");
    }
    distinct(errors)
}

fn check_repository(repo: &Value, check: &mut impl FnMut(bool, &str)) {
    let (kind, location, region) = (text_of(repo, "kind"), text_of(repo, "location"), text_of(repo, "region"));
    if location.trim().is_empty() {
        check(false, "Repository location is required.");
    } else if is_unsafe_here(location) {
        check(false, "Repository location contains unsupported characters.");
    } else {
        check(kind != "Local" || location.starts_with('/'), "A local repository path must be absolute.");
        let ssh = matches!(kind, "Sftp" | "BorgSsh");
        check(!ssh || location.contains(':'), "An SSH repository looks like user@host:/path.");
    }
    check(!is_unsafe_here(text_of(repo, "endpoint")), "Repository endpoint contains unsupported characters.");
    check(region.is_empty() || is_region(region), "Region looks like eu-west-2.");
    let borg = text_of(repo, "engine") == "Borg";
    check(!borg || !matches!(kind, "S3" | "Azure" | "Gcs" | "Rest" | "Rclone"), "Borg supports local and SSH repositories only.");
    check(borg || kind != "BorgSsh", "A Borg SSH repository needs the borg engine. Choose SFTP / SSH for restic.");
}

fn check_source(source: &Value, check: &mut impl FnMut(bool, &str)) {
    let text = |name: &str| text_of(source, name);
    let (kind, name) = (text("kind"), source_name(source));
    let (container, database, volume, path) = (text("container"), text("database"), text("volume"), text("path"));
    check(kind != "Volume" || !volume.is_empty(), "A volume source needs a volume name.");
    check(kind != "Path" || path.starts_with('/'), &format!("Path source '{name}' needs an absolute path."));
    check(kind != "Sqlite" || path.starts_with('/'), "SQLite needs an absolute database file path.");
    // In a container the database's own variables name it; on the host itself nothing does.
    let named = !matches!(kind, "Postgres" | "MariaDb" | "MySql") || !container.is_empty() || !database.is_empty();
    check(named, &format!("Enter the database name for '{name}': it runs on the host itself, not in a container."));
    check(container.is_empty() || is_identifier(container), &format!("Container '{container}' is not a valid name."));
    check(database.is_empty() || is_database(database), &format!("Database '{database}' is not a valid name."));
    check(volume.is_empty() || is_identifier(volume), &format!("Volume '{volume}' is not a valid name."));
    check(!has_control(path), "Path contains control characters.");
    check(!is_unsafe_here(text("endpoint")), &format!("Endpoint of '{name}' contains unsupported characters."));
}

fn require(set: &Value) -> Result<()> {
    let errors = problems(set);
    if errors.is_empty() { Ok(()) } else { Err(Failure::argument("set", &format!("Invalid backup set: {}", errors.join(" ")))) }
}

/// Design advice that does not stop an installation.
pub fn warnings(set: &Value) -> Vec<&'static str> {
    let repositories = items(set, "repositories");
    let on_host = |repo: &Value| text_of(repo, "kind") == "Local" && repo["storageHostId"] == set["hostId"];
    [
        (repositories.is_empty(), "No repository yet. A backup needs at least one."),
        (repositories.len() == 1, "Only one repository. 3-2-1 recommends two, with at least one off-site."),
        (
            !repositories.is_empty() && !has_offsite(set),
            "No off-site repository: a fire, theft or ransomware event can take the source and the backup together.",
        ),
        (text_of(set, "engine") == "Borg" && repositories.iter().any(on_host), "The local repository is on the protected host."),
        (set["checkWeekly"] != true, "Repository checks are off. Bit rot and incomplete uploads can go unnoticed."),
    ]
    .into_iter()
    .filter_map(|(applies, text)| applies.then_some(text))
    .collect()
}

/// A command that writes one stream to stdout, and its file name inside the snapshot.
pub struct Dump {
    pub file: String,
    pub command: String,
    description: &'static str,
}

impl Dump {
    pub fn json(&self) -> Value {
        json!({ "fileName": self.file, "command": self.command, "description": self.description })
    }
}

/// Database and configuration sources are streamed; paths and volumes are backed up as files.
pub fn is_streamed(source: &Value) -> bool {
    matches!(text_of(source, "kind"), "Postgres" | "MariaDb" | "MySql" | "Mongo" | "Redis" | "Sqlite" | "HostConfig")
}

/// A container that only sets a password uses these names, just like the image does.
pub const POSTGRES_USER: &str = "\"${POSTGRES_USER:-postgres}\"";
pub const POSTGRES_DB: &str = "\"${POSTGRES_DB:-${POSTGRES_USER:-postgres}}\"";
/// PostgreSQL on the host itself only lets its own account in.
pub const POSTGRES_PEER: &str = "runuser -u postgres -- ";
pub const MYSQL_PASSWORD: &str = "pw=\"${MYSQL_ROOT_PASSWORD:-${MARIADB_ROOT_PASSWORD:-}}\"; ";
const MONGO_DUMP: &str = "if [ -n \"${MONGO_INITDB_ROOT_USERNAME:-}\" ]; then \
    umask 077; cfg=$(mktemp); printf 'password: %s\\n' \"$MONGO_INITDB_ROOT_PASSWORD\" > \"$cfg\"; trap 'rm -f \"$cfg\"' EXIT; \
    mongodump --archive --gzip --username \"$MONGO_INITDB_ROOT_USERNAME\" --config \"$cfg\" --authenticationDatabase admin; \
    else mongodump --archive --gzip; fi";
/// Through a file, because redis-cli reports a failure when it writes the dump to a pipe.
const REDIS_DUMP: &str = "umask 077; cli=$(command -v redis-cli || command -v valkey-cli); copy=$(mktemp); \
    [ -z \"${REDIS_PASSWORD:-}\" ] || export REDISCLI_AUTH=\"$REDIS_PASSWORD\"; \
    \"$cli\" --rdb \"$copy\" >&2 && [ -s \"$copy\" ] && cat \"$copy\"; rc=$?; rm -f \"$copy\"; exit $rc";

/// The streams of one source, in snapshot order.
pub fn dumps(source: &Value, set: &Value) -> Vec<Dump> {
    let (container, database) = (text_of(source, "container"), text_of(source, "database"));
    // Inside a container the command runs in its shell, where the database's own variables are set.
    let run = |inside: &str, native: &str| match container {
        "" => native.to_owned(),
        container => format!("docker exec {} sh -c {}", shell_quote(container), shell_quote(inside)),
    };
    let dump = |suffix: &str, command: String, description| Dump { file: dump_name(set, source, suffix), command, description };
    match text_of(source, "kind") {
        "Postgres" => {
            let db = if database.is_empty() { POSTGRES_DB.to_owned() } else { shell_quote(database) };
            let globals = "pg_dumpall --globals-only";
            vec![
                dump(
                    "dump",
                    run(&format!("exec pg_dump -U {POSTGRES_USER} -Fc -d {db}"), &format!("{POSTGRES_PEER}pg_dump -Fc -d {db}")),
                    "PostgreSQL logical dump (custom format)",
                ),
                dump(
                    "globals.sql",
                    run(&format!("exec {globals} -U {POSTGRES_USER}"), &format!("{POSTGRES_PEER}{globals}")),
                    "PostgreSQL roles and tablespaces",
                ),
            ]
        }
        "MariaDb" | "MySql" => {
            // MariaDB 11 images no longer have mysqldump, and MySQL images never had mariadb-dump.
            let command = format!(
                "{MYSQL_PASSWORD}MYSQL_PWD=\"$pw\" \"$(command -v mariadb-dump || command -v mysqldump)\" \
                 -uroot --single-transaction --quick --routines --triggers --events --databases {}",
                if database.is_empty() { "\"${MYSQL_DATABASE:-$MARIADB_DATABASE}\"".to_owned() } else { shell_quote(database) }
            );
            let command = run(&command, &command);
            vec![dump("sql", command, "MySQL/MariaDB logical dump")]
        }
        "Mongo" => vec![dump("archive.gz", run(MONGO_DUMP, MONGO_DUMP), "MongoDB archive")],
        "Redis" => vec![dump("dump.rdb", run(REDIS_DUMP, REDIS_DUMP), "Redis RDB snapshot")],
        "Sqlite" => {
            // SQLite cannot write a database to a pipe, so the copy goes through a temporary file.
            let command = format!(
                "copy=$(mktemp) && sqlite3 {} \".backup '$copy'\" && cat \"$copy\"; rc=$?; rm -f \"$copy\"; (exit $rc)",
                shell_quote(text_of(source, "path"))
            );
            vec![dump("sqlite", run(&command, &command), "SQLite online backup")]
        }
        "HostConfig" => vec![
            dump(
                "etc.tar.gz",
                // tar fails when it is given a folder that is not there. Status 1 only means that a file changed.
                "tar -C / --warning=no-file-changed -czf - $(cd / && ls -d etc var/spool/cron 2>/dev/null) || { rc=$?; [ \"$rc\" -eq 1 ] || exit \"$rc\"; }".to_owned(),
                "Host configuration (/etc, cron, systemd drop-ins)",
            ),
            dump(
                "packages.txt",
                "(dpkg --get-selections 2>/dev/null || rpm -qa 2>/dev/null || apk info 2>/dev/null || pacman -Q 2>/dev/null || true) | sort".to_owned(),
                "Installed package list",
            ),
        ],
        _ => Vec::new(),
    }
}

/// Flat, because restic 0.18 cannot create parent folders for --stdin-filename.
fn dump_name(set: &Value, source: &Value, suffix: &str) -> String {
    let kind = lower(text_of(source, "kind"));
    let name = match text_of(source, "name") {
        "" => kind.clone(),
        name => slug(name),
    };
    format!("db-{}-{}-{kind}-{name}.{suffix}", slug(text_of(set, "name")), slug(text_of(set, "hostName")))
}

fn slug(value: &str) -> String {
    // One dash per UTF-16 unit, so names keep the length they always had.
    let mut text = String::with_capacity(value.len());
    for c in value.chars() {
        if c.is_ascii_alphanumeric() || "._-".contains(c) {
            text.push(c);
        } else {
            text.push_str(&"-".repeat(c.len_utf16()));
        }
    }
    match text.trim_matches('-') {
        "" => "item".to_owned(),
        text => text.to_owned(),
    }
}

/// `/etc/opsdesk/backup/<set>/<first 8 characters of the repository id>.<extension>`
fn repository_file(set: &Value, repo: &Value, extension: &str) -> String {
    let id = text_of(repo, "id");
    format!("{ROOT}/{}/{}.{extension}", text_of(set, "name"), id.get(..8).unwrap_or(id))
}

pub fn env_path(set: &Value, repo: &Value) -> String {
    repository_file(set, repo, "env")
}

fn script_path(set: &Value) -> String {
    format!("{ROOT}/{}/backup.sh", text_of(set, "name"))
}

fn unit_name(set: &Value) -> String {
    format!("opsdesk-set-{}", text_of(set, "name"))
}

/// Loads a repository's address, password file and credentials into the environment.
pub fn environment(set: &Value, repo: &Value) -> String {
    format!("set -a; . {}; set +a; export HOME=/root; ", shell_quote(&env_path(set, repo)))
}

pub fn tag(set: &Value) -> String {
    shell_quote(&format!("opsdesk-{}", text_of(set, "name")))
}

fn compression(set: &Value) -> &str {
    match text_of(set, "compression") {
        "" if text_of(set, "engine") == "Borg" => "zstd,6",
        "" => "auto",
        value => value,
    }
}

/// Hosts with only Podman understand the same commands.
pub const PODMAN: &str = "command -v docker >/dev/null 2>&1 || docker(){ podman \"$@\"; }";

/// What a script starts a repository with: its address and credentials, and nothing of the one before it.
fn load(set: &Value, repo: &Value) -> String {
    let forget = if is_restic(repo) { format!("unset {} AWS_DEFAULT_REGION; ", CREDENTIALS.join(" ")) } else { String::new() };
    format!("{forget}set -a; . {}; set +a", shell_quote(&env_path(set, repo)))
}

/// Keeps a dump only when all of it arrived: a cut-off dump must never be the newest snapshot. The text it gets ends
/// with the exit codes of the dump and of the backup tool. restic also saves a snapshot, without the file, when it reports
/// that it got nothing.
const KEEP_RESTIC: &str = r#"keep_stream(){
  local codes=${1##*$'\n'} id; printf '%s' "${1%"$codes"}"
  [ "$codes" != '0 0' ] || return 0
  id=$(printf '%s' "$1" | sed -n 's/^snapshot \([0-9a-f]*\) saved.*/\1/p')
  [ -z "$id" ] || { echo 'The dump is not complete, so its snapshot is removed.' >&2; restic forget "$id" >&2; }
  return 1
}
"#;
/// Borg ends with 1 for a warning, such as a file that changed while it was read.
const KEEP_BORG: &str = r#"keep_stream(){
  local codes=${1##*$'\n'}; printf '%s' "${1%"$codes"}"
  [ "${codes#* }" -le 1 ] || return 1
  [ "${codes% *}" != 0 ] || return 0
  echo 'The dump stopped early, so its archive is removed.' >&2
  borg delete "::$2" >&2
  return 1
}
"#;

/// Removes what a crash left behind. A lock of a restic that still runs stays.
pub const UNLOCK: &str = "restic unlock >/dev/null 2>&1 || true";

fn hooks(set: &Value, when: &str, on_failure: &str) -> String {
    let hooks = items(set, "hooks").iter().filter(|hook| text_of(hook, "when") == when);
    hooks.map(|hook| format!("bash -c {} || {{ {on_failure}; }}\n", shell_quote(text_of(hook, "command")))).collect()
}

/// The script that the systemd service runs on the host.
pub fn backup_script(set: &Value) -> Result<String> {
    require(set)?;
    let name = text_of(set, "name");
    let mut script = format!(
        r#"#!/bin/bash
# Managed by OpsDesk. Changes are overwritten when the set is re-installed.
set -uo pipefail
umask 077
export HOME=/root
STARTED=$(date +%s)
RESULT=success
FINISHED=
AFTER=
{podman}
REPO_JSON=""
SUCCEEDED=0
HELD=()
STATE={state}
mkdir -p {root}
save_status(){{ local fin; fin=$(date +%s); printf '{{"set":"%s","started":%s,"finished":%s,"result":"%s","repositories":[%s]}}\n' {name} "$STARTED" "$fin" "$RESULT" "$REPO_JSON" > "$STATE.tmp" && mv "$STATE.tmp" "$STATE"; }}
release(){{ [ "${{#HELD[@]}}" -eq 0 ] || "${{HELD[@]}}" >/dev/null 2>&1 || true; HELD=(); }}
# True when the last time is longer ago than this many minutes. The first time counts from now.
due(){{ local f={root}/{name}."$1"; [ -e "$f" ] || {{ touch "$f"; return 1; }}; [ -z "$(find "$f" -mmin -"$2")" ]; }}
done_now(){{ touch {root}/{name}."$1"; }}
{keep}after(){{ [ -n "$AFTER" ] || return 0; AFTER=
{after}}}
# Also when the run is cut short, by a restart for example: then it did not succeed.
trap '[ -n "$FINISHED" ] || RESULT=failed; release; after; save_status' EXIT
"#,
        podman = PODMAN,
        state = shell_quote(&format!("{STATE}/{name}.json")),
        root = shell_quote(STATE),
        name = shell_quote(name),
        keep = if is_restic(set) { KEEP_RESTIC } else { KEEP_BORG },
        after = hooks(set, "PostBackup", "echo 'post-backup hook failed' >&2; [ \"$RESULT\" = failed ] || RESULT=partial") + ":\n",
    );
    // From here on the commands for afterwards run, whatever happens: they undo what these did.
    script += "AFTER=1\n";
    script += &hooks(set, "PreBackup", "echo 'pre-backup hook failed' >&2; exit 1");
    let repositories = items(set, "repositories");
    for (index, repo) in repositories.iter().enumerate() {
        let repository = repository_name(repo);
        script += &format!(
            "run_repo_{}(){{\n  {}\n  local repo_ok=1 checked=\n{}",
            index + 1,
            load(set, repo),
            if is_restic(repo) { format!("  {UNLOCK}\n") } else { String::new() }
        );
        for source in enabled(set) {
            script += &format!("  echo {}\n", shell_quote(&format!("== {} → {repository} ==", source_name(source))));
            script += &source_lines(set, source, repo);
        }
        script += &maintenance(set, repo);
        script += &format!(
            "  local ok=true\n  if [ \"$repo_ok\" -eq 1 ]; then SUCCEEDED=$((SUCCEEDED+1)); else ok=false; fi\n  \
             REPO_JSON=\"$REPO_JSON\"{}\"$ok$checked}}\"\n  \
             [ \"$repo_ok\" -eq 1 ]\n}}\n",
            shell_quote(&format!("{}{{\"name\":{},\"ok\":", if index == 0 { "" } else { "," }, Value::from(repository))),
        );
    }
    for index in 1..=repositories.len() {
        script += &format!("run_repo_{index} || {{ RESULT=partial; }}\n");
    }
    script += "[ \"$SUCCEEDED\" -gt 0 ] || RESULT=failed\n";
    script += "after\nFINISHED=1\n[ \"$RESULT\" = success ] || exit 1\nexit 0\n";
    Ok(script)
}

fn excludes(source: &Value) -> String {
    let lines = text_of(source, "excludes").split(['\n', '\r']).map(str::trim).filter(|line| !line.is_empty());
    lines.map(|line| format!(" --exclude {}", shell_quote(line))).collect()
}

/// One source into one repository.
fn source_lines(set: &Value, source: &Value, repo: &Value) -> String {
    let restic = is_restic(repo);
    let labels = format!(
        "--tag {} --tag {} --host {}",
        tag(set),
        shell_quote(&format!("src-{}", lower(text_of(source, "kind")))),
        shell_quote(text_of(set, "hostName"))
    );
    let borg = format!("borg create --stats --compression {}", shell_quote(compression(set)));
    let archive = |index| format!("{}\"$ARCHIVE\"", shell_quote(&archive_prefix(set, source, index)));
    let stamp = "  ARCHIVE=\"$(date -u +%Y%m%dT%H%M%SZ)\"\n";
    if is_streamed(source) {
        let line = |(index, dump): (usize, Dump)| {
            let archive = archive(index);
            let (command, file) = (dump.command, shell_quote(&dump.file));
            let codes = "2>&1; echo \"${PIPESTATUS[*]}\"";
            if restic {
                format!(
                    "  keep_stream \"$({{ {command}; }} | restic backup --stdin --stdin-filename {file} {labels} {codes})\" || repo_ok=0\n"
                )
            } else {
                format!(
                    "{stamp}  keep_stream \"$({{ {command}; }} | {borg} --stdin-name {file} ::{archive} - {codes})\" {archive} || repo_ok=0\n"
                )
            }
        };
        return dumps(source, set).into_iter().enumerate().map(line).collect();
    }

    let excludes = excludes(source);
    let save = |path: &str| {
        if restic {
            format!("  restic backup {labels}{excludes} {path} || repo_ok=0\n")
        } else {
            // 1 is a warning, such as a file that changed while it was read.
            format!("{stamp}  {borg}{excludes} ::{} {path}; [ $? -le 1 ] || repo_ok=0\n", archive(0))
        }
    };
    if text_of(source, "kind") != "Volume" {
        let path = shell_quote(text_of(source, "path"));
        // restic and borg would save the link itself and nothing that is behind it.
        return format!(
            "  if [ -L {path} ]; then\n    echo {path}\" is only a link to $(readlink -f {path}), so nothing was saved. Choose that folder in the backup set instead.\" >&2; repo_ok=0\n  \
             else\n{}  fi\n",
            save(&path)
        );
    }

    let (volume, container) = (text_of(source, "volume"), text_of(source, "container"));
    let pause = match text_of(source, "volumeHook") {
        "Pause" if !container.is_empty() => Some(("pause", "unpause")),
        "Stop" if !container.is_empty() => Some(("stop", "start")),
        _ => None,
    };
    let container = shell_quote(container);
    // The container goes on as soon as its data is read, or when the script ends early.
    let (hold, release) = pause.map_or((String::new(), ""), |(hold, release)| {
        (format!("  docker {hold} {container} >/dev/null 2>&1 && HELD=(docker {release} {container})\n"), "  release\n")
    });
    // Docker only mounts a network drive or another folder while a container uses it. Otherwise the volume looks empty.
    let device = volume_device(volume);
    let unmounted = "is only there while its container runs, so nothing was saved. Do not let the backup stop the container.";
    format!(
        "  if OPSDESK_PATH=$({}); then\n{hold}  if [ -n \"$({device})\" ] && ! mountpoint -q \"$OPSDESK_PATH\"; then\n    \
         echo 'Volume {volume} {unmounted}' >&2; repo_ok=0\n  else\n{}  fi\n{release}  else\n    echo 'Volume not found: {volume}' >&2; repo_ok=0\n  fi\n",
        volume_path(volume),
        save("\"$OPSDESK_PATH\"")
    )
}

/// Prints the drive or folder that Docker mounts as this volume, if it is one.
pub fn volume_device(volume: &str) -> String {
    format!("docker volume inspect --format '{{{{with .Options}}}}{{{{.device}}}}{{{{end}}}}' {}", shell_quote(volume))
}

/// Prints where a volume is on the host.
pub fn volume_path(volume: &str) -> String {
    format!("docker volume inspect --format '{{{{.Mountpoint}}}}' {}", shell_quote(volume))
}

/// Borg archives are called `<set>-<source>-<time>`; the second stream of a source gets a number of its own.
pub fn archive_prefix(set: &Value, source: &Value, index: usize) -> String {
    let number = if index == 0 { String::new() } else { format!("{}-", index + 1) };
    format!("{}-{}-{number}", text_of(set, "name"), slug(source_name(source)))
}

/// Prints the status files of the named sets, one line of JSON each.
pub fn status_command(names: &[&str]) -> String {
    let files: Vec<String> = names.iter().map(|name| shell_quote(&format!("{STATE}/{name}.json"))).collect();
    format!("for f in {}; do [ -f \"$f\" ] && cat \"$f\"; done; true", files.join(" "))
}

/// The times in borg archive names, as a pattern.
pub const ANY_TIME: &str = "????????T??????Z";

/// Retention, then pruning and a check once a week and a full check once a month, counted from the last time: a set that
/// only runs on Mondays would never reach a fixed day.
fn maintenance(set: &Value, repo: &Value) -> String {
    const WEEK: i64 = 13 * 12 * 60;
    const MONTH: i64 = 59 * 12 * 60;
    let [daily, weekly, monthly, yearly] = retention(set);
    let keep = format!("--keep-daily {daily} --keep-weekly {weekly} --keep-monthly {monthly} --keep-yearly {yearly}");
    let id = text_of(repo, "id");
    let stamp = |what: &str| shell_quote(&format!("{}.{what}", id.get(..8).unwrap_or(id)));
    let (prune, weekly_check, full_check);
    let mut lines = String::new();
    if is_restic(repo) {
        (weekly_check, full_check) = ("restic check --read-data-subset=5%", "restic check --read-data");
        prune = "restic prune --max-unused 10%".to_owned();
        // Per host and path, so every source and every dump has a history of its own.
        let host = shell_quote(text_of(set, "hostName"));
        lines += &format!("  restic forget --tag {} --host {host} --group-by host,paths {keep} || repo_ok=0\n", tag(set));
    } else {
        (weekly_check, full_check) = ("borg check", "borg check --verify-data");
        // Without a pattern borg counts all archives together, and only the last source of each day would stay.
        let series = enabled(set).flat_map(|source| {
            let streams = if is_streamed(source) { dumps(source, set).len() } else { 1 };
            (0..streams).map(|index| shell_quote(&(archive_prefix(set, source, index) + ANY_TIME))).collect::<Vec<_>>()
        });
        prune = series.map(|series| format!("borg prune --glob-archives {series} {keep} && ")).collect::<String>() + "borg compact";
    }
    if !is_restic(repo) || set["pruneWeekly"] == true {
        let stamp = stamp("prune");
        lines += &format!("  if due {stamp} {WEEK}; then if {prune}; then done_now {stamp}; else repo_ok=0; fi; fi\n");
    }
    let check = |command: &str, stamps: &[&str]| {
        let done: String = stamps.iter().map(|what| format!("done_now {}; ", stamp(what))).collect();
        format!("if {command}; then checked=',\"checked\":true'; {done}else checked=',\"checked\":false'; repo_ok=0; fi")
    };
    let (full, some) = (set["fullCheckMonthly"] == true, set["checkWeekly"] == true);
    let some_check = format!("if due {} {WEEK}; then {}; ", stamp("check"), check(weekly_check, &["check"]));
    let full_check = format!("if due {} {MONTH}; then {}; ", stamp("full"), check(full_check, &["full", "check"]));
    lines += &match (full, some) {
        (true, true) => format!("  {full_check}el{some_check}fi\n"),
        (true, false) => format!("  {full_check}fi\n"),
        (false, true) => format!("  {some_check}fi\n"),
        (false, false) => String::new(),
    };
    lines
}

/// `credentials` holds `password`, `accessKey` and `secretKey`.
pub fn env_file(set: &Value, repo: &Value, credentials: &Value) -> String {
    let (access, secret) = (text_of(credentials, "accessKey"), text_of(credentials, "secretKey"));
    let password = repository_file(set, repo, "pass");
    if !is_restic(repo) {
        let command = format!("cat {}", shell_quote(&password));
        return env_lines(&[("BORG_REPO", text_of(repo, "location").trim()), ("BORG_PASSCOMMAND", &command)])
            + "BORG_RELOCATED_REPO_ACCESS_IS_OK=no\nBORG_UNKNOWN_UNENCRYPTED_REPO_ACCESS_IS_OK=no\n"
            // Without this borg tells its own machine by a network address, which can change. Then it leaves the lock of a crash.
            + "BORG_HOST_ID=\"$(uname -n)-$(cat /etc/machine-id 2>/dev/null || true)\"\n";
    }
    let (url, region) = (repository_url(repo), text_of(repo, "region"));
    let mut values = vec![("RESTIC_REPOSITORY", url.as_str()), ("RESTIC_PASSWORD_FILE", &password)];
    match text_of(repo, "kind") {
        "S3" => {
            values.extend([("AWS_ACCESS_KEY_ID", access), ("AWS_SECRET_ACCESS_KEY", secret)]);
            if !region.is_empty() {
                values.push(("AWS_DEFAULT_REGION", region));
            }
        }
        "Azure" => values.extend([("AZURE_ACCOUNT_NAME", access), ("AZURE_ACCOUNT_KEY", secret)]),
        "Gcs" => values.extend([("GOOGLE_PROJECT_ID", access), ("GOOGLE_APPLICATION_CREDENTIALS", secret)]),
        "Rest" if !access.is_empty() => {
            values.extend([("RESTIC_REST_USERNAME", access), ("RESTIC_REST_PASSWORD", secret)]); // allowlist: variable names
        }
        _ => {}
    }
    env_lines(&values)
}

pub fn service_unit(set: &Value) -> String {
    format!(
        "[Unit]\nDescription={} backup set {} (OpsDesk)\n\
         Wants=network-online.target\nAfter=network-online.target docker.service\n\n\
         [Service]\nType=oneshot\nExecStart={}\nNice=10\nIOSchedulingClass=idle\nTimeoutStartSec=12h\n",
        if is_restic(set) { "restic" } else { "borg" },
        text_of(set, "name"),
        script_path(set)
    )
}

pub fn timer_unit(set: &Value) -> String {
    format!(
        "[Unit]\nDescription=Schedule for OpsDesk backup set {}\n\n\
         [Timer]\nOnCalendar={}\nPersistent=true\nRandomizedDelaySec=300\n\n\
         [Install]\nWantedBy=timers.target\n",
        text_of(set, "name"),
        text_of(set, "schedule")
    )
}

/// What the confirmation screen shows; holds no secret.
pub fn preview(set: &Value) -> String {
    let name = text_of(set, "name");
    let sources: Vec<&str> = enabled(set).map(source_name).collect();
    let on = |name: &str, yes: &'static str, no: &'static str| if set[name] == true { yes } else { no };
    let mut text = format!(
        "Engine      : {}\nWhere       : {}\nSchedule    : OnCalendar={}\nSources     : {}\nRepositories:\n",
        text_of(set, "engine"),
        if text_of(set, "runLocation") == "Host" { "Scheduled on the host (systemd timer)" } else { "Run from OpsDesk" },
        text_of(set, "schedule"),
        sources.join(", ")
    );
    for repo in items(set, "repositories") {
        let place = if repo["offsite"] == true { "off-site" } else { "local" };
        text += &format!("  - {} · {} · {place}\n", repository_name(repo), repository_url(repo));
    }
    text += &format!(
        "Retention   : {}\nChecks      : {}{}\nCompression : {}\nFiles       :\n",
        retention_text(set),
        on("checkWeekly", "weekly 5% data subset", "off"),
        on("fullCheckMonthly", " + monthly full", ""),
        compression(set)
    );
    let mut file = |mode: &str, path: String, description: String| text += &format!("  {mode} {path} — {description}\n");
    let unit = format!("/etc/systemd/system/{}", unit_name(set));
    file("700", script_path(set), "Backup script (sources, retention, checks)".to_owned());
    file("700", format!("{ROOT}/{name}/"), "Config directory".to_owned());
    file("644", format!("{unit}.service"), "systemd service".to_owned());
    file("644", format!("{unit}.timer"), "systemd timer".to_owned());
    file("644", format!("{STATE}/{name}.json"), "Last-run status (read by OpsDesk)".to_owned());
    for repo in items(set, "repositories") {
        let repository = repository_name(repo);
        file("600", repository_file(set, repo, "pass"), format!("Repository password for {repository}"));
        file("600", env_path(set, repo), format!("Repository environment and cloud credentials for {repository}"));
    }
    text + &warnings(set).iter().map(|warning| format!("WARNING: {warning}\n")).collect::<String>()
}

fn write(path: &str, content: &str, mode: &str) -> String {
    let path = shell_quote(path);
    format!("install -m {mode} /dev/null {path} && printf '%s' '{}' | base64 -d > {path}\n", base64(content.as_bytes()))
}

/// Makes a restic repository, or opens the one that is there. In this order, because restic tries to open a bucket that
/// does not exist yet for 15 minutes. It never writes over a repository.
pub fn open_or_create(known: &str) -> String {
    format!(
        "made=$(timeout 180 restic init 2>&1) && printf '%s\\n' \"$made\" || {{ timeout 120 restic cat config >/dev/null 2>&1 && {known}; }} || \
         {{ printf '%s\\n' \"$made\" >&2; echo 'The repository does not open: check its address, keys and password.' >&2; exit 1; }}"
    )
}

/// Installs the set. Secrets go into root-only files. With `preserve`, a repository without new credentials keeps the ones it
/// has. Nothing changes when a repository does not open: the old password may be the only copy there is.
pub fn install_script(args: &Value) -> Result<String> {
    let (set, preserve) = (&args["set"], args["preserve"] == true);
    require(set)?;
    let echo = |text: &str| text.replace('\'', "'\\''");
    let (tool, package) = if is_restic(set) { ("restic", "restic") } else { ("borg", "borgbackup") };
    let missing = if args["installTool"] == true {
        package_install(package, true)
    } else {
        format!("echo '{tool} is not installed on this host'; exit 1")
    };
    let folder = shell_quote(&format!("{ROOT}/{}", text_of(set, "name")));
    let before = shell_quote(&format!("{ROOT}/.{}.before", text_of(set, "name")));
    let mut script = format!(
        "set -e\ncommand -v {tool} >/dev/null 2>&1 || {{ {missing}; }}\ninstall -d -m 700 {root} {state}\nrm -rf {before}\n\
         undo(){{ rc=$?; if [ \"$rc\" -ne 0 ] && [ -d {before} ]; then rm -rf {folder}; mv {before} {folder}; \
         echo 'Nothing was changed: the settings from before are back.' >&2; fi; rm -rf {before}; }}\n\
         trap undo EXIT\n[ ! -d {folder} ] || cp -a {folder} {before}\ninstall -d -m 700 {folder}\n",
        root = shell_quote(ROOT),
        state = shell_quote(STATE)
    );
    for repo in items(set, "repositories") {
        let secret = &args["credentials"][text_of(repo, "id")];
        let pass = repository_file(set, repo, "pass");
        let password = text_of(secret, "password");
        if !password.is_empty() {
            script += &write(&pass, &format!("{password}\n"), "600");
        } else {
            script += &format!(
                "if [ ! -s {file} ]; then (umask 077; openssl rand -base64 33 > {file}); echo '=== NEW REPOSITORY PASSWORD: {} ==='; \
                 echo 'Stored root-only in {}. Copy it somewhere safe: without it the backups cannot be restored.'; fi\n",
                echo(&repository_name(repo)),
                echo(&pass),
                file = shell_quote(&pass)
            );
        }
        let env = env_path(set, repo);
        let keep = preserve && is_restic(repo) && text_of(secret, "accessKey").is_empty();
        if keep {
            let names = CREDENTIALS.join("|");
            script += &format!("KEPT=$(grep -E '^({names})=' {} 2>/dev/null || true)\n", shell_quote(&env));
        }
        script += &write(&env, &env_file(set, repo, secret), "600");
        if keep {
            script += &format!("[ -z \"$KEPT\" ] || printf '%s\\n' \"$KEPT\" >> {}\n", shell_quote(&env));
        }
    }
    for repo in items(set, "repositories") {
        let known = format!("echo 'Repository {} already initialised.'", echo(&repository_name(repo)));
        let open = if is_restic(repo) { open_or_create(&known) } else { format!("borg list >/dev/null 2>&1 && {known} || borg init --encryption=repokey-blake2") };
        script += &format!("( {}{open} )\n", environment(set, repo));
    }
    let unit = unit_name(set);
    script += &write(&script_path(set), &backup_script(set)?, "700");
    script += &write(&format!("/etc/systemd/system/{unit}.service"), &service_unit(set), "644");
    script += &write(&format!("/etc/systemd/system/{unit}.timer"), &timer_unit(set), "644");
    script += "systemctl daemon-reload\n";
    let timer = shell_quote(&format!("{unit}.timer"));
    script += &if text_of(set, "runLocation") == "OpsDesk" {
        format!("systemctl disable --now {timer} 2>/dev/null || true\necho 'Backup set installed. It runs only when you start it from OpsDesk.'\n")
    } else {
        format!(
            "systemctl enable --now {timer}\n\
             echo 'Backup set installed. The first run starts at the next schedule; use “Back up now” to run it immediately.'\n"
        )
    };
    Ok(staged(&script))
}

/// Shows what would be included, without writing a snapshot.
pub fn dry_run_script(set: &Value) -> String {
    let mut script = format!("set -eo pipefail\n{PODMAN}\n");
    if is_restic(set) {
        let old = "echo 'The restic on this server is older than 0.13 and cannot show a preview. Backups do work.'; exit 0";
        script += &format!("restic backup --help 2>&1 | grep -e --dry-run >/dev/null || {{ {old}; }}\n");
    }
    let archive = shell_quote(&format!("{}-dryrun", text_of(set, "name")));
    for repo in items(set, "repositories") {
        script += &format!("{}; export HOME=/root\n", load(set, repo));
        for source in enabled(set) {
            script += &match (dumps(source, set).first(), is_restic(repo)) {
                (Some(Dump { file, command, .. }), true) => format!(
                    "{{ {command}; }} | restic backup --dry-run --stdin --stdin-filename {} --tag {}\n",
                    shell_quote(file),
                    tag(set)
                ),
                (Some(Dump { file, command, .. }), false) => format!(
                    "{{ {command}; }} | borg create --dry-run --list --stdin-name {} ::{archive} - 2>&1 || true\n",
                    shell_quote(file)
                ),
                (None, restic) => {
                    let path = if text_of(source, "kind") == "Volume" {
                        format!("\"$({})\"", volume_path(text_of(source, "volume")))
                    } else {
                        shell_quote(text_of(source, "path"))
                    };
                    if restic {
                        format!("restic backup --dry-run --tag {}{} {path}\n", tag(set), excludes(source))
                    } else {
                        format!("borg create --dry-run --list{} ::{archive} {path} 2>&1 || true\n", excludes(source))
                    }
                }
            };
        }
    }
    staged(&script)
}

/// A command for an installed set: its schedule, or one of its repositories.
pub fn command(args: &Value) -> Result<String> {
    let (set, repo) = (&args["set"], &args["repo"]);
    let quoted = |name: &str| shell_quote(text_of(args, name));
    let unit = unit_name(set);
    let command = match (text_of(args, "command"), is_restic(repo)) {
        ("remove", _) => {
            let command = format!(
                "systemctl disable --now {}.timer 2>&1; rm -f /etc/systemd/system/{unit}.service /etc/systemd/system/{unit}.timer; \
                 systemctl daemon-reload; echo 'Schedule removed. Repository data, passwords and config in {ROOT}/{} were kept.'",
                shell_quote(&unit),
                text_of(set, "name")
            );
            return Ok(elevated(&command, args));
        }
        ("run", _) => {
            let unit = shell_quote(&unit);
            // The journal matters most when the run failed.
            let command = format!("systemctl start {unit}.service; rc=$?; journalctl -u {unit}.service -n 30 --no-pager; exit $rc");
            return Ok(elevated(&command, args));
        }
        ("snapshots", true) => "restic snapshots --json 2>&1".to_owned(),
        ("snapshots", false) => "borg list --json 2>&1".to_owned(),
        ("check", true) => format!("restic check --read-data{}", if args["full"] == true { "" } else { "-subset=5%" }),
        ("check", false) => format!("borg check{}", if args["full"] == true { " --verify-data" } else { "" }),
        ("unlock", true) => "restic unlock".to_owned(),
        ("unlock", false) => "borg break-lock".to_owned(),
        ("forget", _) if text_of(args, "snapshotId").is_empty() => {
            return Err(Failure::argument("snapshotId", "Snapshot id is required."));
        }
        ("forget", true) => format!("restic forget {} && restic prune", quoted("snapshotId")),
        ("forget", false) => format!("borg delete ::{} && borg compact", quoted("snapshotId")),
        ("diff", true) => format!("restic diff {} {}", quoted("fromId"), quoted("toId")),
        ("diff", false) => format!("borg diff ::{} ::{}", quoted("fromId"), quoted("toId")),
        ("list", true) => format!("restic ls {} --json {}", quoted("snapshotId"), quoted("path")),
        ("list", false) => format!("borg list ::{} --json-lines", quoted("snapshotId")),
        (other, _) => return Err(Failure::operation(&format!("Unknown set command '{other}'."))),
    };
    Ok(elevated(&(environment(set, repo) + &command), args))
}
