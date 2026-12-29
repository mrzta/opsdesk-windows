//! Single restic plans: a script, an environment file and a systemd timer under /etc/opsdesk-backup.

use serde_json::Value;

use super::rules::{distinct, is_name, is_region, is_schedule, is_tag, is_unsafe};
use super::{Failure, Result, elevated, int, strings, text_of};
use crate::elevation::staged;
use crate::shell_quote;
use crate::text::{base64, has_control};

const ROOT: &str = "/etc/opsdesk-backup";
const PREFIX: &str = "opsdesk-backup-";

/// The address restic or borg gets. Plans and sets name their storage kinds the same way.
pub fn repository_url(repository: &Value) -> String {
    let location = text_of(repository, "location").trim();
    let scheme = if repository["useHttp"] == true { "http://" } else { "https://" };
    match text_of(repository, "kind") {
        "Sftp" => format!("sftp:{location}"),
        "S3" => {
            let endpoint = text_of(repository, "endpoint").trim().trim_end_matches('/');
            let endpoint = match endpoint {
                "" => "s3.amazonaws.com".to_owned(),
                full if full.contains("://") => full.to_owned(),
                name => format!("{scheme}{name}"),
            };
            format!("s3:{endpoint}/{}", location.trim_start_matches('/'))
        }
        "Azure" => format!("azure:{location}"),
        "Gcs" => format!("gs:{location}"),
        "Rest" if location.contains("://") => format!("rest:{location}"),
        "Rest" => format!("rest:{scheme}{location}"),
        "B2" => format!("b2:{location}"),
        "Rclone" => format!("rclone:{location}"),
        _ => location.to_owned(),
    }
}

/// `NAME='value'` lines for an environment file.
pub fn env_lines(values: &[(&str, &str)]) -> String {
    values.iter().map(|(name, value)| format!("{name}={}\n", shell_quote(value))).collect()
}

pub fn problems(plan: &Value) -> Vec<String> {
    let text = |name: &str| text_of(plan, name);
    let mut errors: Vec<String> = Vec::new();
    let mut check = |valid: bool, message: &str| {
        if !valid {
            errors.push(message.to_owned());
        }
    };
    let (kind, location) = (text("kind"), text("location"));
    check(is_name(text("name")), "Name must be 1-32 chars: lowercase letters, digits and dashes.");
    if location.trim().is_empty() {
        check(false, "Repository location is required.");
    } else if is_unsafe(location) {
        check(false, "Location contains unsupported characters (spaces, quotes, $ ; & | \\).");
    } else {
        check(kind != "Local" || location.starts_with('/'), "Local repository must be an absolute path.");
        check(kind != "Sftp" || location.contains(':'), "SFTP location looks like user@host:/path.");
    }
    let keys = !text("accessKey").is_empty() && !text("secretKey").is_empty();
    check(kind != "S3" || keys, "S3 needs an access key and secret key.");
    check(kind != "B2" || keys, "B2 needs an account id and key.");
    check(!is_unsafe(text("endpoint")), "Endpoint contains unsupported characters.");
    check(text("region").is_empty() || is_region(text("region")), "Region looks like eu-west-2.");
    for secret in ["accessKey", "secretKey", "repoPassword"] {
        let clean = !has_control(text(secret)) && !text(secret).contains(['\'', '\\']);
        check(clean, "Keys and passwords cannot contain quotes, backslashes or control characters.");
    }
    let (paths, excludes) = (strings(plan, "paths"), strings(plan, "excludes"));
    check(!paths.is_empty(), "Add at least one path to back up.");
    for path in paths.iter().chain(&excludes) {
        check(!path.is_empty() && !has_control(path), &format!("Invalid path '{path}'."));
    }
    for path in &paths {
        check(path.starts_with('/'), &format!("Backup path '{path}' must be absolute."));
    }
    check(text("tag").is_empty() || is_tag(text("tag")), "Tag may contain letters, digits, . _ -");
    let keep = ["keepDaily", "keepWeekly", "keepMonthly"].map(|name| int(plan, name));
    check(
        keep.iter().all(|count| *count >= 0) && keep.iter().sum::<i64>() != 0,
        "Retention needs at least one keep value above zero.",
    );
    check(is_schedule(text("schedule")), "Schedule must be a systemd OnCalendar expression, e.g. *-*-* 02:30:00.");
    distinct(errors)
}

fn require(plan: &Value) -> Result<()> {
    let errors = problems(plan);
    if errors.is_empty() { Ok(()) } else { Err(Failure::argument("p", &format!("Invalid backup plan: {}", errors.join(" ")))) }
}

pub fn effective_tag(plan: &Value) -> String {
    match text_of(plan, "tag") {
        "" => format!("opsdesk-{}", text_of(plan, "name")),
        tag => tag.to_owned(),
    }
}

/// Installs `package` with the host's package manager; the whole script runs elevated when needed.
pub fn package_install(package: &str, zypper: bool) -> String {
    let zypper = if zypper {
        format!("elif command -v zypper >/dev/null 2>&1; then zypper --non-interactive install {package}; ")
    } else {
        String::new()
    };
    format!(
        "{{ if command -v apt-get >/dev/null 2>&1; then apt-get update -qq && apt-get install -y -qq {package}; \
         elif command -v dnf >/dev/null 2>&1; then dnf install -y {package}; \
         elif command -v yum >/dev/null 2>&1; then yum install -y {package}; \
         elif command -v pacman >/dev/null 2>&1; then pacman -S --noconfirm --needed {package}; \
         elif command -v apk >/dev/null 2>&1; then apk add {package}; \
         {zypper}else echo 'No supported package manager found' >&2; exit 1; fi; }}"
    )
}

/// Repository, password file and cloud credentials, sourced by the backup script.
pub fn env_file(plan: &Value) -> Result<String> {
    require(plan)?;
    let (access, secret, region) = (text_of(plan, "accessKey"), text_of(plan, "secretKey"), text_of(plan, "region"));
    let password = format!("{ROOT}/{}/password", text_of(plan, "name"));
    let url = repository_url(plan);
    let mut values = vec![("RESTIC_REPOSITORY", url.as_str()), ("RESTIC_PASSWORD_FILE", &password)];
    match text_of(plan, "kind") {
        "S3" => {
            values.extend([("AWS_ACCESS_KEY_ID", access), ("AWS_SECRET_ACCESS_KEY", secret)]);
            if !region.is_empty() {
                values.push(("AWS_DEFAULT_REGION", region));
            }
        }
        "B2" => values.extend([("B2_ACCOUNT_ID", access), ("B2_ACCOUNT_KEY", secret)]),
        "Rest" if !access.is_empty() => {
            values.extend([("RESTIC_REST_USERNAME", access), ("RESTIC_REST_PASSWORD", secret)]); // allowlist: variable names
        }
        _ => {}
    }
    Ok(env_lines(&values))
}

pub fn backup_script(plan: &Value) -> Result<String> {
    require(plan)?;
    let name = text_of(plan, "name");
    let tag = shell_quote(&effective_tag(plan));
    let excludes: String = strings(plan, "excludes").iter().map(|path| format!(" --exclude {}", shell_quote(path))).collect();
    let paths: String = strings(plan, "paths").iter().map(|path| format!(" {}", shell_quote(path))).collect();
    let [daily, weekly, monthly] = ["keepDaily", "keepWeekly", "keepMonthly"].map(|name| int(plan, name));
    Ok(format!(
        r#"#!/bin/bash
# Managed by OpsDesk. Changes made here are overwritten when the plan is re-installed.
set -uo pipefail
set -a; . {ROOT}/{name}/repo.env; set +a
export HOME=/root
restic unlock >/dev/null 2>&1 || true
args=(--tag {tag} --host "$(hostname)"{excludes})
restic backup "${{args[@]}}"{paths}
rc=$?
case $rc in 0) ;; 3) echo 'some files were unreadable (snapshot written)';; *) echo "backup FAILED rc=$rc"; exit 1;; esac
restic forget --tag {tag} --group-by host,tags --keep-daily {daily} --keep-weekly {weekly} --keep-monthly {monthly} || exit 1
[ "$(date +%u)" != 7 ] || restic prune --max-unused 10% || {{ echo "prune FAILED"; exit 1; }}
restic snapshots --compact --latest 1 --tag {tag} || true
exit 0
"#
    ))
}

pub fn service_unit(plan: &Value) -> Result<String> {
    require(plan)?;
    let (name, kind) = (text_of(plan, "name"), text_of(plan, "kind"));
    Ok(format!(
        "[Unit]\nDescription=restic backup {name} to {kind} repository (OpsDesk)\n\
         Wants=network-online.target\nAfter=network-online.target\n\n\
         [Service]\nType=oneshot\nExecStart={ROOT}/{name}/backup.sh\nNice=10\nIOSchedulingClass=idle\n"
    ))
}

pub fn timer_unit(plan: &Value) -> Result<String> {
    require(plan)?;
    let (name, schedule) = (text_of(plan, "name"), text_of(plan, "schedule"));
    Ok(format!(
        "[Unit]\nDescription=Schedule for restic backup {name} (OpsDesk)\n\n\
         [Timer]\nOnCalendar={schedule}\nPersistent=true\nRandomizedDelaySec=120\n\n\
         [Install]\nWantedBy=timers.target\n"
    ))
}

/// Contents travel as base64, so secrets need no quoting.
fn write(path: &str, content: &str, mode: &str) -> String {
    format!("install -m {mode} /dev/null {path} && echo '{}' | base64 -d > {path}\n", base64(content.as_bytes()))
}

/// Can run again without harm: an existing password and repository are kept.
pub fn install_script(plan: &Value) -> Result<String> {
    require(plan)?;
    let name = text_of(plan, "name");
    let (dir, unit) = (format!("{ROOT}/{name}"), format!("{PREFIX}{name}"));
    let missing = if plan["installRestic"] == true {
        package_install("restic", false)
    } else {
        "echo 'restic is not installed on this host'; exit 1".to_owned()
    };
    let mut script = format!("set -e\ncommand -v restic >/dev/null 2>&1 || {{ {missing}; }}\ninstall -d -m 700 {ROOT} {dir}\n");
    script += &match text_of(plan, "repoPassword") {
        "" => format!(
            "if [ ! -s {dir}/password ]; then (umask 077; openssl rand -base64 33 > {dir}/password); \
             echo '=== A NEW REPOSITORY PASSWORD WAS GENERATED ==='; \
             echo 'It is stored (mode 600, root only) in {dir}/password. Copy it to a safe place: backups are unreadable without it.'; \
             echo '==='; fi\n"
        ),
        password => write(&format!("{dir}/password"), &format!("{password}\n"), "600"),
    };
    script += &write(&format!("{dir}/repo.env"), &env_file(plan)?, "600");
    script += &write(&format!("{dir}/backup.sh"), &backup_script(plan)?, "700");
    script += &write(&format!("/etc/systemd/system/{unit}.service"), &service_unit(plan)?, "644");
    script += &write(&format!("/etc/systemd/system/{unit}.timer"), &timer_unit(plan)?, "644");
    script += &format!(
        "( set -a; . {dir}/repo.env; set +a; export HOME=/root; \
         {} )\n\
         systemctl daemon-reload\nsystemctl enable --now {unit}.timer\n",
        super::sets::open_or_create("echo 'Repository already initialised.'")
    );
    if plan["runFirstBackup"] == true {
        script += &format!("systemctl start --no-block {unit}.service && echo 'First backup started in the background.'\n");
    }
    script += &format!("systemctl list-timers {unit}.timer --no-pager\necho 'Backup plan installed.'\n");
    Ok(staged(&script))
}

/// What the confirmation dialog shows; holds no secret.
pub fn preview(plan: &Value) -> String {
    let (name, kind) = (text_of(plan, "name"), text_of(plan, "kind"));
    let password = if text_of(plan, "repoPassword").is_empty() {
        "generated on host (mode 600); never echoed - read it from the host"
    } else {
        "supplied, stored 0600 on host"
    };
    let credentials = matches!(kind, "S3" | "B2") || (kind == "Rest" && !text_of(plan, "accessKey").is_empty());
    let credentials = if credentials { format!("Credentials: stored in {ROOT}/{name}/repo.env (0600)\n") } else { String::new() };
    let excludes = strings(plan, "excludes");
    let excludes = if excludes.is_empty() { String::new() } else { format!("Excludes   : {}\n", excludes.join(", ")) };
    let [daily, weekly, monthly] = ["keepDaily", "keepWeekly", "keepMonthly"].map(|name| int(plan, name));
    format!(
        "Repository : {url}\nPassword   : {password}\n{credentials}Paths      : {paths}\n{excludes}Tag        : {tag}\n\
         Retention  : {daily} daily, {weekly} weekly, {monthly} monthly (prune Sundays)\nSchedule   : OnCalendar={schedule}\n\
         Installs   : {ROOT}/{name}/{{backup.sh,repo.env,password}}\n             /etc/systemd/system/{PREFIX}{name}.{{service,timer}}\n\
         Then       : restic init (if new), enable timer{first}\n",
        url = repository_url(plan),
        paths = strings(plan, "paths").join(", "),
        tag = effective_tag(plan),
        schedule = text_of(plan, "schedule"),
        first = if plan["runFirstBackup"] == true { ", start first backup" } else { "" },
    )
}

/// Loads an installed plan's repository into the environment.
pub fn environment(name: &str) -> String {
    format!("set -a; . {ROOT}/{name}/repo.env; set +a; export HOME=/root; ")
}

/// A command for an installed plan, by name.
pub fn command(args: &Value) -> Result<String> {
    let name = text_of(args, "planName");
    if !is_name(name) {
        return Err(Failure::argument("planName", "Invalid plan name."));
    }
    let restic = match text_of(args, "command") {
        "remove" => {
            let unit = format!("{PREFIX}{name}");
            let command = format!(
                "systemctl disable --now {unit}.timer 2>&1; rm -f /etc/systemd/system/{unit}.service /etc/systemd/system/{unit}.timer; \
                 systemctl daemon-reload; echo 'Schedule removed. Config and repository data were kept ({ROOT}/{name} and the repository).'"
            );
            return Ok(elevated(&command, args));
        }
        "snapshots" => "restic snapshots --json 2>&1",
        "check" => {
            "restic check 2>&1 || { rc=$?; echo \"CHECK FAILED rc=$rc\"; exit $rc; }; restic stats --mode raw-data --json 2>&1"
        }
        other => return Err(Failure::operation(&format!("Unknown plan command '{other}'."))),
    };
    Ok(elevated(&(environment(name) + restic), args))
}
