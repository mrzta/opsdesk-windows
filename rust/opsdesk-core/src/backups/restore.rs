//! Restores: single files out of a plan's snapshots, and step-by-step plans for a set's sources.

use serde_json::{Value, json};

use super::rules::{is_database, is_name, is_safe_path, is_snapshot};
use super::sets::{
    ANY_TIME, Dump, MYSQL_PASSWORD, PODMAN, POSTGRES_DB, POSTGRES_PEER, POSTGRES_USER, STATE, archive_prefix, dumps, environment, is_restic,
    is_streamed, source_name, tag, volume_path,
};
use super::{Failure, Result, text_of};
use crate::shell_quote;
use crate::text::size;
use crate::time::Moment;

const ROOT: &str = "/var/restore";

pub fn plan_name(value: &str) -> Result<&str> {
    let name = value.trim();
    if is_name(name) { Ok(name) } else { Err(Failure::argument("value", "Plan name must be 1-32 chars: lowercase letters, digits and dashes.")) }
}

pub fn snapshot_id(value: &str) -> Result<&str> {
    let id = value.trim();
    if is_snapshot(id) { Ok(id) } else { Err(Failure::argument("value", "Snapshot id must match ^[a-z0-9]+$ (restic ids and 'latest' qualify).")) }
}

fn slug(value: &str) -> String {
    let words: Vec<String> =
        value.split(|c: char| !c.is_ascii_alphanumeric()).filter(|word| !word.is_empty()).map(str::to_ascii_lowercase).collect();
    let mut text = words.join("-");
    text.truncate(40);
    if text.is_empty() { "db".to_owned() } else { text }
}

/// The options and password that MongoDB tools need inside a container.
const MONGO_LOGIN: &str = "set --; if [ -n \"${MONGO_INITDB_ROOT_USERNAME:-}\" ]; then umask 077; cfg=$(mktemp); \
    printf 'password: %s\\n' \"$MONGO_INITDB_ROOT_PASSWORD\" > \"$cfg\"; trap 'rm -f \"$cfg\"' EXIT; \
    set -- --username \"$MONGO_INITDB_ROOT_USERNAME\" --config \"$cfg\" --authenticationDatabase admin; fi; ";
const USER_TABLES: &str = "select count(*) from information_schema.tables where table_schema not in";

struct Step {
    title: &'static str,
    command: String,
    destructive: bool,
}

fn step(title: &'static str, command: String) -> Step {
    Step { title, command, destructive: false }
}

/// The steps of a plan. Everything in `after` also runs when a step fails.
#[derive(Default)]
struct Steps {
    run: Vec<Step>,
    after: Vec<Step>,
}

impl Steps {
    fn add(&mut self, title: &'static str, command: String) {
        self.run.push(step(title, command));
    }

    /// One script that stops at the first failure, so a restore only succeeds when every step did.
    fn script(&self) -> String {
        let mut script = format!("set -euo pipefail\numask 077\n{PODMAN}\n");
        if !self.after.is_empty() {
            let commands: String = self.after.iter().map(|step| format!("  {} || true\n", step.command)).collect();
            script += &format!("clean_up(){{\n{commands}}}\ntrap clean_up EXIT\n");
        }
        for step in &self.run {
            script += &format!("echo {}\n{}\n", shell_quote(&format!("== {} ==", step.title)), step.command);
        }
        script + "echo 'Finished without errors.'\n"
    }

    fn json(&self) -> Vec<Value> {
        let steps = self.run.iter().chain(&self.after);
        steps.map(|step| json!({ "title": step.title, "command": step.command, "destructive": step.destructive })).collect()
    }
}

struct Job<'a> {
    set: &'a Value,
    repo: &'a Value,
    source: &'a Value,
    kind: &'a str,
    snapshot: &'a str,
}

impl<'a> Job<'a> {
    fn new(args: &'a Value) -> Self {
        let source = &args["source"];
        let snapshot = Some(text_of(args, "snapshotId")).filter(|id| !id.is_empty()).unwrap_or("latest");
        Job { set: &args["set"], repo: &args["repo"], source, kind: text_of(source, "kind"), snapshot }
    }

    fn is_server(&self) -> bool {
        matches!(self.kind, "Postgres" | "MariaDb" | "MySql" | "Mongo")
    }

    fn has_container(&self) -> bool {
        !text_of(self.source, "container").is_empty()
    }

    fn container(&self) -> String {
        shell_quote(text_of(self.source, "container"))
    }

    /// Runs shell code where the live database is: in its container, or on the host itself.
    fn on_live(&self, code: &str) -> String {
        if self.has_container() { inside(&self.container(), code) } else { self.on_host(code) }
    }

    fn on_host(&self, code: &str) -> String {
        let user = if self.kind == "Postgres" { POSTGRES_PEER } else { "" };
        format!("{user}sh -c {}", shell_quote(code))
    }

    /// Feeds the snapshot's dump to shell code where the live database is.
    fn pipe_live(&self, input: &str, code: &str) -> String {
        if self.has_container() {
            pipe_inside(input, &self.container(), code)
        } else {
            format!("{input} | {}", self.on_host(code))
        }
    }

    /// The live database's own image, so versions match.
    fn image(&self, default: &str) -> String {
        if !self.has_container() {
            return default.to_owned();
        }
        format!("\"$(docker inspect --format '{{{{.Config.Image}}}}' {})\"", self.container())
    }

    /// Opens the repository and finds the files, for the commands after it.
    fn open(&self) -> Steps {
        let mut steps = Steps::default();
        steps.add("Open the repository", environment(self.set, self.repo).trim_end_matches("; ").to_owned());
        if !is_restic(self.repo) {
            // "latest" means the newest archive of this source; the pattern is the time in its name.
            let find = if self.snapshot == "latest" {
                let pattern = archive_prefix(self.set, self.source, 0) + ANY_TIME;
                format!("$(borg list --glob-archives {} --last 1 --short)", shell_quote(&pattern))
            } else {
                shell_quote(self.snapshot)
            };
            let missing = "echo 'No snapshot of this source yet.' >&2; exit 1";
            steps.add("Find the snapshot", format!("ARCHIVE={find}\n[ -n \"$ARCHIVE\" ] || {{ {missing}; }}"));
        }
        if self.kind == "Volume" {
            steps.add("Find the volume", format!("VOLUME_PATH=$({})", volume_path(text_of(self.source, "volume"))));
        }
        steps
    }

    /// Every source has snapshots of its own, so the newest one is looked up by path. The host and the tag keep out other
    /// servers with the same folder, and the safety snapshot that was made a moment ago.
    fn restic_snapshot(&self, path: &str) -> String {
        if self.snapshot != "latest" {
            return shell_quote(self.snapshot);
        }
        format!("latest --host {} --tag {} --path {path}", shell_quote(text_of(self.set, "hostName")), tag(self.set))
    }

    /// Prints the dump of a streamed source.
    fn extract(&self) -> String {
        let file = dumps(self.source, self.set).into_iter().next().map_or(String::new(), |dump| dump.file);
        if is_restic(self.repo) {
            let path = shell_quote(&format!("/{file}"));
            format!("restic dump {} {path}", self.restic_snapshot(&path))
        } else {
            format!("borg extract --stdout ::\"$ARCHIVE\" {}", shell_quote(&file))
        }
    }

    /// Restores the source's files below `target`, which is already quoted.
    fn extract_to(&self, target: &str) -> String {
        if self.kind == "HostConfig" {
            return format!("{} | tar -xzf - -C {target}", self.extract());
        }
        let path = text_of(self.source, "path");
        let volume = self.kind == "Volume";
        if is_restic(self.repo) {
            let path = if volume { "\"$VOLUME_PATH\"".to_owned() } else { shell_quote(path) };
            format!("restic restore {} --target {target} --include {path}", self.restic_snapshot(&path))
        } else {
            let path = if volume { "\"${VOLUME_PATH#/}\"".to_owned() } else { shell_quote(path.trim_start_matches('/')) };
            format!("(cd {target} && borg extract ::\"$ARCHIVE\" {path})")
        }
    }

    fn mysql(code: &str) -> String {
        format!("{MYSQL_PASSWORD}MYSQL_PWD=\"$pw\" \"$(command -v mariadb || command -v mysql)\" -uroot {code}")
    }

    /// A temporary database without network, filled from the snapshot and then counted.
    fn test_server(&self, steps: &mut Steps, temp: &str) {
        let extract = self.extract();
        let password = "PASSWORD=\"$(openssl rand -hex 20)\"";
        let (image, settings, ready, fill, count) = match self.kind {
            "Postgres" => (
                self.image("postgres:16-alpine"),
                format!("-e POSTGRES_{password}"),
                // Over TCP, because the image also starts a short-lived server on the socket.
                "pg_isready -h 127.0.0.1 -U postgres".to_owned(),
                "pg_restore -U postgres -d postgres --no-owner --no-acl --exit-on-error".to_owned(),
                format!("psql -U postgres -Atc \"{USER_TABLES} ('pg_catalog', 'information_schema')\""),
            ),
            "Mongo" => (
                self.image("mongo:7"),
                String::new(),
                "$(command -v mongosh || command -v mongo) --quiet --eval 'db.runCommand({ ping: 1 })'".to_owned(),
                "mongorestore --archive --gzip --nsExclude 'admin.*' --nsExclude 'config.*'".to_owned(),
                "$(command -v mongosh || command -v mongo) --quiet --eval 'db.adminCommand({ listDatabases: 1 })\
                 .databases.filter(d => ![\"admin\", \"config\", \"local\"].includes(d.name)).length'"
                    .to_owned(),
            ),
            _ => (
                self.image("mariadb:11"),
                format!("-e MARIADB_ROOT_{password} -e MYSQL_ROOT_{password}"),
                Self::mysql("-h 127.0.0.1 -e 'select 1'"),
                Self::mysql(""),
                Self::mysql(&format!("-N -e \"{USER_TABLES} ('mysql', 'information_schema', 'performance_schema', 'sys')\"")),
            ),
        };
        let settings = if settings.is_empty() { settings } else { settings + " " };
        steps.after.push(step("Remove the temporary container", format!("docker rm -fv {temp} >/dev/null 2>&1")));
        steps.add("Start a temporary database", format!("docker run -d --network none --name {temp} {settings}{image} >/dev/null"));
        let failed = "echo 'The temporary database did not start.' >&2; exit 1";
        steps.add(
            "Wait until it is ready",
            format!(
                "READY=\nfor i in $(seq 1 60); do\n  if {} >/dev/null 2>&1; then READY=1; break; fi\n  sleep 2\ndone\n\
                 [ -n \"$READY\" ] || {{ {failed}; }}",
                inside(temp, &ready)
            ),
        );
        steps.add("Restore the dump", pipe_inside(&extract, temp, &fill));
        let what = if self.kind == "Mongo" { "databases" } else { "tables" };
        steps.add(
            "Count what came back",
            format!(
                "COUNT=$({})\necho \"$COUNT {what} restored\"\n[ \"$COUNT\" -gt 0 ]",
                inside(temp, &count)
            ),
        );
    }

    /// Restores into an empty folder and reads everything back.
    fn test_files(&self, steps: &mut Steps, folder: &str, bytes: Option<i64>) {
        let dir = shell_quote(folder);
        steps.after.push(step("Remove the temporary directory", format!("rm -rf -- {dir}")));
        steps.add("Create a temporary directory", format!("install -d -m 700 {dir}"));
        if let Some(bytes) = bytes.filter(|bytes| *bytes > 0) {
            let full = "echo 'Not enough free space for a test restore.' >&2; exit 1";
            steps.add(
                "Check the free space",
                format!("[ \"$(df -Pk {dir} | awk 'NR == 2 {{ print $4 }}')\" -gt {} ] || {{ {full}; }}", bytes / 1024 / 10 * 11),
            );
        }
        match self.kind {
            "Redis" => {
                steps.add("Restore the dump", format!("{} > {}", self.extract(), shell_quote(&format!("{folder}/dump.rdb"))));
                let check = format!("docker run --rm --network none -v {dir}:/data {}", self.image("redis:7"));
                steps.add("Check the dump", format!("{check} redis-check-rdb /data/dump.rdb"));
            }
            "Sqlite" => {
                let file = shell_quote(&format!("{folder}/restored.sqlite"));
                steps.add("Restore the database", format!("{} > {file}", self.extract()));
                steps.add("Check the database", quick_check(&file));
            }
            _ => {
                steps.add("Restore the files", self.extract_to(&dir));
                steps.add("Read every file", read_all(&dir));
            }
        }
    }

    /// Restores next to the live data. The target is a new database name, or a path that is not in use.
    fn new_target(&self, steps: &mut Steps, target: &str) {
        let to = shell_quote(target);
        let sql = shell_quote(&format!("create database `{target}`"));
        match self.kind {
            "Postgres" => {
                steps.add("Create the new database", self.on_live(&format!("createdb -U {POSTGRES_USER} {to}")));
                let fill = format!("pg_restore -U {POSTGRES_USER} -d {to} --no-owner --exit-on-error");
                steps.add("Restore into the new database", self.pipe_live(&self.extract(), &fill));
            }
            "MariaDb" | "MySql" => {
                steps.add("Create the new database", self.on_live(&Self::mysql(&format!("-e {sql}"))));
                // The dump names its own database; without these lines it goes into the new one.
                let rename = "sed -e '/^CREATE DATABASE /d' -e '/^USE /d'";
                let dump = format!("{} | {rename}", self.extract());
                steps.add("Restore into the new database", self.pipe_live(&dump, &Self::mysql(&to)));
            }
            "Mongo" => {
                let from = shell_quote(&format!("{}.*", text_of(self.source, "database")));
                let names = format!("--nsInclude {from} --nsFrom {from} --nsTo {}", shell_quote(&format!("{target}.*")));
                let fill = format!("{MONGO_LOGIN}mongorestore \"$@\" --archive --gzip {names}");
                steps.add("Restore into the new database", self.pipe_live(&self.extract(), &fill));
            }
            "Sqlite" => {
                let used = "echo 'The target file already exists.' >&2; exit 1";
                steps.add("Check the target", format!("[ ! -e {to} ] || {{ {used}; }}"));
                steps.add("Restore the database", format!("{} > {to}", self.extract()));
                steps.add("Check the database", quick_check(&to));
            }
            _ => {
                let used = "echo 'The target directory is not empty.' >&2; exit 1";
                steps.add("Create the target", format!("install -d -m 700 {to}\n[ -z \"$(ls -A {to})\" ] || {{ {used}; }}"));
                if self.kind == "Redis" {
                    steps.add("Restore the dump", format!("{} > {}", self.extract(), shell_quote(&format!("{target}/dump.rdb"))));
                } else {
                    steps.add("Restore the files", self.extract_to(&to));
                    steps.add("Read every file", read_all(&to));
                }
            }
        }
    }

    /// Why the live data cannot be replaced by a script, if so.
    fn in_place_problem(&self) -> Option<&'static str> {
        match self.kind {
            "HostConfig" => Some("Host configuration is not restored over a running system. Restore it to a new directory and copy what you need."),
            "Redis" => Some("Redis loads its dump only at start. Restore it to a new directory, then replace dump.rdb while Redis is stopped."),
            "Sqlite" if self.has_container() => {
                Some("This database file is inside a container. Restore it to a new file, then copy it in with docker cp.")
            }
            _ => None,
        }
    }

    fn in_place(&self, steps: &mut Steps, now: Moment) {
        steps.add("Safety snapshot", self.safety_snapshot(now));
        let database = text_of(self.source, "database");
        let volume = self.kind == "Volume";
        if volume || !self.is_server() && self.has_container() {
            // Files that a running container has open cannot be replaced safely, so everything that uses the volume stops.
            let users = if volume {
                format!("docker ps -q --filter volume={}", shell_quote(text_of(self.source, "volume")))
            } else {
                format!("docker ps -q --filter name={}", shell_quote(&format!("^/?{}$", text_of(self.source, "container").replace('.', "\\."))))
            };
            steps.after.push(step("Start what was stopped", "[ -z \"$STOPPED\" ] || docker start $STOPPED >/dev/null".to_owned()));
            steps.run.push(Step {
                title: "Stop the containers that use it",
                command: format!("STOPPED=$({users})\n[ -z \"$STOPPED\" ] || docker stop $STOPPED >/dev/null"),
                destructive: true,
            });
            // The clean-up runs before this step too, when the safety snapshot fails.
            steps.run.insert(0, step("Remember the container's state", "STOPPED=".to_owned()));
        }
        let command = match self.kind {
            "Postgres" => {
                let name = if database.is_empty() { POSTGRES_DB.to_owned() } else { shell_quote(database) };
                let fill = format!("pg_restore -U {POSTGRES_USER} -d {name} --clean --if-exists --no-owner --single-transaction");
                self.pipe_live(&self.extract(), &fill)
            }
            "MariaDb" | "MySql" => self.pipe_live(&self.extract(), &Self::mysql("")),
            "Mongo" => {
                let only = if database.is_empty() {
                    "--nsExclude 'admin.*' --nsExclude 'config.*'".to_owned()
                } else {
                    format!("--nsInclude {}", shell_quote(&format!("{database}.*")))
                };
                let fill = format!("{MONGO_LOGIN}mongorestore \"$@\" --archive --gzip --drop {only}");
                self.pipe_live(&self.extract(), &fill)
            }
            "Sqlite" => {
                let path = text_of(self.source, "path");
                let (live, wal, shm) = (shell_quote(path), shell_quote(&format!("{path}-wal")), shell_quote(&format!("{path}-shm")));
                let copy = shell_quote(&format!("{path}.opsdesk-restore"));
                // Written into the old file, which keeps its owner and permissions.
                format!("{} > {copy}\n{}\nrm -f -- {wal} {shm}\ncat {copy} > {live}\nrm -f -- {copy}", self.extract(), quick_check(&copy))
            }
            _ => {
                self.check_files(steps);
                self.extract_to("/")
            }
        };
        let title = if self.is_server() { "Restore over the live database" } else { "Restore over the live files" };
        steps.run.push(Step { title, command, destructive: true });
    }

    /// restic also succeeds when the snapshot has none of the files, for example because it is one of another source.
    fn check_files(&self, steps: &mut Steps) {
        if is_restic(self.repo) {
            let path = if self.kind == "Volume" { "\"$VOLUME_PATH\"".to_owned() } else { shell_quote(text_of(self.source, "path")) };
            let missing = "echo 'This snapshot has no files of this source.' >&2; exit 1";
            let list = format!("restic ls {} {path} | grep -xF -- {path} >/dev/null", self.restic_snapshot(&path));
            // Before anything stops.
            let at = steps.run.iter().position(|step| step.destructive).unwrap_or(steps.run.len());
            steps.run.insert(at, step("Check the snapshot", format!("{list} || {{ {missing}; }}")));
        }
    }

    /// A fresh snapshot of the live source. An in-place restore stops when this fails.
    fn safety_snapshot(&self, now: Moment) -> String {
        let env = environment(self.set, self.repo);
        let tag = shell_quote(&format!("opsdesk-safety-{}", text_of(self.set, "name")));
        let archive = shell_quote(&format!("safety-{}", now.stamp()));
        let dump = dumps(self.source, self.set).into_iter().next().filter(|_| is_streamed(self.source));
        let path = match self.kind {
            "Volume" => format!("\"$({})\"", volume_path(text_of(self.source, "volume"))),
            _ => shell_quote(text_of(self.source, "path")),
        };
        match (dump, is_restic(self.repo)) {
            (Some(Dump { file, command, .. }), restic) => {
                let file = shell_quote(&format!("safety-{file}"));
                if restic {
                    format!("{env}{{ {command}; }} | restic backup --stdin --stdin-filename {file} --tag {tag} || exit 1")
                } else {
                    format!("{env}{{ {command}; }} | borg create --compression zstd,6 --stdin-name {file} ::{archive} - || exit 1")
                }
            }
            (None, true) => format!("{env}restic backup --tag {tag} {path} || exit 1"),
            (None, false) => format!("{env}borg create --compression zstd,6 ::{archive} {path} || exit 1"),
        }
    }
}

/// Runs shell code in a container, without input.
fn inside(container: &str, code: &str) -> String {
    format!("docker exec {container} sh -c {}", shell_quote(code))
}

/// Runs shell code in a container that reads the output of `input`.
fn pipe_inside(input: &str, container: &str, code: &str) -> String {
    format!("{input} | docker exec -i {container} sh -c {}", shell_quote(code))
}

fn quick_check(file: &str) -> String {
    format!("[ \"$(sqlite3 {file} 'PRAGMA quick_check;')\" = ok ] || {{ echo 'The restored database is damaged.' >&2; exit 1; }}")
}

fn read_all(dir: &str) -> String {
    let empty = "echo 'The snapshot holds no files for this source.' >&2; exit 1";
    format!("[ -n \"$(find {dir} -type f -print -quit)\" ] || {{ {empty}; }}\nfind {dir} -type f -exec sha256sum {{}} + | wc -l")
}

fn now(args: &Value) -> Moment {
    Moment::parse(text_of(args, "now")).unwrap_or(Moment::MIN)
}

/// The exact steps of a restore, shown before anything runs, and the script that runs them.
pub fn plan(args: &Value) -> Result<Value> {
    let snapshot = text_of(args, "snapshotId");
    if snapshot.is_empty() {
        return Err(Failure::argument("snapshotId", "A snapshot id is required."));
    }
    let job = Job::new(args);
    let (source, name, bytes) = (job.source, source_name(job.source), job.source["sizeBytes"].as_i64());
    let mut target = text_of(args, "target").trim().to_owned();
    let (mut steps, mut warnings, mut can_run) = (job.open(), Vec::new(), true);
    let mut stop = |warning: &str| {
        can_run = false;
        warnings.push(warning.to_owned());
    };
    let mode = text_of(args, "mode");
    match mode {
        "Test" => {
            let temp = format!("opsdesk-restore-{}", slug(name));
            target = if job.is_server() { temp.clone() } else { format!("{ROOT}/{temp}") };
            if let (Some(free), Some(required)) = (args["freeBytes"].as_i64(), bytes)
                && free < required.saturating_mul(3)
            {
                let (free, required) = (size(free), size(required));
                stop(&format!("Only {free} free; a test restore needs at least 3× {required}. It is skipped, not failed."));
            }
            if job.is_server() { job.test_server(&mut steps, &temp) } else { job.test_files(&mut steps, &target, bytes) }
            let file = shell_quote(&format!("{STATE}/{}-restore-verified", text_of(job.set, "name")));
            steps.add("Record the result", format!("install -d -m 700 {STATE}\ndate -u +%Y-%m-%dT%H:%M:%SZ > {file}"));
        }
        "NewTarget" => {
            if job.is_server() && (!is_database(&target) || target == text_of(source, "database")) {
                stop("Enter a new database name: letters, digits, dots, dashes and underscores.");
            } else if !job.is_server() && (target.len() < 2 || !is_safe_path(&target)) {
                stop("Enter a new absolute path, such as /var/restore/app.");
            }
            if job.kind == "Mongo" && text_of(source, "database").is_empty() {
                stop("This source holds every MongoDB database. Set one database on the source to restore it under a new name.");
            }
            job.new_target(&mut steps, &target);
        }
        _ => {
            let names = ["name", "path", "database", "volume"];
            if target.is_empty() || !names.iter().any(|field| text_of(source, field) == target) {
                stop("Type the exact name of the live target to restore over it.");
            }
            if let Some(problem) = job.in_place_problem() {
                stop(problem);
            } else {
                job.in_place(&mut steps, now(args));
            }
            warnings.push(
                "In-place restore overwrites live data. A fresh safety snapshot is taken first; if it fails, the restore aborts.".to_owned(),
            );
            if matches!(job.kind, "Volume" | "Path") {
                warnings.push("Files that were added after the snapshot stay where they are.".to_owned());
            }
            if job.is_server() {
                warnings.push("Stop the apps that use this database before restoring, and start them afterwards.".to_owned());
            }
        }
    }
    Ok(json!({
        "mode": mode, "kind": job.kind, "sourceName": name, "snapshotId": snapshot, "target": target,
        "requiresSafetySnapshot": mode == "InPlace", "canRun": can_run, "steps": steps.json(), "warnings": warnings,
        "estimatedBytes": bytes, "createdUtc": args["now"], "script": if can_run { steps.script() } else { String::new() },
    }))
}
