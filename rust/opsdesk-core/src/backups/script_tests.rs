//! Runs the generated scripts in bash with stand-ins for docker, restic and borg, because a script can look right and
//! still report success without restoring anything.

use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};

use serde_json::{Value, json};

use super::{call, parse};
use crate::test_bash::bash;

const TOOLS: &str = r#"
LOG="$ROOT/log"; : > "$LOG"; export HOME="$ROOT"
sleep(){ :; }
install(){ command mkdir -p "${@: -1}"; }
openssl(){ echo random; }
date(){ case "$*" in +%u) echo 3;; +%d) echo 15;; *) command date "$@";; esac; }
docker(){
  echo "docker $*" >> "$LOG"
  case "$*" in
    "volume inspect"*gone*) return 1;;
    "volume inspect"*) echo "$ROOT/volume";;
    *State.Running*) echo true;;
    *Config.Image*) echo postgres:17;;
    *"select count"*) echo "${TABLES:-4}";;
    *pg_isready*) [ -z "${NEVER_READY:-}" ];;
    "exec -i"*) cat >> "$ROOT/received";;
  esac
}
restic(){
  echo "restic $*" >> "$LOG"
  case "$1" in
    dump) [ -z "${DAMAGED:-}" ] || return 1; printf 'CREATE DATABASE `app`;\nUSE `app`;\nCREATE TABLE t;\n';;
    backup) case "$*" in *--stdin*) cat >/dev/null;; esac; [ -z "${NO_BACKUP:-}" ];;
    restore) while [ "$1" != --target ]; do shift; done; [ -n "${EMPTY:-}" ] || echo data > "$2/file";;
  esac
}
borg(){ echo "borg $*" >> "$LOG"; case "$1" in list) echo nightly-app-20261201T023000Z;; create) cat >/dev/null;; esac; }
"#;

struct Run {
    ok: bool,
    log: String,
    received: String,
    status: Value,
}

fn run(script: &str, setup: &str) -> Option<Run> {
    static COUNT: AtomicU32 = AtomicU32::new(0);
    let root = std::env::temp_dir().join(format!("opsdesk-scripts-{}-{}", std::process::id(), COUNT.fetch_add(1, Ordering::Relaxed)));
    std::fs::create_dir_all(root.join("etc/nightly")).unwrap();
    std::fs::create_dir_all(root.join("var")).unwrap();
    std::fs::write(root.join("etc/nightly/33333333.env"), "RESTIC_REPOSITORY=/mnt/b\n").unwrap();
    let local = root.to_string_lossy().replace('\\', "/");
    let script = script
        .replace("/etc/opsdesk/backup", &format!("{local}/etc"))
        .replace("/var/lib/opsdesk-backup", &format!("{local}/var"))
        .replace("/var/restore", &format!("{local}/restore"));
    std::fs::write(root.join("run.sh"), format!("ROOT='{local}'\n{setup}\n{TOOLS}\n{script}")).unwrap();
    let Some(bash) = bash() else {
        eprintln!("bash is not installed; script not run");
        return None;
    };
    let output = Command::new(bash).arg(format!("{local}/run.sh")).output().unwrap();
    let read = |name: &str| std::fs::read_to_string(root.join(name)).unwrap_or_default();
    let log = read("log") + &String::from_utf8_lossy(&output.stdout) + &String::from_utf8_lossy(&output.stderr);
    let run = Run { ok: output.status.success(), log, received: read("received"), status: parse::status(&read("var/nightly.json")) };
    let _ = std::fs::remove_dir_all(&root);
    Some(run)
}

fn source(kind: &str) -> Value {
    json!({ "kind": kind, "name": "app", "container": "app-1", "database": "app", "volume": "data", "path": "/srv/app", "enabled": true })
}

fn set(kind: &str, engine: &str) -> Value {
    json!({
        "name": "nightly", "hostName": "web-01", "engine": engine, "schedule": "daily", "keepDaily": 7, "sources": [source(kind)],
        "repositories": [{ "id": "33333333-3333-3333-3333-333333333333", "name": "my \"nas\" $(id) é", "kind": "Local", "engine": engine,
            "location": "/mnt/b" }],
    })
}

fn plan(kind: &str, engine: &str, mode: &str, target: &str) -> Value {
    let set = set(kind, engine);
    let args = json!({ "set": set, "repo": set["repositories"][0], "source": set["sources"][0], "mode": mode, "target": target,
        "snapshotId": "latest", "now": "2026-12-01T00:00:00Z" });
    call("restorePlan", &args).unwrap()
}

fn restore(kind: &str, mode: &str, target: &str, setup: &str) -> Option<Run> {
    let plan = plan(kind, "Restic", mode, target);
    assert_eq!(plan["canRun"], true, "{plan}");
    run(plan["script"].as_str().unwrap(), setup)
}

fn backup(set: &Value, setup: &str) -> Option<Run> {
    run(call("setScript", &json!({ "set": set })).unwrap().as_str().unwrap(), setup)
}

#[test]
fn a_test_restore_reads_the_backup_and_cleans_up() {
    let Some(run) = restore("Postgres", "Test", "", "") else { return };
    assert!(run.ok && run.received.contains("CREATE TABLE") && run.log.contains("4 tables restored"), "{}", run.log);
    assert!(run.log.contains("docker rm -fv opsdesk-restore-app"));
}

#[test]
fn a_test_restore_fails_when_nothing_usable_comes_back() {
    for setup in ["DAMAGED=1", "TABLES=0", "NEVER_READY=1"] {
        let Some(run) = restore("Postgres", "Test", "", setup) else { return };
        assert!(!run.ok, "{setup}: {}", run.log);
        assert!(run.log.contains("docker rm -fv opsdesk-restore-app"), "{setup}");
    }
    for kind in ["Path", "Volume"] {
        let Some(run) = restore(kind, "Test", "", "") else { return };
        assert!(run.ok, "{}", run.log);
        assert!(!restore(kind, "Test", "", "EMPTY=1").unwrap().ok);
    }
}

#[test]
fn a_new_database_never_touches_the_old_one() {
    let Some(run) = restore("MariaDb", "NewTarget", "copy", "") else { return };
    assert!(run.ok, "{}", run.log);
    assert_eq!(run.received, "CREATE TABLE t;\n");
    assert_eq!(plan("MariaDb", "Restic", "NewTarget", "app")["canRun"], false);
}

#[test]
fn nothing_live_changes_without_a_safety_snapshot() {
    let Some(run) = restore("Path", "InPlace", "/srv/app", "NO_BACKUP=1") else { return };
    assert!(!run.ok && !run.log.contains("restic restore") && !run.log.contains("docker stop"), "{}", run.log);
    let Some(run) = restore("Postgres", "InPlace", "app", "DAMAGED=1") else { return };
    assert!(!run.ok, "{}", run.log);
}

#[test]
fn a_stopped_container_always_starts_again() {
    // `restic restore --target /` is not allowed to write here, so it fails half-way.
    let plan = plan("Volume", "Restic", "InPlace", "data");
    let script = plan["script"].as_str().unwrap().replace("--target / ", "--target /missing/folder ");
    let Some(run) = run(&script, "") else { return };
    let at = |text: &str| run.log.find(text).unwrap_or_else(|| panic!("{text} not in {}", run.log));
    assert!(!run.ok && at("restic backup") < at("docker stop app-1") && at("docker stop app-1") < at("docker start app-1"));
}

#[test]
fn blank_or_unsupported_targets_cannot_run() {
    for (kind, mode, target) in [("Path", "InPlace", ""), ("HostConfig", "InPlace", "app"), ("Redis", "InPlace", "app"),
        ("Path", "NewTarget", "/"), ("Path", "NewTarget", "relative"), ("Postgres", "NewTarget", "a b")] {
        let plan = plan(kind, "Restic", mode, target);
        assert!(plan["canRun"] == false && plan["script"] == "", "{kind} {mode} {target}");
    }
}

#[test]
fn every_plan_is_valid_bash() {
    let Some(bash) = bash() else { return };
    for kind in ["Postgres", "MariaDb", "MySql", "Mongo", "Redis", "Sqlite", "Volume", "Path", "HostConfig"] {
        for engine in ["Restic", "Borg"] {
            for (mode, target) in [("Test", ""), ("NewTarget", if matches!(kind, "Postgres" | "MariaDb" | "MySql" | "Mongo") { "copy" } else { "/new/x" }),
                ("InPlace", "app")] {
                let plan = plan(kind, engine, mode, target);
                let output = Command::new(&bash).args(["-n", "-c", plan["script"].as_str().unwrap()]).output().unwrap();
                assert!(output.status.success(), "{kind} {engine} {mode}: {}", String::from_utf8_lossy(&output.stderr));
            }
        }
    }
}

#[test]
fn the_status_file_tells_how_the_backup_went() {
    let Some(run) = backup(&set("Postgres", "Restic"), "") else { return };
    assert!(run.ok, "{}", run.log);
    assert_eq!((&run.status["result"], &run.status["repositories"][0]["name"]), (&json!("success"), &json!("my \"nas\" $(id) é")));
    let failed = backup(&set("Postgres", "Restic"), "NO_BACKUP=1").unwrap();
    assert!(!failed.ok && failed.status["result"] == "failed" && failed.status["repositories"][0]["ok"] == false);

    let mut missing = set("Volume", "Restic");
    missing["sources"][0]["volume"] = "gone".into();
    assert_eq!(backup(&missing, "").unwrap().status["result"], "failed");
}

#[test]
fn a_paused_container_goes_on_and_the_status_is_still_written() {
    let mut set = set("Volume", "Restic");
    set["sources"][0]["volumeHook"] = "Pause".into();
    let Some(run) = backup(&set, "") else { return };
    let at = |text: &str| run.log.find(text).unwrap_or_else(|| panic!("{text} not in {}", run.log));
    assert!(at("docker pause") < at("restic backup") && at("restic backup") < at("docker unpause") && at("docker unpause") < at("restic forget"));
    assert_eq!(run.status["result"], "success");
}

#[test]
fn borg_archives_carry_the_time() {
    let Some(run) = backup(&set("Postgres", "Borg"), "") else { return };
    let archives: Vec<&str> = run.log.split("::").skip(1).filter_map(|text| text.split(' ').next()).collect();
    assert!(archives.len() == 2 && archives[0] != archives[1], "{archives:?}");
    assert!(archives[0].starts_with("nightly-app-20") && archives[0].ends_with('Z') && archives[1].starts_with("nightly-app-2-20"), "{archives:?}");
}

#[test]
fn status_files_of_older_scripts_are_still_read() {
    let old = r#"{"set":"nightly","started":1795700000,"finished":1795703600,"result":"partial","repositories":[{name:nas,ok:true}]}"#;
    assert_eq!(parse::status(old)["result"], "partial");
    assert_eq!(parse::statuses(&format!("{old}\nnoise\n{old}")).len(), 2);
}
