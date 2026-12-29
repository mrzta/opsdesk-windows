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
timeout(){ shift; "$@"; }
install(){ command mkdir -p "${@: -1}"; }
openssl(){ echo random; }
date(){ case "$*" in +%u) echo 3;; +%d) echo 15;; *) command date "$@";; esac; }
docker(){
  echo "docker $*" >> "$LOG"
  case "$*" in
    "ps -q"*) echo app-1;;
    *.device*) echo "${DEVICE:-}";;
    "volume inspect"*gone*) [ -e "$ROOT/created" ] && echo "$ROOT/volume";;
    "volume create"*) touch "$ROOT/created";;
    "volume inspect"*) echo "$ROOT/volume";;
    *State.Running*) echo true;;
    *Config.Image*) echo postgres:17;;
    *pg_database*|*information_schema.schemata*) [ -n "${GONE:-}" ] || echo 1;;
    *pg_roles*) echo app;;
    *pg_dumpall*) echo roles;;
    *pg_dump*|*mariadb-dump*) echo dump;;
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
    snapshots) echo '[{"short_id":"0a"}]';;
    restore) while [ "$1" != --target ]; do shift; done; [ -n "${EMPTY:-}" ] || echo data > "$2/file";;
    ls) [ -n "${EMPTY:-}" ] || printf '%s\n' "snapshot 1 of [x]:" "${@: -1}";;
  esac
}
borg(){ echo "borg $*" >> "$LOG"; case "$1" in list) echo nightly-app-20261201T023000Z;; create) cat >/dev/null;; esac; }
"#;

/// restic and borg that keep what they get in `$ROOT/store`, one line per snapshot: id|day|host|tags|path|content. Forgetting and
/// `latest` follow the real programs: one snapshot per day and group stays, and the filters narrow the choice.
const STORE: &str = r#"
STORE="$ROOT/store"; touch "$STORE"; DAY=${DAY:-10}
pick(){ awk -F'|' -v h="$host" -v t="$tag" -v p="$path" '(h==""||$3==h) && (t==""||index(","$4",",","t",")) && (p==""||$5==p)' "$STORE"; }
options(){ host= tag= path= file= group= only=; words=()
  while [ $# -gt 0 ]; do case "$1" in
    --host) host=$2; shift;; --tag) tag="$tag${tag:+,}$2"; shift;; --path) path=$2; shift;; --stdin-filename|--stdin-name) file="/$2"; shift;;
    --group-by) group=$2; shift;; --glob-archives) only=$2; shift;; --target|--include) shift;; --keep-*|--compression|--last) shift;; -*) ;; *) words+=("$1");;
  esac; shift; done; }
forget(){ sort -t'|' -k2,2n -k1,1n "$STORE" | awk -F'|' -v by="$1" -v h="$host" -v t="$tag" '
  { line[NR]=$0; k=(by=="host,paths")?$3"|"$5:$3"|"$4; mine=(h==""||$3==h)&&index(","$4",",","t","); key[NR]=mine?k"|"$2:""; last[key[NR]]=NR }
  END { for(i=1;i<=NR;i++) if(key[i]==""||last[key[i]]==i) print line[i] }' > "$STORE.new"; mv "$STORE.new" "$STORE"; }
restic(){
  echo "restic $*" >> "$LOG"; local what=$1; shift; options "$@"
  case "$what" in
    backup) local data=${CONTENT:-live} id code=0; [ -z "$file" ] && file=${words[0]} || data=$(tr '\n' ' '); [ -z "${NO_BACKUP:-}" ] || return 1
      # Without any input the real one saves a snapshot that lacks the file, and ends with 3.
      [ -n "$data" ] || { data=nothing; code=3; }
      id=$(printf '%08x' $(( $(wc -l < "$ROOT/count" 2>/dev/null || echo 0) + 1 ))); echo >> "$ROOT/count"
      echo "$id|$DAY|${host:-real-host}|$tag|$file|$data" >> "$STORE"; echo "snapshot $id saved"; return $code;;
    forget) if [ ${#words[@]} -gt 0 ]; then grep -v "^${words[0]}|" "$STORE" > "$STORE.new"; mv "$STORE.new" "$STORE"; else forget "$group"; fi;;
    snapshots) pick | cut -d'|' -f1 | sed 's/.*/{"short_id":"&"}/' | tr '\n' ',';;
    ls) echo "snapshot of [x]:"; found=$(grep "^${words[0]}|" "$STORE"); [ "${found##*|}" = nothing ] || cut -d'|' -f5 <<< "$found";;
    restore|dump) found=$(grep "^${words[0]}|" "$STORE"); [ -n "$found" ] || return 1; echo "restored: ${found##*|}" >> "$LOG";;
  esac
}
borg(){
  echo "borg $*" >> "$LOG"; local what=$1; shift; options "$@"
  case "$what" in
    create) local data=files; case " $* " in *" - "*) data=$(cat);; esac; echo "${words[0]#::}|$DAY||||$data" >> "$STORE"; return ${BORG_CODE:-0};;
    delete) grep -vF "${words[0]#::}|" "$STORE" > "$STORE.new"; mv "$STORE.new" "$STORE";;
    prune) while IFS= read -r line; do name=${line%%|*}; [ -z "$only" ] || case "$name" in $only) ;; *) echo "$line"; continue;; esac; last=$line; done < "$STORE" > "$STORE.new"
      [ -z "${last:-}" ] || echo "$last" >> "$STORE.new"; last=; mv "$STORE.new" "$STORE";;
  esac
}
"#;

struct Run {
    store: String,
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
        .replace("/var/restore", &format!("{local}/restore"))
        // The live folder is there, unless a test says that it is gone.
        .replace("[ ! -e '/srv/app' ]", "[ -n \"${GONE:-}\" ]");
    std::fs::write(root.join("run.sh"), format!("ROOT='{local}'\n{setup}\n{TOOLS}\n{script}")).unwrap();
    let Some(bash) = bash() else {
        eprintln!("bash is not installed; script not run");
        return None;
    };
    let output = Command::new(bash).arg(format!("{local}/run.sh")).output().unwrap();
    let read = |name: &str| std::fs::read_to_string(root.join(name)).unwrap_or_default();
    let log = read("log") + &String::from_utf8_lossy(&output.stdout) + &String::from_utf8_lossy(&output.stderr);
    let run = Run { store: read("store"), ok: output.status.success(), log, received: read("received"), status: parse::status(&read("var/nightly.json")) };
    let _ = std::fs::remove_dir_all(&root);
    Some(run)
}

fn stored(set: &Value, setup: &str) -> Option<Run> {
    let script = call("setScript", &json!({ "set": set })).unwrap();
    run(&format!("{STORE}\n{}", script.as_str().unwrap()), setup)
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

#[test]
fn every_source_keeps_its_newest_backup() {
    let mut many = set("Postgres", "Restic");
    let folder = |name: &str| json!({ "kind": "Path", "name": name, "path": format!("/srv/{name}"), "enabled": true });
    many["sources"] = json!([source("Postgres"), folder("one"), folder("two")]);
    many["repositories"][0]["id"] = "33333333-3333-3333-3333-333333333333".into();
    let Some(run) = stored(&many, "docker_dump=1") else { return };
    // The database dump, its roles and both folders: clean-up after the run must leave all four.
    for part in ["-app.dump|", "-app.globals.sql|", "|/srv/one|", "|/srv/two|"] {
        assert!(run.store.contains(part), "{part} is gone:\n{}\n{}", run.store, run.log);
    }

    many["engine"] = "Borg".into();
    many["repositories"][0]["engine"] = "Borg".into();
    // The weekly clean-up is due: its last time is long ago.
    let old = "mkdir -p \"$ROOT/var\"; touch -d '2020-01-01' \"$ROOT/var/nightly.33333333.prune\"";
    let run = stored(&many, old).unwrap();
    assert!(run.log.contains("borg prune") && run.log.contains("borg compact"), "{}", run.log);
    for part in ["nightly-app-2-20", "nightly-one-20", "nightly-two-20"] {
        assert!(run.store.contains(part), "{part} is gone:\n{}", run.store);
    }
    assert!(run.store.lines().any(|line| line.starts_with("nightly-app-20")), "{}", run.store);
}

#[test]
fn a_dump_that_fails_leaves_no_snapshot() {
    for engine in ["Restic", "Borg"] {
        let broken = "docker(){ case \"$*\" in *pg_dumpall*) echo roles;; *) printf 'half a du'; return 1;; esac; }";
        let script = call("setScript", &json!({ "set": set("Postgres", engine) })).unwrap();
        let Some(run) = run(&format!("{STORE}\n{broken}\n{}", script.as_str().unwrap()), "") else { return };
        assert!(!run.ok && run.status["result"] == "failed", "{}", run.log);
        assert!(run.store.contains("roles") && !run.store.contains("half a du"), "{engine}:\n{}\n{}", run.store, run.log);
    }
}

#[test]
fn a_run_that_is_cut_short_did_not_succeed_and_undoes_the_hooks() {
    let mut hooked = set("Path", "Restic");
    hooked["hooks"] = json!([{ "when": "PreBackup", "command": "echo maintenance on" }, { "when": "PostBackup", "command": "echo maintenance off" }]);
    let script = call("setScript", &json!({ "set": hooked })).unwrap();
    let stop = "restic(){ [ \"$1\" = backup ] || return 0; kill -TERM $$; command sleep 1; }";
    let Some(cut) = run(&format!("{stop}\n{}", script.as_str().unwrap()), "") else { return };
    assert!(!cut.ok && cut.status["result"] == "failed", "{} {}", cut.status, cut.log);
    assert_eq!(cut.log.matches("maintenance off").count(), 1, "{}", cut.log);
    let fine = backup(&hooked, "").unwrap();
    assert!(fine.ok && fine.log.matches("maintenance off").count() == 1, "{}", fine.log);
}

#[test]
fn borg_warnings_are_not_failures() {
    let mut set = set("Path", "Borg");
    set["sources"][0]["container"] = "".into();
    let Some(run) = stored(&set, "BORG_CODE=1") else { return };
    assert!(run.ok && run.status["result"] == "success", "{}", run.log);
    assert!(!stored(&set, "BORG_CODE=2").unwrap().ok);
}

#[test]
fn a_check_on_the_server_is_reported() {
    let mut set = set("Path", "Restic");
    set["checkWeekly"] = true.into();
    let Some(first) = backup(&set, "") else { return };
    assert!(!first.log.contains("restic check") && first.status["repositories"][0]["checked"].is_null(), "{}", first.log);
    let due = "mkdir -p \"$ROOT/var\"; touch -d '2020-01-01' \"$ROOT/var/nightly.33333333.check\"";
    let run = backup(&set, due).unwrap();
    assert!(run.ok && run.log.contains("restic check --read-data-subset=5%"), "{}", run.log);
    assert_eq!(run.status["repositories"][0]["checked"], true);
}

#[test]
fn an_in_place_restore_uses_the_backup_and_not_the_safety_snapshot() {
    let mut live = set("Path", "Restic");
    live["sources"][0]["container"] = "".into();
    let args = json!({ "set": live, "repo": live["repositories"][0], "source": live["sources"][0], "mode": "InPlace", "target": "app",
        "snapshotId": "latest", "now": "2026-12-01T00:00:00Z" });
    let plan = call("restorePlan", &args).unwrap();
    // Another server keeps the same folder in the same repository, and its backup is newer.
    let before = "printf '%s\\n' '0000000a|9|web-01|opsdesk-nightly,src-path|/srv/app|good' '0000000b|10|web-02|opsdesk-nightly,src-path|/srv/app|other server' > \"$STORE\"";
    let script = format!("{STORE}\n{before}\nCONTENT=damaged\n{}", plan["script"].as_str().unwrap());
    let Some(run) = run(&script, "") else { return };
    assert!(run.ok && run.store.contains("|damaged"), "no safety snapshot: {}\n{}", run.store, run.log);
    assert!(run.log.contains("restored: good"), "{}", run.log);
}

#[test]
fn an_update_keeps_credentials_and_puts_everything_back_when_it_fails() {
    let mut cloud = set("Path", "Restic");
    cloud["repositories"][0]["kind"] = "S3".into();
    cloud["repositories"][0]["location"] = "new-bucket/web".into();
    let install = |credentials: Value| {
        let script = call("setInstall", &json!({ "set": cloud, "credentials": credentials, "preserve": true })).unwrap();
        script.as_str().unwrap().split_once('\n').unwrap().1.replace("/etc/systemd/system", "$ROOT/units").replace("'$ROOT/units", "\"$ROOT\"'/units")
    };
    let files = "command mkdir -p \"$ROOT/units\"; D=\"$ROOT/etc/nightly\"; echo old-password > \"$D/33333333.pass\"; \
        printf '%s\\n' \"RESTIC_REPOSITORY='s3:old'\" \"AWS_ACCESS_KEY_ID='key'\" \"AWS_SECRET_ACCESS_KEY='it'\\\\''s'\" > \"$D/33333333.env\"; \
        install(){ case \"$1 $4\" in *null*) :> \"${@: -1}\";; -d*) shift 3; command mkdir -p \"$@\";; esac; }; systemctl(){ :; }";
    let show = "; echo \"pass=$(cat \"$D/33333333.pass\")\"; ( . \"$D/33333333.env\"; echo \"repo=$RESTIC_REPOSITORY key=$AWS_ACCESS_KEY_ID secret=$AWS_SECRET_ACCESS_KEY\" )";
    let go = |credentials: Value, restic: &str| {
        let body = install(credentials);
        run(&format!("{files}\nrestic(){{ {restic}; }}\n( {body}\n)\n[ $? -eq 0 ] && echo installed || echo refused\n:{show}"), "")
    };
    let Some(moved) = go(Value::Null, "return 0") else { return };
    assert!(moved.log.contains("installed") && moved.log.contains("pass=old-password"), "{}", moved.log);
    assert!(moved.log.contains("repo=s3:s3.amazonaws.com/new-bucket/web key=key secret=it's"), "{}", moved.log);

    let wrong = json!({ "33333333-3333-3333-3333-333333333333": { "password": "typed by mistake" } });
    let refused = go(wrong, "return 1").unwrap();
    assert!(refused.log.contains("refused") && refused.log.contains("pass=old-password") && refused.log.contains("repo=s3:old"), "{}", refused.log);
}

#[test]
fn a_database_that_is_down_leaves_no_empty_snapshot() {
    let down = "docker(){ return 1; }";
    let script = call("setScript", &json!({ "set": set("Postgres", "Restic") })).unwrap();
    let Some(run) = run(&format!("{STORE}\n{down}\n{}", script.as_str().unwrap()), "") else { return };
    assert!(!run.ok && run.status["result"] == "failed" && run.store.is_empty(), "{}\n{}", run.store, run.log);
}

#[test]
fn the_newest_complete_backup_is_restored() {
    let plan = plan("Postgres", "Restic", "Test", "");
    let file = "/db-nightly-web-01-postgres-app.dump";
    // What scripts from before revision 3 left when the database was down.
    let before = format!("printf '%s\\n' '0000000a|9|web-01|opsdesk-nightly|{file}|good' '0000000b|10|web-01|opsdesk-nightly|{file}|nothing' > \"$STORE\"");
    let Some(run) = run(&format!("{STORE}\n{before}\n{}", plan["script"].as_str().unwrap()), "") else { return };
    assert!(run.log.contains("restored: good") && run.log.contains("0000000b is empty"), "{}", run.log);
}

#[test]
fn live_data_that_is_gone_can_be_put_back() {
    // Nothing to save first, so that step must not stop the restore.
    for (kind, target) in [("Postgres", "app"), ("MariaDb", "app"), ("Path", "/srv/app"), ("Volume", "gone")] {
        let mut set = set(kind, "Restic");
        set["sources"][0]["volume"] = "gone".into();
        set["sources"][0]["container"] = if kind == "Path" { "" } else { "app-1" }.into();
        let args = json!({ "set": set, "repo": set["repositories"][0], "source": set["sources"][0], "mode": "InPlace", "target": target,
            "snapshotId": "latest", "now": "2026-12-01T00:00:00Z" });
        let plan = call("restorePlan", &args).unwrap();
        // `restic restore --target /` is not allowed to write here.
        let script = plan["script"].as_str().unwrap().replace("--target / ", "--target \"$ROOT\" ");
        let Some(run) = run(&script, "GONE=1") else { return };
        assert!(run.ok && run.log.contains("nothing to save first") && !run.log.contains("restic backup"), "{kind}: {}", run.log);
        assert_eq!(run.log.contains("createdb"), kind == "Postgres");
    }
}

#[test]
fn a_temporary_database_has_one_password() {
    // MariaDB takes it from one variable and its client gets it from another.
    let plan = plan("MariaDb", "Restic", "Test", "");
    let script = plan["script"].as_str().unwrap();
    assert!(script.contains("-e MARIADB_ROOT_PASSWORD=\"$PW\" -e MYSQL_ROOT_PASSWORD=\"$PW\"") && script.matches("openssl rand").count() == 1);
}

#[test]
fn a_run_first_removes_the_lock_of_a_crash() {
    let Some(run) = backup(&set("Path", "Restic"), "") else { return };
    assert!(run.log.find("restic unlock").unwrap() < run.log.find("restic backup").unwrap(), "{}", run.log);
}

#[test]
fn a_volume_that_is_not_mounted_is_not_saved_empty() {
    let Some(run) = backup(&set("Volume", "Restic"), "DEVICE=:/share; mountpoint(){ return 1; }") else { return };
    assert!(!run.ok && run.status["result"] == "failed" && !run.log.contains("restic backup") && run.log.contains("nothing was saved"), "{}", run.log);
    assert!(backup(&set("Volume", "Restic"), "DEVICE=:/share; mountpoint(){ :; }").unwrap().ok);
}

#[test]
fn a_new_bucket_is_made_before_it_is_opened() {
    let script = call("setInstall", &json!({ "set": set("Path", "Restic"), "credentials": {} })).unwrap();
    let script = script.as_str().unwrap();
    assert!(script.find("restic init").unwrap() < script.find("restic cat config").unwrap());
}

#[test]
fn borg_knows_its_own_machine() {
    let set = set("Path", "Borg");
    let file = call("setEnvFile", &json!({ "set": set, "repo": set["repositories"][0], "credentials": {} })).unwrap();
    // Strict like the installer, which must not stop where there is no machine-id.
    let strict = "set -euo pipefail; cat(){ return 1; }";
    let Some(run) = run(&format!("{strict}\n{}\necho \"id=$BORG_HOST_ID\"", file.as_str().unwrap()), "") else { return };
    assert!(run.ok && run.log.contains("id=") && !run.log.contains("id=-") && !run.log.contains("id=\n"), "{}", run.log);
}
