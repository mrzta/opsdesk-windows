//! The installed scripts with real restic, borg, systemd, Docker and databases: back up, clean up, damage, restore, compare.
//!
//! They change the machine they run on, so they are ignored unless asked for. The Backups job on GitHub runs them on a
//! machine that is thrown away. Tests that start with `files_` need no Docker and also run on older Linux versions.

use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};

use serde_json::{Value, json};

use super::call;

const HOME: &str = "/srv/opsdesk-real";
const REPO: &str = "33333333-3333-3333-3333-333333333333";
const ENGINES: [&str; 2] = ["Restic", "Borg"];

struct Out {
    ok: bool,
    text: String,
}

impl Out {
    #[track_caller]
    fn good(self) -> String {
        assert!(self.ok, "{}", self.text);
        self.text
    }

    #[track_caller]
    fn bad(self) -> String {
        assert!(!self.ok, "this should have failed:\n{}", self.text);
        self.text
    }
}

/// Runs a script as root, with as little around it as an SSH session has.
fn sh(script: &str) -> Out {
    assert_eq!(std::env::var("OPSDESK_REAL_TESTS").as_deref(), Ok("yes"), "These tests change this machine. Only run them on one that is thrown away.");
    static COUNT: AtomicU32 = AtomicU32::new(0);
    let file = std::env::temp_dir().join(format!("opsdesk-real-{}.sh", COUNT.fetch_add(1, Ordering::Relaxed)));
    std::fs::write(&file, script).unwrap();
    let output = Command::new("bash")
        .arg(&file)
        .env_clear()
        .env("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
        .env("HOME", "/root")
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    let _ = std::fs::remove_file(&file);
    Out { ok: output.status.success(), text: String::from_utf8_lossy(&output.stdout).into_owned() + &String::from_utf8_lossy(&output.stderr) }
}

#[track_caller]
fn must(script: &str) -> String {
    sh(&format!("set -e\n{script}")).good().trim().to_owned()
}

fn text(operation: &str, args: &Value) -> String {
    call(operation, args).unwrap_or_else(|_| panic!("{operation} was refused: {args}")).as_str().unwrap().to_owned()
}

fn set(name: &str, engine: &str, sources: Value) -> Value {
    json!({
        "name": name, "hostName": "real-01", "hostId": "11111111-1111-1111-1111-111111111111", "engine": engine, "runLocation": "Host",
        "schedule": "*-*-* 02:30:00", "keepDaily": 7, "keepWeekly": 4, "keepMonthly": 6, "keepYearly": 1, "checkWeekly": true,
        "pruneWeekly": true, "sources": sources,
        "repositories": [{ "id": REPO, "name": "Main \"nas\" é", "kind": "Local", "engine": engine, "location": format!("{HOME}/{name}/repository") }],
    })
}

fn source(kind: &str, name: &str, more: Value) -> Value {
    let mut source = json!({ "kind": kind, "name": name, "container": "", "database": "", "volume": "", "path": "", "enabled": true });
    more.as_object().unwrap().iter().for_each(|(key, value)| source[key] = value.clone());
    source
}

fn folder(path: &str) -> Value {
    source("Path", path, json!({ "path": path }))
}

/// The first time, or again, which is what "Update now" does.
#[track_caller]
fn install(set: &Value) -> String {
    let name = set["name"].as_str().unwrap();
    must(&format!("mkdir -p {HOME}/{name}"));
    let again = sh(&format!("[ -e /etc/opsdesk/backup/{name}/backup.sh ]")).ok;
    sh(&text("setInstall", &json!({ "set": set, "credentials": {}, "preserve": again }))).good()
}

/// "Back up now" where systemd runs, and the script itself in a container without it.
fn back_up(set: &Value) -> Out {
    let command = text("setCommand", &json!({ "set": set, "repo": set["repositories"][0], "command": "run" }));
    let name = set["name"].as_str().unwrap();
    sh(&format!("if [ -d /run/systemd/system ]; then\n{command}\nelse /etc/opsdesk/backup/{name}/backup.sh; fi"))
}

fn status(set: &Value) -> Value {
    let command = text("statusCommand", &json!({ "names": [set["name"]] }));
    call("statuses", &json!({ "output": must(&command) })).unwrap_or(Value::Null)[0].clone()
}

#[track_caller]
fn back_up_well(set: &Value) {
    // Borg archives are named after the second they start in.
    must("sleep 1.1");
    let log = back_up(set).good();
    let status = status(set);
    assert_eq!(status["result"], "success", "{status}\n{log}");
}

fn snapshots(set: &Value) -> Vec<Value> {
    let repo = &set["repositories"][0];
    let output = sh(&text("setCommand", &json!({ "set": set, "repo": repo, "command": "snapshots" }))).good();
    let read = if set["engine"] == "Restic" { "snapshots" } else { "archives" };
    call(read, &json!({ "output": output })).unwrap_or_else(|_| panic!("{output}")).as_array().unwrap().clone()
}

fn restore_from(set: &Value, source: usize, mode: &str, target: &str, snapshot: &str) -> Out {
    static MINUTE: AtomicU32 = AtomicU32::new(0);
    let minute = MINUTE.fetch_add(1, Ordering::Relaxed);
    let args = json!({ "set": set, "repo": set["repositories"][0], "source": set["sources"][source], "mode": mode, "target": target,
        "snapshotId": snapshot, "now": format!("2026-12-01T{:02}:{:02}:00Z", minute / 60, minute % 60) });
    let plan = call("restorePlan", &args).unwrap_or_else(|_| panic!("no plan for {args}"));
    assert_eq!(plan["canRun"], true, "{plan}");
    sh(plan["script"].as_str().unwrap())
}

fn restore(set: &Value, source: usize, mode: &str, target: &str) -> Out {
    restore_from(set, source, mode, target, "latest")
}

/// Content, names, permissions and links.
fn same(a: &str, b: &str) -> Out {
    let list = |dir: &str| format!("(cd '{dir}' && find . -printf '%p|%y|%m|%l\\n' | sort)");
    sh(&format!("set -e\ndiff -r --no-dereference '{a}' '{b}'\ndiff <({}) <({})", list(a), list(b)))
}

fn has_docker() -> bool {
    sh("command -v docker").ok
}

/// Lets a run believe that it is another day. The tools are the real ones; only the time of the snapshot is given.
fn time_machine() {
    for (tool, option) in [("restic", "backup --time \"$DAY 02:30:00\""), ("borg", "create --timestamp \"${DAY}T02:30:00\"")] {
        let (command, flag) = option.split_once(' ').unwrap();
        must(&format!(
            "[ -e /usr/local/bin/{tool} ] || {{ real=$(command -v {tool}); printf '%s\\n' '#!/bin/bash' \
             'if [ \"$1\" = {command} ] && [ -n \"${{DAY:-}}\" ]; then shift; set -- {command} {flag} \"$@\"; fi' \"exec $real \\\"\\$@\\\"\" \
             > /usr/local/bin/{tool}; chmod 755 /usr/local/bin/{tool}; }}"
        ));
    }
}

fn sample_files(dir: &str) {
    must(&format!(
        "rm -rf {dir}; mkdir -p '{dir}/a b' {dir}/deep/er; cd {dir}\n\
         printf 'first\\n' > note.txt; printf 'x' > \"a b/it's \\\"odd\\\" \\$(id) é.txt\"; : > empty; ln -s note.txt link\n\
         head -c 3000000 /dev/urandom > deep/er/big; chmod 600 deep/er/big; chmod 750 deep"
    ));
}

#[test]
#[ignore = "changes this machine"]
fn files_come_back_the_way_they_were() {
    for engine in ENGINES {
        let name = format!("files-{}", engine.to_lowercase());
        let live = format!("{HOME}/{name}-live");
        let database = format!("{live}/app data.sqlite");
        for dir in ["one", "two"] {
            sample_files(&format!("{live}/{dir}"));
        }
        must(&format!("sqlite3 '{database}' 'pragma journal_mode=wal; create table t(n); insert into t values (1), (2), (39);'"));
        let set = set(&name, engine, json!([
            folder(&format!("{live}/one")), folder(&format!("{live}/two")),
            source("Sqlite", "app", json!({ "path": database })), source("HostConfig", "", json!({})),
        ]));
        install(&set);
        back_up_well(&set);
        // Twice on one day: the clean-up may only remove the first run of each source.
        must(&format!("echo second >> {live}/one/note.txt; echo second >> {live}/two/note.txt; sleep 1; cp -a {live} {HOME}/{name}-expected"));
        back_up_well(&set);
        let expected = |dir: &str| format!("{HOME}/{name}-expected/{dir}");

        for index in 0..4 {
            restore(&set, index, "Test", "").good();
            restore(&set, index, "NewTarget", &format!("{HOME}/{name}-new-{index}{}", if index == 2 { ".sqlite" } else { "" })).good();
        }
        same(&expected("one"), &format!("{HOME}/{name}-new-0{live}/one")).good();
        same(&expected("two"), &format!("{HOME}/{name}-new-1{live}/two")).good();
        assert_eq!(must(&format!("sqlite3 {HOME}/{name}-new-2.sqlite 'select sum(n) from t'")), "42");
        must(&format!("diff /etc/hostname {HOME}/{name}-new-3/etc/hostname"));

        must(&format!("echo broken > {live}/one/note.txt; rm -rf {live}/one/deep {live}/two; sqlite3 '{database}' 'delete from t'"));
        for (index, target) in [(0, format!("{live}/one")), (1, format!("{live}/two")), (2, "app".to_owned())] {
            restore(&set, index, "InPlace", &target).good();
        }
        same(&expected("one"), &format!("{live}/one")).good();
        same(&expected("two"), &format!("{live}/two")).good();
        assert_eq!(must(&format!("sqlite3 '{database}' 'select sum(n) from t'")), "42");
        // The safety snapshots must not stand in the way of the next run.
        back_up_well(&set);
        restore(&set, 0, "Test", "").good();

        // A new server: the set is installed again with the password that was written down, and everything is put back.
        let password = must(&format!("cat /etc/opsdesk/backup/{name}/33333333.pass"));
        must(&format!("rm -rf {live} /etc/opsdesk/backup/{name} /var/lib/opsdesk-backup /root/.cache/restic /root/.cache/borg /root/.config/borg"));
        let mut args = json!({ "set": set, "preserve": false, "credentials": {} });
        args["credentials"][REPO] = json!({ "password": password });
        sh(&text("setInstall", &args)).good();
        for (index, target) in [(0, format!("{live}/one")), (1, format!("{live}/two")), (2, "app".to_owned())] {
            restore(&set, index, "InPlace", &target).good();
        }
        same(&expected("one"), &format!("{live}/one")).good();
        same(&expected("two"), &format!("{live}/two")).good();
        assert_eq!(must(&format!("sqlite3 '{database}' 'select sum(n) from t'")), "42");
    }
}

#[test]
#[ignore = "changes this machine"]
fn files_of_every_day_that_should_stay_do_stay() {
    time_machine();
    for engine in ENGINES {
        let name = format!("days-{}", engine.to_lowercase());
        let live = format!("{HOME}/{name}-live");
        must(&format!("mkdir -p {live}/one {live}/two; sqlite3 {live}/app.sqlite 'create table t(day)'"));
        let mut set = set(&name, engine, json!([
            folder(&format!("{live}/one")), folder(&format!("{live}/two")), source("Sqlite", "app", json!({ "path": format!("{live}/app.sqlite") })),
        ]));
        (set["keepDaily"], set["keepWeekly"], set["keepMonthly"], set["keepYearly"]) = (3.into(), 2.into(), 2.into(), 0.into());
        install(&set);
        // Two months back, then every day from 1 to 14 September. 2026-09-14 is a Monday.
        let days = ["2026-07-10", "2026-08-10"].into_iter().map(str::to_owned).chain((1..=14).map(|day| format!("2026-09-{day:02}")));
        for day in days {
            must(&format!(
                "echo {day} | tee {live}/one/day {live}/two/day >/dev/null; sqlite3 {live}/app.sqlite \"delete from t; insert into t values ('{day}')\"\n\
                 for what in prune check; do touch -d 2020-01-01 /var/lib/opsdesk-backup/{name}.33333333.$what; done; sleep 1\n\
                 DAY={day} /etc/opsdesk/backup/{name}/backup.sh"
            ));
        }
        // restic: the last three days, which are also the last of two weeks and of September, and August. Borg does not count a
        // backup twice, so it goes on to Sunday the 6th, 10 August and 10 July.
        let (kept, oldest) = if engine == "Restic" { (4, "2026-08-10") } else { (6, "2026-07-10") };
        let found = snapshots(&set);
        assert_eq!(found.len(), kept * 3, "{engine}: {found:#?}");
        for index in 0..3 {
            let out = format!("{HOME}/{name}-latest-{index}");
            restore(&set, index, "NewTarget", &out).good();
            let read = if index == 2 { format!("sqlite3 {out} 'select day from t'") } else { format!("cat $(find {out} -name day)") };
            assert_eq!(must(&read), "2026-09-14", "{engine} source {index}");
        }
        // An old day is still there, whole, for each of the sources.
        let old: Vec<&Value> = found.iter().rev().take(3).collect();
        for snapshot in old {
            let id = snapshot["id"].as_str().unwrap();
            let own = (0..3).filter(|index| {
                let out = format!("{HOME}/{name}-old-{index}-{}", id.replace(|c: char| !c.is_ascii_alphanumeric(), ""));
                let read = if *index == 2 { format!("sqlite3 {out} 'select day from t'") } else { format!("cat $(find {out} -name day)") };
                restore_from(&set, *index, "NewTarget", &out, id).ok && sh(&read).text.trim() == oldest
            });
            assert_eq!(own.count(), 1, "{engine}: {snapshot}");
        }
    }
}

#[test]
#[ignore = "changes this machine"]
fn files_on_a_full_disk_do_not_cost_the_old_backup() {
    for engine in ENGINES {
        let name = format!("full-{}", engine.to_lowercase());
        let live = format!("{HOME}/{name}-live");
        sample_files(&format!("{live}/data"));
        let set = set(&name, engine, json!([folder(&format!("{live}/data"))]));
        if !sh(&format!("mkdir -p {HOME}/{name}; mount -t tmpfs -o size=40m tmpfs {HOME}/{name}")).ok {
            eprintln!("no right to mount here; skipped");
            return;
        }
        install(&set);
        back_up_well(&set);
        must(&format!("cp -a {live} {HOME}/{name}-expected; head -c 90000000 /dev/urandom > {live}/data/more"));
        let log = back_up(&set).bad();
        assert_eq!(status(&set)["result"], "failed", "{log}");
        restore(&set, 0, "NewTarget", &format!("{HOME}/{name}-new")).good();
        same(&format!("{HOME}/{name}-expected/data"), &format!("{HOME}/{name}-new{live}/data")).good();
        must(&format!("mount -o remount,size=400m {HOME}/{name}"));
        back_up_well(&set);
        must(&format!("umount -l {HOME}/{name}"));
    }
}

#[test]
#[ignore = "changes this machine"]
fn files_can_be_backed_up_again_after_a_crash() {
    for engine in ENGINES {
        let (name, tool) = (format!("crash-{}", engine.to_lowercase()), engine.to_lowercase());
        let live = format!("{HOME}/{name}-live");
        must(&format!("mkdir -p {live}; echo safe > {live}/note.txt"));
        let set = set(&name, engine, json!([folder(&live)]));
        install(&set);
        back_up_well(&set);
        must(&format!("head -c 700000000 /dev/urandom > {live}/big"));
        // Like a power cut: nothing gets the chance to tidy up.
        let log = must(&format!(
            "/etc/opsdesk/backup/{name}/backup.sh >/dev/null 2>&1 & script=$!\n\
             for i in $(seq 1 100); do pgrep -x {tool} >/dev/null && break; sleep 0.1; done; sleep 1\n\
             pkill -9 -x {tool} && echo killed; kill -9 $script; wait $script 2>/dev/null || true"
        ));
        assert!(log.contains("killed"), "{engine} was already done: {log}");
        must(&format!("rm {live}/big"));
        back_up_well(&set);
        restore(&set, 0, "Test", "").good();
    }
}

#[test]
#[ignore = "changes this machine"]
fn files_stopped_by_systemd_did_not_succeed() {
    if !sh("[ -d /run/systemd/system ]").ok {
        return;
    }
    let live = format!("{HOME}/stopped-live");
    must(&format!("mkdir -p {live}; head -c 700000000 /dev/urandom > {live}/big"));
    let mut set = set("stopped", "Restic", json!([folder(&live)]));
    set["hooks"] = json!([{ "when": "PreBackup", "command": format!("touch {HOME}/maintenance") }, { "when": "PostBackup", "command": format!("rm {HOME}/maintenance") }]);
    install(&set);
    must(&format!("systemctl start --no-block opsdesk-set-stopped.service; for i in $(seq 1 100); do [ -e {HOME}/maintenance ] && break; sleep 0.1; done; sleep 1; systemctl stop opsdesk-set-stopped.service"));
    assert_eq!(status(&set)["result"], "failed");
    must(&format!("[ ! -e {HOME}/maintenance ]"));

    must("systemctl is-enabled opsdesk-set-stopped.timer; systemctl is-active opsdesk-set-stopped.timer");
    let found = call("timers", &json!({ "output": sh(&text("timerCommand", &json!({}))).good() })).unwrap_or(Value::Null).to_string();
    assert!(found.contains("dpkg-db-backup.timer"), "{found}");
    must(&text("setCommand", &json!({ "set": set, "repo": set["repositories"][0], "command": "remove" })));
    must("[ ! -e /etc/systemd/system/opsdesk-set-stopped.timer ] && [ -s /etc/opsdesk/backup/stopped/33333333.pass ]");
}

#[test]
#[ignore = "changes this machine"]
fn files_keep_their_backup_when_the_update_has_a_wrong_password() {
    for engine in ENGINES {
        let name = format!("update-{}", engine.to_lowercase());
        let live = format!("{HOME}/{name}-live");
        must(&format!("mkdir -p {live}; echo safe > {live}/note.txt"));
        let set = set(&name, engine, json!([folder(&live)]));
        install(&set);
        back_up_well(&set);
        let mut wrong = json!({ "set": set, "preserve": true, "credentials": {} });
        wrong["credentials"][REPO] = json!({ "password": "typed by mistake" });
        sh(&text("setInstall", &wrong)).bad();
        back_up_well(&set);
        // Installing it again, which is what "Update now" does, keeps the password and the snapshots.
        install(&set);
        back_up_well(&set);
        restore(&set, 0, "Test", "").good();
    }
}

#[test]
#[ignore = "changes this machine"]
fn files_can_be_previewed_listed_and_forgotten() {
    for engine in ENGINES {
        let name = format!("tools-{}", engine.to_lowercase());
        let live = format!("{HOME}/{name}-live");
        must(&format!("mkdir -p {live}/skip; echo safe > {live}/note.txt; echo no > {live}/skip/not-this.txt"));
        let mut set = set(&name, engine, json!([folder(&live)]));
        set["sources"][0]["excludes"] = format!("{live}/skip").into();
        install(&set);
        let preview = sh(&text("setDryRun", &json!({ "set": set }))).good();
        assert_eq!(snapshots(&set).len(), 0, "the preview made a snapshot: {preview}");
        back_up_well(&set);
        let command = |name: &str, more: Value| {
            let mut args = json!({ "set": set, "repo": set["repositories"][0], "command": name });
            more.as_object().unwrap().iter().for_each(|(key, value)| args[key] = value.clone());
            sh(&text("setCommand", &args)).good()
        };
        let first = snapshots(&set)[0]["id"].clone();
        let files = command("list", json!({ "snapshotId": first, "path": live }));
        assert!(files.contains("note.txt") && !files.contains("not-this.txt"), "{files}");
        command("check", json!({ "full": false }));
        command("check", json!({ "full": true }));
        command("unlock", json!({}));
        command("forget", json!({ "snapshotId": first }));
        assert_eq!(snapshots(&set).len(), 0);
    }
}

/// A database in Docker: how to fill it, damage it and read it back. `{db}` is the database.
struct Server {
    kind: &'static str,
    image: &'static str,
    settings: &'static str,
    ready: &'static str,
    client: &'static str,
    fill: String,
    damage: &'static str,
    /// Where to run what drops the database.
    drop: (&'static str, &'static str),
    check: &'static str,
}

impl Server {
    fn drop_is_known(&self) -> bool {
        !self.drop.1.is_empty()
    }
}

fn servers() -> Vec<Server> {
    // Text that looks like the commands a restore filters out of a dump.
    let rows: Vec<String> = (1..=1500).map(|i| format!("('row {i} it''s é\nUSE other;\nCREATE DATABASE x;')")).collect();
    let rows = rows.join(",");
    let postgres = |image: &'static str| Server {
        kind: "Postgres",
        image,
        settings: "-e POSTGRES_USER=app -e POSTGRES_PASSWORD=\"it's\" -e POSTGRES_DB=shop",
        ready: "pg_isready -h 127.0.0.1 -U app",
        client: "psql -v ON_ERROR_STOP=1 -U app -d {db} -At",
        fill: format!(
            "create role reader; create table orders(id serial primary key, text text); insert into orders(text) values {rows}; \
             create view recent as select * from orders where id > 1400; grant select on orders to reader;"
        ),
        damage: "drop view recent; delete from orders where id > 10; create table later(id int);",
        drop: ("postgres", "drop database shop;"),
        check: "select count(*), md5(string_agg(text, ',' order by id)), (select count(*) from recent) from orders;",
    };
    let mysql = |kind, image, settings, client| Server {
        kind,
        image,
        settings,
        ready: "$(command -v mariadb || command -v mysql) -h 127.0.0.1 -uroot -psecret -e 'select 1'",
        client,
        fill: format!(
            "create table orders(id int auto_increment primary key, text text) default charset utf8mb4; insert into orders(text) values {rows}; \
             create view recent as select * from orders where id > 1400; create procedure hello() select 1; \
             create trigger upper_case before insert on orders for each row set new.text = upper(new.text);"
        ),
        damage: "drop view recent; drop procedure hello; delete from orders where id > 10;",
        drop: ("mysql", "drop database shop;"),
        check: "select count(*), sum(crc32(text)), (select count(*) from recent), (select count(*) from information_schema.routines where routine_schema = database()) from orders;",
    };
    vec![
        postgres("postgres:18-alpine"),
        postgres("postgres:17-alpine"),
        postgres("postgres:14"),
        mysql("MariaDb", "mariadb:11", "-e MARIADB_ROOT_PASSWORD=secret -e MARIADB_DATABASE=shop", "mariadb --default-character-set=utf8mb4 -uroot -psecret -N {db}"),
        mysql("MySql", "mysql:8.4", "-e MYSQL_ROOT_PASSWORD=secret -e MYSQL_DATABASE=shop", "mysql --default-character-set=utf8mb4 -uroot -psecret -N {db} 2>/dev/null"),
        Server {
            kind: "Mongo",
            image: "mongo:7",
            settings: "-e MONGO_INITDB_ROOT_USERNAME=root -e MONGO_INITDB_ROOT_PASSWORD=secret",
            ready: "mongosh -u root -p secret --quiet --host 127.0.0.1 --eval 'db.runCommand({ ping: 1 })'",
            client: "cat > /tmp/run.js; mongosh -u root -p secret --authenticationDatabase admin --quiet {db} /tmp/run.js",
            fill: "db.orders.insertMany([...Array(1500).keys()].map(n => ({ n, text: 'row é ' + n }))); db.orders.createIndex({ n: 1 });".into(),
            damage: "db.orders.deleteMany({ n: { $gt: 10 } }); db.orders.updateMany({}, { $set: { text: 'broken' } });",
            drop: ("shop", "db.dropDatabase();"),
            check: "print(db.orders.countDocuments(), db.orders.aggregate([{ $group: { _id: 0, s: { $sum: '$n' }, t: { $addToSet: '$text' } } }]).toArray().map(r => r.s + ' ' + r.t.length)[0], db.orders.getIndexes().length)",
        },
    ]
}

fn start(container: &str, image: &str, settings: &str, ready: &str) {
    must(&format!(
        "docker rm -fv {container} >/dev/null 2>&1 || true\nfor i in 1 2 3; do docker pull -q {image} && break; sleep 10; done\n\
         docker run -d --name {container} {settings} {image} >/dev/null\nfine=0\n\
         for i in $(seq 1 90); do if docker exec {container} sh -c {} >/dev/null 2>&1; then fine=$((fine+1)); [ $fine -ge 3 ] && exit 0; else fine=0; fi; sleep 1; done\n\
         docker logs --tail 20 {container}; exit 1",
        crate::shell_quote(ready)
    ));
}

#[test]
#[ignore = "changes this machine"]
fn databases_come_back_the_way_they_were() {
    if !has_docker() {
        return;
    }
    let mut failures = Vec::new();
    for server in servers() {
        for engine in ENGINES {
            let label = format!("{} with {engine}", server.image);
            let result = std::panic::catch_unwind(|| database_round(&server, engine));
            println!("{label}: {}", if result.is_ok() { "ok" } else { "FAILED" });
            if result.is_err() {
                failures.push(label);
            }
        }
        sh(&format!("docker rmi -f {}", server.image));
    }
    assert!(failures.is_empty(), "{failures:?}");
}

fn database_round(server: &Server, engine: &str) {
    let name = format!("{}-{}", server.image.replace([':', '.'], "-"), engine.to_lowercase());
    let container = format!("{name}-1");
    start(&container, server.image, server.settings, server.ready);
    let run = |database: &str, input: &str| {
        std::fs::write("/tmp/opsdesk-real.input", input).unwrap();
        must(&format!("docker exec -i {container} sh -c {} < /tmp/opsdesk-real.input", crate::shell_quote(&server.client.replace("{db}", database))))
    };
    run("shop", &server.fill);
    let before = run("shop", server.check);
    assert!(before.contains("1500"), "{before}");

    // PostgreSQL and MySQL name their database themselves, in the container's settings.
    let database = if server.kind == "Mongo" { "shop" } else { "" };
    let set = set(&name, engine, json!([source(server.kind, "shop", json!({ "container": container, "database": database }))]));
    install(&set);
    back_up_well(&set);
    back_up_well(&set);
    let log = restore(&set, 0, "Test", "").good();
    assert!(log.contains("restored"), "{log}");
    restore(&set, 0, "NewTarget", "copy").good();
    assert_eq!(run("copy", server.check), before, "the copy differs");

    run("shop", server.damage);
    restore(&set, 0, "InPlace", "shop").good();
    assert_eq!(run("shop", server.check), before, "the live database differs");

    // The server is lost: a new, empty one takes its place, without the role that the dump gives rights to.
    must(&format!("docker rm -fv {container} >/dev/null"));
    start(&container, server.image, server.settings, server.ready);
    restore(&set, 0, "InPlace", "shop").good();
    assert_eq!(run("shop", server.check), before, "a new server differs");
    // Only the database is gone.
    if server.drop_is_known() {
        run(server.drop.0, server.drop.1);
        restore(&set, 0, "InPlace", "shop").good();
        assert_eq!(run("shop", server.check), before, "a dropped database differs");
    }

    // A dump that cannot be made is a failed run, and the good one stays the newest.
    let kept = snapshots(&set).len();
    must(&format!("docker stop -t 5 {container} >/dev/null"));
    back_up(&set).bad();
    assert_eq!(status(&set)["result"], "failed");
    assert_eq!(snapshots(&set).len(), kept);
    must(&format!("docker start {container} >/dev/null"));
    restore(&set, 0, "Test", "").good();
    must(&format!("docker rm -fv {container} >/dev/null"));
}

#[test]
#[ignore = "changes this machine"]
fn a_cache_comes_back_as_a_file() {
    if !has_docker() {
        return;
    }
    for (image, engine) in [("redis:7-alpine", "Restic"), ("valkey/valkey:8-alpine", "Borg")] {
        let name = format!("cache-{}", engine.to_lowercase());
        let container = format!("{name}-1");
        start(&container, image, "", "redis-cli ping");
        must(&format!("docker exec {container} redis-cli set greeting 'hello é' >/dev/null"));
        let set = set(&name, engine, json!([source("Redis", "cache", json!({ "container": container }))]));
        install(&set);
        back_up_well(&set);
        restore(&set, 0, "Test", "").good();
        restore(&set, 0, "NewTarget", &format!("{HOME}/{name}-new")).good();
        must(&format!("docker rm -fv {container} >/dev/null; docker run -d --name {container} -v {HOME}/{name}-new:/data --user 0 {image} >/dev/null; sleep 3"));
        assert_eq!(must(&format!("docker exec {container} redis-cli --raw get greeting")), "hello é");
        must(&format!("docker rm -fv {container} >/dev/null"));
    }
}

#[test]
#[ignore = "changes this machine"]
fn volumes_come_back_and_their_containers_run_again() {
    if !has_docker() {
        return;
    }
    for (engine, hook) in [("Restic", "Pause"), ("Borg", "Stop"), ("Restic", "None")] {
        let name = format!("volume-{}-{}", engine.to_lowercase(), hook.to_lowercase());
        let (volume, container) = (format!("{name}_data"), format!("{name}-1"));
        must(&format!("docker volume create {volume} >/dev/null; docker run -d --name {container} -v {volume}:/data alpine:3 sleep 100000 >/dev/null; docker run -d --name {container}b -v {volume}:/data alpine:3 sleep 100000 >/dev/null"));
        let path = must(&format!("docker volume inspect --format '{{{{.Mountpoint}}}}' {volume}"));
        sample_files(&format!("{path}/files"));
        let hooked = json!({ "volume": volume, "container": container, "volumeHook": hook });
        let set = set(&name, engine, json!([source("Volume", "", hooked)]));
        install(&set);
        back_up_well(&set);
        must(&format!("cp -a {path} {HOME}/{name}-expected; echo broken > {path}/files/note.txt; rm -r {path}/files/deep"));
        restore(&set, 0, "Test", "").good();
        restore(&set, 0, "InPlace", &volume).good();
        same(&format!("{HOME}/{name}-expected"), &path).good();
        for user in [&container, &format!("{container}b")] {
            assert_eq!(must(&format!("docker inspect --format '{{{{.State.Status}}}}' {user}")), "running");
        }
        // The volume is lost with everything that used it.
        must(&format!("docker rm -f {container} {container}b >/dev/null; docker volume rm {volume} >/dev/null"));
        restore(&set, 0, "Test", "").good();
        restore(&set, 0, "InPlace", &volume).good();
        same(&format!("{HOME}/{name}-expected"), &path).good();
        must(&format!("docker volume rm {volume} >/dev/null"));
    }
}

#[test]
#[ignore = "changes this machine"]
fn a_database_on_the_server_itself_comes_back() {
    if !sh("command -v psql && id postgres && systemctl start postgresql && sleep 3 && runuser -u postgres -- psql -c 'select 1'").ok {
        eprintln!("no PostgreSQL on this machine; skipped");
        return;
    }
    let sql = |database: &str, code: &str| must(&format!("cd /; runuser -u postgres -- psql -v ON_ERROR_STOP=1 -At -d {database} -c {}", crate::shell_quote(code)));
    must("cd /; runuser -u postgres -- dropdb --if-exists shop; runuser -u postgres -- dropdb --if-exists copy; runuser -u postgres -- createdb shop");
    sql("shop", "create table orders as select n, 'row ' || n as text from generate_series(1, 1500) n");
    let check = "select count(*), md5(string_agg(text, ',' order by n)) from orders";
    let before = sql("shop", check);
    for engine in ENGINES {
        let name = format!("host-db-{}", engine.to_lowercase());
        let set = set(&name, engine, json!([source("Postgres", "shop", json!({ "database": "shop" }))]));
        install(&set);
        back_up_well(&set);
        restore(&set, 0, "Test", "").good();
        restore(&set, 0, "NewTarget", "copy").good();
        assert_eq!(sql("copy", check), before);
        sql("shop", "delete from orders where n > 10");
        restore(&set, 0, "InPlace", "shop").good();
        assert_eq!(sql("shop", check), before);
        must("cd /; runuser -u postgres -- dropdb copy");
    }
}

#[test]
#[ignore = "changes this machine"]
fn repositories_on_other_machines_work_and_keep_their_keys() {
    if !has_docker() {
        return;
    }
    let live = format!("{HOME}/remote-live");
    sample_files(&live);
    must(&format!(
        "mkdir -p /root/.ssh {HOME}/ssh; chmod 700 /root/.ssh; [ -e /root/.ssh/id_ed25519 ] || ssh-keygen -q -t ed25519 -N '' -f /root/.ssh/id_ed25519\n\
         cat /root/.ssh/id_ed25519.pub >> /root/.ssh/authorized_keys; chmod 600 /root/.ssh/authorized_keys\n\
         systemctl start ssh; sleep 1; ssh-keyscan localhost >> /root/.ssh/known_hosts 2>/dev/null; ssh -o BatchMode=yes root@localhost true"
    ));
    must("docker rm -fv rest-server s3-server >/dev/null 2>&1 || true\n\
        docker run -d --name rest-server -p 127.0.0.1:8000:8000 -e DISABLE_AUTHENTICATION=1 restic/rest-server >/dev/null\n\
        docker run -d --name s3-server -p 127.0.0.1:9000:9000 rclone/rclone serve s3 --addr :9000 --auth-key opsdesk,secret-key /data >/dev/null\nsleep 5");
    let keys = json!({ "accessKey": "opsdesk", "secretKey": "secret-key" });
    for (kind, engine, location, secret) in [
        ("Sftp", "Restic", format!("root@localhost:{HOME}/ssh/restic"), Value::Null),
        ("BorgSsh", "Borg", format!("root@localhost:{HOME}/ssh/borg"), Value::Null),
        ("Rest", "Restic", "http://127.0.0.1:8000/web".to_owned(), Value::Null),
        ("S3", "Restic", "backups/web".to_owned(), keys),
    ] {
        let mut set = set(&format!("remote-{}", kind.to_lowercase()), engine, json!([folder(&live)]));
        let repo = &mut set["repositories"][0];
        (repo["kind"], repo["location"]) = (kind.into(), location.into());
        if kind == "S3" {
            repo["endpoint"] = "http://127.0.0.1:9000".into();
        }
        let mut args = json!({ "set": set, "preserve": false, "credentials": {} });
        args["credentials"][REPO] = secret;
        sh(&text("setInstall", &args)).good();
        back_up_well(&set);
        // An update without typing the keys again.
        install(&set);
        back_up_well(&set);
        let out = format!("{HOME}/remote-{}-new", kind.to_lowercase());
        restore(&set, 0, "NewTarget", &out).good();
        same(&live, &format!("{out}{live}")).good();
        println!("{kind}: ok");
    }
    must("docker rm -fv rest-server s3-server >/dev/null");
}

#[test]
#[ignore = "changes this machine"]
fn files_of_a_single_plan_come_back() {
    let live = format!("{HOME}/plan-live");
    sample_files(&live);
    let plan = json!({ "name": "single", "kind": "Local", "location": format!("{HOME}/plan-repository"), "paths": [live, "/etc/hostname"], "excludes": [],
        "keepDaily": 7, "keepWeekly": 4, "keepMonthly": 6, "schedule": "daily" });
    sh(&text("planInstall", &json!({ "plan": plan }))).good();
    must("/etc/opsdesk-backup/single/backup.sh");
    must("/etc/opsdesk-backup/single/backup.sh");
    let output = must(&text("planCommand", &json!({ "planName": "single", "command": "snapshots" })));
    let found = call("snapshots", &json!({ "output": output })).unwrap_or(Value::Null);
    // Newer versions of restic also keep the very first snapshot until there are as many as asked for.
    assert!(found.as_array().is_some_and(|all| (1..=2).contains(&all.len())), "{found}");
    must(&text("planCommand", &json!({ "planName": "single", "command": "check" })));
    must(&format!("set -a; . /etc/opsdesk-backup/single/repo.env; set +a; restic restore latest --target {HOME}/plan-new"));
    same(&live, &format!("{HOME}/plan-new{live}")).good();
}

#[test]
#[ignore = "changes this machine"]
fn files_behind_a_link_are_not_forgotten_in_silence() {
    for engine in ENGINES {
        let name = format!("link-{}", engine.to_lowercase());
        let live = format!("{HOME}/{name}-live");
        must(&format!("mkdir -p {live}/real; echo safe > {live}/real/note.txt; ln -sfn {live}/real {live}/shown"));
        let set = set(&name, engine, json!([folder(&format!("{live}/shown"))]));
        install(&set);
        let log = back_up(&set).bad();
        assert!(log.contains(&format!("is only a link to {live}/real")), "{log}");
        assert_eq!(status(&set)["result"], "failed");
    }
}

#[test]
#[ignore = "changes this machine"]
fn volumes_on_another_drive_are_never_saved_empty() {
    if !has_docker() {
        return;
    }
    let live = format!("{HOME}/drive");
    must(&format!("mkdir -p {live}; echo safe > {live}/note.txt; docker volume create --opt type=none --opt o=bind --opt device={live} drive_data >/dev/null; docker run -d --name drive-1 -v drive_data:/data alpine:3 sleep 100000 >/dev/null"));
    for (hook, fine) in [("Pause", true), ("Stop", false)] {
        let set = set(&format!("drive-{}", hook.to_lowercase()), "Restic", json!([source("Volume", "", json!({ "volume": "drive_data", "container": "drive-1", "volumeHook": hook }))]));
        install(&set);
        if fine {
            back_up_well(&set);
            restore(&set, 0, "Test", "").good();
            assert!(restore(&set, 0, "InPlace", "drive_data").bad().contains("on another drive"));
        } else {
            let log = back_up(&set).bad();
            assert!(log.contains("only there while its container runs") && snapshots(&set).is_empty(), "{log}");
        }
        assert_eq!(must("docker inspect --format '{{.State.Status}}' drive-1"), "running");
    }
    must("docker rm -f drive-1 >/dev/null; docker volume rm drive_data >/dev/null");
}
