//! Runs the scripts in bash with stand-ins for the tools of a server, because a wrong option only shows when it runs.

use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};

use serde_json::{Value, json};

use super::{advice, call, deep, items, scripts, text_of};
use crate::test_bash::bash;

struct Run {
    ok: bool,
    output: String,
    files: std::path::PathBuf,
}

impl Run {
    fn file(&self, name: &str) -> String {
        std::fs::read_to_string(self.files.join(name)).unwrap_or_default()
    }
}

impl Drop for Run {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.files);
    }
}

const TOOLS: &str = r#"
sleep(){ :; }
log(){ echo "$*" >> "$ROOT/log"; }
systemctl(){ log "systemctl $*"; case "$*" in "is-active crowdsec"|"is-active crowdsec-firewall-bouncer"|"is-active fail2ban") echo active;; "is-active --quiet"*) return 3;; "stop crowdsec-firewall-bouncer") [ -z "${NO_STOP:-}" ];; esac; }
"#;

/// Runs a script whose system paths point into a temporary folder. `files` are written there first.
fn run(script: &str, setup: &str, files: &[(&str, &str)]) -> Option<Run> {
    static COUNT: AtomicU32 = AtomicU32::new(0);
    let root = std::env::temp_dir().join(format!("opsdesk-security-{}-{}", std::process::id(), COUNT.fetch_add(1, Ordering::Relaxed)));
    std::fs::create_dir_all(root.join("run")).unwrap();
    for (name, content) in files {
        let path = root.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }
    let local = root.to_string_lossy().replace('\\', "/");
    let script = script
        .replace("/usr/sbin/sshd", "sshd")
        .replace("/run/opsdesk", &format!("{local}/run/opsdesk"))
        .replace("/etc/", &format!("{local}/etc/"))
        .replace("/root/", &format!("{local}/root/"));
    std::fs::write(root.join("run.sh"), format!("ROOT='{local}'; ROOT=$(cygpath -u \"$ROOT\" 2>/dev/null || echo \"$ROOT\")\n{TOOLS}\n{setup}\n{script}")).unwrap();
    let Some(bash) = bash() else {
        eprintln!("bash is not installed; script not run");
        return None;
    };
    let output = Command::new(bash).arg(format!("{local}/run.sh")).output().unwrap();
    let text = String::from_utf8_lossy(&output.stdout).into_owned() + &String::from_utf8_lossy(&output.stderr);
    Some(Run { ok: output.status.success(), output: text, files: root })
}

fn script(operation: &str, args: Value) -> String {
    call(operation, &args).unwrap().as_str().unwrap().to_owned()
}

/// A scan that finds everything there is to find on a distribution.
fn everything(packages: &str) -> String {
    format!(
        "root=1\npriv=1\npkgmgr={packages}\nsshd_permitrootlogin=yes\nsshd_passwordauthentication=yes\nsshd_kbdinteractiveauthentication=yes\nsshd_maxauthtries=6\n\
         sshd_permitemptypasswords=yes\npending=3\nstale=2\nreboot=1\nlisten=tcp *:80\n##END"
    )
}

fn fix(packages: &str, finding: &str, index: usize) -> String {
    let report = advice::report(&everything(packages), "", "");
    let found = items(&report, "findings").iter().find(|found| found["id"] == finding).unwrap();
    text_of(&found["fixes"][index], "script").to_owned()
}

#[test]
fn every_script_is_valid_bash() {
    let Some(bash) = bash() else { return };
    let mut all = vec![scripts::scan(""), scripts::scan("0123abcd"), scripts::DEEP.to_owned()];
    all.extend(["scanCommand", "deepCommand", "resume"].map(|name| script(name, json!({ "elevation": 2 }))));
    all.extend(["unban", "lookup", "searchLogs"].map(|name| script(name, json!({ "value": "192.0.2.1", "elevation": 1 }))));
    all.push(script("sharing", json!({ "on": true, "elevation": 3 })));
    all.push(script("pause", json!({ "seconds": 900 })));
    all.push(script("removeKey", json!({ "user": "root", "fingerprint": "SHA256:abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG" })));
    for extra in ["", "sec_updates=2\n", "cs_active=active\n", "f2b_installed=1\ncs_installed=1\n"] {
        for packages in ["apt", "dnf", "yum", "pacman", "apk"] {
            let report = advice::report(&format!("{extra}{}", everything(packages)), "", "");
            all.extend(items(&report, "findings").iter().flat_map(|found| items(found, "fixes")).map(|fix| text_of(fix, "script").to_owned()));
        }
    }
    all.sort();
    all.dedup();
    assert!(all.len() > 30);
    // One process for all of them: each script becomes the body of a function that is never called.
    let joined: String = all.iter().enumerate().map(|(index, script)| format!("f{index}(){{\n{script}\n}}\n")).collect();
    let file = std::env::temp_dir().join(format!("opsdesk-syntax-{}.sh", std::process::id()));
    std::fs::write(&file, &joined).unwrap();
    let output = Command::new(&bash).arg("-n").arg(&file).output().unwrap();
    let _ = std::fs::remove_file(&file);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
}

#[test]
fn the_scan_runs_and_is_read_back() {
    let setup = r#"
id(){ echo 0; }
ss(){ printf 'tcp LISTEN 0 128 0.0.0.0:5432 0.0.0.0:*\ntcp LISTEN 0 128 127.0.0.1:25 0.0.0.0:*\n'; }
sshd(){ printf 'port 2222\npermitrootlogin yes\npasswordauthentication yes\nusepam yes\n'; }
ufw(){ printf 'Status: active\n\nTo                         Action      From\n--                         ------      ----\n5432/tcp                   ALLOW       Anywhere                   # db\n6379/tcp                   ALLOW       192.0.2.0/24\n443/tcp (v6)               ALLOW       Anywhere (v6)\n'; }
apt-get(){ :; }; unattended-upgrade(){ :; }
apt-config(){ echo 'APT::Periodic::Unattended-Upgrade "1";'; }
apt(){ printf 'Listing...\nopenssl/stable-security 3 amd64\nvim/stable 9 amd64\n'; }
"#;
    let Some(run) = run(&scripts::scan("0123abcd"), setup, &[("etc/os-release", "PRETTY_NAME=\"Test Linux\"\n")]) else { return };
    let report = advice::report(&run.output, "0123abcd", "2026-12-01T00:00:00Z");
    let facts = &report["facts"];
    assert_eq!((&facts["os"], &facts["packages"], &facts["privileged"]), (&json!("Test Linux"), &json!("apt"), &json!(true)), "{}", run.output);
    assert_eq!((&facts["ufw"], &facts["allowedPorts"]), (&json!(true), &json!([443, 5432])));
    assert_eq!((&facts["sshPorts"], &facts["sshd"]["permitrootlogin"], &facts["sshd"]["usepam"]), (&json!([2222]), &json!("yes"), &Value::Null));
    assert_eq!((&facts["autoUpdates"], &facts["pendingUpdates"], &facts["securityUpdates"]), (&json!(true), &json!(2), &json!(1)));
    assert_eq!(facts["ports"], json!([{ "protocol": "tcp", "address": "0.0.0.0", "port": 5432, "public": true }]));
}

#[test]
fn a_timer_that_only_downloads_is_not_automatic() {
    let setup = "dnf(){ :; }\nsystemctl(){ [ \"$*\" = 'is-active --quiet dnf-automatic.timer' ]; }";
    let automatic = |conf: &str| {
        let run = run(&scripts::scan(""), setup, &[("etc/dnf/automatic.conf", conf)])?;
        Some(advice::report(&run.output, "", "")["facts"]["autoUpdates"] == true)
    };
    let Some(downloads) = automatic("[commands]\napply_updates = no\n") else { return };
    assert!(!downloads && automatic("[commands]\napply_updates = yes\n").unwrap());
}

#[test]
fn crowdsec_output_is_read_with_its_log_lines_removed() {
    let setup = r#"
cscli(){ case "$*" in
  "decisions list -o json --limit 0") cat "$ROOT/alerts.json";;
  "decisions list -a -o raw --limit 0") printf 'id,source,ip,reason,action,country,as,events_count,expiration,simulated,alert_id\n1,crowdsec,Ip:192.0.2.1,crowdsecurity/ssh-bf,ban,,,1,3h,false,1\n2,CAPI,Ip:192.0.2.2,http:scan,ban,,,0,3h,false,2\n3,CAPI,Ip:192.0.2.3,http:scan,ban,,,0,3h,false,2\n4,lists:x,Ip:192.0.2.4,firehol,ban,,,0,3h,false,3\n';;
  "alerts list"*) cat "$ROOT/alerts.json";;
  "bouncers list"*) echo '[{"name":"fw","type":"crowdsec-firewall-bouncer","last_pull":null}]';;
  version) echo 'version: v1.6.8-debian';;
  *Sharing*) echo '(func(v bool) *bool { return &v })(true)';;
esac; }
"#;
    let stamp = chrono::Utc::now().format("%Y-%m-%d %H:%M:%S.123456 +0000 UTC").to_string();
    // The way `cscli` prints it: one space per level.
    let alerts = format!(
        "[\n {{\n  \"decisions\": [\n   {{\n    \"duration\": \"3h59m0s\",\n    \"origin\": \"crowdsec\",\n    \"scenario\": \"crowdsecurity/ssh-bf\",\n    \"value\": \"192.0.2.1\"\n   }}\n  ],\n  \
         \"events\": [\n   {{\n    \"meta\": [\n     {{\n      \"key\": \"log\",\n      \"value\": \"x\"\n     }}\n    ]\n   }}\n  ],\n  \"events_count\": 6,\n  \"scenario\": \"crowdsecurity/ssh-bf\",\n  \
         \"source\": {{\n   \"ip\": \"192.0.2.1\"\n  }},\n  \"stop_at\": \"{stamp}\"\n }}\n]"
    );
    let Some(run) = run(scripts::DEEP, setup, &[("alerts.json", &alerts)]) else { return };
    assert!(!run.output.contains("\"meta\""), "{}", run.output);
    let read = deep::read(&json!({ "output": run.output, "now": "2026-12-01T00:00:00Z" }));
    let crowdsec = &read["crowdsec"];
    assert_eq!((&crowdsec["version"], &crowdsec["sharing"], &crowdsec["enrolled"]), (&json!("v1.6.8-debian"), &json!(false), &json!(false)));
    assert_eq!((&crowdsec["communityCount"], &crowdsec["community"]), (&json!(3), &json!(["http:scan (2)", "firehol (1)"])));
    assert_eq!((&crowdsec["attacks"]["day"], &crowdsec["bans"][0]["ip"], &crowdsec["bouncerStale"]), (&json!(6), &json!("192.0.2.1"), &json!(true)));
}

/// The relevant part of the configuration that CrowdSec installs.
const CONFIG: &str = "common:\n  log_level: info\napi:\n  client:\n    insecure_skip_verify: false\n  server:\n    log_level: info\n    online_client: # Central API\n      \
    credentials_path: /x.yaml\n    trusted_ips: # IP ranges\n      - 127.0.0.1\n#    tls:\nprometheus:\n  enabled: true\n";
const CONFIG_FILE: &str = "etc/crowdsec/config.yaml";

#[test]
fn sharing_changes_one_line_and_nothing_else() {
    let change = |on: bool, config: &str| run(&script("sharing", json!({ "on": on })), "crowdsec(){ return 0; }", &[(CONFIG_FILE, config)]);
    let Some(off) = change(false, CONFIG) else { return };
    let expected = CONFIG.replace("/x.yaml\n", "/x.yaml\n      sharing: false\n");
    assert_eq!((off.ok, off.file(CONFIG_FILE)), (true, expected.clone()), "{}", off.output);
    assert!(off.file("log").contains("reload crowdsec"));
    assert_eq!(change(true, &expected).unwrap().file(CONFIG_FILE), expected.replace("sharing: false", "sharing: true"));
    let last = "api:\n    server:\n        online_client:\n            credentials_path: /x.yaml\n";
    assert_eq!(change(true, last).unwrap().file(CONFIG_FILE), format!("{last}            sharing: true\n"));
    let other = "api:\n  server:\n    log_level: info\n";
    let none = change(true, other).unwrap();
    assert!(!none.ok && none.file(CONFIG_FILE) == other);
}

#[test]
fn a_rejected_configuration_is_put_back() {
    let Some(run) = run(&script("sharing", json!({ "on": false })), "crowdsec(){ echo 'bad config'; return 1; }", &[(CONFIG_FILE, CONFIG)]) else { return };
    assert!(!run.ok && run.output.contains("bad config") && !run.file("log").contains("reload"));
    assert_eq!(run.file(CONFIG_FILE), CONFIG);
}

#[test]
fn a_pause_always_plans_its_end() {
    let setup = "systemd-run(){ log \"systemd-run $*\"; [ -z \"${NO_TIMER:-}\" ]; }";
    let pause = |seconds: i64, extra: &str| run(&script("pause", json!({ "seconds": seconds })), &format!("{setup}\n{extra}"), &[]);
    let Some(paused) = pause(86_400, "") else { return };
    let log = paused.file("log");
    assert!(paused.ok && log.contains("--on-active=14400s"), "{log}{}", paused.output);
    assert!(log.find("systemd-run").unwrap() < log.find("stop crowdsec-firewall-bouncer").unwrap());
    assert!(!paused.file("run/opsdesk-bouncer-resume").is_empty());
    let no_timer = pause(0, "NO_TIMER=1").unwrap();
    assert!(!no_timer.ok && no_timer.file("log").contains("--on-active=60s") && !no_timer.file("log").contains("stop crowdsec-firewall-bouncer"));
    let no_stop = pause(900, "NO_STOP=1").unwrap();
    assert!(!no_stop.ok && no_stop.file("run/opsdesk-bouncer-resume").is_empty());
}

#[test]
fn removing_a_key_keeps_every_other_line() {
    let setup = "getent(){ echo \"root:x:0:0::$ROOT/home:/bin/bash\"; }\nssh-keygen(){ read -r line; case \"$line\" in *GOOD*) echo '256 SHA256:keepkeepkeepkeepkeepkeep a (X)';; *BAD*) echo '256 SHA256:dropdropdropdropdropdrop b (X)';; *) return 1;; esac; }";
    let file = "home/.ssh/authorized_keys";
    let remove = |keys: &str| run(&script("removeKey", json!({ "user": "root", "fingerprint": "SHA256:dropdropdropdropdropdrop" })), setup, &[(file, keys)]);
    let Some(done) = remove("# team\nssh-ed25519 GOOD a\nfrom=\"x\" ssh-ed25519 BAD b\n\nssh-ed25519 GOOD c") else { return };
    assert_eq!((done.ok, done.file(file).as_str()), (true, "# team\nssh-ed25519 GOOD a\n\nssh-ed25519 GOOD c\n"), "{}", done.output);
    assert!(done.file(&format!("{file}.opsdesk.bak")).contains("BAD"));
    let gone = remove("ssh-ed25519 GOOD a\n").unwrap();
    assert!(!gone.ok && gone.output.contains("not in") && gone.file(file) == "ssh-ed25519 GOOD a\n");
}

#[test]
fn an_ssh_setting_only_counts_when_sshd_uses_it() {
    let key = ("root/.ssh/authorized_keys", "ssh-ed25519 AAAA me\n");
    let apply = |answer: &str, files: &[(&str, &str)]| {
        let setup = format!("id(){{ echo 0; }}\nsshd(){{ case \"$1\" in -t) {};; -T) echo 'permitrootlogin {answer}';; esac; }}", if answer.is_empty() { "return 1" } else { ":" });
        run(&fix("apt", "ssh-root", 0), &setup, files)
    };
    let file = "etc/ssh/sshd_config.d/00-opsdesk-hardening.conf";
    let Some(done) = apply("without-password", &[key]) else { return };
    assert!(done.ok && done.file(file) == "PermitRootLogin prohibit-password\n", "{}", done.output);
    assert!(!apply("yes", &[key]).unwrap().ok);
    let invalid = apply("", &[key]).unwrap();
    assert!(!invalid.ok && invalid.file(file).is_empty());
    let no_key = apply("without-password", &[("root/.ssh/authorized_keys", "# none\n")]).unwrap();
    assert!(!no_key.ok && no_key.output.contains("Refusing") && no_key.file(file).is_empty());
}

#[test]
fn fail2ban_guards_the_port_that_ssh_uses() {
    let install = |ports: &str| {
        let setup = format!("id(){{ echo 0; }}\napt-get(){{ :; }}\nenv(){{ :; }}\nfail2ban-client(){{ :; }}\nsshd(){{ printf '{ports}'; }}");
        let index = if fix("apt", "no-bruteforce", 0).contains("fail2ban") { 0 } else { 1 };
        run(&fix("apt", "no-bruteforce", index), &setup, &[])
    };
    let jail = "etc/fail2ban/jail.d/opsdesk-sshd.local";
    let Some(done) = install("port 2222\\nport 22\\n") else { return };
    assert!(done.ok && done.file(jail).contains("\nport = 2222,22\n"), "{}{}", done.output, done.file(jail));
    assert!(install("").unwrap().file(jail).contains("\nport = ssh\n"));
}

#[test]
fn automatic_updates_on_fedora_install_security_updates() {
    let setup = "id(){ echo 0; }\ndnf(){ log \"dnf $*\"; }";
    let conf = "etc/dnf/automatic.conf";
    let default = "[commands]\n# security = only the security upgrades\nupgrade_type = default\nrandom_sleep = 0\n# Whether updates should be applied, by\napply_updates = no\n[emitters]\n";
    let Some(done) = run(&fix("dnf", "no-unattended", 0), setup, &[(conf, default)]) else { return };
    assert!(done.ok, "{}", done.output);
    assert_eq!(done.file(conf), default.replace("upgrade_type = default", "upgrade_type = security").replace("apply_updates = no", "apply_updates = yes"));
    let empty = run(&fix("dnf", "no-unattended", 0), setup, &[("etc/dnf/dnf.conf", "")]).unwrap();
    assert_eq!(empty.file(conf), "[commands]\napply_updates = yes\nupgrade_type = security\n");
}
