//! Turns the facts of a scan into findings, a score and a checklist.

use serde_json::{Value, json};

use super::fixes::{self, KeyGuard};
use super::{int, items, scan, text_of};
use crate::text::{has_any, list};

fn sshd<'a>(values: &'a Value, key: &str) -> &'a str {
    text_of(values, key)
}

/// Whether anyone can sign in by typing a password, through either of the two ways sshd offers.
fn takes_passwords(values: &Value) -> bool {
    sshd(values, "passwordauthentication") != "no" || sshd(values, "kbdinteractiveauthentication") == "yes"
}

fn count(number: i64, one: &str, many: &str) -> String {
    format!("{number} {}", if number == 1 { one } else { many })
}

struct Findings(Vec<Value>);

impl Findings {
    fn add(&mut self, id: &str, severity: &str, title: &str, detail: &str, penalty: i64, fixes: Vec<Value>) {
        self.0.push(json!({ "id": id, "severity": severity, "title": title, "detail": detail, "penalty": penalty, "fixes": fixes }));
    }
}

pub fn severity_rank(severity: &str) -> usize {
    ["Info", "Low", "Medium", "High", "Critical"].iter().position(|name| *name == severity).unwrap_or(0)
}

fn findings(facts: &Value) -> Vec<Value> {
    let (is, number, packages) = (|key: &str| facts[key] == true, |key: &str| int(facts, key), text_of(facts, "packages"));
    let (ssh, apt) = (&facts["sshd"], packages == "apt");
    let ssh_ports: Vec<i64> = items(facts, "sshPorts").iter().filter_map(Value::as_i64).collect();
    let public = |port: &&Value| port["public"] == true;
    let keys_work = sshd(ssh, "pubkeyauthentication") != "no";
    let mut found = Findings(Vec::new());

    if !is("crowdsecActive") && !is("fail2banActive") {
        let mut fixes = Vec::new();
        if is("crowdsecInstalled") {
            fixes.push(fixes::start("Start CrowdSec", "crowdsec"));
        } else if apt {
            fixes.push(fixes::install_crowdsec());
        }
        fixes.push(if is("fail2banInstalled") { fixes::start("Start fail2ban", "fail2ban") } else { fixes::install_fail2ban() });
        let detail = format!("Neither CrowdSec nor fail2ban runs, so nothing stops password guessing. {} failed SSH sign-ins in the last 24 hours.", number("failedLogins"));
        found.add("no-bruteforce", "High", "Nothing blocks password guessing", &detail, 20, fixes);
    }
    if is("crowdsecActive") && number("bouncers") == 0 && !is("firewallBouncer") {
        let detail = "CrowdSec has no bouncer. The bouncer is the part that blocks an attacker.";
        found.add("cs-no-bouncer", "Medium", "CrowdSec detects attacks but does not block them", detail, 10, vec![fixes::install_bouncer()]);
    }
    if !is("firewall") && is("privileged") {
        let web = items(facts, "ports").iter().filter(public).filter(|port| text_of(port, "protocol") == "tcp");
        let web: Vec<i64> = web.map(|port| int(port, "port")).filter(|port| matches!(port, 80 | 443)).collect();
        let (detail, fixes) = if apt {
            ("Every service that listens on this host can be reached.", vec![fixes::enable_ufw(&ssh_ports, &web, !items(facts, "docker").is_empty())])
        } else {
            ("Every service that listens on this host can be reached. Set up firewalld or nftables, and allow SSH before you turn it on.", vec![])
        };
        found.add("no-firewall", "High", "No firewall is on", detail, 15, fixes);
    }
    if sshd(ssh, "permitemptypasswords") == "yes" {
        let fix = fixes::sshd("PermitEmptyPasswords", "no", "Refuse empty passwords", KeyGuard::None);
        found.add("ssh-empty-pw", "Critical", "SSH accepts empty passwords", "An account without a password can be used by anyone.", 25, vec![fix]);
    }
    if sshd(ssh, "permitrootlogin") == "yes" && takes_passwords(ssh) {
        let fix = fixes::sshd("PermitRootLogin", "prohibit-password", "Let root sign in with a key only", KeyGuard::Root);
        let detail = "Root is the account attackers try first. A key cannot be guessed.";
        found.add("ssh-root", "Critical", "Root can sign in with a password", detail, 15, if keys_work { vec![fix] } else { vec![] });
    }
    if sshd(ssh, "passwordauthentication") == "yes" && keys_work {
        let fix = fixes::sshd("PasswordAuthentication", "no", "Turn off SSH passwords", KeyGuard::LoginUser);
        found.add("ssh-password", "Medium", "SSH accepts passwords", "Passwords can be guessed. Keys cannot.", 10, vec![fix]);
    }
    if sshd(ssh, "kbdinteractiveauthentication") == "yes" {
        let fix = fixes::sshd("KbdInteractiveAuthentication", "no", "Turn off keyboard-interactive sign-in", KeyGuard::LoginUser);
        let detail = "Keyboard-interactive sign-in can ask for a password even when PasswordAuthentication is off.";
        found.add("ssh-kbdint", "Medium", "SSH accepts keyboard-interactive sign-in", detail, 8, if keys_work { vec![fix] } else { vec![] });
    }
    let tries = sshd(ssh, "maxauthtries").parse().unwrap_or(0i64);
    if tries > 4 {
        let fix = fixes::sshd("MaxAuthTries", "3", "Allow 3 attempts", KeyGuard::None);
        found.add("ssh-tries", "Low", "SSH allows many attempts per connection", &format!("MaxAuthTries is {tries}."), 3, vec![fix]);
    }
    if !is("autoUpdates") {
        let detail = match packages {
            "dnf" | "yum" => "No timer installs security updates by itself. A timer that only downloads them does not count.",
            _ => "Nothing installs updates by itself.",
        };
        found.add("no-unattended", "Medium", "Security updates are not automatic", detail, 10, fixes::auto_updates(packages).into_iter().collect());
    }
    let (security, pending) = (number("securityUpdates"), number("pendingUpdates"));
    if security > 0 || pending > 0 {
        let waiting = format!("{} in total.", count(pending, "update is waiting", "updates are waiting"));
        let fixes = fixes::update(packages, security > 0).into_iter().collect();
        if security > 0 {
            let title = count(security, "security update is waiting", "security updates are waiting");
            let (severity, penalty) = if security >= 10 { ("High", 12) } else { ("Medium", 6) };
            found.add("sec-updates", severity, &title, &waiting, penalty, fixes);
        } else {
            let unmarked = matches!(packages, "pacman" | "apk");
            let detail = if unmarked { "This distribution does not say which updates are for security." } else { "None of them is marked as a security update." };
            let (severity, penalty) = if unmarked { ("Medium", 6) } else { ("Low", 2) };
            found.add("sec-updates", severity, &count(pending, "update is waiting", "updates are waiting"), detail, penalty, fixes);
        }
    }
    if number("staleServices") > 0 {
        let title = count(number("staleServices"), "service still runs old libraries", "services still run old libraries");
        let detail = "Libraries such as OpenSSL were updated, but these services keep using the old version until they restart.";
        found.add("stale-daemons", "Medium", &title, detail, 8, vec![fixes::list_stale(), fixes::restart_stale()]);
    }
    if is("reboot") {
        found.add("reboot", "Low", "Restart needed", "Installed updates only take effect after a restart.", 3, vec![]);
    }
    if !is("firewall") && is("privileged") {
        let extra: Vec<&Value> = items(facts, "ports")
            .iter()
            .filter(public)
            .filter(|port| scan::exposure(port, facts, &ssh_ports).level != "Ok")
            .collect();
        if !extra.is_empty() {
            let title = count(extra.len() as i64, "more port is open to everyone", "more ports are open to everyone");
            let names: Vec<String> = extra.iter().take(10).map(|port| scan::label(port)).collect();
            found.add("exposed-ports", "Medium", &title, &names.join(", "), 5, vec![]);
        }
    }
    if !items(facts, "docker").is_empty() && is("ufw") {
        let detail = "ufw rules do not apply to ports that Docker publishes. Publish them on 127.0.0.1, or filter them in the DOCKER-USER chain.";
        found.add("docker-ufw", "Info", "Docker ports go around ufw", detail, 0, vec![]);
    }
    if !is("privileged") {
        let detail = "OpsDesk had no root access, so the firewall and SSH settings were not checked. Set sudo or doas for this host to check them.";
        found.add("not-root", "Info", "This scan was not complete", detail, 0, vec![]);
    }
    found.0.sort_by_key(|finding| std::cmp::Reverse(severity_rank(text_of(finding, "severity"))));
    found.0
}

pub fn grade(score: i64) -> &'static str {
    match score {
        90.. => "A",
        80.. => "B",
        65.. => "C",
        50.. => "D",
        _ => "F",
    }
}

pub fn report(output: &str, nonce: &str, now: &str) -> Value {
    if !output.contains(&super::scripts::end_marker(nonce)) {
        return Value::Null;
    }
    let facts = scan::facts(output, nonce);
    let findings = findings(&facts);
    let score = (100 - findings.iter().map(|finding| int(finding, "penalty")).sum::<i64>()).max(0);
    json!({ "facts": facts, "findings": findings, "score": score, "grade": grade(score), "scannedAt": now })
}

/// What is kept across restarts: titles only, no facts or addresses.
pub fn summary(args: &Value) -> Value {
    let report = &args["report"];
    let open: Vec<&Value> = items(report, "findings").iter().filter(|finding| int(finding, "penalty") > 0).collect();
    let high = open.iter().filter(|finding| severity_rank(text_of(finding, "severity")) >= 3).count();
    let brief = |finding: &&Value| json!({ "id": finding["id"], "severity": finding["severity"], "title": finding["title"] });
    json!({
        "hostId": args["hostId"], "score": report["score"], "grade": report["grade"], "issues": open.len(), "highIssues": high,
        "scannedAt": report["scannedAt"], "topFindings": open.iter().take(3).map(|finding| &finding["title"]).collect::<Vec<_>>(),
        "findings": open.iter().map(brief).collect::<Vec<_>>(),
    })
}

const WEAK: [&str; 10] = [
    "3des", "arcfour", "blowfish", "cast128", "-cbc", "hmac-md5", "hmac-sha1", "diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "ssh-dss",
];

/// Weak settings in the output of `sshd -T`, most serious first.
pub fn ssh_problems(values: &Value) -> Vec<String> {
    let mut problems = Vec::new();
    if sshd(values, "permitrootlogin") == "yes" && takes_passwords(values) {
        problems.push("root can sign in with a password".to_owned());
    }
    if sshd(values, "passwordauthentication") == "yes" {
        problems.push("passwords are accepted".to_owned());
    }
    if sshd(values, "kbdinteractiveauthentication") == "yes" {
        problems.push("keyboard-interactive sign-in is accepted".to_owned());
    }
    let tries = sshd(values, "maxauthtries").parse().unwrap_or(0i64);
    if tries > 4 {
        problems.push(format!("{tries} attempts per connection"));
    }
    let mut weak: Vec<&str> = Vec::new();
    for algorithm in ["ciphers", "kexalgorithms", "macs", "hostkeyalgorithms"].iter().flat_map(|key| list(sshd(values, key), ',')) {
        if has_any(algorithm, &WEAK) && !weak.contains(&algorithm) {
            weak.push(algorithm);
        }
    }
    if !weak.is_empty() {
        let more = if weak.len() > 4 { format!(" and {} more", weak.len() - 4) } else { String::new() };
        problems.push(format!("weak algorithms: {}{more}", weak[..weak.len().min(4)].join(", ")));
    }
    problems
}

pub struct Check {
    pub name: &'static str,
    /// `None` when it could not be read.
    pub pass: Option<bool>,
    pub detail: String,
}

pub fn checklist(facts: &Value, deep_sshd: &Value) -> Vec<Check> {
    let is = |key: &str| facts[key] == true;
    let known = is("privileged");
    let values = if deep_sshd.is_object() { deep_sshd } else { &facts["sshd"] };
    let readable = values.as_object().is_some_and(|values| !values.is_empty());
    let problems = ssh_problems(values);
    let check = |name, pass, detail: &str| Check { name, pass, detail: detail.to_owned() };
    let (security, pending) = (int(facts, "securityUpdates"), int(facts, "pendingUpdates"));
    vec![
        check(
            "Attack blocking",
            Some(is("crowdsecActive") || is("fail2banActive")),
            if is("crowdsecActive") { "CrowdSec runs" } else if is("fail2banActive") { "fail2ban runs" } else { "neither CrowdSec nor fail2ban runs" },
        ),
        check(
            "Firewall",
            (is("firewall") || known).then_some(is("firewall")),
            if is("ufw") { "ufw is on" } else if is("firewall") { "incoming traffic is blocked by default" } else if known { "off" } else { "needs root to check" },
        ),
        check("SSH settings", readable.then_some(problems.is_empty()), &match problems.is_empty() {
            _ if !readable => "needs root to check".to_owned(),
            true => "no weak settings".to_owned(),
            false => problems.join(", "),
        }),
        check("Automatic security updates", Some(is("autoUpdates")), if is("autoUpdates") { "on" } else { "off" }),
        check("Security updates installed", Some(security == 0), &match (security, pending) {
            (0, 0) => "up to date".to_owned(),
            (0, _) => format!("none waiting, {} other", pending),
            _ => format!("{security} waiting"),
        }),
        check("No restart needed", Some(!is("reboot")), if is("reboot") { "installed updates need a restart" } else { "none" }),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    const BARE: &str = "os=Debian GNU/Linux 13 (trixie)\nroot=1\npriv=1\npkgmgr=apt\nufw_state=Status: inactive\nsshd_port=2222\nsshd_port=2200\n\
        sshd_permitrootlogin=yes\nsshd_passwordauthentication=yes\nsshd_kbdinteractiveauthentication=yes\nsshd_maxauthtries=6\nauto_updates=0\npending=14\n\
        sec_updates=12\nreboot=1\nfailed_logins=420\nlisten=tcp 0.0.0.0:2222\nlisten=tcp 127.0.0.1:5432\nlisten=tcp [::]:443\nlisten=udp 0.0.0.0:51820\n##END";

    fn scan(output: &str) -> Value {
        report(output, "", "2026-12-01T00:00:00Z")
    }

    fn find<'a>(report: &'a Value, id: &str) -> &'a Value {
        items(report, "findings").iter().find(|finding| finding["id"] == id).unwrap_or(&Value::Null)
    }

    #[test]
    fn a_bare_server_scores_badly_and_everything_can_be_fixed() {
        let report = scan(BARE);
        assert_eq!((&report["score"], &report["grade"]), (&json!(4), &json!("F")));
        for id in ["no-bruteforce", "no-firewall", "ssh-root", "ssh-password", "ssh-kbdint", "ssh-tries", "no-unattended", "sec-updates", "reboot"] {
            assert!(!find(&report, id).is_null(), "{id}");
            assert!(id == "reboot" || !items(find(&report, id), "fixes").is_empty(), "{id}");
        }
        assert_eq!(find(&report, "exposed-ports"), &Value::Null);
        let ranks: Vec<usize> = items(&report, "findings").iter().map(|finding| severity_rank(text_of(finding, "severity"))).collect();
        assert!(ranks.is_sorted_by(|a, b| a >= b));
    }

    #[test]
    fn a_hardened_server_gets_full_marks() {
        let report = scan("root=1\npkgmgr=apt\ncs_installed=1\ncs_active=active\ncs_bouncers=1\nufw_state=Status: active\nsshd_permitrootlogin=without-password\n\
            sshd_passwordauthentication=no\nsshd_maxauthtries=3\nauto_updates=1\n##END");
        assert_eq!((&report["score"], &report["grade"], items(&report, "findings").len()), (&json!(100), &json!("A"), 0));
    }

    #[test]
    fn root_login_is_only_critical_when_passwords_work() {
        let base = "root=1\npriv=1\nsshd_permitrootlogin=yes\n##END\n";
        assert_eq!(find(&scan(base), "ssh-root")["severity"], "Critical");
        assert!(find(&scan(&format!("{base}sshd_passwordauthentication=no")), "ssh-root").is_null());
        assert!(!find(&scan(&format!("{base}sshd_passwordauthentication=no\nsshd_kbdinteractiveauthentication=yes")), "ssh-root").is_null());
    }

    #[test]
    fn no_fix_that_would_lock_everyone_out() {
        let report = scan("root=1\nsshd_permitrootlogin=yes\nsshd_passwordauthentication=yes\nsshd_kbdinteractiveauthentication=yes\nsshd_pubkeyauthentication=no\n##END");
        assert!(items(find(&report, "ssh-root"), "fixes").is_empty() && items(find(&report, "ssh-kbdint"), "fixes").is_empty());
        assert!(find(&report, "ssh-password").is_null());
        let bare = scan(BARE);
        for id in ["ssh-root", "ssh-password", "ssh-kbdint"] {
            let fix = &find(&bare, id)["fixes"][0];
            assert!(fix["risky"] == true && text_of(fix, "script").contains("authorized_keys"), "{id}");
        }
    }

    #[test]
    fn the_firewall_fix_lets_ssh_in_first() {
        let report = scan(BARE);
        let script = text_of(&find(&report, "no-firewall")["fixes"][0], "script");
        let at = |text: &str| script.find(text).unwrap_or(usize::MAX);
        for rule in ["allow 2222/tcp", "allow 2200/tcp", "SSH_CONNECTION", "allow 443/tcp"] {
            assert!(at(rule) < at("ufw --force enable"), "{rule}");
        }
    }

    #[test]
    fn other_distributions_only_get_fixes_that_work_there() {
        let report = scan("root=1\npkgmgr=dnf\npending=3\n##END");
        assert!(items(find(&report, "no-firewall"), "fixes").is_empty());
        let fixes = items(find(&report, "no-bruteforce"), "fixes");
        assert_eq!((fixes.len(), text_of(&fixes[0], "title")), (1, "Install fail2ban"));
        assert!(text_of(&find(&report, "no-unattended")["fixes"][0], "script").contains("apply_updates yes"));
        assert_eq!(text_of(&find(&report, "sec-updates")["fixes"][0], "title"), "Install all updates");
        assert!(text_of(&find(&scan("pkgmgr=pacman\npending=3\n##END"), "sec-updates")["fixes"][0], "script").contains("-Syu"));
    }

    #[test]
    fn without_root_unknown_is_not_reported_as_wrong() {
        let report = scan(&BARE.replace("priv=1", "priv=0"));
        assert!(find(&report, "no-firewall").is_null() && !find(&report, "not-root").is_null());
        let checks = checklist(&json!({ "privileged": false }), &Value::Null);
        assert_eq!((checks[1].pass, checks[2].pass), (None, None));
    }

    #[test]
    fn an_unfinished_scan_gives_no_report() {
        assert!(scan("root=1").is_null());
    }

    #[test]
    fn weak_ssh_settings_are_named() {
        let values = json!({ "permitrootlogin": "yes", "passwordauthentication": "yes", "maxauthtries": "6", "ciphers": "aes256-gcm@openssh.com,3des-cbc", "macs": "hmac-md5" }); // allowlist: OpenSSH cipher name
        let problems = ssh_problems(&values);
        assert_eq!((problems.len(), problems[3].as_str()), (4, "weak algorithms: 3des-cbc, hmac-md5"));
        assert!(ssh_problems(&json!({ "permitrootlogin": "yes", "passwordauthentication": "no" })).is_empty());
    }

    #[test]
    fn the_summary_counts_what_needs_work() {
        let finding = |title: &str, severity: &str, penalty: i64| json!({ "id": title, "title": title, "severity": severity, "penalty": penalty });
        let report = json!({ "score": 60, "grade": "D", "findings": [finding("Root", "High", 20), finding("Banner", "Low", 5), finding("Note", "Info", 0)] });
        let summary = summary(&json!({ "hostId": "h", "report": report }));
        assert_eq!((&summary["issues"], &summary["highIssues"], &summary["topFindings"]), (&json!(2), &json!(1), &json!(["Root", "Banner"])));
    }
}
