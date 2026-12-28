//! What the Security page and the notifications say. The page only draws it.

use serde_json::{Value, json};

use super::advice::{checklist, grade, severity_rank, ssh_problems};
use super::crowdsec::grouped;
use super::{int, items, keys, scan, text_of};
use crate::text::list;
use crate::time::{DAY_TICKS, HOUR_TICKS, MINUTE_TICKS, ago, age_text, moment, now};

const STALE_TICKS: i64 = 7 * DAY_TICKS;

fn counted(number: usize, one: &str, many: &str) -> String {
    format!("{number} {}", if number == 1 { one } else { many })
}

fn first_line(text: &str) -> &str {
    text.lines().map(str::trim).find(|line| !line.is_empty()).unwrap_or("the host did not answer")
}

/// "14 min" or "3 h 20 min" until a time.
fn left(ticks: i64) -> String {
    match ticks {
        ..MINUTE_TICKS => "under a minute".to_owned(),
        ..HOUR_TICKS => format!("{} min", ticks / MINUTE_TICKS),
        ..DAY_TICKS if ticks % HOUR_TICKS >= MINUTE_TICKS => format!("{} h {} min", ticks / HOUR_TICKS, ticks % HOUR_TICKS / MINUTE_TICKS),
        _ => age_text(ticks),
    }
}

fn sentence(text: &str) -> String {
    let mut chars = text.chars();
    chars.next().map_or(String::new(), |first| first.to_uppercase().chain(chars).collect())
}

fn severity_tone(severity: &str) -> &'static str {
    match severity {
        "Critical" | "High" => "Bad",
        "Medium" => "Warn",
        _ => "Muted",
    }
}

/// The findings of the last scan. After a restart only their titles are known.
struct Finding<'a> {
    value: &'a Value,
    index: i64,
    accepted: bool,
}

impl Finding<'_> {
    fn open(&self) -> bool {
        !self.accepted && (self.index < 0 || int(self.value, "penalty") > 0)
    }
    fn severity(&self) -> &str {
        text_of(self.value, "severity")
    }
}

fn findings(host: &Value) -> Vec<Finding<'_>> {
    let known = !host["report"].is_null();
    let source = if known { &host["report"] } else { &host["summary"] };
    let accepted = items(host, "accepted");
    items(source, "findings")
        .iter()
        .enumerate()
        .map(|(index, value)| Finding { value, index: if known { index as i64 } else { -1 }, accepted: accepted.contains(&value["id"]) })
        .collect()
}

fn last_scan(host: &Value) -> Option<i64> {
    moment(&host["report"], "scannedAt").or_else(|| moment(&host["summary"], "scannedAt")).map(|time| time.ticks)
}

fn score(host: &Value) -> Option<i64> {
    host["report"]["score"].as_i64().or_else(|| host["summary"]["score"].as_i64())
}

fn host_row(index: usize, host: &Value, now: i64) -> Value {
    let open: Vec<Finding> = findings(host).into_iter().filter(Finding::open).collect();
    let report = &host["report"];
    let mut details = Vec::new();
    let mut checks = Vec::new();
    if !report.is_null() {
        for check in checklist(&report["facts"], &host["deep"]["sshd"]) {
            let tone = check.pass.map_or("Muted", |pass| if pass { "Good" } else { "Bad" });
            checks.push(json!({ "name": check.name, "detail": check.detail, "tone": tone }));
        }
        if report["facts"]["privileged"] != true {
            details.push("scanned without root, so the firewall and SSH settings are unknown".to_owned());
        }
    }
    let error = text_of(host, "scanError");
    let (mut status, mut tone) = match (score(host), last_scan(host)) {
        (Some(score), Some(time)) => {
            let counts: Vec<String> = [("Critical", "critical"), ("High", "high"), ("Medium", "medium"), ("Low", "low")]
                .into_iter()
                .map(|(severity, label)| (open.iter().filter(|finding| finding.severity() == severity).count(), label))
                .filter(|(count, _)| *count > 0)
                .map(|(count, label)| format!("{count} {label}"))
                .collect();
            let worst = open.iter().map(|finding| severity_tone(finding.severity())).find(|tone| *tone != "Muted");
            let work = if counts.is_empty() { "nothing to fix".to_owned() } else { counts.join(", ") };
            let age = now - time;
            details.insert(0, format!("scanned {}{}", ago(age), if age > STALE_TICKS { ", scan again" } else { "" }));
            let tone = if age > STALE_TICKS { worst.unwrap_or("Warn") } else { worst.unwrap_or("Good") };
            (format!("Grade {} ({score} of 100) · {work}", grade(score)), tone)
        }
        _ => ("Not scanned yet".to_owned(), "Muted"),
    };
    if !error.is_empty() {
        details.insert(0, std::mem::replace(&mut status, format!("The scan failed: {}", first_line(error))));
        tone = "Bad";
    }
    json!({ "host": index, "status": status, "tone": tone, "details": details.join(" · "), "checks": checks })
}

fn finding_rows(index: usize, host: &Value) -> Vec<Value> {
    let rows = findings(host).into_iter().map(|finding| {
        let detail = if finding.index < 0 { "Scan this host to see the details and the fix." } else { text_of(finding.value, "detail") };
        json!({
            "host": index, "finding": finding.index, "id": finding.value["id"], "severity": finding.severity(), "title": finding.value["title"], "detail": detail,
            "tone": if finding.accepted { "Muted" } else { severity_tone(finding.severity()) }, "accepted": finding.accepted, "open": finding.open(),
        })
    });
    rows.collect()
}

fn port_rows(index: usize, host: &Value) -> Vec<(usize, Value)> {
    let facts = &host["report"]["facts"];
    let ssh = scan::ssh_ports(facts, int(host, "sshPort"));
    let rows = items(facts, "ports").iter().filter(|port| port["public"] == true).map(|port| {
        let found = scan::exposure(port, facts, &ssh);
        let (rank, tone) = match found.level {
            "Critical" => (0, "Bad"),
            "Warning" => (1, "Warn"),
            "Review" => (2, "Muted"),
            _ => (3, "Good"),
        };
        let address = text_of(port, "address");
        let place = if matches!(address, "0.0.0.0" | "*" | "::" | "") { "on every address".to_owned() } else { format!("on {address}") };
        (rank, json!({
            "host": index, "title": format!("{} · {}", scan::label(port), found.service), "status": found.note, "details": format!("{place}{}{}", if found.fix.is_empty() { "" } else { ". " }, found.fix),
            "tone": tone, "risky": scan::is_risky(found.level),
        }))
    });
    rows.collect()
}

fn blocking(crowdsec: &Value, now: i64) -> (String, &'static str) {
    let paused = moment(crowdsec, "pausedUntil").map(|until| until.ticks - now).filter(|left| *left > 0);
    let state = |text: &str, tone| (text.to_owned(), tone);
    if text_of(crowdsec, "service") != "active" {
        state("Not running, so attacks are neither seen nor blocked", "Bad")
    } else if let Some(ticks) = paused {
        (format!("Blocking is paused. It starts again in {}.", left(ticks)), "Warn")
    } else if matches!(text_of(crowdsec, "firewall"), "inactive" | "failed") {
        state("Sees attacks, but blocking is off", "Bad")
    } else if items(crowdsec, "bouncers").is_empty() {
        state("Sees attacks, but has nothing that blocks them", "Bad")
    } else if crowdsec["bouncerStale"] == true {
        state("The firewall part has not asked for new bans for over 5 minutes", "Bad")
    } else {
        state("Running and blocking", "Good")
    }
}

fn is_paused(crowdsec: &Value, now: i64) -> bool {
    moment(crowdsec, "pausedUntil").is_some_and(|until| until.ticks > now)
}

fn is_off(crowdsec: &Value) -> bool {
    text_of(crowdsec, "service") == "active" && matches!(text_of(crowdsec, "firewall"), "inactive" | "failed")
}

fn joined(label: &str, parts: &Value) -> Option<String> {
    let parts: Vec<&str> = parts.as_array()?.iter().filter_map(Value::as_str).collect();
    (!parts.is_empty()).then(|| format!("{label}: {}", parts.join(", ")))
}

fn crowdsec_card(crowdsec: &Value, now: i64) -> Value {
    let (status, tone) = blocking(crowdsec, now);
    let mut details = vec![text_of(crowdsec, "version").to_owned()];
    details.push(match (crowdsec["enrolled"] == true, crowdsec["sharing"] == true) {
        (false, _) => "not connected to the community list".to_owned(),
        (true, true) => "shares attackers with the community".to_owned(),
        (true, false) => "does not share attackers".to_owned(),
    });
    let outdated = int(crowdsec, "outdated") as usize;
    if outdated > 0 {
        details.push(counted(outdated, "rule has an update", "rules have updates"));
    }
    details.extend(items(crowdsec, "bouncers").iter().map(|bouncer| format!("{} {}", text_of(bouncer, "name"), text_of(bouncer, "seen"))));
    details.retain(|text| !text.is_empty());

    let attacks = &crowdsec["attacks"];
    let least = if attacks["partial"] == true { "at least " } else { "" };
    let summary = format!("{least}{} attack events in 24 hours, {} in 7 days", grouped(int(attacks, "day")), grouped(int(attacks, "week")));
    let lines: Vec<String> = [("Kinds", "scenarios"), ("Attackers", "attackers"), ("Countries", "countries")]
        .into_iter()
        .filter_map(|(label, name)| joined(label, &attacks[name]))
        .collect();
    let bans: Vec<Value> = items(crowdsec, "bans")
        .iter()
        .map(|ban| {
            let from: Vec<&str> = [text_of(ban, "country"), text_of(ban, "network")].into_iter().filter(|text| !text.is_empty()).collect();
            let mut details = vec![text_of(ban, "scenario").to_owned(), from.join(", ")];
            details.push(counted(int(ban, "events").max(0) as usize, "event", "events"));
            details.extend(moment(ban, "lastSeen").map(|time| format!("last seen {}", ago(now - time.ticks))));
            details.extend(moment(ban, "ends").map(|time| if time.ticks <= now { "ended".to_owned() } else { format!("ends in {}", left(time.ticks - now)) }));
            details.retain(|text| !text.is_empty());
            json!({ "ip": ban["ip"], "details": details.join(" · ") })
        })
        .collect();
    let mut community = Vec::new();
    if int(crowdsec, "communityCount") > 0 {
        community.push(format!("{} addresses are blocked because others reported them.", grouped(int(crowdsec, "communityCount"))));
        community.extend(joined("Mostly", &crowdsec["community"]));
    }
    let off = is_off(crowdsec);
    let paused = is_paused(crowdsec, now);
    json!({
        "status": status, "tone": tone, "details": details.join(" · "), "canPause": text_of(crowdsec, "firewall") == "active" && !paused, "canResume": off || paused,
        "sharing": if crowdsec["enrolled"] == true { crowdsec["sharing"].clone() } else { Value::Null },
        "attacks": summary, "hours": attacks["hours"], "top": lines, "bans": bans, "community": community,
    })
}

fn fail2ban_card(fail2ban: &Value) -> Value {
    let jails = items(fail2ban, "jails");
    let banned: i64 = jails.iter().map(|jail| int(jail, "banned")).sum();
    let running = fail2ban["running"] == true;
    let status = if running { format!("Running and blocking · {} banned now, {} bans in 24 hours", grouped(banned), grouped(int(fail2ban, "day"))) } else { "Not running".to_owned() };
    let names: Vec<String> =
        jails.iter().map(|jail| format!("{}: {} now, {} in total", text_of(jail, "name"), grouped(int(jail, "banned")), grouped(int(jail, "total")))).collect();
    json!({ "status": status, "tone": if running { "Good" } else { "Bad" }, "details": if names.is_empty() { "no jails".to_owned() } else { names.join(" · ") } })
}

/// Attack blocking on one host, or the reason there is nothing to show.
fn protection(index: usize, host: &Value, now: i64) -> Value {
    let deep = &host["deep"];
    let (crowdsec, fail2ban) = (&deep["crowdsec"], &deep["fail2ban"]);
    let mut note = String::new();
    if deep.is_null() {
        note = match text_of(host, "readError") {
            "" => "Reading…".to_owned(),
            error => format!("Could not read this host: {}", first_line(error)),
        };
    } else if crowdsec.is_null() && fail2ban.is_null() {
        note = "Neither CrowdSec nor fail2ban is installed, so nothing blocks password guessing.".to_owned();
    } else if text_of(crowdsec, "service") == "active" && fail2ban["running"] == true {
        note = "CrowdSec and fail2ban both run here. That works, but one of them is enough.".to_owned();
    }
    json!({
        "host": index, "note": note, "crowdsec": if crowdsec.is_null() { Value::Null } else { crowdsec_card(crowdsec, now) },
        "fail2ban": if fail2ban.is_null() { Value::Null } else { fail2ban_card(fail2ban) },
    })
}

fn ssh_row(index: usize, host: &Value) -> Value {
    let deep = &host["deep"];
    let scanned = &host["report"]["facts"]["sshd"];
    let settings = if deep["sshd"].is_object() { &deep["sshd"] } else { scanned };
    let row = |status: &str, tone: &str, details: String| json!({ "host": index, "status": status, "tone": tone, "details": details });
    if settings.as_object().is_none_or(|settings| settings.is_empty()) {
        let reading = deep.is_null() && text_of(host, "readError").is_empty();
        return row(if reading { "Reading…" } else { "Could not be read. It needs root access." }, "Muted", String::new());
    }
    let problems = ssh_problems(settings);
    let value = |label: &str, key: &str| Some(text_of(settings, key)).filter(|value| !value.is_empty()).map(|value| format!("{label} {value}"));
    let details = [value("port", "port"), value("root login", "permitrootlogin"), value("passwords", "passwordauthentication"), value("attempts", "maxauthtries")];
    let details: Vec<String> = details.into_iter().flatten().collect();
    let status = if problems.is_empty() { "No weak settings".to_owned() } else { sentence(&problems.join("; ")) };
    row(&status, if problems.is_empty() { "Good" } else { "Warn" }, details.join(" · "))
}

fn key_rows(hosts: &[Value], query: &str, now: i64) -> Vec<Value> {
    let all: Vec<(usize, &Value)> = hosts.iter().enumerate().flat_map(|(index, host)| items(&host["deep"], "keys").iter().map(move |key| (index, key))).collect();
    let mut rows = Vec::new();
    for (index, key) in &all {
        let host = &hosts[*index];
        if !keys::matches(key, text_of(host, "name"), query) {
            continue;
        }
        let mut places: Vec<usize> = all.iter().filter(|(_, other)| other["fingerprint"] == key["fingerprint"]).map(|(index, _)| *index).collect();
        places.dedup();
        let mut flags: Vec<String> = items(key, "flags").iter().filter_map(Value::as_str).map(str::to_owned).collect();
        if places.len() >= 3 {
            flags.push(format!("opens {} hosts", places.len()));
        }
        let mut details = vec![text_of(key, "type").to_owned(), text_of(key, "fingerprint").to_owned()];
        details.push(match text_of(key, "lastUsed") {
            "" => "no sign-in in the last 30 days of logs".to_owned(),
            last => format!("last used {last}"),
        });
        details.extend(moment(key, "fileChanged").map(|time| format!("key file changed {}", ago(now - time.ticks))));
        let comment = text_of(key, "comment");
        let own = text_of(key, "user") == text_of(host, "user");
        rows.push(json!({
            "host": index, "user": key["user"], "fingerprint": key["fingerprint"], "title": format!("{} · {}", text_of(key, "user"), if comment.is_empty() { "unnamed key" } else { comment }),
            "status": sentence(&flags.join("; ")), "tone": if flags.is_empty() { "Muted" } else { "Warn" }, "details": details.join(" · "), "ownAccount": own,
        }));
    }
    rows
}

fn sudo_row(index: usize, host: &Value) -> Option<Value> {
    let deep = &host["deep"];
    if deep.is_null() {
        return None;
    }
    let groups: Vec<String> =
        items(deep, "sudo").iter().filter_map(Value::as_str).filter_map(|group| group.split_once(':')).filter(|(_, members)| !members.trim().is_empty())
            .map(|(group, members)| format!("{group}: {}", list(members, ',').join(", "))).collect();
    let rules: Vec<&str> = items(deep, "noPassword").iter().filter_map(Value::as_str).collect();
    let (status, tone) = if deep["root"] != true {
        ("Could not be read. It needs root access.".to_owned(), "Muted")
    } else if rules.is_empty() {
        ("Always asks for a password".to_owned(), "Good")
    } else {
        (format!("No password needed for: {}", rules[..rules.len().min(4)].join("; ")), "Warn")
    };
    Some(json!({ "host": index, "status": status, "tone": tone, "details": groups.join(" · ") }))
}

pub fn view(args: &Value) -> Value {
    let (hosts, now) = (items(args, "hosts"), now(args));
    let scanned: Vec<i64> = hosts.iter().filter_map(score).collect();
    let all: Vec<Finding> = hosts.iter().flat_map(findings).filter(Finding::open).collect();
    let count = |severity: &str| all.iter().filter(|finding| finding.severity() == severity).count();
    let (critical, high) = (count("Critical"), count("High"));
    let old = hosts.iter().filter(|host| last_scan(host).is_none_or(|time| now - time > STALE_TICKS)).count();
    let mut ports: Vec<(usize, Value)> = hosts.iter().enumerate().flat_map(|(index, host)| port_rows(index, host)).collect();
    ports.sort_by_key(|(rank, _)| *rank);
    let risky = ports.iter().filter(|(_, row)| row["risky"] == true).count();
    let attacks: i64 = hosts.iter().map(|host| int(&host["deep"]["crowdsec"]["attacks"], "day")).sum();
    let counting = hosts.iter().any(|host| host["deep"]["crowdsec"].is_object());

    let failed = hosts.iter().filter(|host| !text_of(host, "scanError").trim().is_empty()).count();
    let headline = if scanned.is_empty() && failed > 0 {
        format!("The scan did not work on {}.", if hosts.len() == 1 { "this host".to_owned() } else { format!("{failed} of {} hosts", hosts.len()) })
    } else if scanned.is_empty() {
        "Not scanned yet. A scan only reads and changes nothing.".to_owned()
    } else {
        let newest = hosts.iter().filter_map(last_scan).max().map_or(String::new(), |time| format!(" Last scan {}.", ago(now - time)));
        let affected = hosts.iter().filter(|host| findings(host).iter().any(Finding::open)).count();
        let work = match (all.is_empty(), hosts.len()) {
            (true, _) => "Nothing to fix".to_owned(),
            (false, 1) => counted(all.len(), "thing to fix", "things to fix"),
            (false, total) => format!("{} on {affected} of {total} hosts", counted(all.len(), "thing to fix", "things to fix")),
        };
        let missing = hosts.len() - scanned.len();
        let missing = if missing > 0 { format!(" {} not scanned yet.", counted(missing, "host is", "hosts are")) } else { String::new() };
        format!("{work}.{missing}{newest}")
    };
    let tile = |id: &str, label: &str, value: String, tone: &str| json!({ "id": id, "label": label, "value": value, "tone": tone });
    // Without a scan nothing is known, and a zero would look like good news.
    let known = |count: usize| if scanned.is_empty() { "–".to_owned() } else { count.to_string() };
    let some = |count: usize, tone: &'static str| if count > 0 { tone } else if scanned.len() < hosts.len() { "Muted" } else { "Good" };
    let tiles = [
        tile("Findings", "Critical or high", known(critical + high), some(critical + high, "Bad")),
        tile("Hosts", "Hosts to scan", old.to_string(), if old > 0 { "Warn" } else { "Good" }),
        tile("Ports", "Risky open ports", known(risky), some(risky, "Bad")),
        tile("Attacks", "Attacks in 24 hours", if counting { grouped(attacks) } else { "–".to_owned() }, "Muted"),
    ];
    let mut blocked: Vec<Value> = Vec::new();
    for (index, host) in hosts.iter().enumerate() {
        let crowdsec = &host["deep"]["crowdsec"];
        if crowdsec.is_object() && (is_off(crowdsec) || is_paused(crowdsec, now)) {
            blocked.push(json!({ "host": index, "text": format!("{}: {}", text_of(host, "name"), blocking(crowdsec, now).0), "paused": is_paused(crowdsec, now) }));
        }
    }
    let mut found: Vec<Value> = hosts.iter().enumerate().flat_map(|(index, host)| finding_rows(index, host)).collect();
    found.sort_by_key(|row| std::cmp::Reverse(severity_rank(text_of(row, "severity"))));
    json!({
        "headline": headline, "tiles": tiles, "warnings": blocked,
        "hosts": hosts.iter().enumerate().map(|(index, host)| host_row(index, host, now)).collect::<Vec<_>>(),
        "findings": found, "ports": ports.into_iter().map(|(_, row)| row).collect::<Vec<_>>(),
        "protection": hosts.iter().enumerate().map(|(index, host)| protection(index, host, now)).collect::<Vec<_>>(),
        "ssh": hosts.iter().enumerate().map(|(index, host)| ssh_row(index, host)).collect::<Vec<_>>(),
        "keys": key_rows(hosts, text_of(args, "keyQuery"), now), "sudo": hosts.iter().enumerate().filter_map(|(index, host)| sudo_row(index, host)).collect::<Vec<_>>(),
    })
}

/// What the notifications should mention for one host. Titles carry no addresses or user names.
pub fn issues(args: &Value) -> Vec<Value> {
    let (host, now) = (&args["host"], now(args));
    let name = text_of(host, "name");
    let mut issues = Vec::new();
    let mut add = |tag: &str, severity: &str, title: String| issues.push(json!({ "tag": format!("sec:{name}:{tag}"), "severity": severity, "title": title }));
    match last_scan(host) {
        None => add("unscanned", "Warning", "Not scanned".to_owned()),
        Some(time) if now - time > STALE_TICKS => add("stale", "Warning", "The last scan is over a week old".to_owned()),
        _ => {}
    }
    let open: Vec<Finding> = findings(host).into_iter().filter(Finding::open).collect();
    for (severity, tag, level) in [("Critical", "critical", "Critical"), ("High", "high", "Warning")] {
        let count = open.iter().filter(|finding| severity_rank(finding.severity()) == severity_rank(severity)).count();
        if count > 0 {
            add(tag, level, counted(count, &format!("{tag} finding"), &format!("{tag} findings")));
        }
    }
    let crowdsec = &host["deep"]["crowdsec"];
    // What was read a while ago says nothing about now.
    let fresh = moment(&host["deep"], "readAt").is_some_and(|time| now - time.ticks < HOUR_TICKS);
    if crowdsec.is_object() && fresh {
        if is_paused(crowdsec, now) {
            add("paused", "Warning", "Attack blocking is paused".to_owned());
        } else if is_off(crowdsec) {
            add("paused", "Critical", "CrowdSec sees attacks but blocking is off".to_owned());
        } else if crowdsec["bouncerStale"] == true {
            add("bouncer", "Critical", "The CrowdSec firewall part does not ask for new bans".to_owned());
        }
        if crowdsec["enrolled"] != true {
            add("capi", "Info", "CrowdSec is not connected to the community list".to_owned());
        }
        if int(crowdsec, "outdated") > 0 {
            add("hub", "Info", counted(int(crowdsec, "outdated") as usize, "CrowdSec rule has an update", "CrowdSec rules have updates"));
        }
        if crowdsec["attacks"]["spike"] == true {
            add("spike", "Info", "More attacks than usual in the last hour".to_owned());
        }
    }
    let facts = &host["report"]["facts"];
    let ssh = scan::ssh_ports(facts, int(host, "sshPort"));
    for port in items(facts, "ports") {
        let found = scan::exposure(port, facts, &ssh);
        if scan::is_risky(found.level) {
            let kind = if found.database { "Database" } else { "Admin" };
            add(&format!("port:{}", port["port"]), if found.level == "Critical" { "Critical" } else { "Warning" }, format!("{kind} port {} is open to everyone", port["port"]));
        }
    }
    issues
}

/// Steps to replace a key on several hosts. A host whose new key does not work keeps the old one.
pub fn rotation(args: &Value) -> String {
    let mut hosts: Vec<&str> = Vec::new();
    for name in items(args, "hosts").iter().filter_map(Value::as_str) {
        if !hosts.contains(&name) {
            hosts.push(name);
        }
    }
    let steps = ["add the new public key to authorized_keys", "sign in with only the new key, and stop here if that fails", "remove the old key"];
    let lines = hosts.iter().flat_map(|host| steps.iter().map(move |step| format!("{host}: {step}"))).enumerate();
    lines.map(|(index, line)| format!("{}. {line}", index + 1)).collect::<Vec<_>>().join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::{advice, deep};

    const NOW: &str = "2026-12-01T12:00:00Z";

    fn host(scan_output: &str, deep_output: &str) -> Value {
        json!({
            "name": "web-01", "user": "root", "sshPort": 22, "accepted": [], "report": advice::report(scan_output, "", "2026-12-01T09:00:00Z"),
            "deep": deep::read(&json!({ "output": deep_output, "now": NOW })),
        })
    }

    fn tags(host: &Value, now: &str) -> Vec<String> {
        issues(&json!({ "host": host, "now": now })).iter().map(|issue| text_of(issue, "tag").replace("sec:web-01:", "")).collect()
    }

    const OPEN: &str = "root=1\npriv=1\npkgmgr=apt\nsshd_permitrootlogin=yes\nauto_updates=1\nlisten=tcp *:5432\nlisten=tcp *:22\nlisten=tcp *:443\n##END";

    #[test]
    fn the_page_names_what_is_wrong() {
        let view = view(&json!({ "hosts": [host(OPEN, deep::SAMPLE)], "now": NOW, "keyQuery": "" }));
        assert_eq!(view["headline"], "4 things to fix. Last scan 3 h ago.");
        assert_eq!(view["hosts"][0]["status"], "Grade F (45 of 100) · 1 critical, 2 high, 1 medium");
        let values: Vec<&str> = items(&view, "tiles").iter().map(|tile| text_of(tile, "value")).collect();
        assert_eq!(values, ["3", "0", "1", "12"]);
        assert_eq!(view["ports"][0]["title"], "5432 tcp · PostgreSQL");
        let card = &view["protection"][0]["crowdsec"];
        assert_eq!((&card["status"], &card["canPause"], &card["canResume"]), (&json!("Running and blocking"), &json!(true), &json!(false)));
        assert_eq!(card["bans"][0]["details"], "ssh-bf · NL, Example AS · 12 events · last seen 1 h ago · ends in 3 h 59 min");
        assert_eq!(view["ssh"][0]["status"], "Passwords are accepted");
        assert_eq!(view["sudo"][0]["status"], "No password needed for: alice ALL=(ALL) NOPASSWD: ALL");
        assert_eq!(view["keys"][0]["title"], "root · laptop");
    }

    #[test]
    fn a_host_that_was_not_scanned_keeps_the_page_from_looking_good() {
        let good = "root=1\npriv=1\npkgmgr=apt\nf2b_active=active\nufw_state=Status: active\nsshd_passwordauthentication=no\nauto_updates=1\n##END";
        let page = |hosts: Value| view(&json!({ "hosts": hosts, "now": NOW }));
        let one = page(json!([host(good, "")]));
        assert_eq!((&one["headline"], &one["tiles"][0]["tone"]), (&json!("Nothing to fix. Last scan 3 h ago."), &json!("Good")));
        let two = page(json!([host(good, ""), { "name": "db-01" }]));
        assert_eq!((&two["headline"], &two["tiles"][0]["tone"]), (&json!("Nothing to fix. 1 host is not scanned yet. Last scan 3 h ago."), &json!("Muted")));
        let findings = page(json!([host(good, ""), host(OPEN, "")]));
        assert_eq!((&findings["findings"][0]["severity"], &findings["headline"]), (&json!("Critical"), &json!("4 things to fix on 1 of 2 hosts. Last scan 3 h ago.")));
    }

    #[test]
    fn accepted_findings_no_longer_count() {
        let mut host = host(OPEN, "");
        host["accepted"] = json!(["ssh-root", "no-firewall", "no-bruteforce"]);
        let page = view(&json!({ "hosts": [host], "now": NOW }));
        assert_eq!(page["tiles"][0]["value"], "0");
        assert!(items(&page, "findings").iter().any(|row| row["accepted"] == true && row["tone"] == "Muted"));
        assert!(!tags(&host, NOW).contains(&"critical".to_owned()));
    }

    #[test]
    fn a_host_that_cannot_be_read_says_so() {
        let host = json!({ "name": "web-01", "scanError": "\nNo route to host\nat x", "readError": "No route to host" });
        let view = view(&json!({ "hosts": [host], "now": NOW }));
        assert_eq!((&view["hosts"][0]["status"], &view["hosts"][0]["details"]), (&json!("The scan failed: No route to host"), &json!("Not scanned yet")));
        assert_eq!((&view["headline"], &view["tiles"][0]["value"], &view["tiles"][2]["value"]), (&json!("The scan did not work on this host."), &json!("–"), &json!("–")));
        assert_eq!(view["protection"][0]["note"], "Could not read this host: No route to host");
        assert_eq!(view["ssh"][0]["status"], "Could not be read. It needs root access.");
    }

    #[test]
    fn after_a_restart_only_titles_are_known() {
        let summary = json!({ "score": 60, "scannedAt": "2026-11-20T00:00:00Z", "findings": [{ "id": "ssh-root", "severity": "Critical", "title": "Root" }] });
        let host = json!({ "name": "web-01", "summary": summary });
        let page = view(&json!({ "hosts": [host], "now": NOW }));
        assert_eq!((&page["findings"][0]["finding"], &page["hosts"][0]["details"]), (&json!(-1), &json!("scanned 11 d ago, scan again")));
        assert_eq!(tags(&host, NOW), ["stale", "critical"]);
    }

    #[test]
    fn old_readings_do_not_raise_alarms() {
        let silent = deep::SAMPLE.replace("11:59:55Z", "10:00:00Z");
        let host = host("root=1\npkgmgr=apt\n##END", &silent);
        assert!(tags(&host, NOW).contains(&"bouncer".to_owned()));
        assert!(!tags(&host, "2026-12-01T14:00:00Z").contains(&"bouncer".to_owned()));
        let off = deep::SAMPLE.replace("@@CSBSVC|active", "@@CSBSVC|inactive");
        let page = view(&json!({ "hosts": [self::host("", &off)], "now": NOW }));
        assert_eq!(page["warnings"][0]["text"], "web-01: Sees attacks, but blocking is off");
    }

    #[test]
    fn keys_on_many_hosts_are_marked_and_found() {
        let hosts = vec![host("", deep::SAMPLE); 3];
        let rows = |query: &str| items(&view(&json!({ "hosts": hosts, "now": NOW, "keyQuery": query })), "keys").to_vec();
        assert_eq!((rows("LAPTOP").len(), rows("nobody").len()), (3, 0));
        assert_eq!(rows("")[0]["status"], "Opens 3 hosts");
    }

    #[test]
    fn rotation_checks_the_new_key_before_removing_the_old_one() {
        let plan = rotation(&json!({ "hosts": ["a", "b", "a"] }));
        assert_eq!(plan.lines().count(), 6);
        assert!(plan.starts_with("1. a: add the new") && plan.contains("\n3. a: remove the old key\n4. b: "));
    }
}
