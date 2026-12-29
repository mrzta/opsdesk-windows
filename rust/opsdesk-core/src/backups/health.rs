//! Is the data safe? Timer health and alerts, notices, coverage, grades and the 3-2-1 rule.

use std::cmp::Reverse;
use std::collections::HashSet;

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::rules::{days, schedule_days};
use super::sets::{REVISION, has_offsite, source_name};
use super::{Failure, Result, int, items, optional, text_of};
use crate::text::{Span, len, same, upper};
use crate::time::{DAY_TICKS, HOUR_TICKS, age_text, moment, now};

/// Ticks between a time in `value` and now, or `None` when there is no such time.
fn age(value: &Value, name: &str, now: i64) -> Option<i64> {
    moment(value, name).map(|time| now - time.ticks)
}

/// The host id as alerts store it: a GUID in its usual form, any other text trimmed.
fn host_id(value: &str) -> Result<String> {
    let host = value.trim();
    if host.is_empty() {
        return Err(Failure::argument("hostId", "Host id is required."));
    }
    let inner = [('{', '}'), ('(', ')')]
        .iter()
        .find_map(|(open, close)| host.strip_prefix(*open)?.strip_suffix(*close))
        .filter(|inner| inner.contains('-'))
        .unwrap_or(host);
    let parts: Vec<&str> = inner.split('-').collect();
    let shaped = parts.len() == 1 || parts.iter().map(|part| part.len()).eq([8, 4, 4, 4, 12]);
    let hex = parts.concat().to_ascii_lowercase();
    if !shaped || hex.len() != 32 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(host.to_owned());
    }
    Ok([&hex[..8], &hex[8..12], &hex[12..16], &hex[16..20], &hex[20..]].join("-"))
}

/// The same GUID every time for one host and timer. Without a timer it stands for the whole host.
pub fn rule_id(host: &str, timer: &str) -> Result<String> {
    let host = host_id(host)?;
    let unit = if timer.trim().is_empty() { "<aggregate>" } else { timer.trim() };
    let mut id = Sha256::digest(format!("{}:{host}{}:{unit}", len(&host), len(unit)));
    id[6] = id[6] & 0x0f | 0x50;
    id[8] = id[8] & 0x3f | 0x80;
    Ok(crate::text::guid(&id))
}

pub fn is_alerting(health: &str) -> bool {
    matches!(health, "Failed" | "Stale")
}

/// Health of one timer. A failed poll says nothing, whatever the timer looked like before.
pub fn classify(args: &Value) -> Result<Value> {
    let host = host_id(text_of(args, "hostId"))?;
    let timer = &args["timer"];
    let unit = text_of(timer, "timer").trim();
    let result = text_of(timer, "result").trim();
    let running = timer["running"] == true;
    let failed = timer["exitStatus"].as_i64().unwrap_or(0) != 0 || !(result.is_empty() || same(result, "success"));
    let last_age = age(timer, "lastRun", now(args)).map(|age| age.max(0));
    let every = Span::parse_constant(text_of(timer, "every")).map_or(DAY_TICKS, Span::ticks).max(DAY_TICKS);
    let (health, message) = if args["pollSucceeded"] != true {
        ("Unknown", "Backup timer health is unknown because the latest poll failed.")
    } else if timer.is_null() {
        ("NeverRun", "No backup timer was returned and no run has been observed.")
    } else if timer["active"] != true {
        ("Disabled", "Backup timer is disabled.")
    } else if running {
        ("Running", "Backup timer is running.")
    } else if failed {
        ("Failed", "Backup timer's last run failed.")
    } else {
        match last_age {
            None => ("NeverRun", "Backup timer is enabled but has not run yet."),
            Some(age) if age > every + 12 * HOUR_TICKS => ("Stale", "The backup did not run when it should have."),
            Some(_) => ("Healthy", "Backup timer is healthy."),
        }
    };
    let evidence = !matches!(health, "Unknown" | "NeverRun");
    Ok(json!({
        "hostId": host, "ruleId": rule_id(&host, unit)?, "timer": unit, "health": health,
        "severity": if is_alerting(health) { "Warning" } else { "Info" }, "isAlerting": is_alerting(health), "message": message,
        "evidenceAt": if evidence { timer["lastRun"].clone() } else { Value::Null },
        "evidenceAge": last_age.filter(|_| evidence).map(|age| Span::from_ticks(age).json()),
    }))
}

/// Unknown, running and never-run states neither raise nor clear an alert.
pub fn transition(was_alerting: bool, current: &str) -> &'static str {
    match (was_alerting, is_alerting(current)) {
        _ if matches!(current, "Unknown" | "Running" | "NeverRun") => "None",
        (false, true) => "Fired",
        (true, false) => "Resolved",
        _ => "None",
    }
}

/// What the user should know about each set. `runs` holds the latest run of each set, in the same order.
pub fn notices(args: &Value) -> Vec<Value> {
    let now = now(args);
    let mut notices = Vec::new();
    for (index, set) in items(args, "sets").iter().enumerate() {
        let id = text_of(set, "id").replace('-', "");
        let since = optional(set, "lastRunUtc").unwrap_or(text_of(set, "createdUtc"));
        let mut add = |id: String, kind: &str, severity: &str, reason: &str, detected: &str| {
            notices.push(json!({
                "id": id, "kind": kind, "severity": severity, "group": format!("backup-{}", text_of(set, "id").replace('-', "").get(..12).unwrap_or("")),
                "subject": format!("{} · {}", text_of(set, "name"), text_of(set, "hostName")), "reason": reason, "detectedAt": detected,
                "hostId": set["hostId"], "source": set["id"],
            }));
        };
        if !items(set, "sources").is_empty() && int(set, "scriptRevision") < REVISION {
            let reason = "Its script on the server is outdated and can lose backups. Open Backups and update it";
            add(format!("backup-script:{id}"), "BackupFailed", "Critical", reason, text_of(set, "createdUtc"));
        }
        if set["lastRunOk"] == false {
            let summary = Some(text_of(set, "lastRunSummary")).filter(|text| !text.is_empty()).unwrap_or("The last backup run failed");
            add(format!("backup-failed:{id}"), "BackupFailed", "Critical", summary, since);
            continue;
        }
        // A repository that another tool fills has no runs of its own.
        let last = age(set, "lastRunUtc", now);
        let every = schedule_days(text_of(set, "schedule")) * DAY_TICKS;
        if !items(set, "sources").is_empty() && last.is_none_or(|age| age > every + DAY_TICKS) {
            let reason = last.map_or("There is no successful snapshot yet".to_owned(), |age| format!("No successful snapshot in {}", age_text(age)));
            add(format!("backup-stale:{id}"), "BackupStale", "Warning", &reason, since);
        }
        let failed = items(set, "repositories").iter().find(|repo| repo["lastCheckOk"] == false || repo["reachable"] == false);
        if let Some(repo) = failed {
            let reason = if repo["lastCheckOk"] == false { "Repository check failed" } else { "Repository is unreachable" };
            let id = format!("backup-repo:{id}:{}", text_of(repo, "id").replace('-', ""));
            add(id, "BackupFailed", "Critical", reason, since);
        }
        let run = &args["runs"][index];
        if run["kind"] == "test-restore" && run["success"] == false {
            let started = text_of(run, "startedUtc");
            add(format!("backup-restore:{id}"), "BackupRestoreFailed", "Critical", "The last test restore failed", started);
        }
    }
    notices
}

/// Two repositories, one off-site, one independent of the source host.
pub fn three_two_one(set: &Value) -> Value {
    let count = items(set, "repositories").len();
    let elsewhere = |repo: &Value| {
        repo["offsite"] == true || (!text_of(repo, "storageHostId").is_empty() && repo["storageHostId"] != set["hostId"])
    };
    let (offsite, independent) = (has_offsite(set), items(set, "repositories").iter().any(elsewhere));
    let reasons: Vec<&str> = [
        (count < 2, "one repository"),
        (!offsite, "no off-site copy"),
        (!independent, "repositories are not independent of the host"),
    ]
    .into_iter()
    .filter_map(|(applies, reason)| applies.then_some(reason))
    .collect();
    json!({ "repositories": count, "hasOffsite": offsite, "independent": independent, "compliant": reasons.is_empty(), "reasons": reasons })
}

fn covers(source: &Value, item: &Value) -> bool {
    let text = |name: &str| (text_of(source, name), text_of(item, name));
    let equal = |(a, b): (&str, &str)| !a.is_empty() && a == b;
    let compatible = |(a, b): (&str, &str)| a.is_empty() || b.is_empty() || same(a, b);
    source["kind"] == item["kind"]
        && compatible(text("name"))
        && match text_of(source, "kind") {
            "Volume" => equal(text("volume")),
            "Path" | "Sqlite" => equal(text("path")),
            "HostConfig" => true,
            _ => compatible(text("database")),
        }
}

/// The newest of a time field over all repositories; the first one when several are equal.
fn latest(set: &Value, name: &str) -> Value {
    let times = items(set, "repositories").iter().filter_map(|repo| Some((moment(repo, name)?.ticks, &repo[name])));
    times.min_by_key(|(ticks, _)| Reverse(*ticks)).map_or(Value::Null, |(_, text)| text.clone())
}

fn protected(set: &Value, source: &Value, last_snapshot: &Value) -> Value {
    let repositories = items(set, "repositories");
    let checked = if repositories.iter().any(|repo| repo["lastCheckOk"] == false) {
        Value::Bool(false)
    } else if repositories.iter().all(|repo| repo["lastCheckOk"] == true) {
        Value::Bool(true)
    } else {
        Value::Null
    };
    let verified = match &set["lastRestoreVerifiedUtc"] {
        Value::Null => latest(set, "lastRestoreVerifiedUtc"),
        time => time.clone(),
    };
    json!({
        "hostId": set["hostId"], "hostName": set["hostName"], "name": source_name(source), "kind": source["kind"],
        "sizeBytes": source["sizeBytes"], "setId": set["id"], "setName": set["name"], "repositoryCount": repositories.len(),
        "hasOffsite": has_offsite(set), "repositoriesIndependent": three_two_one(set)["independent"],
        "lastSnapshotUtc": last_snapshot, "scheduleEvery": days(schedule_days(text_of(set, "schedule"))), "lastCheckUtc": latest(set, "lastCheckUtc"),
        "lastCheckOk": checked, "lastRestoreVerifiedUtc": verified, "retentionApplied": set["lastRunOk"] == true,
        "encrypted": set["engine"].is_string(), "legacyPlaintext": false, "detectedOver24h": true,
    })
}

/// Matches what was found on the hosts to the sets. `lastSnapshots` goes with `sets`, in the same order.
pub fn coverage(args: &Value) -> Vec<Value> {
    let sets = items(args, "sets");
    let mut result = Vec::new();
    let mut covered = HashSet::new();
    let key = |host: &str, name: &str| upper(&format!("{host}|{name}"));
    for item in items(args, "detected") {
        let host = text_of(item, "hostId");
        let source_in = |set: &'_ Value| items(set, "sources").iter().position(|source| covers(source, item));
        let found = sets.iter().enumerate().filter(|(_, set)| text_of(set, "hostId") == host);
        let Some((index, source)) = found.filter_map(|(index, set)| Some((index, source_in(set)?))).next() else {
            result.push(json!({
                "hostId": host, "hostName": item["hostName"], "name": item["name"], "kind": item["kind"], "sizeBytes": item["sizeBytes"],
                "setId": null, "setName": null, "repositoryCount": 0, "hasOffsite": false, "repositoriesIndependent": false,
                "lastSnapshotUtc": null, "scheduleEvery": null, "lastCheckUtc": null, "lastCheckOk": null, "lastRestoreVerifiedUtc": null,
                "retentionApplied": false, "encrypted": false, "legacyPlaintext": item["legacyPlaintext"], "detectedOver24h": true,
            }));
            continue;
        };
        covered.insert(key(host, text_of(item, "name")));
        let set = &sets[index];
        // A failed run is no snapshot.
        let last = match &args["lastSnapshots"][index] {
            Value::Null if set["lastRunOk"] != false => &set["lastRunUtc"],
            last => last,
        };
        result.push(protected(set, &set["sources"][source], last));
    }
    // Sources that only a set knows still belong on the overview.
    for (index, set) in sets.iter().enumerate() {
        for source in items(set, "sources").iter().filter(|source| source["enabled"] == true) {
            if !covered.contains(&key(text_of(set, "hostId"), source_name(source))) {
                result.push(protected(set, source, &args["lastSnapshots"][index]));
            }
        }
    }
    result
}

/// A grade from A to F with its main reason and every issue found.
pub struct Grade {
    pub grade: &'static str,
    pub reason: String,
    pub issues: Vec<String>,
}

impl Grade {
    fn set(&mut self, grade: &'static str, reason: &str, issue: String) {
        self.grade = grade;
        self.reason = reason.to_owned();
        self.issues.push(issue);
    }
    /// Makes the grade no better than `worst` and always takes the reason.
    fn cap(&mut self, worst: &'static str, reason: &str, issue: String) {
        self.set(self.grade.max(worst), reason, issue);
    }
    /// Like `cap`, but a grade that was already worse keeps its reason.
    fn cap_quietly(&mut self, worst: &'static str, reason: &str, issue: &str) {
        let reason = if self.grade <= worst { reason.to_owned() } else { self.reason.clone() };
        self.cap(worst, &reason, issue.to_owned());
    }
    fn json(self) -> Value {
        json!({ "grade": self.grade, "reason": self.reason, "issues": self.issues })
    }
}

pub fn grade(item: &Value, now: i64) -> Grade {
    let mut result = Grade { grade: "A", reason: "Two repositories including off-site".to_owned(), issues: Vec::new() };
    let count = item["repositoryCount"].as_i64().unwrap_or(0);
    let offsite = item["hasOffsite"] == true;
    if item["setId"].is_null() || item["setName"].is_null() {
        result.set("F", "Not backed up", "No backup set covers this item.".to_owned());
        return result;
    }
    if count == 0 {
        result.set("F", "No repository", "The backup set has no repository.".to_owned());
        return result;
    }
    if item["encrypted"] != true {
        result.set("F", "Not encrypted", "The backup is not encrypted.".to_owned());
    }
    if item["legacyPlaintext"] == true {
        result.set("F", "Plain-text dump only", "Only a legacy unencrypted dump covers this item.".to_owned());
    }
    match age(item, "lastSnapshotUtc", now).map(|age| age.max(0)) {
        None => result.set("F", "No snapshot yet", "The set has never completed a snapshot.".to_owned()),
        Some(age) => {
            let every = Span::parse_constant(text_of(item, "scheduleEvery")).map_or(DAY_TICKS, Span::ticks);
            if age > every.saturating_mul(7) {
                result.set("F", "No recent snapshot", format!("The last snapshot is {} old.", age_text(age)));
            } else if age > every.saturating_mul(2) {
                let issue = format!("The last snapshot is {} old; the schedule is {}.", age_text(age), age_text(every));
                result.cap("D", "Snapshot is stale", issue);
            }
        }
    }
    if count == 1 && offsite {
        result.cap("B", "Off-site only", "There is no local copy for fast restores.".to_owned());
    } else if count == 1 {
        result.cap("C", "Local repository only", "The only repository is on the same host as the data.".to_owned());
    } else if !offsite {
        let issue = "All repositories are on the protected host or its network.";
        result.cap("C", "No off-site copy", issue.to_owned());
    } else if item["repositoriesIndependent"] != true {
        let issue = "Repositories are configured off-site, but they may share the same disk, host or provider.";
        result.cap("B", "Off-site independence unverified", issue.to_owned());
    }
    if item["retentionApplied"] != true {
        result.cap_quietly("C", "Retention not applied", "No forget/prune policy has run yet.");
    }
    if item["lastCheckOk"] == false {
        result.set("F", "Repository check failed", "The last integrity check failed.".to_owned());
    } else if age(item, "lastCheckUtc", now).is_none_or(|age| age > 8 * DAY_TICKS) {
        result.cap_quietly("B", "Repository not checked recently", "No successful integrity check in the last 8 days.");
    }
    if age(item, "lastRestoreVerifiedUtc", now).is_none_or(|age| age > 30 * DAY_TICKS) {
        result.cap_quietly("B", "Restore not verified", "No successful test restore in the last 30 days.");
    }
    if result.grade == "A" && result.issues.is_empty() {
        result.reason = "2 repos incl. off-site, checked and restore verified".to_owned();
    }
    result
}

pub fn assess(args: &Value) -> Value {
    grade(&args["item"], now(args)).json()
}

/// Totals for the page header. Caches are optional, so an unprotected Redis is not data at risk.
pub fn summarize(args: &Value) -> Value {
    let (all, now) = (items(args, "items"), now(args));
    let count = |kinds: &[&str]| all.iter().filter(|item| kinds.contains(&text_of(item, "kind"))).count();
    let counted: Vec<&Value> = all.iter().filter(|item| text_of(item, "kind") != "Redis").collect();
    let at_risk = counted.iter().filter(|item| matches!(grade(item, now).grade, "D" | "F")).count();
    let times = all.iter().filter_map(|item| Some((moment(item, "lastSnapshotUtc")?.ticks, &item["lastSnapshotUtc"])));
    json!({
        "volumes": count(&["Volume"]), "databases": count(&["Postgres", "MariaDb", "MySql", "Mongo", "Sqlite"]),
        "protected": counted.len() - at_risk, "atRisk": at_risk,
        "lastSnapshotUtc": times.min_by_key(|(ticks, _)| Reverse(*ticks)).map(|(_, text)| text),
    })
}

/// The same totals in one line.
pub fn headline(all: &[Value], now: i64) -> String {
    let relevant: Vec<&Value> = all.iter().filter(|item| text_of(item, "kind") != "Redis").collect();
    let at_risk = relevant.iter().filter(|item| matches!(grade(item, now).grade, "D" | "F")).count();
    match (at_risk, relevant.len()) {
        (0, 1) => "1 item, and it is protected".to_owned(),
        (0, all) => format!("All {all} items are protected"),
        (_, 1) => "1 item, and it is at risk".to_owned(),
        (count, all) => format!("{count} of {all} items at risk"),
    }
}
