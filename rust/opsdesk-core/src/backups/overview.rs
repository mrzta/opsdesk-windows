//! What the Data & Backups page says about each item, set and repository, so the page itself only draws it.

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::health::{grade, headline};
use super::plans::repository_url;
use super::sets::{is_restic, repository_name, retention_text};
use super::{items, text_of};
use crate::text::{lower, size};
use crate::time::{self, DAY_TICKS, moment, now};

const NOT_COVERED: &str = "NotBackedUp";
const FAILED: &str = "Failed";
const NO_OFFSITE: &str = "OffsiteMissing";
const UNVERIFIED: &str = "RestoreUnverified";

/// Groups in the order the page lists them.
const CATEGORIES: [&str; 5] = ["Databases", "Volumes", "Paths", "Host configuration", "Caches"];

fn category(kind: &str) -> usize {
    match kind {
        "Redis" => 4,
        "Volume" => 1,
        "Path" => 2,
        "HostConfig" => 3,
        _ => 0,
    }
}

fn ago(value: &Value, name: &str, now: i64) -> Option<String> {
    Some(time::ago(now - moment(value, name)?.ticks))
}

struct Row {
    host: String,
    category: usize,
    grade: &'static str,
    name: String,
    value: Value,
}

fn row(item: &Value, set: Option<&Value>, now: i64, index: usize) -> Row {
    let (kind, covered) = (text_of(item, "kind"), !item["setId"].is_null());
    let optional = kind == "Redis" && !covered;
    let grade = grade(item, now);
    let failed = set.is_some_and(|set| set["lastRunOk"] == false);
    let verified = moment(item, "lastRestoreVerifiedUtc").is_some_and(|time| now - time.ticks <= 30 * DAY_TICKS);

    let mut details = vec![kind_label(kind).to_owned()];
    details.extend(item["sizeBytes"].as_i64().map(size));
    if covered {
        details.push(format!("set {}", text_of(item, "setName")));
        details.push(ago(item, "lastSnapshotUtc", now).map_or("no snapshot yet".to_owned(), |ago| format!("last snapshot {ago}")));
    }
    let run = set.map_or("", |set| text_of(set, "lastRunSummary"));
    let status = match (optional, failed) {
        (true, _) => "Cache, backing it up is optional".to_owned(),
        (_, true) if run.is_empty() || run == "Failed" => format!("The last run of {} failed", text_of(item, "setName")),
        (_, true) => format!("The last run of {} failed: {run}", text_of(item, "setName")),
        _ if covered && item["lastSnapshotUtc"].is_null() => "No backup yet".to_owned(),
        _ => grade.reason.clone(),
    };
    let tone = match grade.grade {
        _ if optional => "Muted",
        _ if failed => "Bad",
        "A" | "B" => "Good",
        "C" => "Warn",
        _ => "Bad",
    };
    // A cache is only counted when someone chose to back it up.
    let filters: Vec<&str> = [
        (!covered && !optional, NOT_COVERED),
        (failed, FAILED),
        (covered && item["hasOffsite"] != true, NO_OFFSITE),
        (covered && !verified, UNVERIFIED),
    ]
    .into_iter()
    .filter_map(|(applies, filter)| applies.then_some(filter))
    .collect();
    let category = category(kind);
    let value = json!({
        "index": index, "hostName": item["hostName"], "category": CATEGORIES[category], "grade": if optional { "" } else { grade.grade },
        "status": status, "details": details.join(" · "), "tone": tone, "filters": filters, "issues": if optional { Vec::new() } else { grade.issues },
    });
    Row { host: lower(text_of(item, "hostName")), category, grade: grade.grade, name: lower(text_of(item, "name")), value }
}

fn kind_label(kind: &str) -> &str {
    match kind {
        "Postgres" => "PostgreSQL",
        "MariaDb" => "MariaDB",
        "MySql" => "MySQL",
        "Mongo" => "MongoDB",
        "Sqlite" => "SQLite",
        "HostConfig" => "/etc, cron and package list",
        kind => kind,
    }
}

/// Rows by host and category with the worst first, and a count for every filter.
pub fn overview(args: &Value) -> Value {
    let (all, now, reading) = (items(args, "items"), now(args), args["reading"] == true);
    let set_of = |item: &Value| items(args, "sets").iter().find(|set| !set["id"].is_null() && set["id"] == item["setId"]);
    let mut rows: Vec<Row> = all.iter().enumerate().map(|(index, item)| row(item, set_of(item), now, index)).collect();
    rows.sort_by(|a, b| (&a.host, a.category, b.grade, &a.name).cmp(&(&b.host, b.category, a.grade, &b.name)));
    let filter = |id: &str, label: &str, bad: &str| {
        let matching = rows.iter().filter(|row| items(&row.value, "filters").iter().any(|filter| filter == id));
        let count = matching.count();
        json!({ "id": id, "label": label, "count": count, "tone": if all.is_empty() || (reading && count == 0) { "Muted" } else if count == 0 { "Good" } else { bad } })
    };
    let filters = [
        filter(NOT_COVERED, "Not backed up", "Bad"),
        filter(FAILED, "Last run failed", "Bad"),
        filter(NO_OFFSITE, "No off-site copy", "Warn"),
        filter(UNVERIFIED, "Restore not tested", "Warn"),
    ];
    let newest = all.iter().filter_map(|item| Some((moment(item, "lastSnapshotUtc")?.ticks, item))).max_by_key(|(ticks, _)| *ticks);
    let last = newest.and_then(|(_, item)| ago(item, "lastSnapshotUtc", now)).map_or("no snapshot yet".to_owned(), |ago| format!("last snapshot {ago}"));
    let at_risk = all.iter().any(|item| text_of(item, "kind") != "Redis" && matches!(grade(item, now).grade, "D" | "F"));
    let headline = match (reading, all.is_empty()) {
        // Until every host answered, nothing is known to be protected.
        (true, _) if !at_risk => "Reading hosts…".to_owned(),
        (true, _) => format!("{} · {last} · reading hosts…", headline(all, now)),
        (false, true) => "Nothing found to back up yet".to_owned(),
        (false, false) => format!("{} · {last}", headline(all, now)),
    };
    json!({ "headline": headline, "filters": filters, "rows": rows.into_iter().map(|row| row.value).collect::<Vec<_>>() })
}

fn repository(repo: &Value, now: i64) -> Value {
    let (state, tone) = if repo["reachable"] == false {
        ("Unreachable", "Bad")
    } else if repo["staleLock"] == true {
        ("Locked by an unfinished run", "Bad")
    } else if repo["lastCheckOk"] == false {
        ("Check failed", "Bad")
    } else if repo["adopted"] == true && repo["manageWithOpsDesk"] != true {
        ("Read-only", "Muted")
    } else if repo["lastCheckOk"] == true {
        ("Healthy", "Good")
    } else {
        ("Not checked yet", "Muted")
    };
    let mut details = vec![if repo["offsite"] == true { "off-site" } else { "local" }.to_owned()];
    details.extend(repo["sizeBytes"].as_i64().map(size));
    details.extend(repo["snapshotCount"].as_i64().map(|count| plural(count, "snapshot", "snapshots")));
    details.extend(ago(repo, "lastCheckUtc", now).map(|ago| format!("checked {ago}")));
    json!({ "name": repository_name(repo), "address": repository_url(repo), "state": state, "tone": tone, "details": details.join(" · ") })
}

fn plural(count: i64, one: &str, many: &str) -> String {
    format!("{count} {}", if count == 1 { one } else { many })
}

/// "daily at 02:30" for the usual systemd calendar expressions; anything else as it was written.
fn schedule_text(schedule: &str) -> String {
    let parts: Vec<&str> = schedule.split_whitespace().collect();
    let (day, time) = match parts[..] {
        ["*-*-*", time] => ("daily".to_owned(), time),
        [day, "*-*-*", time] => (format!("on {day}"), time),
        _ => return schedule.to_owned(),
    };
    let time = if time.len() == 8 { time.strip_suffix(":00").unwrap_or(time) } else { time };
    if time.contains(['*', '/', ',', '.']) { schedule.to_owned() } else { format!("{day} at {time}") }
}

/// One backup set with its repositories. `run` is the latest run OpsDesk knows of.
pub fn set_card(args: &Value) -> Value {
    let (set, now) = (&args["set"], now(args));
    let ok = args["run"]["success"].as_bool().or(set["lastRunOk"].as_bool());
    let when = ago(set, "lastRunUtc", now);
    let (status, tone) = match (ok, when) {
        (Some(true), Some(ago)) => (format!("Last run succeeded {ago}"), "Good"),
        (Some(true), None) => ("Last run succeeded".to_owned(), "Good"),
        (Some(false), Some(ago)) => (format!("Last run failed {ago}"), "Bad"),
        (Some(false), None) => ("Last run failed".to_owned(), "Bad"),
        _ => ("Has not run yet".to_owned(), "Muted"),
    };
    let sources = items(set, "sources").iter().filter(|source| source["enabled"] == true).count() as i64;
    let place = if text_of(set, "runLocation") == "OpsDesk" { "runs only when started here".to_owned() } else { format!("runs {}", schedule_text(text_of(set, "schedule"))) };
    json!({
        "status": status, "tone": tone,
        "details": format!("{} · {} · {} · {place}", text_of(set, "hostName"), lower(text_of(set, "engine")), plural(sources, "source", "sources")),
        "retention": format!("Keeps {}", retention_text(set)),
        "repositories": items(set, "repositories").iter().map(|repo| repository(repo, now)).collect::<Vec<_>>(),
    })
}

/// The set for a repository that another tool already writes to. The same repository always gets the same name.
pub fn adoption(args: &Value) -> Value {
    let config = &args["config"];
    let address = text_of(config, "repository").trim();
    let borg = text_of(config, "kind") == "borgmatic";
    let known = [("sftp:", "Sftp"), ("s3:", "S3"), ("rest:", "Rest"), ("rclone:", "Rclone"), ("azure:", "Azure"), ("gs:", "Gcs")];
    let (kind, location) = if borg {
        (if address.starts_with('/') { "Local" } else { "BorgSsh" }, address)
    } else {
        let found = known.iter().find_map(|(prefix, kind)| Some((*kind, address.strip_prefix(prefix)?)));
        found.unwrap_or(("Local", address))
    };
    let hash: String = Sha256::digest(address.as_bytes()).iter().take(3).map(|byte| format!("{byte:02x}")).collect();
    let repo = json!({ "name": format!("{}-existing", text_of(config, "kind")), "engine": if borg { "Borg" } else { "Restic" }, "kind": kind,
        "location": location, "adopted": true });
    debug_assert!(borg || is_restic(&repo));
    json!({ "name": format!("adopted-{hash}"), "engine": repo["engine"], "kind": kind, "location": location, "repositoryName": repo["name"] })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backups::int;

    const NOW: &str = "2026-12-10T00:00:00Z";

    fn item(name: &str, kind: &str, set: Value) -> Value {
        let covered = !set.is_null();
        json!({ "name": name, "hostName": "web-01", "kind": kind, "setId": set, "setName": if covered { "nightly".into() } else { Value::Null },
            "repositoryCount": 2, "hasOffsite": true, "repositoriesIndependent": true, "encrypted": true, "retentionApplied": true,
            "lastSnapshotUtc": "2026-12-09T17:00:00Z", "lastCheckUtc": "2026-12-09T00:00:00Z", "lastRestoreVerifiedUtc": "2026-12-05T00:00:00Z" })
    }

    fn count(view: &Value, id: &str) -> i64 {
        items(view, "filters").iter().find(|filter| filter["id"] == id).map_or(-1, |filter| int(filter, "count"))
    }

    #[test]
    fn worst_items_come_first_and_caches_are_not_counted() {
        let items = json!([item("b", "Volume", "s".into()), item("a", "Volume", Value::Null), item("cache", "Redis", Value::Null)]);
        let view = overview(&json!({ "items": items, "sets": [{ "id": "s", "lastRunOk": true }], "now": NOW }));
        let order: Vec<i64> = view["rows"].as_array().unwrap().iter().map(|row| int(row, "index")).collect();
        assert_eq!(order, [1, 0, 2]);
        assert_eq!((count(&view, NOT_COVERED), count(&view, FAILED)), (1, 0));
        assert_eq!((&view["rows"][1]["tone"], &view["rows"][2]["tone"]), (&json!("Good"), &json!("Muted")));
    }

    #[test]
    fn nothing_is_called_protected_before_every_host_answered() {
        let view = |covered: bool, reading: bool| {
            let items = json!([item("a", "Volume", if covered { "s".into() } else { Value::Null })]);
            overview(&json!({ "items": items, "sets": [{ "id": "s", "lastRunOk": true }], "now": NOW, "reading": reading }))
        };
        assert_eq!(view(true, true)["headline"], "Reading hosts…");
        assert_eq!(view(true, true)["filters"][0]["tone"], "Muted");
        assert!(text_of(&view(true, false), "headline").starts_with("1 item, and it is protected"));
        assert!(text_of(&view(false, true), "headline").starts_with("1 item, and it is at risk"));
    }

    #[test]
    fn schedules_read_like_text() {
        for (schedule, text) in [("*-*-* 02:30:00", "daily at 02:30"), ("Sun *-*-* 03:00", "on Sun at 03:00"), ("*-*-* *:00:00", "*-*-* *:00:00"), ("weekly", "weekly")] {
            assert_eq!(schedule_text(schedule), text);
        }
    }

    #[test]
    fn a_set_that_never_ran_says_so() {
        let mut never = item("a", "Path", "s".into());
        never["lastSnapshotUtc"] = Value::Null;
        let view = overview(&json!({ "items": [never], "sets": [{ "id": "s" }], "now": NOW }));
        assert_eq!((&view["rows"][0]["status"], &view["rows"][0]["tone"]), (&json!("No backup yet"), &json!("Bad")));
    }

    #[test]
    fn every_item_of_a_failed_set_counts() {
        let items = json!([item("a", "Volume", "s".into()), item("b", "Path", "s".into())]);
        let sets = json!([{ "id": "s", "lastRunOk": false, "lastRunSummary": "One repository failed" }]);
        let view = overview(&json!({ "items": items, "sets": sets, "now": NOW }));
        assert_eq!(count(&view, FAILED), 2);
        // Nothing is known yet, so zero is not good news.
        assert_eq!(overview(&json!({ "items": [], "sets": [], "now": NOW }))["filters"][0]["tone"], "Muted");
        assert_eq!(view["rows"][0]["status"], "The last run of nightly failed: One repository failed");
    }

    #[test]
    fn adopted_repositories_keep_their_name_and_type() {
        let adopt = |kind: &str, repository: &str| adoption(&json!({ "config": { "kind": kind, "repository": repository } }));
        assert_eq!(adopt("restic-unit", "s3:s3.example.com/b"), adopt("restic-unit", "s3:s3.example.com/b"));
        assert_eq!(adopt("restic-unit", "s3:s3.example.com/b")["kind"], "S3");
        assert_eq!(adopt("borgmatic", "/mnt/b")["kind"], "Local");
        assert!(super::super::rules::is_name(text_of(&adopt("x", "y"), "name")));
    }
}
