//! A click on a notification. Its arguments come back from Windows, so everything is checked again and nothing is ever run.

use serde_json::{Value, json};

use super::collect::safe_id;
use super::text_of;

const WITH_ID: [&str; 4] = ["host", "monitor", "cert", "job"];
const PAGES: [&str; 10] = ["containers", "fleet", "jobs", "alerts", "network", "monitors", "hostkey", "backups", "certs", "security"];

/// A lower-case id with dashes, or `None` when it is not one.
fn guid(value: &str) -> Option<String> {
    let hex = value.replace('-', "");
    let shaped = value.len() == 32 || (value.len() == 36 && [8, 13, 18, 23].iter().all(|at| value.as_bytes()[*at] == b'-'));
    let valid = shaped && hex.len() == 32 && hex.bytes().all(|b| b.is_ascii_hexdigit());
    let hex = hex.to_ascii_lowercase();
    valid.then(|| [&hex[..8], &hex[8..12], &hex[12..16], &hex[16..20], &hex[20..]].join("-"))
}

fn target(value: &str) -> Option<(String, String)> {
    if value.len() > 160 {
        return None;
    }
    let (kind, id) = value.split_once(':').unwrap_or((value, ""));
    let id = if PAGES.contains(&kind) && id.is_empty() {
        String::new()
    } else if WITH_ID.contains(&kind) {
        guid(id)?
    } else {
        let (host, finding) = id.split_once('/').filter(|(_, finding)| kind == "finding" && safe_id(finding))?;
        format!("{}/{finding}", guid(host)?)
    };
    Some((kind.to_owned(), id))
}

/// The page of the app that shows it, and what to select there.
fn page(kind: &str, id: &str) -> (&'static str, Option<String>) {
    match kind {
        "host" => ("hostdetail", Some(format!("overview:{id}"))),
        "finding" => ("security", Some(format!("findings:{}", id.split('/').next().unwrap_or("")))),
        "monitor" => ("monitors", Some(id.to_owned())),
        "monitors" => ("monitors", None),
        "cert" | "certs" | "network" => ("certs", None),
        "containers" => ("containers", None),
        "backups" => ("backups", None),
        "security" => ("security", None),
        "jobs" => ("fleet", None),
        // The question about a changed host key is a window of its own and comes forward with the app.
        "fleet" | "hostkey" => ("dashboard", None),
        _ => ("alerts", None),
    }
}

pub fn read(arguments: &Value) -> Value {
    let alerts = json!({ "action": "Open", "kind": "alerts", "id": "", "page": "alerts" });
    let known = arguments.as_object().is_some_and(|arguments| arguments.len() <= 8);
    let Some((kind, id)) = target(text_of(arguments, "target")).filter(|_| known) else { return alerts };
    let hours = match text_of(arguments, "for") {
        "1h" => Some(1),
        "1d" => Some(24),
        _ => None,
    };
    let action = match arguments["action"].as_str().unwrap_or("open") {
        "open" => "Open",
        "acknowledge" => "Acknowledge",
        "snooze" if hours.is_some() => "Snooze",
        "snooze" => "Open",
        _ => return alerts,
    };
    let (page, parameter) = page(&kind, &id);
    // The tag of the notification, made by `words::tag`.
    let notice = Some(text_of(arguments, "notice")).filter(|tag| tag.len() == 32 && tag.bytes().all(|b| b.is_ascii_hexdigit()));
    json!({ "action": action, "kind": kind, "id": id, "snoozeHours": hours.filter(|_| action == "Snooze"), "page": page, "parameter": parameter, "notice": notice })
}
