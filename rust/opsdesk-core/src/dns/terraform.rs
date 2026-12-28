//! Reads DNS records from `terraform show -json` and compares them with the live zone.

use serde_json::{Value, json};

use super::display::relative_name;
use super::email::unquote;
use super::text::{lower, same, upper};
use super::{items, text_of};

const RESOURCES: [&str; 8] = [
    "cloudflare_record", "cloudflare_dns_record", "digitalocean_record", "hetznerdns_record", "porkbun_dns_record",
    "desec_dns_rrset", "desec_dns_record", "bunny_dns_record",
];

pub fn parse(state: &str) -> Value {
    let mut records = Vec::new();
    if let Ok(state) = serde_json::from_str::<Value>(state) {
        module(&state["values"]["root_module"], &mut records);
    }
    records.into()
}

fn module(value: &Value, records: &mut Vec<Value>) {
    records.extend(items(value, "resources").iter().filter_map(record));
    for child in items(value, "child_modules") {
        module(child, records);
    }
}

fn record(resource: &Value) -> Option<Value> {
    if !RESOURCES.contains(&lower(text_of(resource, "type")).as_str()) {
        return None;
    }
    let values = &resource["values"];
    let number = |name: &str| values[name].as_i64().filter(|number| i32::try_from(*number).is_ok());
    let sets: Vec<&str> = items(values, "records").iter().filter_map(Value::as_str).filter(|value| !value.is_empty()).collect();
    let content = [text_of(values, "content").to_owned(), text_of(values, "value").to_owned(), sets.join(" ")];
    let content = content.into_iter().find(|content| !content.is_empty())?;
    let (name, kind) = (text_of(values, "name"), upper(text_of(values, "type")));
    (!name.is_empty() && !kind.is_empty()).then(|| {
        super::object(json!({ "name": name, "type": kind, "content": content, "ttl": number("ttl").unwrap_or(0),
            "proxied": values["proxied"] == true, "priority": number("priority") }))
    })
}

/// What decides whether two records are the same one.
struct Key {
    name: String,
    kind: String,
    content: String,
}

fn key(record: &Value, zone: &str) -> Key {
    Key {
        name: relative_name(text_of(record, "name"), zone),
        kind: upper(text_of(record, "type")),
        content: upper(unquote(text_of(record, "content")).trim().trim_end_matches('.')),
    }
}

/// Rows hold the position of the live record and of the Terraform record.
pub fn compare(args: &Value) -> Value {
    let zone = text_of(args, "zoneName");
    let state = items(args, "terraform");
    let keys: Vec<Key> = state.iter().map(|record| key(record, zone)).collect();
    let mut used = vec![false; state.len()];
    let (mut rows, mut matches, mut differs, mut missing) = (Vec::new(), 0, 0, 0);

    for (live, record) in items(args, "live").iter().enumerate().filter(|(_, r)| !matches!(text_of(r, "type"), "NS" | "SOA")) {
        let wanted = key(record, zone);
        let candidates: Vec<usize> = (0..keys.len()).filter(|i| keys[*i].kind == wanted.kind && same(&keys[*i].name, &wanted.name)).collect();
        let exact = candidates.iter().copied().find(|i| keys[*i].content == wanted.content);
        // A changed value still belongs to the only record with that name and type.
        let Some(found) = exact.or(candidates.first().copied().filter(|_| candidates.len() == 1)) else {
            missing += 1;
            rows.push(json!({ "live": live, "terraform": null, "state": "Not in Terraform" }));
            continue;
        };
        used[found] = true;
        let ttl = |record: &Value| record["ttl"].as_i64().filter(|ttl| *ttl > 0);
        let other = &state[found];
        let changed = ttl(record).zip(ttl(other)).is_some_and(|(a, b)| a != b)
            || (record["proxied"] == true) != (other["proxied"] == true)
            || exact.is_none();
        *(if changed { &mut differs } else { &mut matches }) += 1;
        rows.push(json!({ "live": live, "terraform": found, "state": if changed { "Differs from Terraform" } else { "Matches Terraform" } }));
    }
    let unused: Vec<usize> = (0..used.len()).filter(|index| !used[*index]).collect();
    rows.extend(unused.iter().map(|index| json!({ "live": null, "terraform": index, "state": "Not in live DNS" })));
    let only = unused.len();
    json!({
        "matches": matches, "differs": differs, "notInTerraform": missing, "notInLive": only, "rows": rows,
        "summary": format!("{matches} match · {differs} differ · {missing} not in Terraform · {only} only in Terraform"),
    })
}
