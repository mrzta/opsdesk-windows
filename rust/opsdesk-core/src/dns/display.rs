//! How records are written in the zone table.

use serde_json::Value;

use super::email;
use super::text::{has, lower, starts};
use super::text_of;

fn clean(name: &str) -> String {
    lower(name.trim().trim_end_matches('.'))
}

/// The name without its zone, `@` for the zone itself.
pub fn relative_name(name: &str, zone: &str) -> String {
    let (name, zone) = (clean(name), clean(zone));
    if name.is_empty() || name == "@" || name == zone {
        return "@".to_owned();
    }
    match name.strip_suffix(&zone).and_then(|rest| rest.strip_suffix('.')) {
        Some(relative) if !zone.is_empty() => relative.to_owned(),
        _ => name,
    }
}

pub fn is_apex(record: &Value) -> bool {
    relative_name(text_of(record, "name"), text_of(record, "zoneName")) == "@"
}

pub fn fqdn(name: &str, zone: &str) -> String {
    let (name, zone) = (clean(name), lower(zone.trim_end_matches('.')));
    if name.is_empty() || name == "@" || name == zone {
        format!("{zone}.")
    } else if name.strip_suffix(&zone).is_some_and(|rest| rest.ends_with('.')) {
        format!("{name}.")
    } else {
        format!("{name}.{zone}.")
    }
}

pub fn ttl(seconds: i64) -> String {
    match seconds {
        ..=1 => "auto".to_owned(),
        2..60 => format!("{seconds}s"),
        60..3_600 => format!("{}m", seconds / 60),
        3_600..86_400 => format!("{}h", seconds / 3_600),
        _ => format!("{}d", seconds / 86_400),
    }
}

/// What a TXT record is for, otherwise the record type.
pub fn label<'a>(kind: &'a str, content: &str) -> &'a str {
    let text = email::unquote(content);
    if kind != "TXT" {
        kind
    } else if starts(text, "v=spf1") {
        "SPF"
    } else if starts(text, "v=DMARC1") {
        "DMARC"
    } else if has(text, "v=DKIM1") {
        "DKIM"
    } else if starts(text, "v=STSv1") {
        "MTA-STS"
    } else if starts(text, "v=TLSRPTv1") {
        "TLS-RPT"
    } else {
        kind
    }
}

pub fn dkim_bits(kind: &str, content: &str) -> String {
    if label(kind, content) != "DKIM" {
        return String::new();
    }
    let key = email::dkim([content]);
    if key.bits > 0 { format!("{}-bit {}", key.bits, key.kind) } else { key.state.to_owned() }
}
