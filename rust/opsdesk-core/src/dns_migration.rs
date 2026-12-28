use std::net::IpAddr;
use std::os::raw::c_char;
use std::ptr;
use std::sync::LazyLock;

use chrono::DateTime;
use regex::Regex;
use serde_json::{Value, json};

use crate::{input_text, return_text};

fn field_string(value: &Value, name: &str) -> Option<String> {
    value
        .as_object()?
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .and_then(|(_, value)| match value {
            Value::String(text) => Some(text.clone()),
            Value::Number(number) => Some(number.to_string()),
            Value::Bool(flag) => Some(flag.to_string()),
            _ => None,
        })
}

fn field_int(value: &Value, name: &str) -> Option<i32> {
    value
        .as_object()?
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .and_then(|(_, value)| match value {
            Value::Number(number) => number.as_i64().and_then(|value| i32::try_from(value).ok()),
            Value::String(text) => text.parse::<i32>().ok(),
            _ => None,
        })
}

fn field_bool(value: &Value, name: &str) -> bool {
    value
        .as_object()
        .and_then(|object| {
            object
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(name))
                .map(|(_, value)| match value {
                    Value::Bool(value) => *value,
                    Value::Number(value) => value.as_i64().unwrap_or(0) != 0,
                    Value::String(value) => matches!(
                        value.trim().to_ascii_lowercase().as_str(),
                        "true" | "1" | "yes"
                    ),
                    _ => false,
                })
        })
        .unwrap_or(false)
}

fn trim_dot(value: &str) -> String {
    value.trim().trim_end_matches('.').to_owned()
}

fn normalize_name(value: &str) -> Option<String> {
    let name = trim_dot(&value.trim().to_ascii_lowercase());
    if name.is_empty() || name.len() > 253 || name.parse::<IpAddr>().is_ok() {
        return None;
    }
    for label in name.split('.') {
        if label.is_empty()
            || label.len() > 63
            || !label.bytes().all(|character| {
                character.is_ascii_alphanumeric() || character == b'-' || character == b'_'
            })
            || !label
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
            || !label
                .as_bytes()
                .last()
                .is_some_and(u8::is_ascii_alphanumeric)
        {
            return None;
        }
    }
    Some(name)
}

fn normalize_type(value: &str) -> Option<String> {
    let value = value.trim().to_ascii_uppercase();
    if value.is_empty()
        || value.len() > 16
        || !value
            .bytes()
            .all(|character| character.is_ascii_alphanumeric())
        || matches!(value.as_str(), "ANY" | "AXFR" | "IXFR" | "MAILA" | "MAILB")
    {
        return None;
    }
    Some(value)
}

fn normalize_ip(value: &str) -> Option<String> {
    let text = value
        .trim()
        .trim_matches(|character| character == '[' || character == ']');
    let address = text.parse::<IpAddr>().ok()?;
    match address {
        IpAddr::V4(address) => Some(address.to_string()),
        IpAddr::V6(address) => {
            let segments = address.segments();
            if segments[..6] == [0, 0, 0, 0, 0, 0xffff] {
                Some(format!(
                    "{}.{}.{}.{}",
                    segments[6] >> 8,
                    segments[6] & 0xff,
                    segments[7] >> 8,
                    segments[7] & 0xff
                ))
            } else {
                Some(address.to_string())
            }
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_normalize_dns_name(
    input: *const c_char,
    output: *mut *mut c_char,
) -> i32 {
    if output.is_null() {
        return -1;
    }
    unsafe {
        *output = ptr::null_mut();
    }
    let Some(value) = input_text(input) else {
        return 1;
    };
    // A full host name: at least two labels and no underscores (those are only for records).
    let Some(normalized) =
        normalize_name(&value).filter(|name| name.contains('.') && !name.contains('_'))
    else {
        return 1;
    };
    unsafe {
        *output = return_text(&normalized);
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_validate_dns_name(input: *const c_char, output: *mut *mut c_char) -> i32 {
    opsdesk_normalize_dns_name(input, output)
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_normalize_dns_type(
    input: *const c_char,
    output: *mut *mut c_char,
) -> i32 {
    if output.is_null() {
        return -1;
    }
    unsafe {
        *output = ptr::null_mut();
    }
    let Some(value) = input_text(input) else {
        return 1;
    };
    let Some(normalized) = normalize_type(&value) else {
        return 1;
    };
    unsafe {
        *output = return_text(&normalized);
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_normalize_dns_ip(input: *const c_char, output: *mut *mut c_char) -> i32 {
    if output.is_null() {
        return -1;
    }
    unsafe {
        *output = ptr::null_mut();
    }
    let Some(value) = input_text(input) else {
        return 1;
    };
    let Some(normalized) = normalize_ip(&value) else {
        return 1;
    };
    unsafe {
        *output = return_text(&normalized);
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_parse_dns_host_probe(
    output: *const c_char,
    name: *const c_char,
    record_type: *const c_char,
) -> *mut c_char {
    let text = input_text(output).unwrap_or_default();
    let name = input_text(name).unwrap_or_default();
    let record_type = input_text(record_type)
        .unwrap_or_default()
        .to_ascii_uppercase();

    struct Resolver {
        ns: String,
        ip: String,
        answers: Vec<Value>,
        ended: bool,
    }
    let mut resolvers: Vec<Resolver> = Vec::new();
    let mut systems: Vec<(String, Vec<Value>)> = Vec::new();
    let mut errors: Vec<String> = Vec::new();

    for raw in text.split('\n') {
        let line = raw.trim();
        if !line.starts_with("@@DNS|") {
            continue;
        }
        let fields = line.splitn(5, '|').collect::<Vec<_>>();
        if fields.len() < 3 {
            continue;
        }
        match fields[1] {
            "NS" => {
                if fields.len() >= 4 {
                    resolvers.push(Resolver {
                        ns: fields[2].to_owned(),
                        ip: fields[3].to_owned(),
                        answers: Vec::new(),
                        ended: false,
                    });
                }
            }
            "ANS" => {
                if fields.len() >= 4 {
                    if let Some(resolver) = resolvers
                        .iter_mut()
                        .find(|resolver| resolver.ns == fields[2])
                    {
                        resolver.answers.push(
                            json!({"name": name, "type": record_type, "ttl": 0, "data": fields[3]}),
                        );
                    }
                }
            }
            "END" => {
                if let Some(resolver) = resolvers
                    .iter_mut()
                    .find(|resolver| resolver.ns == fields[2])
                {
                    resolver.ended = true;
                }
            }
            "ERROR" => errors.push(fields.get(2).unwrap_or(&"").trim().to_owned()),
            "SYS" => {
                if fields.len() >= 4 && matches!(record_type.as_str(), "A" | "AAAA") {
                    let tool = fields[2].to_owned();
                    if let Some((_, answers)) = systems.iter_mut().find(|(key, _)| key == &tool) {
                        answers.push(
                            json!({"name": name, "type": record_type, "ttl": 0, "data": fields[3]}),
                        );
                    } else {
                        systems.push((tool, vec![json!({"name": name, "type": record_type, "ttl": 0, "data": fields[3]})]));
                    }
                }
            }
            _ => {}
        }
    }

    let mut observations = Vec::new();
    for (tool, answers) in systems {
        observations.push(json!({"resolver": format!("{tool} (host system)"), "role": "system", "status": 0,
            "authoritative": false, "authenticated": false, "answers": answers, "authority": [], "error": Value::Null}));
    }
    for resolver in resolvers {
        observations.push(json!({"resolver": format!("{} ({})", resolver.ns, resolver.ip), "role": "authoritative",
            "status": if resolver.ended { 0 } else { -1 }, "authoritative": true, "authenticated": false,
            "answers": resolver.answers, "authority": [],
            "error": if resolver.ended { Value::Null } else { json!("Authoritative response was incomplete.") }}));
    }
    for error in errors.into_iter().take(5) {
        observations.push(json!({"resolver": "host", "role": "error", "status": -1,
            "authoritative": false, "authenticated": false, "answers": [], "authority": [], "error": error}));
    }
    return_text(&serde_json::to_string(&observations).unwrap_or_else(|_| "[]".to_owned()))
}

fn doh_type_name(code: i64) -> String {
    let name = match code {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        12 => "PTR",
        13 => "HINFO",
        15 => "MX",
        16 => "TXT",
        17 => "RP",
        18 => "AFSDB",
        24 => "SIG",
        25 => "KEY",
        28 => "AAAA",
        29 => "LOC",
        33 => "SRV",
        35 => "NAPTR",
        36 => "KX",
        37 => "CERT",
        39 => "DNAME",
        42 => "APL",
        43 => "DS",
        44 => "SSHFP",
        45 => "IPSECKEY",
        46 => "RRSIG",
        47 => "NSEC",
        48 => "DNSKEY",
        49 => "DHCID",
        50 => "NSEC3",
        51 => "NSEC3PARAM",
        52 => "TLSA",
        53 => "SMIMEA",
        55 => "HIP",
        59 => "CDS",
        60 => "CDNSKEY",
        61 => "OPENPGPKEY",
        62 => "CSYNC",
        63 => "ZONEMD",
        64 => "SVCB",
        65 => "HTTPS",
        99 => "SPF",
        108 => "EUI48",
        109 => "EUI64",
        249 => "TKEY",
        250 => "TSIG",
        251 => "IXFR",
        252 => "AXFR",
        255 => "ANY",
        256 => "URI",
        257 => "CAA",
        259 => "DOA",
        _ => return format!("TYPE{code}"),
    };
    name.to_owned()
}

fn doh_type(value: &Value) -> String {
    match value {
        Value::Number(number) => number
            .as_i64()
            .map_or_else(|| "UNKNOWN".to_owned(), doh_type_name),
        Value::String(text) if !text.trim().is_empty() => {
            let text = text.trim().to_ascii_uppercase();
            text.parse::<u16>()
                .map_or(text, |code| doh_type_name(code.into()))
        }
        _ => "UNKNOWN".to_owned(),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_parse_doh_response(
    name: *const c_char,
    record_type: *const c_char,
    body: *const c_char,
) -> *mut c_char {
    let name = input_text(name).unwrap_or_default();
    let record_type = input_text(record_type).unwrap_or_default();
    let body = input_text(body).unwrap_or_default();
    let Ok(root) = serde_json::from_str::<Value>(&body) else {
        return return_text(&json!({"name":name,"type":record_type,"status":-1,"authoritative":false,"authenticated":false,
            "answers":[],"authority":[],"error":"invalid DoH JSON response"}).to_string());
    };
    let status = field_int(&root, "Status").unwrap_or(-1);
    if !(0..=15).contains(&status) {
        return return_text(&json!({"name":name,"type":record_type,"status":-1,"authoritative":false,"authenticated":false,
            "answers":[],"authority":[],"error":"DoH response has no valid DNS status"}).to_string());
    }
    fn answers(root: &Value, property: &str, fallback: &str) -> Vec<Value> {
        let Some(items) = root
            .as_object()
            .and_then(|object| {
                object
                    .iter()
                    .find(|(key, _)| key.eq_ignore_ascii_case(property))
                    .map(|(_, value)| value)
            })
            .and_then(Value::as_array)
        else {
            return Vec::new();
        };
        items
            .iter()
            .filter_map(|item| {
                let data = field_string(item, "data")?;
                let name = field_string(item, "name").unwrap_or_else(|| fallback.to_owned());
                let type_name = item
                    .as_object()
                    .and_then(|object| {
                        object
                            .iter()
                            .find(|(key, _)| key.eq_ignore_ascii_case("type"))
                            .map(|(_, value)| doh_type(value))
                    })
                    .unwrap_or_else(|| "UNKNOWN".to_owned());
                let ttl = field_int(item, "TTL")
                    .or_else(|| field_int(item, "ttl"))
                    .unwrap_or(0);
                Some(json!({"name":name,"type":type_name,"ttl":ttl,"data":data}))
            })
            .collect()
    }
    return_text(&json!({"name":name,"type":record_type,"status":status,"authoritative":field_bool(&root,"AA"),
        "authenticated":field_bool(&root,"AD"),"answers":answers(&root,"Answer",&name),
        "authority":answers(&root,"Authority",&name),"error":Value::Null}).to_string())
}

fn provider_name(name: &str, zone: &str) -> String {
    let zone = trim_dot(zone);
    let mut name = trim_dot(name);
    if name.is_empty() || name == "@" {
        return zone;
    }
    if name.eq_ignore_ascii_case(&zone) {
        return zone;
    }
    if !zone.is_empty()
        && name
            .to_ascii_lowercase()
            .ends_with(&format!(".{}", zone.to_ascii_lowercase()))
    {
        return name;
    }
    if zone.is_empty() {
        name
    } else {
        name.push('.');
        name.push_str(&zone);
        name
    }
}

fn txt(value: &str) -> String {
    let value = value.trim();
    if value.len() >= 2 && value.starts_with('"') && value.ends_with('"') {
        let inner = &value[1..value.len() - 1];
        let mut result = String::new();
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                if let Some(next) = chars.next() {
                    result.push(next);
                }
            } else {
                result.push(ch);
            }
        }
        result
    } else {
        value.to_owned()
    }
}

fn object_array<'a>(body: &'a Value, name: &str) -> Option<&'a Vec<Value>> {
    body.get(name).and_then(Value::as_array)
}

/// The array holding a provider's zones or records. `None` means the response has an unexpected
/// shape, which the caller must report as an error instead of showing an empty list.
fn provider_items<'a>(provider: &str, operation: &str, body: &'a Value) -> Option<&'a Vec<Value>> {
    match (provider, operation) {
        ("cloudflare", _) => object_array(body, "result"),
        ("digitalocean", "zones") | ("porkbun", "zones") => object_array(body, "domains"),
        ("digitalocean", _) => object_array(body, "domain_records"),
        ("porkbun", _) => object_array(body, "records"),
        ("hetzner", "zones") => object_array(body, "zones"),
        ("hetzner", _) => object_array(body, "rrsets"),
        ("desec", _) => body.as_array(),
        ("bunny", "zones") => body.as_array().or_else(|| {
            ["Items", "items", "Zones", "zones"]
                .iter()
                .find_map(|key| object_array(body, key))
        }),
        ("bunny", _) => body.as_array().or_else(|| object_array(body, "Items")),
        _ => None,
    }
}

fn name_servers(zone: &Value, properties: &[&str]) -> Vec<String> {
    properties
        .iter()
        .map(|property| {
            object_array(zone, property)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .filter(|server| !server.is_empty())
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .find(|servers| !servers.is_empty())
        .unwrap_or_default()
}

fn provider_zone(provider: &str, zone: &Value) -> Option<Value> {
    let text = |name: &str| field_string(zone, name).unwrap_or_default();
    let (id, name, status, count, servers) = match provider {
        "cloudflare" => (
            text("id"),
            trim_dot(&text("name")),
            text("status"),
            0,
            name_servers(zone, &["name_servers"]),
        ),
        "hetzner" => (
            text("id"),
            trim_dot(&text("name")),
            text("status"),
            field_int(zone, "record_count").unwrap_or(0),
            name_servers(zone, &["authoritative_nameservers", "nameservers"]),
        ),
        "digitalocean" => {
            let name = trim_dot(&text("name"));
            (name.clone(), name, String::new(), 0, Vec::new())
        }
        "porkbun" => {
            let name = trim_dot(&zone.as_str().map_or_else(|| text("domain"), str::to_owned));
            (name.clone(), name, text("status"), 0, Vec::new())
        }
        "desec" => {
            let name = trim_dot(&text("name"));
            let published = zone
                .get("published")
                .and_then(Value::as_str)
                .is_some_and(|value| !value.trim().is_empty());
            let status = if published { "published" } else { "unpublished" };
            (
                name.clone(),
                name,
                status.to_owned(),
                0,
                name_servers(zone, &["nameservers"]),
            )
        }
        "bunny" => (
            text("Id"),
            trim_dot(&text("Domain")),
            String::new(),
            field_int(zone, "Records").unwrap_or(0),
            name_servers(zone, &["Nameservers", "nameservers"]),
        ),
        _ => return None,
    };
    if name.is_empty() || (provider == "bunny" && id.is_empty()) {
        return None;
    }
    Some(
        json!({"id": id, "name": name, "status": status, "is_private": false,
        "record_count": count, "name_servers": servers}),
    )
}

/// Bunny reports record types as numbers.
fn bunny_type(record: &Value) -> String {
    let text = field_string(record, "Type").unwrap_or_default();
    match text.trim().parse::<i32>() {
        Ok(0) => "A".to_owned(),
        Ok(1) => "AAAA".to_owned(),
        Ok(2) => "CNAME".to_owned(),
        Ok(3) => "TXT".to_owned(),
        Ok(4) => "MX".to_owned(),
        Ok(8) => "SRV".to_owned(),
        Ok(9) => "CAA".to_owned(),
        Ok(10) => "PTR".to_owned(),
        Ok(12) => "NS".to_owned(),
        Ok(code) => format!("TYPE{code}"),
        Err(_) => text.trim().to_ascii_uppercase(),
    }
}

/// Splits `0 issue "ca.example"` into flags, tag and value.
fn parse_caa(data: &str) -> Option<(i32, String, String)> {
    let (flags, rest) = data.trim_start_matches(' ').split_once(' ')?;
    let (tag, value) = rest.trim_start_matches(' ').split_once(' ')?;
    let value = value.trim_start_matches(' ');
    if value.is_empty() {
        return None;
    }
    Some((flags.trim().parse().ok()?, tag.to_owned(), txt(value)))
}

fn non_blank(value: Option<String>) -> Option<String> {
    value.filter(|value| !value.trim().is_empty())
}

/// Hetzner and deSEC group values into record sets; every value becomes its own record.
fn provider_rrset_records(
    provider: &str,
    rrset: &Value,
    zone_name: &str,
    set_offset: usize,
) -> Vec<Value> {
    let text = |name: &str| field_string(rrset, name).unwrap_or_default();
    let type_name = text("type").trim().to_ascii_uppercase();
    let label = non_blank(field_string(rrset, "name")).unwrap_or_else(|| text("subname"));
    let name = provider_name(&label, zone_name);
    let ttl = field_int(rrset, "ttl").unwrap_or(0);
    let set_id = text("id");

    object_array(rrset, "records")
        .into_iter()
        .flatten()
        .enumerate()
        .map(|(position, value)| {
            let index = set_offset + position;
            let (content, disabled) = if provider == "hetzner" {
                (
                    field_string(value, "value").unwrap_or_default(),
                    field_bool(value, "disabled"),
                )
            } else {
                (
                    value
                        .as_str()
                        .map_or_else(|| value.to_string(), str::to_owned),
                    false,
                )
            };
            let content = if type_name == "TXT" { txt(&content) } else { content };
            let id = if set_id.is_empty() {
                format!("{name}|{type_name}|{index}")
            } else {
                format!("{set_id}:{index}")
            };
            json!({"id": id, "type": type_name, "name": name, "content": content, "ttl": ttl,
                "priority": Value::Null, "proxied": false, "disabled": disabled})
        })
        .collect()
}

fn provider_record(provider: &str, record: &Value, zone_name: &str, index: usize) -> Value {
    let text = |name: &str| field_string(record, name).unwrap_or_default();
    let int = |name: &str| field_int(record, name);
    let type_name = if provider == "bunny" {
        bunny_type(record)
    } else {
        text("type").trim().to_ascii_uppercase()
    };
    let name = provider_name(&text("name"), zone_name);
    let mut content = match provider {
        "digitalocean" => text("data"),
        "bunny" => text("value"),
        _ => text("content"),
    };
    let priority = int(if provider == "porkbun" { "prio" } else { "priority" });
    let ttl = int("ttl").unwrap_or(if provider == "cloudflare" { 1 } else { 0 });
    let detailed = matches!(provider, "digitalocean" | "bunny");
    let mut flags = int("flags").filter(|_| detailed);
    let mut tag = non_blank(field_string(record, "tag")).filter(|_| detailed);

    if type_name == "TXT" {
        content = txt(&content);
    } else if type_name == "CAA" && provider == "digitalocean" {
        match parse_caa(&content) {
            Some((parsed_flags, parsed_tag, value)) if flags.is_none() || tag.is_none() => {
                flags = flags.or(Some(parsed_flags));
                tag = tag.or(Some(parsed_tag));
                content = value;
            }
            _ => content = txt(&content),
        }
    }

    let mut id = text("id");
    if id.is_empty() {
        id = format!("{name}|{type_name}|{index}");
    }
    json!({"id": id, "type": type_name, "name": name, "content": content, "ttl": ttl,
        "priority": priority,
        "proxied": provider == "cloudflare" && field_bool(record, "proxied"),
        "disabled": matches!(provider, "cloudflare" | "bunny") && field_bool(record, "disabled"),
        "flags": flags, "tag": tag,
        "port": int("port").filter(|_| detailed), "weight": int("weight").filter(|_| detailed)})
}

fn parse_provider(
    provider: &str,
    operation: &str,
    body: &Value,
    zone_name: &str,
) -> Option<Vec<Value>> {
    let items = provider_items(provider, operation, body)?;
    match operation {
        "zones" => Some(
            items
                .iter()
                .filter_map(|zone| provider_zone(provider, zone))
                .collect(),
        ),
        "records" => {
            let mut records = Vec::new();
            for (index, item) in items.iter().enumerate() {
                if matches!(provider, "hetzner" | "desec") {
                    // deSEC numbers values across the page, Hetzner within each set.
                    let offset = if provider == "desec" { records.len() } else { 0 };
                    records.extend(provider_rrset_records(provider, item, zone_name, offset));
                } else {
                    records.push(provider_record(provider, item, zone_name, index));
                }
            }
            Some(records)
        }
        _ => None,
    }
}

/// Returns a JSON array, or null when the body is not the JSON this provider and operation produce.
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_parse_dns_provider_json(
    provider: *const c_char,
    operation: *const c_char,
    body: *const c_char,
    zone_name: *const c_char,
) -> *mut c_char {
    let (Some(provider), Some(operation), Some(body)) =
        (input_text(provider), input_text(operation), input_text(body))
    else {
        return ptr::null_mut();
    };
    let zone_name = input_text(zone_name).unwrap_or_default();
    serde_json::from_str::<Value>(&body)
        .ok()
        .and_then(|body| parse_provider(&provider, &operation, &body, &zone_name))
        .map_or(ptr::null_mut(), |items| {
            return_text(&Value::Array(items).to_string())
        })
}

#[cfg(test)]
mod provider_tests {
    use super::*;

    #[test]
    fn record_sets_keep_every_value() {
        let hetzner = json!({"rrsets": [{"id": "www/A", "name": "www", "type": "A", "ttl": 60,
            "records": [{"value": "192.0.2.1"}, {"value": "192.0.2.2"}]}]});
        let records = parse_provider("hetzner", "records", &hetzner, "example.com").unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(records[1]["content"], "192.0.2.2");
        assert_eq!(records[1]["id"], "www/A:1");
        assert_eq!(records[1]["name"], "www.example.com");

        let desec = json!([{"subname": "", "name": "example.com.", "type": "TXT", "ttl": 60,
            "records": ["\"v=spf1 -all\""]}]);
        let records = parse_provider("desec", "records", &desec, "example.com").unwrap();
        assert_eq!(records[0]["content"], "v=spf1 -all");
    }

    #[test]
    fn numeric_bunny_types_are_named() {
        let body = json!({"Items": [{"Id": 7, "Type": 4, "Name": "", "Value": "mail.example.com",
            "Ttl": 300, "Priority": 10}]});
        let records = parse_provider("bunny", "records", &body, "example.com").unwrap();
        assert_eq!(records[0]["type"], "MX");
        assert_eq!(records[0]["priority"], 10);
    }

    #[test]
    fn unexpected_shapes_are_not_an_empty_list() {
        assert!(parse_provider("cloudflare", "records", &json!({"errors": []}), "").is_none());
        assert!(parse_provider("doh", "response", &json!({}), "").is_none());
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_parse_dns_error(body: *const c_char) -> *mut c_char {
    let Some(body) = input_text(body) else {
        return ptr::null_mut();
    };
    if let Ok(root) = serde_json::from_str::<Value>(&body) {
        let message = ["message", "error_description", "detail", "title"]
            .iter()
            .find_map(|key| field_string(&root, key))
            .or_else(|| field_string(&root, "error"))
            .or_else(|| {
                root.get("errors")
                    .and_then(Value::as_array)
                    .and_then(|items| items.first())
                    .and_then(|item| {
                        item.as_str()
                            .map(str::to_owned)
                            .or_else(|| field_string(item, "message"))
                    })
            });
        if let Some(message) = message {
            return return_text(&message);
        }
    }
    ptr::null_mut()
}

fn acme_agent(value: &str) -> &'static str {
    static ACME_WORD: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(^|[^a-z])acme([^a-z]|$)").expect("constant pattern"));
    let value = value.to_ascii_lowercase();
    if value.contains("certbot") || value.contains("letsencrypt") {
        "certbot"
    } else if value.contains("acme.sh") || ACME_WORD.is_match(&value) {
        "acme.sh"
    } else if value.contains("caddy") {
        "caddy"
    } else if value.contains("traefik") {
        "traefik"
    } else {
        "unknown"
    }
}

fn acme_unit(agent: &str) -> &'static str {
    match agent {
        "caddy" => "caddy.service",
        "traefik" => "traefik.service",
        "certbot" => "certbot.timer",
        _ => "acme.sh.timer",
    }
}

fn acme_is_active(state: &str) -> bool {
    matches!(state.trim(), "active" | "activating" | "reloading" | "enabled")
}

/// The text after a case-insensitive ASCII prefix.
fn strip_label<'a>(line: &'a str, label: &str) -> Option<&'a str> {
    let head = line.get(..label.len())?;
    head.eq_ignore_ascii_case(label).then(|| &line[label.len()..])
}

/// Splits a domain list and drops the "no"/"none"/"-" placeholders and duplicates.
fn acme_domains(values: &[&str]) -> Vec<String> {
    let mut domains = Vec::<String>::new();
    for value in values.iter().flat_map(|value| value.split([',', ' ', '\t'])) {
        let value = value.trim();
        let placeholder = value.is_empty()
            || value == "-"
            || value.eq_ignore_ascii_case("no")
            || value.eq_ignore_ascii_case("none");
        if !placeholder && !domains.iter().any(|known| known.eq_ignore_ascii_case(value)) {
            domains.push(value.to_owned());
        }
    }
    domains
}

/// `@unix`, or an ISO date with an optional time and zone; a missing zone means UTC.
fn acme_date(value: &str) -> Option<i64> {
    static ISO: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^([0-9]{4}-[0-9]{2}-[0-9]{2})(?:[ T]([0-9]{2}:[0-9]{2})(:[0-9]{2})?(?:\.[0-9]+)?)? ?(Z|[+-][0-9]{2}:?[0-9]{2})?$")
            .expect("constant pattern")
    });
    let value = value.trim();
    if let Some(unix) = value.strip_prefix('@') {
        return unix.trim().parse::<i64>().ok().filter(|unix| (1..=253_402_300_799).contains(unix));
    }
    let parts = ISO.captures(value)?;
    let part = |index: usize, fallback: &str| {
        parts.get(index).map_or(fallback.to_owned(), |part| part.as_str().to_owned())
    };
    let zone = match part(4, "Z").as_str() {
        "Z" => "+0000".to_owned(),
        zone => zone.replace(':', ""),
    };
    let text = format!("{}T{}{}{zone}", part(1, ""), part(2, "00:00"), part(3, ":00"));
    DateTime::parse_from_str(&text, "%Y-%m-%dT%H:%M:%S%z")
        .ok()
        .map(|date| date.timestamp())
}

/// Only safe certbot fields: certificate name, domains and expiry. Paths are ignored.
fn acme_certbot(output: &str) -> Vec<Value> {
    static DATE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"[0-9]{4}-[0-9]{2}-[0-9]{2}[ T][0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?(?:Z|[+-][0-9]{2}:?[0-9]{2})?")
            .expect("constant pattern")
    });
    let mut certificates = Vec::<Value>::new();
    // Fields before the first name belong to nothing we can show.
    let mut open = false;
    for raw in output.lines() {
        let line = raw.strip_prefix("@@CERTBOT|").unwrap_or(raw).trim();
        if let Some(name) = strip_label(line, "Certificate Name:") {
            open = !name.trim().is_empty();
            if open {
                certificates.push(json!({"name":name.trim(),"domains":[],"expires_at":null,"renew_after":null,"agent":"certbot"}));
            }
        } else if let Some(current) = certificates.last_mut().filter(|_| open) {
            if let Some(domains) = strip_label(line, "Domains:") {
                current["domains"] = json!(acme_domains(&[domains]));
            } else if let Some(date) = strip_label(line, "Expiry Date:").and_then(|text| DATE.find(text)) {
                current["expires_at"] = json!(acme_date(date.as_str()));
            }
        }
    }
    certificates
}

/// `acme.sh --list`. The Renew column is kept as renew_after, never as a key path.
fn acme_acmesh(output: &str) -> Vec<Value> {
    let mut certificates = Vec::new();
    for raw in output.lines() {
        let tagged = raw.strip_prefix("@@ACMESH|");
        // An indented line in raw output is a wrapped domain list, not another certificate.
        if tagged.is_none() && raw.starts_with(char::is_whitespace) {
            continue;
        }
        let line = tagged.unwrap_or(raw).trim();
        if strip_label(line, "Main_Domain").is_some() {
            continue;
        }
        let fields = line.split_whitespace().collect::<Vec<_>>();
        if fields.len() < 4 || !fields[0].contains('.') || fields[0].starts_with('-') {
            continue;
        }
        certificates.push(json!({"name":fields[0],"domains":acme_domains(&[fields[0], fields[2]]),
            "expires_at":null,"renew_after":fields.get(5).and_then(|value| acme_date(value)),"agent":"acme.sh"}));
    }
    certificates
}

/// Crontab lines that really renew with certbot or acme.sh; comments are ignored.
fn acme_cron(output: &str) -> Vec<Value> {
    static CRON: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^(@[A-Za-z]+|\S+\s+\S+\s+\S+\s+\S+\s+\S+)\s+(.+)$").expect("constant pattern")
    });
    let mut entries = Vec::new();
    for raw in output.lines() {
        let line = raw.strip_prefix("@@CRON|").unwrap_or(raw).trim();
        if line.starts_with('#') {
            continue;
        }
        let Some(parts) = CRON.captures(line) else {
            continue;
        };
        let command = parts[2].trim();
        let lower = command.to_ascii_lowercase();
        let renews = lower.contains("renew");
        let agent = if lower.contains("certbot") && renews {
            "certbot"
        } else if lower.contains("acme.sh") && (renews || lower.contains("--cron")) {
            "acme.sh"
        } else {
            continue;
        };
        entries.push(json!({"agent":agent,"schedule":&parts[1],"command":command,"last_run":null}));
    }
    entries
}

fn acme_service_fields(line: &str) -> Option<Value> {
    let fields = line.split('|').collect::<Vec<_>>();
    let agent = acme_agent(fields[0]);
    if fields.len() < 2 || agent == "unknown" {
        return None;
    }
    let state = fields[1].trim();
    let state = if state.is_empty() { "unknown" } else { state };
    Some(json!({"agent":agent,"unit":acme_unit(agent),"active":acme_is_active(state),"state":state}))
}

fn acme_known_state(value: &str) -> bool {
    matches!(
        value.to_ascii_lowercase().as_str(),
        "active" | "activating" | "reloading" | "inactive" | "failed" | "deactivating" | "enabled" | "disabled" | "unknown"
    )
}

/// Tagged service lines, `systemctl is-active` output and `systemctl status` output; the last state per agent wins.
fn acme_services(output: &str) -> Vec<Value> {
    fn upsert(services: &mut Vec<Value>, service: Value) {
        match services.iter_mut().find(|known| known["agent"] == service["agent"]) {
            Some(known) => *known = service,
            None => services.push(service),
        }
    }
    let mut services = Vec::new();
    let mut current = "unknown";
    for raw in output.lines() {
        if let Some(line) = raw.strip_prefix("@@ACME_SERVICE|") {
            if let Some(service) = acme_service_fields(line.trim_end_matches('\r')) {
                current = acme_agent(service["agent"].as_str().unwrap_or(""));
                upsert(&mut services, service);
            }
            continue;
        }
        let named = acme_agent(raw);
        if matches!(named, "caddy" | "traefik") {
            current = named;
        }
        let fields = raw.split_whitespace().collect::<Vec<_>>();
        if let Some(state) = fields.iter().find(|field| acme_known_state(field))
            && matches!(current, "caddy" | "traefik")
        {
            upsert(
                &mut services,
                json!({"agent":current,"unit":acme_unit(current),"active":acme_is_active(state),"state":state}),
            );
        }
    }
    services
}

/// `x.timer` → `x`, ignoring case.
fn acme_timer_stem(unit: &str) -> Option<&str> {
    let stem = unit.get(..unit.len().checked_sub(6)?)?;
    unit[stem.len()..].eq_ignore_ascii_case(".timer").then_some(stem)
}

fn acme_timer_fields(line: &str) -> Option<Value> {
    let fields = line.split('|').collect::<Vec<_>>();
    if fields.len() < 8 {
        return None;
    }
    let timer = fields[0].trim();
    let stem = acme_timer_stem(timer)?;
    let service = match fields[1].trim() {
        "" => format!("{stem}.service"),
        service => service.to_owned(),
    };
    let agent = acme_agent(&format!("{timer} {service}"));
    if agent == "unknown" {
        return None;
    }
    let active = acme_is_active(fields[2]);
    let enabled = active
        || matches!(
            fields[3].trim(),
            "enabled" | "enabled-runtime" | "static" | "indirect" | "generated" | "alias"
        );
    Some(json!({"timer":timer,"service":service,"agent":agent,"active":active,"enabled":enabled,
        "next":acme_date(fields[4]),"last_run":acme_date(fields[5]),"result":fields[6].trim(),
        "exit_status":fields[7].trim().parse::<i32>().unwrap_or(0),
        "running":fields.get(8).is_some_and(|state| acme_is_active(state))}))
}

/// Tagged systemd timer lines, or plain `systemctl list-unit-files` rows.
fn acme_timers(output: &str) -> Vec<Value> {
    let mut timers = Vec::new();
    for raw in output.lines() {
        if let Some(line) = raw.strip_prefix("@@ACME_TIMER|") {
            timers.extend(acme_timer_fields(line.trim_end_matches('\r')));
            continue;
        }
        let parts = raw.split_whitespace().collect::<Vec<_>>();
        if parts.len() < 2 || strip_label(parts[0], "NEXT").is_some() {
            continue;
        }
        let unit = parts.iter().find_map(|part| {
            let agent = acme_agent(part);
            let stem = acme_timer_stem(part)?;
            matches!(agent, "certbot" | "acme.sh").then_some((*part, stem, agent))
        });
        let Some((unit, stem, agent)) = unit else {
            continue;
        };
        let enabled = !parts[1].eq_ignore_ascii_case("disabled") && !parts[1].eq_ignore_ascii_case("masked");
        timers.push(json!({"timer":unit,"service":format!("{stem}.service"),"agent":agent,"active":enabled,
            "enabled":enabled,"next":null,"last_run":null,"result":"","exit_status":0,"running":false}));
    }
    timers
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_parse_acme_inventory(
    output: *const c_char,
    poll_succeeded: i32,
) -> *mut c_char {
    let text = input_text(output).unwrap_or_default();
    let tags = ["@@ACME_AGENT|", "@@ACME_TIMER|", "@@CERTBOT|", "@@ACMESH|", "@@CRON|", "@@ACME_SERVICE|"];
    // Once one line is tagged, only tagged lines count; stray text must not become a certificate.
    let tagged = text
        .lines()
        .filter(|line| tags.iter().any(|tag| line.starts_with(tag)))
        .collect::<Vec<_>>();
    let source = if tagged.is_empty() { text.clone() } else { tagged.join("\n") };
    let of = |tag: &str| match tagged.is_empty() {
        true => source.clone(),
        false => tagged.iter().filter(|line| line.starts_with(tag)).copied().collect::<Vec<_>>().join("\n"),
    };
    let certbot = acme_certbot(&of("@@CERTBOT|"));
    let acmesh = acme_acmesh(&of("@@ACMESH|"));
    let mut agents = Vec::<&str>::new();
    if tagged.is_empty() {
        agents.extend((!certbot.is_empty()).then_some("certbot"));
        agents.extend((!acmesh.is_empty()).then_some("acme.sh"));
    }
    for line in tagged.iter().filter_map(|line| line.strip_prefix("@@ACME_AGENT|")) {
        let fields = line.split('|').collect::<Vec<_>>();
        let agent = acme_agent(fields[0]);
        if fields.len() >= 2
            && fields[1].trim().eq_ignore_ascii_case("present")
            && agent != "unknown"
            && !agents.contains(&agent)
        {
            agents.push(agent);
        }
    }
    let services = if tagged.is_empty() {
        acme_services(&source)
    } else {
        tagged
            .iter()
            .filter_map(|line| line.strip_prefix("@@ACME_SERVICE|"))
            .filter_map(|line| acme_service_fields(line.trim_end_matches('\r')))
            .collect()
    };
    let error = match (poll_succeeded != 0, text.trim().is_empty()) {
        (true, _) => None,
        (false, true) => Some("Empty ACME inventory output."),
        (false, false) => Some("ACME inventory poll failed."),
    };
    return_text(
        &json!({"agents":agents,"timers":acme_timers(&of("@@ACME_TIMER|")),"certificates":([certbot, acmesh].concat()),
            "cron":acme_cron(&of("@@CRON|")),"services":services,"poll_succeeded":poll_succeeded!=0,"error":error})
        .to_string(),
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_parse_acme_timers(output: *const c_char) -> *mut c_char {
    let text = input_text(output).unwrap_or_default();
    return_text(&serde_json::to_string(&acme_timers(&text)).unwrap_or_else(|_| "[]".to_owned()))
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_parse_acme_certbot(output: *const c_char) -> *mut c_char {
    let text = input_text(output).unwrap_or_default();
    return_text(&serde_json::to_string(&acme_certbot(&text)).unwrap_or_else(|_| "[]".to_owned()))
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_parse_acme_acmesh(output: *const c_char) -> *mut c_char {
    let text = input_text(output).unwrap_or_default();
    return_text(&serde_json::to_string(&acme_acmesh(&text)).unwrap_or_else(|_| "[]".to_owned()))
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_parse_acme_cron(output: *const c_char) -> *mut c_char {
    let text = input_text(output).unwrap_or_default();
    return_text(&serde_json::to_string(&acme_cron(&text)).unwrap_or_else(|_| "[]".to_owned()))
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_parse_acme_services(output: *const c_char) -> *mut c_char {
    let text = input_text(output).unwrap_or_default();
    return_text(&serde_json::to_string(&acme_services(&text)).unwrap_or_else(|_| "[]".to_owned()))
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_parse_acme_dry_run(
    agent: *const c_char,
    output: *const c_char,
    exit_code: i32,
) -> *mut c_char {
    let agent = input_text(agent)
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let text = input_text(output).unwrap_or_default();
    let lower = text.to_ascii_lowercase();
    if agent == "certbot" {
        if text.trim().is_empty() {
            return return_text(&json!({"supported":true,"success":false,"attempted":false,"message":"Certbot returned no dry-run output.","exit_code":exit_code}).to_string());
        }
        let failure = [
            "simulated renewal failed",
            "produced an unexpected error",
            "failed to renew",
            "an unexpected error occurred",
            "traceback (most recent call last)",
        ]
        .iter()
        .any(|value| lower.contains(value));
        let attempted = [
            "simulating renewal",
            "simulated renewal",
            "dry run",
            "dry-run",
        ]
        .iter()
        .any(|value| lower.contains(value));
        if failure {
            return return_text(&json!({"supported":true,"success":false,"attempted":attempted,"message":format!("Certbot reported a failed simulated renewal. Exit code: {exit_code}."),"exit_code":exit_code}).to_string());
        }
        if exit_code != 0 {
            return return_text(&json!({"supported":true,"success":false,"attempted":attempted,"message":format!("Certbot dry-run exited with a non-zero status. Exit code: {exit_code}."),"exit_code":exit_code}).to_string());
        }
        let no_renewals = ["no renewals were attempted", "no simulated renewals"]
            .iter()
            .any(|value| lower.contains(value));
        let renewed = lower.contains("succeeded")
            && [
                "congratulations, all simulated renewals succeeded",
                "the dry run was successful",
                "simulated renewals succeeded",
                "simulated renewal for ",
            ]
            .iter()
            .any(|value| lower.contains(value));
        let message = if no_renewals {
            "Certbot dry-run succeeded; no renewals were due."
        } else if renewed {
            "Certbot dry-run succeeded using the ACME staging service."
        } else {
            "Certbot dry-run exited successfully using the ACME staging service."
        };
        return return_text(&json!({"supported":true,"success":true,"attempted":attempted,"message":message,"exit_code":exit_code}).to_string());
    }
    if agent == "acme.sh" || agent == "acmesh" {
        return return_text(&json!({"supported":false,"success":false,"attempted":false,"message":format!("acme.sh does not provide a dry-run; OpsDesk never treats its production renewal as a dry-run. Exit code: {exit_code}."),"exit_code":exit_code}).to_string());
    }
    return_text(&json!({"supported":false,"success":false,"attempted":false,"message":format!("No renewal dry-run parser exists for this ACME client. Exit code: {exit_code}."),"exit_code":exit_code}).to_string())
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_parse_rdap_bootstrap(body: *const c_char) -> *mut c_char {
    let Some(body) = input_text(body) else {
        return ptr::null_mut();
    };
    let Ok(root) = serde_json::from_str::<Value>(&body) else {
        return ptr::null_mut();
    };
    let Some(entries) = root.get("services").and_then(Value::as_array) else {
        return ptr::null_mut();
    };
    let mut services = Vec::new();
    for entry in entries {
        let Some(pair) = entry.as_array() else {
            continue;
        };
        if pair.len() < 2 {
            continue;
        }
        let Some(suffixes) = pair[0].as_array() else {
            continue;
        };
        let Some(urls) = pair[1].as_array() else {
            continue;
        };
        let Some(url) = urls
            .iter()
            .filter_map(Value::as_str)
            .find(|value| value.starts_with("https://"))
        else {
            continue;
        };
        for suffix in suffixes.iter().filter_map(Value::as_str) {
            let suffix = trim_dot(suffix).to_ascii_lowercase();
            if normalize_name(&suffix).is_some() {
                services.push(json!({"suffix":suffix,"url":url}));
            }
        }
    }
    return_text(&serde_json::to_string(&services).unwrap_or_else(|_| "[]".to_owned()))
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_parse_rdap_response(
    domain: *const c_char,
    body: *const c_char,
) -> *mut c_char {
    let _domain = input_text(domain).unwrap_or_default();
    let Some(body) = input_text(body) else {
        return ptr::null_mut();
    };
    let Ok(root) = serde_json::from_str::<Value>(&body) else {
        return return_text(&json!({"success":false,"expires_at":Value::Null,"registered_at":Value::Null,"updated_at":Value::Null,"statuses":[],"nameservers":[],"secure_dns":false,"registrar":Value::Null,"error":"Invalid RDAP JSON."}).to_string());
    };
    let statuses = root
        .get("status")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .take(100)
                .map(|value| value.chars().take(64).collect::<String>())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let mut expires = None;
    let mut registered = None;
    let mut updated = None;
    if let Some(events) = root.get("events").and_then(Value::as_array) {
        for event in events {
            let action = field_string(event, "eventAction").unwrap_or_default();
            let date = field_string(event, "eventDate").and_then(|value| acme_date(&value));
            if let Some(date) = date {
                if action.eq_ignore_ascii_case("expiration") {
                    expires = Some(date);
                } else if action.eq_ignore_ascii_case("registration") {
                    registered = Some(date);
                } else if action.eq_ignore_ascii_case("last changed") {
                    updated = Some(date);
                }
            }
        }
    }
    let mut registrar = None;
    if let Some(entities) = root.get("entities").and_then(Value::as_array) {
        for entity in entities {
            let registrar_role =
                entity
                    .get("roles")
                    .and_then(Value::as_array)
                    .is_some_and(|roles| {
                        roles
                            .iter()
                            .filter_map(Value::as_str)
                            .any(|role| role.eq_ignore_ascii_case("registrar"))
                    });
            if !registrar_role {
                continue;
            }
            if let Some(vcard) = entity
                .get("vcardArray")
                .and_then(Value::as_array)
                .and_then(|items| items.get(1))
                .and_then(Value::as_array)
            {
                for property in vcard {
                    if let Some(items) = property.as_array()
                        && items.len() >= 4
                        && items[0]
                            .as_str()
                            .is_some_and(|name| name.eq_ignore_ascii_case("fn"))
                    {
                        registrar = items[3]
                            .as_str()
                            .map(|name| name.chars().take(160).collect::<String>());
                        break;
                    }
                }
            }
            if registrar.is_some() {
                break;
            }
        }
    }
    let nameservers = root
        .get("nameservers")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| field_string(item, "ldhName"))
                .map(|host| trim_dot(&host).to_ascii_lowercase())
                .take(100)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let secure = root
        .get("secureDNS")
        .and_then(Value::as_object)
        .and_then(|object| {
            object
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case("delegationSigned"))
        })
        .is_some_and(|(_, value)| value.as_bool() == Some(true));
    return_text(&json!({"success":true,"expires_at":expires,"registered_at":registered,"updated_at":updated,"statuses":statuses,"nameservers":nameservers,"secure_dns":secure,"registrar":registrar,"error":Value::Null}).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;

    fn read(pointer: *mut c_char) -> String {
        if pointer.is_null() {
            return String::new();
        }
        let text = unsafe { std::ffi::CStr::from_ptr(pointer) }
            .to_string_lossy()
            .into_owned();
        crate::opsdesk_free_string(pointer);
        text
    }

    #[test]
    fn dns_name_ip_type_and_doh_parse() {
        let name = CString::new("App.Example.COM.").unwrap();
        let mut output = ptr::null_mut();
        assert_eq!(opsdesk_normalize_dns_name(name.as_ptr(), &mut output), 0);
        assert_eq!(read(output), "app.example.com");
        let ip = CString::new("[::ffff:192.0.2.10]").unwrap();
        let mut ip_output = ptr::null_mut();
        assert_eq!(opsdesk_normalize_dns_ip(ip.as_ptr(), &mut ip_output), 0);
        assert_eq!(read(ip_output), "192.0.2.10");
        let record_type = CString::new("aaaa").unwrap();
        let mut type_output = ptr::null_mut();
        assert_eq!(
            opsdesk_normalize_dns_type(record_type.as_ptr(), &mut type_output),
            0
        );
        assert_eq!(read(type_output), "AAAA");
        let name = CString::new("app.example.com").unwrap();
        let record_type = CString::new("A").unwrap();
        let body=CString::new(r#"{"Status":0,"AA":true,"Answer":[{"name":"app.example.com","type":1,"TTL":300,"data":"192.0.2.10"}]}"#).unwrap();
        let result = opsdesk_parse_doh_response(name.as_ptr(), record_type.as_ptr(), body.as_ptr());
        let json = read(result);
        assert!(json.contains("\"status\":0"));
        assert!(json.contains("192.0.2.10"));
    }

    #[test]
    fn cloudflare_acme_and_rdap_parsers_are_native() {
        let provider = CString::new("cloudflare").unwrap();
        let operation = CString::new("zones").unwrap();
        let body=CString::new(r#"{"result":[{"id":"z1","name":"example.com","status":"active","name_servers":["ns1.example.com"]}]}"#).unwrap();
        let zone = CString::new("").unwrap();
        let result = opsdesk_parse_dns_provider_json(
            provider.as_ptr(),
            operation.as_ptr(),
            body.as_ptr(),
            zone.as_ptr(),
        );
        assert!(read(result).contains("example.com"));
        let acme=CString::new("@@ACME_AGENT|certbot|present\n@@CERTBOT|Certificate Name: example.com\n@@CERTBOT|Domains: example.com www.example.com\n@@CERTBOT|Expiry Date: 2027-01-01 00:00:00+00:00").unwrap();
        let result = opsdesk_parse_acme_inventory(acme.as_ptr(), 1);
        let json = read(result);
        assert!(json.contains("certbot"));
        assert!(json.contains("example.com"));
        let bootstrap =
            CString::new(r#"{"services":[[["com"],["https://rdap.example.com/"]]]}"#).unwrap();
        let result = opsdesk_parse_rdap_bootstrap(bootstrap.as_ptr());
        assert!(read(result).contains("rdap.example.com"));
    }

    #[test]
    fn read_only_host_probe_preserves_authoritative_answer() {
        let output=CString::new("@@DNS|NS|ns1.example.com|192.0.2.53\n@@DNS|ANS|ns1.example.com|192.0.2.10\n@@DNS|END|ns1.example.com\n").unwrap();
        let name = CString::new("app.example.com").unwrap();
        let record_type = CString::new("A").unwrap();
        let result =
            opsdesk_parse_dns_host_probe(output.as_ptr(), name.as_ptr(), record_type.as_ptr());
        let json = read(result);
        assert!(json.contains("192.0.2.10"));
        assert!(json.contains("authoritative"));
    }
}
