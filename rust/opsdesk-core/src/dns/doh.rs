//! DNS-over-HTTPS: checks a query, picks the endpoint and reads the JSON answer.

use serde_json::{Value, json};

use super::steps::escape;
use super::text::{self, len, lower, upper};
use super::{Failure, Result, optional, text_of};
use crate::dns_migration::{doh_answers, field_bool, field_int, normalize_name};

fn query_type(value: &str) -> Result<String> {
    let kind = upper(value.trim());
    if !(1..=16).contains(&len(&kind)) || !kind.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(Failure::argument("type", "DNS record type is not valid."));
    }
    if matches!(kind.as_str(), "ANY" | "AXFR" | "IXFR" | "MAILA" | "MAILB") {
        return Err(Failure::argument("type", &format!("{kind} queries are not allowed; use a specific record type.")));
    }
    Ok(kind)
}

/// Unlike a host name, a queried name may have labels that start with an underscore.
fn query_name(value: &str) -> Result<String> {
    if let Some(name) = normalize_name(value).filter(|name| name.contains('.') && !name.contains('_')) {
        return Ok(name);
    }
    let invalid = |problem: &str| Err(Failure::argument("name", &format!("DNS name {problem}")));
    let name = lower(value.trim().trim_end_matches('.'));
    if !(1..=253).contains(&len(&name)) {
        return invalid("is not valid.");
    }
    if text::ip(&name).is_some() {
        return invalid("must not be an IP literal.");
    }
    for label in name.split('.') {
        if !(1..=63).contains(&len(label)) {
            return invalid("has an invalid label.");
        }
        if !label.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')) {
            return invalid("has an invalid character.");
        }
    }
    Ok(name)
}

/// The request to send, or `unsupported` when the resolver is not one of the three known ones.
pub fn request(args: &Value) -> Result<Value> {
    let name = query_name(text_of(args, "name"))?;
    let kind = query_type(text_of(args, "type"))?;
    let resolver = optional(args, "resolver").map(str::trim).filter(|resolver| !resolver.is_empty()).unwrap_or("1.1.1.1");
    let endpoint = match lower(resolver).as_str() {
        "1.1.1.1" | "cloudflare" | "cloudflare-dns.com" => "https://cloudflare-dns.com/dns-query",
        "8.8.8.8" | "google" | "dns.google" => "https://dns.google/resolve",
        "9.9.9.9" | "quad9" | "dns.quad9.net" => "https://dns.quad9.net/dns-query",
        _ => return Ok(json!({ "unsupported": resolver })),
    };
    let url = format!("{endpoint}?name={}&type={}", escape(&name), escape(&kind));
    Ok(json!({ "name": name, "type": kind, "url": url }))
}

pub fn response(args: &Value) -> Value {
    let (name, kind) = (text_of(args, "name"), text_of(args, "type"));
    let failure = |error: &str| json!({ "name": name, "type": kind, "status": -1, "authoritative": false,
        "authenticatedData": false, "answers": [], "authority": [], "error": error });
    let Ok(root) = serde_json::from_str::<Value>(text_of(args, "body")) else {
        return failure("invalid DoH JSON response");
    };
    let Some(status) = field_int(&root, "Status").filter(|status| (0..=15).contains(status)) else {
        return failure("DoH response has no valid DNS status");
    };
    json!({ "name": name, "type": kind, "status": status, "authoritative": field_bool(&root, "AA"),
        "authenticatedData": field_bool(&root, "AD"), "answers": doh_answers(&root, "Answer", name),
        "authority": doh_answers(&root, "Authority", name), "error": null })
}
