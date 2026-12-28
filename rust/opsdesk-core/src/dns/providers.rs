//! Read-only provider inventories: which pages to ask for, what they contain and what an error means.

use serde_json::{Value, json};

use super::steps::escape;
use super::text::{cut, len, same, sort_key};
use super::{Failure, Result, items, object, text_of};
use crate::dns_migration::{field_string, parse_provider, provider_items};

const MAX_PAGES: i64 = 20;
const MAX_ITEMS: usize = 10_000;
const PORKBUN_PAGE: usize = 1000;
const BUNNY_PAGE: usize = 100;

struct Request<'a> {
    provider: String,
    zones: bool,
    zone_id: &'a str,
    zone_name: &'a str,
}

fn without_dot(name: &str) -> &str {
    let name = name.trim();
    name.strip_suffix('.').unwrap_or(name)
}

fn is_name(value: &str, maximum: usize, extra: &[char]) -> bool {
    !value.trim().is_empty() && len(value) <= maximum && value.chars().all(|c| c.is_alphanumeric() || extra.contains(&c))
}

impl Request<'_> {
    /// Zone ids and names go into the URL, so only plain ones are accepted.
    fn check(&self) -> Result<()> {
        let segment = is_name(self.zone_id, 200, &['-', '_']);
        let domain = is_name(self.zone_name, 253, &['-', '_', '.']) && !self.zone_name.starts_with('.') && !self.zone_name.contains("..");
        match self.provider.as_str() {
            _ if self.zones => Ok(()),
            "cloudflare" if !segment => Err(Failure::argument("zoneId", "Invalid Cloudflare zone id.")),
            "hetzner" if !segment => Err(Failure::argument("zoneId", "Invalid Hetzner Cloud zone id.")),
            "bunny" if !segment => Err(Failure::argument("zoneId", "Invalid Bunny DNS zone id.")),
            "digitalocean" if !domain => Err(Failure::argument("zoneName", "Invalid DigitalOcean domain name.")),
            "porkbun" if !domain => Err(Failure::argument("zoneName", "Invalid Porkbun domain name.")),
            "desec" if !domain => Err(Failure::argument("zoneName", "Invalid deSEC domain name.")),
            _ => Ok(()),
        }
    }

    fn url(&self, page: i64, start: usize) -> String {
        let (id, name) = (escape(self.zone_id), escape(without_dot(self.zone_name)));
        match (self.provider.as_str(), self.zones) {
            ("cloudflare", true) => format!("zones?per_page=50&page={page}"),
            ("cloudflare", false) => format!("zones/{id}/dns_records?per_page=100&page={page}"),
            ("digitalocean", true) => format!("domains?page={page}&per_page=200"),
            ("digitalocean", false) => format!("domains/{name}/records?page={page}&per_page=200"),
            ("hetzner", true) => format!("zones?page={page}&per_page=50"),
            ("hetzner", false) => format!("zones/{id}/rrsets?page={page}&per_page=50"),
            ("porkbun", true) => format!("domain/listAll?start={start}&count={PORKBUN_PAGE}"),
            ("porkbun", false) => format!("dns/retrieve/{name}"),
            ("desec", true) => "domains/".to_owned(),
            ("desec", false) => format!("domains/{name}/rrsets/"),
            (_, true) => format!("dnszone?page={page}&perPage={BUNNY_PAGE}"),
            (_, false) => format!("dnszone/{id}/records"),
        }
    }

    fn unexpected(&self) -> Failure {
        Failure::operation(match (self.provider.as_str(), self.zones) {
            ("cloudflare", true) => "Cloudflare returned a zones response without a result array.",
            ("cloudflare", false) => "Cloudflare returned a records response without a result array.",
            ("digitalocean", true) => "DigitalOcean returned a domains response without a domains array.",
            ("digitalocean", false) => "DigitalOcean returned a records response without a domain_records array.",
            ("hetzner", true) => "Hetzner Cloud returned a zones response without a zones array.",
            ("hetzner", false) => "Hetzner Cloud returned a records response without an rrsets array.",
            ("porkbun", true) => "Porkbun returned a domains response without a domains array.",
            ("porkbun", false) => "Porkbun returned a records response without a records array.",
            ("desec", true) => "deSEC returned a domains response that is not an array.",
            ("desec", false) => "deSEC returned an rrsets response that is not an array.",
            (_, true) => "Bunny DNS returned a zones response in an unexpected shape.",
            (_, false) => "Bunny DNS returned a records response that is not an array.",
        })
    }

    /// Some providers report failures with HTTP 200.
    fn failure(&self, body: &Value) -> Option<Failure> {
        let fallback = match self.provider.as_str() {
            "cloudflare" if body["success"] == false => "Cloudflare reported an API failure.",
            "porkbun" if body["status"].as_str().is_some_and(|status| !same(status, "SUCCESS")) => "Porkbun reported an API failure.",
            _ => return None,
        };
        Some(Failure::operation(&error_message(body).unwrap_or_else(|| fallback.to_owned())))
    }

    fn has_next(&self, body: &Value, page: i64, received: usize) -> bool {
        let pagination = &body["meta"]["pagination"];
        let after = |value: &Value| value.as_i64().is_some_and(|other| other > page);
        match (self.provider.as_str(), self.zones) {
            ("cloudflare", _) => after(&body["result_info"]["total_pages"]),
            ("digitalocean", _) => body["links"]["pages"]["next"].as_str().is_some_and(|next| !next.trim().is_empty()),
            ("hetzner", _) => after(&pagination["next_page"]) || after(&pagination["last_page"]),
            ("porkbun", true) => received >= PORKBUN_PAGE,
            ("bunny", true) => received >= BUNNY_PAGE,
            _ => false,
        }
    }
}

/// Reads one page and says which one comes next. Page 0 has no body and only returns the first URL.
pub fn page(args: &Value) -> Result<Value> {
    let provider = text_of(args, "provider");
    let request = Request {
        provider: provider.to_ascii_lowercase(),
        zones: text_of(args, "operation") == "zones",
        zone_id: text_of(args, "zoneId"),
        zone_name: text_of(args, "zoneName"),
    };
    request.check()?;
    let number = |name: &str| args[name].as_u64().and_then(|number| usize::try_from(number).ok()).unwrap_or(0);
    let (page, start, known) = (args["page"].as_i64().unwrap_or(0), number("start"), number("known"));
    if page <= 0 {
        return Ok(json!({ "items": [], "url": request.url(1, 0), "start": 0 }));
    }

    let label = text_of(args, "label");
    let body: Value = serde_json::from_str(text_of(args, "body"))
        .map_err(|_| Failure::operation(&format!("{label} returned an unreadable JSON response.")))?;
    if let Some(failure) = request.failure(&body) {
        return Err(failure);
    }
    let operation = if request.zones { "zones" } else { "records" };
    let received = provider_items(&request.provider, operation, &body).ok_or_else(|| request.unexpected())?.len();
    let mut found = parse_provider(&request.provider, operation, &body, request.zone_name).ok_or_else(|| request.unexpected())?;
    found.truncate(MAX_ITEMS.saturating_sub(known));

    let more = page < MAX_PAGES && known + found.len() < MAX_ITEMS;
    let start = start + received;
    let url = if !more {
        Value::Null
    } else if request.provider == "desec" {
        args["nextLink"].clone()
    } else if request.has_next(&body, page, received) {
        request.url(page + 1, start).into()
    } else {
        Value::Null
    };
    let item = |item: Value| if request.zones { zone(provider, &item) } else { record(provider, &request, item) };
    Ok(json!({ "items": found.into_iter().map(item).collect::<Vec<_>>(), "url": url, "start": start }))
}

fn zone(provider: &str, zone: &Value) -> Value {
    let servers = &zone["name_servers"];
    let servers = if servers.as_array().is_none_or(Vec::is_empty) { &Value::Null } else { servers };
    json!({ "provider": provider, "id": zone["id"], "name": zone["name"], "status": zone["status"], "isPrivate": false,
        "recordCount": zone["record_count"], "nameServers": servers })
}

fn record(provider: &str, request: &Request, mut record: Value) -> Value {
    record["provider"] = provider.into();
    record["zoneId"] = request.zone_id.into();
    record["zoneName"] = without_dot(request.zone_name).into();
    object(record)
}

/// Orders everything found by name, type and content.
pub fn sort(args: &Value) -> Value {
    let mut sorted: Vec<&Value> = items(args, "items").iter().collect();
    sorted.sort_by_cached_key(|item| (sort_key(text_of(item, "name")), text_of(item, "type"), sort_key(text_of(item, "content"))));
    json!(sorted)
}

/// The message inside a provider's error body.
pub fn error_message(body: &Value) -> Option<String> {
    let text = |value: &Value, name: &str| field_string(value, name).filter(|text| !text.trim().is_empty());
    ["message", "error_description", "detail", "title", "error"].iter().find_map(|name| text(body, name)).or_else(|| {
        let first = &body["errors"][0];
        let nested = Some(&body["error"]).filter(|error| error.is_object()).and_then(error_message);
        nested.or_else(|| first.as_str().filter(|text| !text.trim().is_empty()).map(str::to_owned)).or_else(|| text(first, "message"))
    })
}

/// Replaces credentials, plain or URL-encoded.
pub fn redact(text: &str, args: &Value) -> String {
    let secrets = items(args, "secrets").iter().filter_map(Value::as_str).filter(|secret| !secret.trim().is_empty());
    secrets.fold(text.to_owned(), |text, secret| text.replace(secret, "[redacted]").replace(&escape(secret), "[redacted]"))
}

pub fn http_error(args: &Value) -> String {
    let label = text_of(args, "label");
    match args["status"].as_i64().unwrap_or(0) {
        401 => format!("{label} rejected the API token (HTTP 401). Check the token and its read-only DNS permissions."),
        403 => format!("{label} denied access (HTTP 403). The token may lack DNS read permission."),
        429 => format!("{label} rate limit reached (HTTP 429). Retry later."),
        status => {
            let detail = serde_json::from_str(text_of(args, "body")).ok().as_ref().and_then(error_message);
            // Credentials go first, so a shortened one cannot slip through.
            let detail = detail.map(|detail| redact(&detail, args)).map(|detail| {
                let short = cut(&detail, 300);
                format!(": {short}{}", if short.len() < detail.len() { "..." } else { "" })
            });
            format!("{label} request failed with HTTP {status}{}", detail.unwrap_or_default())
        }
    }
}

/// The provider's own page for a zone.
pub fn url(args: &Value) -> String {
    let (id, name) = (escape(text_of(&args["zone"], "id")), escape(text_of(&args["zone"], "name")));
    match text_of(args, "provider") {
        "Cloudflare" => format!("https://dash.cloudflare.com/{id}/{name}/dns/records"),
        "Hetzner" => "https://dns.hetzner.com/".to_owned(),
        "DigitalOcean" => "https://cloud.digitalocean.com/networking/domains".to_owned(),
        "Bunny" => "https://dash.bunny.net/dns".to_owned(),
        "Desec" => format!("https://desec.io/domains/{name}"),
        "Porkbun" => "https://porkbun.com/account/domainsSpeedy".to_owned(),
        _ => String::new(),
    }
}
