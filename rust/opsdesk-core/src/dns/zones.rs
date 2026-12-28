//! Health of one zone: the lookups it needs, the findings, the alerts made from them and suggested Terraform fixes.

use std::collections::HashMap;

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::display::{is_apex, relative_name};
use super::email;
use super::steps::{Query, Step, Steps, Stop};
use super::text::{self, has, lower, same, sort_key, starts, upper};
use super::{items, optional, text_of};

const OK: &str = "Ok";
const WARN: &str = "Warn";
const FAIL: &str = "Fail";
const UNKNOWN: &str = "Unknown";

const INFO: &str = "Info";
const WARNING: &str = "Warning";
const CRITICAL: &str = "Critical";

const RESOLVERS: [&str; 3] = ["1.1.1.1", "8.8.8.8", "9.9.9.9"];
const SELECTORS: [&str; 5] = ["default", "google", "selector1", "selector2", "k1"];
const MAX_SELECTORS: usize = 10;
const MAX_TARGETS: usize = 20;

/// Services where anyone can register a name that is no longer used.
const TAKEOVER_SUFFIXES: [&str; 17] = [
    "github.io", "herokuapp.com", "azurewebsites.net", "cloudapp.azure.com", "trafficmanager.net", "s3.amazonaws.com",
    "cloudfront.net", "firebaseapp.com", "web.app", "pages.dev", "netlify.app", "vercel.app", "surge.sh", "fly.dev",
    "ondigitalocean.app", "myshopify.com", "wordpress.com",
];

fn zone_name(args: &Value) -> String {
    lower(text_of(&args["zone"], "name").trim_end_matches('.'))
}

fn strings<'a>(value: &'a Value, name: &str) -> Vec<&'a str> {
    items(value, name).iter().filter_map(Value::as_str).collect()
}

fn is_type(record: &Value, kinds: &[&str]) -> bool {
    kinds.contains(&text_of(record, "type"))
}

fn is_dkim(record: &Value) -> bool {
    is_type(record, &["TXT"]) && has(text_of(record, "name"), "_domainkey")
}

fn is_dmarc(record: &Value) -> bool {
    is_type(record, &["TXT"]) && starts(text_of(record, "name"), "_dmarc")
}

fn host_name(content: &str) -> &str {
    content.trim().trim_end_matches('.')
}

#[derive(Default)]
struct Probe {
    values: [Vec<String>; 4],
    dkim: Vec<(String, Vec<String>)>,
    dnssec: bool,
    targets: Vec<(String, Vec<String>)>,
}

/// Collects the live answers. When a lookup throws, everything found until then is still returned.
pub fn probe(args: &Value) -> Step<Value> {
    let mut found = Probe::default();
    let complete = match gather(args, &mut found) {
        Ok(()) => true,
        Err(Stop::Lost) => false,
        Err(other) => return Err(other),
    };
    let [ns, caa, spf, dmarc] = found.values;
    let named = |list: Vec<(String, Vec<String>)>| -> Vec<Value> {
        list.into_iter().map(|(name, values)| json!({ "name": name, "values": values })).collect()
    };
    Ok(json!({
        "publicNameServers": ns, "caa": caa, "spf": spf, "dmarc": dmarc,
        "dkim": named(found.dkim), "dnssecPresent": found.dnssec, "targetAddresses": named(found.targets),
        "querySucceeded": complete,
    }))
}

fn gather(args: &Value, found: &mut Probe) -> Step<()> {
    let resolvers = Some(strings(args, "resolvers")).filter(|list| !list.is_empty()).unwrap_or(RESOLVERS.to_vec());
    let everywhere = |name: &str, kind: &'static str| -> Vec<Query> {
        resolvers.iter().map(|r| Query { name: name.to_owned(), kind, resolver: Some((*r).to_owned()) }).collect()
    };
    let take = |steps: &mut Steps, kind: &str, values: &mut Vec<String>| -> Step<()> {
        for _ in &resolvers {
            let answer = steps.take()?;
            for value in answer.of_type(kind).map(str::trim).filter(|value| !value.is_empty()) {
                if !values.iter().any(|known| same(known, value)) {
                    values.push(value.to_owned());
                }
            }
        }
        Ok(())
    };
    let zone = zone_name(args);
    let records = items(args, "records");
    let mut steps = Steps::new(args);

    let policy = format!("_dmarc.{zone}");
    let wanted = [(zone.as_str(), "NS"), (&zone, "CAA"), (&zone, "TXT"), (&policy, "TXT")];
    let mut queries: Vec<Query> = wanted.iter().flat_map(|(name, kind)| everywhere(name, kind)).collect();
    queries.push(super::steps::query(zone.as_str(), "DS"));
    steps.prepare(&queries)?;
    for ((_, kind), values) in wanted.iter().zip(&mut found.values) {
        take(&mut steps, kind, values)?;
    }
    found.dnssec = !steps.take()?.answers.is_empty();
    if !found.dnssec {
        steps.prepare(&[super::steps::query(zone.as_str(), "DNSKEY")])?;
        found.dnssec = !steps.take()?.answers.is_empty();
    }

    let mut selectors: Vec<String> = SELECTORS.map(str::to_owned).to_vec();
    for record in records.iter().filter(|record| is_dkim(record)) {
        let relative = relative_name(text_of(record, "name"), &zone);
        let label = relative.split_once('.').map_or(relative.as_str(), |(first, _)| if first.is_empty() { &relative } else { first });
        if !selectors.iter().any(|known| same(known, label)) {
            selectors.push(label.to_owned());
        }
    }
    selectors.truncate(MAX_SELECTORS);
    let queries: Vec<Query> = selectors.iter().flat_map(|s| everywhere(&format!("{s}._domainkey.{zone}"), "TXT")).collect();
    steps.prepare(&queries)?;
    for selector in selectors {
        let mut values = Vec::new();
        take(&mut steps, "TXT", &mut values)?;
        if values.is_empty() {
            values.push("missing".to_owned());
        }
        found.dkim.push((selector, values));
    }

    let mut targets: Vec<&str> = Vec::new();
    for record in records.iter().filter(|record| is_type(record, &["MX", "CNAME"])).take(MAX_TARGETS) {
        let content = text_of(record, "content");
        let target = if is_type(record, &["MX"]) {
            content.split(' ').rfind(|part| !part.is_empty()).unwrap_or("").trim_end_matches('.')
        } else {
            host_name(content)
        };
        if !target.is_empty() && !targets.iter().any(|known| same(known, target)) {
            targets.push(target);
        }
    }
    let queries: Vec<Query> = targets.iter().flat_map(|t| ["A", "AAAA"].into_iter().flat_map(|kind| everywhere(t, kind))).collect();
    steps.prepare(&queries)?;
    let mut without = Vec::new();
    for target in targets {
        let (mut addresses, mut v6) = (Vec::new(), Vec::new());
        take(&mut steps, "A", &mut addresses)?;
        take(&mut steps, "AAAA", &mut v6)?;
        addresses.append(&mut v6);
        if addresses.is_empty() {
            without.push(target);
        } else {
            found.targets.push((target.to_owned(), addresses));
        }
    }
    // A name without an address may still point to another name.
    let queries: Vec<Query> = without.iter().flat_map(|target| everywhere(target, "CNAME")).collect();
    steps.prepare(&queries)?;
    for target in without {
        let mut names = Vec::new();
        take(&mut steps, "CNAME", &mut names)?;
        found.targets.push((target.to_owned(), names));
    }
    Ok(())
}

struct Hosts<'a> {
    by_ip: HashMap<String, &'a Value>,
}

impl<'a> Hosts<'a> {
    fn find(&self, content: &str) -> Option<&'a Value> {
        let ip = normalize_ip(content);
        self.by_ip.get(&upper(&ip)).copied().filter(|_| !ip.is_empty())
    }
}

/// The address in its usual form, or "" when it is not one.
pub fn normalize_ip(value: &str) -> String {
    text::ip(value.trim().trim_matches(['[', ']'])).map_or(String::new(), |ip| ip.to_string())
}

fn historical(host: &Value) -> bool {
    host["isHistorical"] == true
}

#[derive(Default)]
struct Findings {
    checks: Vec<Value>,
    issues: Vec<Value>,
}

impl Findings {
    fn check(&mut self, id: &str, label: &str, state: &str, detail: impl Into<String>) {
        self.checks.push(json!({ "id": id, "label": label, "state": state, "detail": detail.into() }));
    }
    /// A finding about the whole zone.
    fn zone(&mut self, id: &str, severity: &str, title: &str, detail: impl Into<String>) {
        self.issues.push(json!({ "id": id, "severity": severity, "title": title, "detail": detail.into(), "recordIds": [], "recordLevel": false }));
    }
    /// A finding about some records. The first one is part of the id.
    fn records(&mut self, id: &str, severity: &str, title: &str, detail: String, records: &[&Value]) {
        let ids: Vec<&str> = records.iter().map(|record| text_of(record, "id")).collect();
        self.issues.push(json!({ "id": format!("{id}:{}", ids[0]), "severity": severity, "title": title, "detail": detail, "recordIds": ids, "recordLevel": true }));
    }
}

fn rank(severity: &str) -> u8 {
    match severity {
        CRITICAL => 2,
        WARNING => 1,
        _ => 0,
    }
}

pub fn analyze(args: &Value) -> Value {
    let records = items(args, "records");
    let probe = &args["probe"];
    let mut found = Findings::default();
    name_servers(probe, &mut found);
    signing(probe, records, &mut found);
    mail(probe, records, &mut found);
    dkim(probe, records, &mut found);
    addresses(args, records, &mut found);

    let mut issues = found.issues;
    issues.sort_by_cached_key(|issue| (2 - rank(text_of(issue, "severity")), sort_key(text_of(issue, "title"))));
    json!({ "zoneName": zone_name(args), "checks": found.checks, "issues": issues })
}

/// Public answers must match the set the provider assigned, when it tells us.
fn name_servers(probe: &Value, found: &mut Findings) {
    const LABEL: &str = "Nameservers";
    let join = |names: &[String]| {
        let mut names = names.to_vec();
        names.sort_by_cached_key(|name| sort_key(name));
        names.join(", ")
    };
    let set = |names: Vec<&str>| {
        let mut set: Vec<String> = Vec::new();
        for name in names.into_iter().map(|name| lower(host_name(name))) {
            if !set.contains(&name) {
                set.push(name);
            }
        }
        set
    };
    let public = strings(probe, "publicNameServers");
    let assigned = set(strings(probe, "providerNameServers"));
    if assigned.is_empty() || public.is_empty() {
        let names: Vec<String> = public.into_iter().map(str::to_owned).collect();
        let detail = if names.is_empty() { "Live NS not checked yet".to_owned() } else { format!("Public NS: {}", join(&names)) };
        return found.check("ns", LABEL, UNKNOWN, detail);
    }
    let public = set(public);
    if public.len() == assigned.len() && public.iter().all(|name| assigned.contains(name)) {
        return found.check("ns", LABEL, OK, "Registrar/public NS match the provider");
    }
    let (public, assigned) = (join(&public), join(&assigned));
    found.check("ns", LABEL, FAIL, format!("Public NS: {public} · assigned: {assigned}"));
    let detail = format!("The registrar/public NS set ({public}) differs from the provider's assigned set ({assigned}).");
    found.zone("ns-mismatch", CRITICAL, "Nameservers do not match", detail);
}

/// The live answers, or the zone's own records when there were none.
fn values<'a>(probe: &'a Value, name: &str, records: &'a [Value], fits: impl Fn(&Value) -> bool) -> Vec<&'a str> {
    let live = strings(probe, name);
    if live.is_empty() { records.iter().filter(|r| fits(r)).map(|r| text_of(r, "content")).collect() } else { live }
}

fn signing(probe: &Value, records: &[Value], found: &mut Findings) {
    if probe["dnssecPresent"] == true || records.iter().any(|record| is_type(record, &["DS", "DNSKEY"])) {
        found.check("dnssec", "DNSSEC", OK, "DS/DNSKEY present");
    } else {
        found.check("dnssec", "DNSSEC", UNKNOWN, "No DS/DNSKEY answer");
        let detail = "No DS record was visible at the parent; unsigned answers can be spoofed.";
        found.zone("dnssec-off", INFO, "DNSSEC is not enabled", detail);
    }
    let caa = values(probe, "caa", records, |record| is_type(record, &["CAA"]));
    if caa.is_empty() {
        found.check("caa", "CAA", WARN, "No CAA record");
        let detail = "Any certificate authority may issue certificates for this zone. CAA limits that to the CAs you use.";
        found.zone("caa-missing", INFO, "CAA is missing", detail);
    } else {
        found.check("caa", "CAA", OK, format!("Allowed: {}", caa[..caa.len().min(4)].join(", ")));
    }
}

fn mail(probe: &Value, records: &[Value], found: &mut Findings) {
    let apex_txt = |record: &Value| is_type(record, &["TXT"]) && is_apex(record);
    let spf = email::spf(values(probe, "spf", records, apex_txt));
    let any = spf.count > 0
        || !strings(probe, "spf").is_empty()
        || records.iter().any(|record| apex_txt(record) && has(text_of(record, "content"), "v=spf1"));
    if any {
        let strict = matches!(spf.all.as_str(), "-all" | "~all");
        let state = if spf.count > 1 || spf.lookups > 10 {
            FAIL
        } else if strict {
            OK
        } else {
            WARN
        };
        found.check("spf", "SPF", state, format!("{} lookup(s) · {}", spf.lookups, spf.all));
        if spf.count > 1 {
            let detail = "Only one v=spf1 record is valid; receivers may ignore all of them.";
            found.zone("spf-multiple", WARNING, "Multiple SPF records", detail);
        }
        if spf.lookups > 10 {
            let detail = format!("The record evaluates {} lookup mechanisms; receivers stop after 10.", spf.lookups);
            found.zone("spf-lookups", WARNING, "SPF exceeds 10 DNS lookups", detail);
        }
        if !strict {
            let detail = "The record does not end in -all or ~all, so unauthorised senders are not explicitly rejected.";
            found.zone("spf-all", WARNING, "SPF policy is not restrictive", detail);
        }
    } else {
        found.check("spf", "SPF", WARN, "No SPF record");
        let detail = "Without SPF, receivers cannot tell which servers may send mail for this domain.";
        found.zone("spf-missing", WARNING, "SPF is missing", detail);
    }

    match email::dmarc(values(probe, "dmarc", records, is_dmarc)) {
        None => {
            found.check("dmarc", "DMARC", WARN, "No DMARC record");
            let detail = "Add a _dmarc TXT record with p=quarantine or p=reject.";
            found.zone("dmarc-missing", WARNING, "DMARC is missing", detail);
        }
        Some((policy, _)) => {
            let state = if matches!(policy.as_str(), "reject" | "quarantine") { OK } else { WARN };
            found.check("dmarc", "DMARC", state, format!("p={}", if policy.is_empty() { "missing" } else { &policy }));
            if policy == "none" {
                let detail = "Reports are collected but failing mail is still delivered.";
                found.zone("dmarc-none", INFO, "DMARC policy is p=none", detail);
            } else if policy.is_empty() {
                found.zone("dmarc-policy", WARNING, "DMARC has no policy", "The DMARC record does not contain a p= tag.");
            }
        }
    }
}

/// `[{ name, values }]` lists keep the order the answers were found in.
fn named<'a>(probe: &'a Value, list: &str, name: &str) -> Option<Vec<&'a str>> {
    items(probe, list).iter().find(|entry| same(text_of(entry, "name"), name)).map(|entry| strings(entry, "values"))
}

fn dkim(probe: &Value, records: &[Value], found: &mut Findings) {
    let answered = items(probe, "dkim").iter().filter(|entry| !strings(entry, "values").first().is_some_and(|first| same(first, "missing")));
    let mut selectors: Vec<&str> = answered.map(|entry| text_of(entry, "name")).collect();
    for record in records.iter().filter(|record| is_dkim(record)) {
        let selector = text_of(record, "name").split('.').next().unwrap_or("");
        if !selectors.iter().any(|known| same(known, selector)) {
            selectors.push(selector);
        }
    }
    let weak = selectors
        .iter()
        .take(20)
        .map(|selector| email::dkim(named(probe, "dkim", selector).unwrap_or_default()))
        .filter(|key| key.present && (1..2048).contains(&key.bits))
        .count();
    if selectors.is_empty() {
        return found.check("dkim", "DKIM", UNKNOWN, "No selector found");
    }
    let shown = selectors[..selectors.len().min(3)].join(", ");
    if weak == 0 {
        return found.check("dkim", "DKIM", OK, shown);
    }
    found.check("dkim", "DKIM", WARN, format!("{shown} · {weak} weak"));
    found.zone("dkim-weak", INFO, "DKIM key is below 2048 bits", "Some selectors use a key shorter than 2048 bits.");
}

fn addresses(args: &Value, records: &[Value], found: &mut Findings) {
    let probe = &args["probe"];
    let hosts = Hosts { by_ip: items(args, "hosts").iter().map(|host| (upper(text_of(host, "address")), host)).collect() };
    let of = |kinds: &'static [&'static str]| records.iter().filter(move |record| is_type(record, kinds));
    let resolved = |target: &str| named(probe, "targetAddresses", target);

    let mut mail_addresses: Vec<&str> = Vec::new();
    for mx in of(&["MX"]) {
        let target = host_name(text_of(mx, "content"));
        let Some(list) = resolved(target) else { continue };
        if list.is_empty() && !target.is_empty() {
            found.check("mx", "MX", FAIL, "MX target has no address");
            let detail = format!("{target} has no A/AAAA record; mail for this zone may be undeliverable.");
            found.records("mx-unresolved", CRITICAL, "MX target does not resolve", detail, &[mx]);
        }
        mail_addresses.extend(list);
    }

    for cname in of(&["CNAME"]) {
        let target = lower(host_name(text_of(cname, "content")));
        if target.is_empty() || resolved(&target).is_none_or(|list| !list.is_empty()) {
            continue;
        }
        let prone = TAKEOVER_SUFFIXES.iter().any(|suffix| target.strip_suffix(suffix).is_some_and(|rest| rest.is_empty() || rest.ends_with('.')));
        let (title, risk) = if prone {
            ("Dangling CNAME to a takeover-prone service", "A third party could claim that name.")
        } else {
            ("Dangling CNAME", "The record serves no target.")
        };
        let detail = format!("{} points to {target}, which does not resolve. {risk}", text_of(cname, "name"));
        found.records("dangling", CRITICAL, title, detail, &[cname]);
    }

    let host_records: Vec<(&Value, String)> = of(&["A", "AAAA"]).map(|record| (record, normalize_ip(text_of(record, "content")))).collect();
    let is_proxied = |record: &Value| record["proxied"] == true;
    let mut open: HashMap<&str, &Value> = HashMap::new();
    for (record, ip) in host_records.iter().filter(|(record, _)| !is_proxied(record)) {
        open.entry(ip).or_insert(record);
    }
    // A proxied record hides nothing when its origin is also published directly.
    for (record, ip) in host_records.iter().filter(|(record, ip)| is_proxied(record) && !ip.is_empty()) {
        let direct = open.get(ip.as_str()).copied();
        if direct.is_none() && !mail_addresses.iter().any(|address| same(address, ip)) {
            continue;
        }
        let production = hosts.find(ip).is_some_and(|host| !historical(host) && host["production"] == true);
        let by = direct.map_or("by an MX target".to_owned(), |other| format!("by the unproxied record {}", text_of(other, "name")));
        let detail = format!("{} is proxied, but {ip} is also published {by}. The proxy no longer hides the origin.", text_of(record, "name"));
        let affected: Vec<&Value> = std::iter::once(*record).chain(direct).collect();
        found.records("origin-leak", if production { CRITICAL } else { WARNING }, "Origin IP is exposed", detail, &affected);
    }

    let mut names: Vec<(String, Vec<&Value>)> = Vec::new();
    let mut index: HashMap<String, usize> = HashMap::new();
    for (record, _) in &host_records {
        let name = lower(text_of(record, "name").trim_end_matches('.'));
        let position = *index.entry(name.clone()).or_insert_with(|| {
            names.push((name, Vec::new()));
            names.len() - 1
        });
        names[position].1.push(record);
    }
    for (name, set) in &names {
        let host_of = |record: &Value| hosts.find(text_of(record, "content"));
        let Some(owner) = set.iter().find_map(|record| host_of(record)) else { continue };
        let owner_name = text_of(owner, "hostName");
        if historical(owner) {
            for record in set.iter().filter(|record| host_of(record).is_some_and(historical)) {
                let (name, content) = (text_of(record, "name"), text_of(record, "content"));
                let detail = format!("{name} points to {content}, last seen on {owner_name}, which is no longer managed by OpsDesk.");
                found.records("decommissioned", WARNING, "Points to a decommissioned host", detail, &[record]);
            }
            continue;
        }
        let same_host = |host: &Value| host["hostId"] == owner["hostId"];
        let v6: Vec<&&Value> = set.iter().filter(|record| is_type(record, &["AAAA"])).collect();
        if v6.is_empty() {
            let has_v6 = |host: &Value| !historical(host) && same_host(host) && text_of(host, "address").contains(':');
            if items(args, "hosts").iter().any(has_v6) {
                let detail = format!("{name} only publishes IPv4 even though {owner_name} has an IPv6 address.");
                found.records("ipv6-missing", INFO, "Host has IPv6 but no AAAA record", detail, &set[..1]);
            }
        } else if v6.len() < set.len() && v6.iter().any(|record| !host_of(record).is_some_and(same_host)) {
            let detail = format!("{name} mixes address families across managed hosts. Keep both families on the same service or remove the stale one.");
            found.records("a-aaaa", WARNING, "A and AAAA point to different hosts", detail, set);
        }
    }
}

/// A stable GUID for the zone, so its alert keeps its identity.
pub fn rule_id(provider: &str, zone_id: &str) -> String {
    let mut id = Sha256::digest(format!("dns|{provider}|{}", lower(zone_id.trim())));
    id[6] = id[6] & 0x0f | 0x50;
    id[8] = id[8] & 0x3f | 0x80;
    text::guid(&id)
}

/// The alert for a zone's worst finding, or null when there is none.
pub fn alert(health: &Value) -> Value {
    let issues = items(health, "issues");
    let mut worst: Option<&Value> = None;
    for issue in issues {
        if worst.is_none_or(|known| rank(text_of(issue, "severity")) > rank(text_of(known, "severity"))) {
            worst = Some(issue);
        }
    }
    worst.map_or(Value::Null, |issue| {
        let message = format!("{}: {} issue(s), worst: {}", text_of(health, "zoneName"), issues.len(), text_of(issue, "title"));
        json!({ "severity": issue["severity"], "message": message })
    })
}

/// Notifications for everything above Info. Their ids hold zone, record and issue so they stay stable.
pub fn notices(args: &Value) -> Value {
    let mut notices = Vec::new();
    for health in items(args, "healths") {
        let zone = text_of(health, "zoneName");
        for issue in items(health, "issues").iter().filter(|issue| rank(text_of(issue, "severity")) > 0) {
            let record = items(issue, "recordIds").first().and_then(Value::as_str).unwrap_or("zone");
            notices.push(json!({
                "id": format!("dns:{}:{record}:{}", lower(zone), text_of(issue, "id")),
                "severity": issue["severity"],
                "group": format!("dns-{}", lower(zone)),
                "subject": format!("{zone} · {record}"),
                "reason": format!("{}: {}", text_of(issue, "title"), text_of(issue, "detail")),
                "detectedAt": health["checkedAt"],
                "source": rule_id(text_of(health, "provider"), text_of(health, "zoneId")),
                "accepted": items(health, "accepted").contains(&issue["id"]),
            }));
        }
    }
    notices.into()
}

fn quoted(value: &str) -> String {
    let escaped = value.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', " ").replace('\r', "");
    format!("\"{escaped}\"")
}

pub fn caa_terraform(zone_id: &str, authority: &str) -> String {
    let (zone, authority) = (quoted(zone_id), quoted(authority));
    let block = |tag: &str| {
        format!(
            r#"resource "cloudflare_record" "caa_{tag}" {{
  zone_id = {zone}
  name    = "@"
  type    = "CAA"
  ttl     = 1

  data {{
    flags = 0
    tag   = "{tag}"
    value = {authority}
  }}
}}"#
        )
    };
    format!("{}\n\n{}", block("issue"), block("issuewild"))
}

/// Keeps the report address of the current record.
pub fn dmarc_terraform(zone_id: &str, domain: &str, current: Option<&str>) -> String {
    let tags = email::tags(current.unwrap_or(""));
    let report = email::tag(&tags, "rua").filter(|address| !address.is_empty());
    let report = report.map_or_else(|| format!("mailto:postmaster@{}", domain.trim_end_matches('.')), str::to_owned);
    format!(
        r#"resource "cloudflare_record" "dmarc" {{
  zone_id = {}
  name    = "_dmarc"
  type    = "TXT"
  value   = {}
  ttl     = 1
}}"#,
        quoted(zone_id),
        quoted(&format!("v=DMARC1; p=quarantine; rua={report}"))
    )
}

pub fn recommended(args: &Value) -> Value {
    let (id, name) = (text_of(&args["zone"], "id"), text_of(&args["zone"], "name"));
    match optional(args, "issueId") {
        Some("caa-missing") => caa_terraform(id, "letsencrypt.org").into(),
        Some("dmarc-none") => {
            let current = items(args, "records").iter().find(|record| is_dmarc(record)).map(|record| text_of(record, "content"));
            dmarc_terraform(id, name, current).into()
        }
        _ => Value::Null,
    }
}
