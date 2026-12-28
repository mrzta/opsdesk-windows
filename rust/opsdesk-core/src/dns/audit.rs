//! Read-only DNS and mail audit of one domain. Report addresses found in DMARC, TLS-RPT or CAA are never contacted.

use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::{Value, json};

use super::email::{report_uris, shorten, txt};
use super::spf::{self, Kind, is_token};
use super::steps::{Answer, Query, Step, Steps, escape, is_redirect, is_success, query};
use super::text::{self, Ip, digits, has, lower, same, starts};
use super::{Result, items, optional, text_of};
use crate::dns_migration::acme_date;
use crate::text::unbase64;

const MAX_QUERIES: usize = 100;
const MAX_SELECTORS: usize = 10;
const MAX_BLOCKLISTS: usize = 5;
const MAX_SPF_EVALUATIONS: usize = 12;
const MAX_PTR_NAMES: usize = 3;
const MAX_REDIRECTS: usize = 3;
const POLICY_BYTES: usize = 64 * 1024;
const RDAP_BYTES: usize = 1024 * 1024;

const PASS: &str = "Pass";
const WARN: &str = "Warn";
const FAIL: &str = "Fail";
const UNKNOWN: &str = "Unknown";

pub const CAA: &str = "CAA";
pub const DNSSEC: &str = "DNSSEC (presence + AD only)";

#[derive(Clone)]
struct Check {
    name: &'static str,
    status: &'static str,
    severity: &'static str,
    observed: String,
    expected: String,
    evidence: Option<String>,
}

fn check(name: &'static str, status: &'static str, severity: &'static str, observed: impl Into<String>, expected: impl Into<String>, evidence: Option<String>) -> Check {
    Check { name, status, severity, observed: observed.into(), expected: expected.into(), evidence }
}

fn some(text: impl Into<String>) -> Option<String> {
    Some(text.into())
}

/// Sends lookups until the budget for one domain is used up.
struct Lookups<'a> {
    steps: Steps<'a>,
    used: usize,
}

impl Lookups<'_> {
    fn all(&mut self, mut queries: Vec<Query>) -> Step<Vec<Answer>> {
        let total = queries.len();
        queries.truncate(MAX_QUERIES.saturating_sub(self.used));
        self.used += total;
        self.steps.prepare(&queries)?;
        let mut answers = queries.iter().map(|_| self.steps.take()).collect::<Step<Vec<_>>>()?;
        answers.resize_with(total, || Answer::failed("query budget exhausted"));
        Ok(answers)
    }

    fn one(&mut self, name: impl Into<String>, kind: &'static str) -> Step<Answer> {
        let answers = self.all(vec![query(name, kind)])?;
        Ok(answers.into_iter().next().unwrap_or_else(|| Answer::failed("query budget exhausted")))
    }
}

impl Answer {
    fn broken(&self) -> bool {
        self.error.is_some() || !matches!(self.status, 0 | 3)
    }
    fn empty(&self) -> bool {
        self.status == 3 || (self.status == 0 && self.answers.is_empty())
    }
    fn failure(&self) -> String {
        self.error.clone().unwrap_or_else(|| format!("DNS status {}", self.status))
    }
    /// TXT values that start with a version tag.
    fn records(&self, wanted: impl Fn(&str) -> bool) -> Vec<String> {
        self.of_type("TXT").map(txt).filter(|value| wanted(value)).collect()
    }
}

/// A name that may be looked up. Unlike a host name it may contain underscores.
pub fn queryable(value: &str) -> bool {
    let name = value.trim().trim_end_matches('.');
    let label = |label: &str| (1..=63).contains(&label.len()) && label.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
    text::len(name) <= 253 && text::ip(name).is_none() && name.split('.').all(label)
}

/// The distinct messages on one line, at most 600 long.
fn join(messages: &[String]) -> String {
    let mut unique: Vec<&str> = Vec::new();
    for message in messages.iter().map(String::as_str).filter(|message| !message.is_empty()) {
        if !unique.contains(&message) {
            unique.push(message);
        }
    }
    shorten(&unique.join(" "), 600)
}

fn unless_empty(messages: &[String]) -> Option<String> {
    (!messages.is_empty()).then(|| join(messages))
}

/// `name=value` parts with lower-case names. The first of a duplicate counts.
fn tags(record: &str, issues: &mut Vec<String>) -> Vec<(String, String)> {
    let mut tags: Vec<(String, String)> = Vec::new();
    for part in record.split(';').map(str::trim).filter(|part| !part.is_empty()) {
        let Some((name, value)) = part.split_once('=').filter(|(name, _)| !name.is_empty()) else {
            issues.push(format!("Malformed tag '{}'.", shorten(part, 32)));
            continue;
        };
        let name = lower(name.trim());
        if tag(&tags, &name).is_some() {
            issues.push(format!("Duplicate tag '{}'.", shorten(&name, 24)));
        } else {
            tags.push((name, value.trim().to_owned()));
        }
    }
    tags
}

fn tag<'a>(tags: &'a [(String, String)], name: &str) -> Option<&'a str> {
    tags.iter().find(|(known, _)| known == name).map(|(_, value)| value.as_str())
}

fn is_version(tags: &[(String, String)], version: &str) -> bool {
    tag(tags, "v").is_some_and(|found| same(found, version))
}

/// `mailto:` with an address, or `https:` without a user name.
fn safe_report_uri(uri: &str) -> bool {
    let value = uri.trim();
    if starts(value, "mailto:") {
        let address = &value[7..];
        return address.contains('@') && !address.chars().any(|c| c.is_whitespace() || c.is_control() || matches!(c, ';' | ','));
    }
    if !starts(value, "https://") {
        return false;
    }
    let authority = value[8..].split(['/', '\\', '?', '#']).next().unwrap_or("");
    let (user, host) = authority.rsplit_once('@').unwrap_or(("", authority));
    let (name, port) = match host.rfind(':').filter(|colon| !host[*colon..].contains(']')) {
        Some(colon) => (&host[..colon], &host[colon + 1..]),
        None => (host, ""),
    };
    let label = |label: &str| !label.is_empty() && label.chars().all(|c| c.is_alphanumeric() || matches!(c, '-' | '_'));
    let valid_name = (name.starts_with('[') && name.ends_with(']') && text::ip(name).is_some())
        || name.strip_suffix('.').unwrap_or(name).split('.').all(label);
    user.is_empty() && valid_name && (port.is_empty() || digits(port).is_some_and(|port| port <= 65535))
}

fn check_report_uris(value: &str, name: &str, issues: &mut Vec<String>) {
    let uris = report_uris(value);
    if uris.is_empty() {
        issues.push(format!("{name} has no report URI."));
    }
    for _ in uris.iter().filter(|uri| !safe_report_uri(uri)) {
        issues.push(format!("{name} contains an invalid report URI."));
    }
}

struct Options {
    mail_ip: Option<Ip>,
    selectors: Vec<String>,
    blocklists: Vec<String>,
}

fn options(args: &Value) -> Result<Options> {
    let given = |name| items(args, name).iter().filter_map(Value::as_str).filter(|value| !value.trim().is_empty());
    let mail_ip = optional(args, "mailIp").filter(|ip| !ip.trim().is_empty());
    Ok(Options {
        mail_ip: mail_ip.map(|ip| text::require_ip(ip, "IP address")).transpose()?,
        selectors: distinct(given("dkimSelectors").map(text::selector), MAX_SELECTORS)?,
        blocklists: distinct(given("dnsblZones").map(|zone| text::require_domain(zone, "DNSBL zone")), MAX_BLOCKLISTS)?,
    })
}

fn distinct(values: impl Iterator<Item = Result<String>>, maximum: usize) -> Result<Vec<String>> {
    let mut list = Vec::new();
    for value in values {
        if list.len() == maximum {
            break;
        }
        let value = value?;
        if !list.contains(&value) {
            list.push(value);
        }
    }
    Ok(list)
}

pub fn run(args: &Value) -> Step<Value> {
    let domain = text::require_domain(text_of(args, "domain"), "Domain")?;
    let options = options(args)?;
    let mut lookups = Lookups { steps: Steps::new(args), used: 0 };
    let mut checks = Vec::new();

    let spf = spf_checks(&domain, &mut lookups, &mut checks)?;
    let (dmarc, policy) = dmarc_check(&domain, &mut lookups, &mut checks)?;
    let dkim = dkim_check(&domain, &options.selectors, &mut lookups, &mut checks)?;
    let mta_sts = mta_sts_checks(&domain, args, &mut lookups, &mut checks)?;
    let tls_rpt = tls_rpt_check(&domain, &mut lookups, &mut checks)?;
    checks.push(caa_check(&domain, &mut lookups)?);
    checks.push(dnssec_check(&domain, &mut lookups)?);
    checks.push(ptr_check(options.mail_ip, &mut lookups)?);
    checks.push(blocklist_check(options.mail_ip, &options.blocklists, &mut lookups)?);
    if args["includeRdap"] != false {
        checks.push(rdap_check(&domain, args, &mut lookups.steps)?);
    }

    let present = [(spf.is_some(), "SPF"), (dmarc, "DMARC"), (dkim, "a usable DKIM key")];
    let missing: Vec<&str> = present.iter().filter(|(found, _)| !found).map(|(_, name)| *name).collect();
    let mut summary = if !missing.is_empty() {
        format!("Email authentication is incomplete; missing {}.", missing.join(", "))
    } else if policy.as_deref() == Some("none") {
        "SPF, DKIM and DMARC exist, but DMARC only monitors (p=none).".to_owned()
    } else {
        format!("SPF, DKIM and DMARC are present; DMARC policy is {}.", policy.as_deref().unwrap_or("unknown"))
    };
    summary.push_str(if mta_sts { " MTA-STS TXT is present." } else { " MTA-STS TXT is missing." });
    summary.push_str(if tls_rpt { " TLS-RPT is present." } else { " TLS-RPT is missing." });

    let checks: Vec<Value> = checks
        .into_iter()
        .map(|c| json!({ "check": c.name, "status": c.status, "severity": c.severity, "observed": c.observed, "expected": c.expected, "evidence": c.evidence }))
        .collect();
    Ok(json!({
        "domain": domain,
        "checkedAt": Utc::now().to_rfc3339_opts(SecondsFormat::Micros, false),
        "score": score(&checks),
        "checks": checks,
        "emailPosture": {
            "spfPresent": spf.is_some(),
            "spfLookupCount": spf.as_ref().map_or(0, |spf| spf.lookups.len()),
            "spfAllPolicy": spf.and_then(|spf| spf.all).map(|sign| format!("{sign}all")),
            "dmarcPresent": dmarc,
            "dmarcPolicy": policy,
            "dkimKeyFound": dkim,
            "dkimSelectors": options.selectors,
            "mtaStsPresent": mta_sts,
            "tlsRptPresent": tls_rpt,
            "summary": summary,
        },
    }))
}

/// 0-100 by severity. Unknown checks do not count and a warning earns half.
pub fn score(checks: &[Value]) -> i64 {
    let (mut total, mut earned) = (0.0_f64, 0.0);
    for check in checks.iter().filter(|check| check["status"] != UNKNOWN) {
        let weight = match text_of(check, "severity") {
            "Critical" => 4.0,
            "High" => 3.0,
            "Medium" => 2.0,
            _ => 1.0,
        };
        total += weight;
        earned += match text_of(check, "status") {
            PASS => weight,
            WARN => weight / 2.0,
            _ => 0.0,
        };
    }
    if total <= 0.0 { 0 } else { (100.0 * earned / total).round() as i64 }
}

fn spf_checks(domain: &str, lookups: &mut Lookups, checks: &mut Vec<Check>) -> Step<Option<spf::Spf>> {
    const NAME: &str = "SPF record count";
    let answer = lookups.one(domain, "TXT")?;
    if answer.broken() {
        checks.push(check(NAME, UNKNOWN, "High", "SPF lookup failed", "One v=spf1 TXT record", some(answer.failure())));
        return Ok(None);
    }
    let records = answer.records(|value| starts(value.trim_start(), "v=spf1"));
    let Some(record) = records.first() else {
        let why = "SPF authorizes sending infrastructure; without it receivers have no explicit sender policy.";
        checks.push(check(NAME, FAIL, "High", "No SPF record", "One v=spf1 TXT record", some(why)));
        return Ok(None);
    };
    let one = records.len() == 1;
    checks.push(check(
        NAME,
        if one { PASS } else { FAIL },
        "High",
        format!("{} SPF record(s)", records.len()),
        "Exactly one v=spf1 TXT record",
        (!one).then(|| "Multiple SPF records are invalid and produce unpredictable results.".to_owned()),
    ));

    let spf = spf::parse(record);
    let valid = spf.issues.is_empty();
    checks.push(check(
        "SPF syntax",
        if valid { PASS } else { FAIL },
        "High",
        if valid { "Record syntax is valid".to_owned() } else { format!("{} syntax issue(s)", spf.issues.len()) },
        "RFC 7208 mechanism and modifier syntax",
        unless_empty(&spf.issues),
    ));
    let few = spf.lookups.len() <= 10;
    checks.push(check(
        "SPF DNS lookups",
        if few { PASS } else { FAIL },
        "Medium",
        format!("{} DNS-querying term(s)", spf.lookups.len()),
        "At most 10 DNS-querying terms",
        (!few).then(|| "Includes, a, mx, ptr, exists and redirect each count toward the RFC 7208 limit.".to_owned()),
    ));
    checks.push(spf_voids(domain, &spf, lookups)?);

    let (status, observed) = match spf.all {
        Some('-') => (PASS, "-all (hard fail)"),
        Some('~') => (WARN, "~all (soft fail)"),
        Some('?') => (WARN, "?all (neutral)"),
        Some(_) => (FAIL, "+all (allows everyone)"),
        None => (FAIL, "No all mechanism"),
    };
    let advice = "An explicit -all is recommended; ~all and ?all are weaker, +all or no all is unsafe.";
    checks.push(check("SPF all policy", status, "High", observed, "-all at the end of the record", (status != PASS).then(|| advice.to_owned())));
    Ok(Some(spf))
}

fn spf_voids(domain: &str, spf: &spf::Spf, lookups: &mut Lookups) -> Step<Check> {
    let (mut voids, mut evaluated) = (0, 0);
    for (kind, target) in spf.lookups.iter().take(MAX_SPF_EVALUATIONS) {
        let record = match kind {
            Kind::Include | Kind::Redirect => "TXT",
            Kind::Mx => "MX",
            Kind::Exists | Kind::A => "A",
            Kind::Ptr => continue,
        };
        let target = target.as_deref().unwrap_or(domain);
        if target.contains('%') || !queryable(target) {
            continue;
        }
        let answer = lookups.one(target, record)?;
        if !answer.broken() {
            evaluated += 1;
            voids += usize::from(answer.empty());
        }
    }
    let unknown = spf.lookups.len() - evaluated;
    let status = if voids > 2 {
        FAIL
    } else if unknown > 0 {
        UNKNOWN
    } else {
        PASS
    };
    Ok(check(
        "SPF void lookups",
        status,
        "Low",
        format!("{voids} void lookup(s) in {evaluated} evaluated"),
        "At most 2 void DNS lookups",
        (unknown > 0).then(|| format!("{unknown} lookup(s) could not be evaluated (timeout or error).")),
    ))
}

fn dmarc_check(domain: &str, lookups: &mut Lookups, checks: &mut Vec<Check>) -> Step<(bool, Option<String>)> {
    const NAME: &str = "DMARC";
    const EXPECTED: &str = "v=DMARC1 record with p=quarantine or p=reject";
    let answer = lookups.one(format!("_dmarc.{domain}"), "TXT")?;
    if answer.broken() {
        checks.push(check(NAME, UNKNOWN, "High", "DMARC lookup failed", EXPECTED, some(answer.failure())));
        return Ok((false, None));
    }
    let records = answer.records(|value| {
        let value = value.trim_start();
        starts(value, "v=DMARC1") && matches!(value.as_bytes().get(8), None | Some(b';' | b' ' | b'\t'))
    });
    let Some(record) = records.first() else {
        let why = "A DMARC record tells receivers how to handle mail that fails SPF and DKIM alignment.";
        checks.push(check(NAME, FAIL, "High", "No DMARC record", EXPECTED, some(why)));
        return Ok((false, None));
    };

    let mut issues = Vec::new();
    if records.len() > 1 {
        issues.push("Multiple DMARC records are present.".to_owned());
    }
    let tags = tags(record, &mut issues);
    let first = record.split(';').map(str::trim).find(|part| !part.is_empty()).unwrap_or("");
    if !first.split_once('=').is_some_and(|(name, value)| same(name.trim(), "v") && same(value.trim(), "DMARC1")) {
        issues.push("v=DMARC1 must be the first tag.".to_owned());
    }
    if !is_version(&tags, "DMARC1") {
        issues.push("v must be DMARC1.".to_owned());
    }
    let policy = tag(&tags, "p").map(lower);
    let is_policy = |value: &str| matches!(value, "none" | "quarantine" | "reject");
    match &policy {
        None => issues.push("Required p tag is missing.".to_owned()),
        Some(policy) if !is_policy(policy) => issues.push(format!("Invalid p value '{}'.", shorten(policy, 24))),
        Some(_) => {}
    }
    let mut require = |name: &str, valid: &dyn Fn(&str) -> bool, message: &str| {
        if tag(&tags, name).is_some_and(|value| !valid(value)) {
            issues.push(format!("{name} {message}"));
        }
    };
    let policy_tag = |value: &str| is_policy(&lower(value));
    require("sp", &policy_tag, "must be none, quarantine or reject.");
    require("np", &policy_tag, "must be none, quarantine or reject.");
    require("pct", &|value| digits(value).is_some_and(|percent| percent <= 100), "must be an integer from 0 to 100.");
    require("adkim", &|value| matches!(value, "r" | "s"), "must be r or s.");
    require("aspf", &|value| matches!(value, "r" | "s"), "must be r or s.");
    require("ri", &|value| digits(value).is_some(), "must be a non-negative integer.");
    let listed = |value: &str, valid: &dyn Fn(&str) -> bool| {
        let mut parts = value.split(':').filter(|part| !part.is_empty()).peekable();
        parts.peek().is_some() && parts.all(valid)
    };
    require("fo", &|value| listed(value, &|option| matches!(option, "0" | "1" | "d" | "s")), "must contain 0, 1, d or s options.");
    require("rf", &|value| listed(value, &is_token), "must be a colon-separated token list.");
    for name in ["rua", "ruf"] {
        if let Some(value) = tag(&tags, name) {
            check_report_uris(value, name, &mut issues);
        }
    }
    for name in ["t", "psd"] {
        if tag(&tags, name).is_some_and(|value| !matches!(value, "y" | "n")) {
            issues.push(format!("{name} must be y or n."));
        }
    }
    const KNOWN: [&str; 14] = ["v", "p", "sp", "np", "pct", "rua", "ruf", "fo", "rf", "ri", "adkim", "aspf", "t", "psd"];
    let unknown = tags.iter().filter(|(name, _)| !KNOWN.contains(&name.as_str()));
    let warnings: Vec<String> = unknown.map(|(name, _)| format!("Unknown tag '{}' is ignored.", shorten(name, 32))).collect();

    let monitoring = policy.as_deref() == Some("none");
    let status = if !issues.is_empty() {
        FAIL
    } else if !warnings.is_empty() || monitoring {
        WARN
    } else {
        PASS
    };
    let notes = [issues, warnings].concat();
    let evidence = unless_empty(&notes).unwrap_or_else(|| {
        let text = if monitoring {
            "p=none only monitors; messages are not quarantined or rejected."
        } else {
            "pct, rf and ri are deliberately ignored for the policy decision."
        };
        text.to_owned()
    });
    let observed = policy.as_ref().map_or("p missing".to_owned(), |policy| format!("p={policy}"));
    checks.push(check(NAME, status, "High", observed, EXPECTED, Some(evidence)));
    Ok((true, policy))
}

fn dkim_check(domain: &str, selectors: &[String], lookups: &mut Lookups, checks: &mut Vec<Check>) -> Step<bool> {
    const NAME: &str = "DKIM";
    if selectors.is_empty() {
        checks.push(check(NAME, UNKNOWN, "Low", "No selectors configured", "At least one DKIM selector supplied", None));
        return Ok(false);
    }
    let answers = lookups.all(selectors.iter().map(|selector| query(format!("{selector}._domainkey.{domain}"), "TXT")).collect())?;
    let keys: Vec<_> = answers.iter().map(dkim_key).collect();
    let any = |wanted: &str| keys.iter().any(|(status, _)| *status == wanted);
    let status = [FAIL, WARN, PASS].into_iter().find(|status| any(status)).unwrap_or(UNKNOWN);
    let usable = keys.iter().filter(|(status, _)| matches!(*status, PASS | WARN)).count();
    let details: Vec<String> = selectors.iter().zip(&keys).map(|(selector, (_, detail))| format!("{selector}: {detail}")).collect();
    let mut details = details.join("; ");
    if usable == 0 {
        details.push_str(". Absence at the configured selector(s) is not proof that no DKIM key exists.");
    } else if any(UNKNOWN) {
        details.push_str(". Some selector lookups were inconclusive.");
    }
    let severity = match status {
        FAIL => "High",
        UNKNOWN => "Low",
        _ => "Medium",
    };
    let observed = format!("{usable}/{} selector(s) returned a key", selectors.len());
    checks.push(check(NAME, status, severity, observed, "At least one usable DKIM key for a configured selector", Some(details)));
    Ok(usable > 0)
}

fn dkim_key(answer: &Answer) -> (&'static str, String) {
    if answer.broken() {
        return (UNKNOWN, format!("lookup failed ({})", answer.failure()));
    }
    let records = answer.records(|value| starts(value.trim_start(), "v=DKIM1") || (has(value, "p=") && has(value, "k=")));
    let Some(record) = records.first() else { return (UNKNOWN, "no key record".to_owned()) };
    let mut issues = Vec::new();
    let tags = tags(record, &mut issues);
    if records.len() > 1 {
        issues.push("multiple key records".to_owned());
    }
    if tag(&tags, "v").is_some_and(|version| !same(version, "DKIM1")) {
        return (FAIL, "v is not DKIM1".to_owned());
    }
    let kind = lower(tag(&tags, "k").unwrap_or("rsa"));
    let key = match tag(&tags, "p") {
        None => return (FAIL, "missing p tag".to_owned()),
        Some("") => return (FAIL, "revoked (empty p)".to_owned()),
        Some(key) => key.split_whitespace().collect::<String>(),
    };
    let Some(key) = unbase64(&key) else {
        return (WARN, format!("k={}; public key is not valid base64", shorten(&kind, 16)));
    };
    if !issues.is_empty() {
        return (WARN, format!("k={}; {}", shorten(&kind, 16), shorten(&issues.join(", "), 120)));
    }
    match kind.as_str() {
        "rsa" => match rsa_bits(&key) {
            None => (WARN, "k=rsa; public key is present but the RSA key could not be parsed".to_owned()),
            Some(bits @ ..1024) => (FAIL, format!("k=rsa; {bits}-bit key is below 1024 bits")),
            Some(bits @ ..2048) => (WARN, format!("k=rsa; {bits}-bit key is weaker than 2048 bits")),
            Some(bits) => (PASS, format!("k=rsa; {bits}-bit key")),
        },
        "ed25519" if key.len() == 32 => (PASS, "k=ed25519; 32-byte public key".to_owned()),
        "ed25519" => (WARN, format!("k=ed25519; unexpected key length {}", key.len())),
        _ => (WARN, format!("unknown key type '{}'", shorten(&kind, 24))),
    }
}

/// Size of the modulus in a DER SubjectPublicKeyInfo.
fn rsa_bits(key: &[u8]) -> Option<usize> {
    let mut outer = key;
    let mut info = der(&mut outer, 0x30)?;
    der(&mut info, 0x30)?;
    let mut rsa = der(&mut info, 0x03)?.strip_prefix(&[0])?;
    let mut numbers = der(&mut rsa, 0x30)?;
    let modulus = der(&mut numbers, 0x02)?;
    let start = modulus.iter().position(|b| *b != 0)?;
    Some((modulus.len() - start) * 8 - modulus[start].leading_zeros() as usize)
}

/// Takes one DER element with this tag off the front.
fn der<'a>(data: &mut &'a [u8], tag: u8) -> Option<&'a [u8]> {
    let (&[found, first], mut rest) = data.split_first_chunk::<2>()?;
    if found != tag {
        return None;
    }
    let mut length = usize::from(first);
    if first & 0x80 != 0 {
        let count = usize::from(first & 0x7f);
        if !(1..=3).contains(&count) || rest.len() < count {
            return None;
        }
        length = rest[..count].iter().fold(0, |length, b| length << 8 | usize::from(*b));
        rest = &rest[count..];
    }
    let (value, after) = rest.split_at_checked(length)?;
    *data = after;
    Some(value)
}

fn seconds(args: &Value) -> i64 {
    (args["timeoutSeconds"].as_f64().unwrap_or(0.0) + 0.5).floor() as i64
}

fn mta_sts_checks(domain: &str, args: &Value, lookups: &mut Lookups, checks: &mut Vec<Check>) -> Step<bool> {
    const NAME: &str = "MTA-STS";
    let answer = lookups.one(format!("_mta-sts.{domain}"), "TXT")?;
    if answer.broken() {
        checks.push(check(NAME, UNKNOWN, "Low", "MTA-STS lookup failed", "v=STSv1 TXT record", some(answer.failure())));
        return Ok(false);
    }
    let records = answer.records(|value| starts(value.trim_start(), "v=STSv1"));
    let Some(record) = records.first() else {
        let why = "MTA-STS is optional but protects inbound SMTP with authenticated TLS policies.";
        checks.push(check(NAME, WARN, "Low", "No MTA-STS TXT record", "v=STSv1 TXT record at _mta-sts", some(why)));
        return Ok(false);
    };
    let mut issues = Vec::new();
    let tags = tags(record, &mut issues);
    if records.len() > 1 {
        issues.push("Multiple MTA-STS TXT records are present.".to_owned());
    }
    if !is_version(&tags, "STSv1") {
        issues.push("v must be STSv1.".to_owned());
    }
    if !tag(&tags, "id").is_some_and(|id| (1..=32).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric())) {
        issues.push("id must be 1-32 ASCII alphanumeric characters.".to_owned());
    }
    checks.push(check(
        NAME,
        if issues.is_empty() { PASS } else { WARN },
        "Low",
        format!("{} MTA-STS record(s)", records.len()),
        "Exactly one v=STSv1 record with a valid id",
        unless_empty(&issues),
    ));
    let reply = lookups.steps.fetch(json!({
        "url": format!("https://mta-sts.{domain}/.well-known/mta-sts.txt"),
        "accept": ["text/plain"],
        "maxBytes": POLICY_BYTES,
    }))?;
    checks.push(mta_sts_policy(reply, seconds(args)));
    Ok(true)
}

fn mta_sts_policy(reply: &Value, seconds: i64) -> Check {
    const USABLE: &str = "HTTPS policy with version, mode and max_age";
    let unknown = |observed: String, expected: &str, evidence| check("MTA-STS policy", UNKNOWN, "Medium", observed, expected, evidence);
    if reply["timedOut"] == true {
        return unknown("Policy request timed out".to_owned(), USABLE, Some(format!("No response within {seconds} seconds.")));
    }
    if let Some(message) = optional(reply, "failed") {
        return unknown("Policy request failed".to_owned(), USABLE, some(message));
    }
    if reply["tooLarge"] == true {
        return unknown("Policy exceeded 64 KiB".to_owned(), "Policy no larger than 64 KiB", some("Oversized responses are not parsed."));
    }
    let Some(status) = reply["status"].as_i64() else {
        return unknown("Policy response could not be read".to_owned(), USABLE, None);
    };
    if is_redirect(status) {
        return unknown(format!("HTTP {status} redirect"), "HTTPS policy served directly", some("MTA-STS policy redirects are not followed."));
    }
    if !is_success(status) {
        return unknown(format!("HTTP {status}"), USABLE, some("The policy endpoint did not return a usable response."));
    }

    let mut errors: Vec<String> = Vec::new();
    let mut error = |text: &str| errors.push(text.to_owned());
    let (mut version, mut mode, mut max_age, mut mx) = (None, None, None, 0);
    for line in text_of(reply, "body").split('\n').map(str::trim).filter(|line| !line.is_empty() && !line.starts_with('#')) {
        let Some((name, value)) = line.split_once(':').filter(|(name, _)| !name.is_empty()) else {
            error("Malformed policy line.");
            continue;
        };
        let value = value.trim();
        match lower(name.trim()).as_str() {
            "version" => {
                if version.replace(value).is_some() {
                    error("Duplicate version.");
                }
            }
            "mode" => {
                if mode.replace(lower(value)).is_some() {
                    error("Duplicate mode.");
                }
            }
            "max_age" => {
                if max_age.is_some() {
                    error("Duplicate max_age.");
                }
                match digits(value).filter(|age| *age <= 31_557_600) {
                    Some(age) => max_age = Some(age),
                    None => error("max_age must be 0-31557600 seconds."),
                }
            }
            "mx" if text::domain(value).is_some() => mx += 1,
            "mx" => error("Policy contains an invalid MX host."),
            _ => {}
        }
    }
    if !version.is_some_and(|version| same(version, "STSv1")) {
        error("version must be STSv1.");
    }
    if !matches!(mode.as_deref(), Some("enforce" | "testing" | "none")) {
        error("mode must be enforce, testing or none.");
    }
    if max_age.is_none() {
        error("max_age is required.");
    }
    if !matches!(mode.as_deref(), None | Some("none")) && mx == 0 {
        error("At least one mx host is required for this mode.");
    }
    let enforcing = mode.as_deref() == Some("enforce");
    let (status, evidence) = match (errors.is_empty(), enforcing) {
        (false, _) => (FAIL, join(&errors)),
        (true, true) => (PASS, "Policy is served over HTTPS and enforces MTA-STS.".to_owned()),
        (true, false) => (WARN, "Policy is valid but not enforcing.".to_owned()),
    };
    let age = max_age.map_or("missing".to_owned(), |age| age.to_string());
    let observed = format!("mode={}; max_age={age}; mx={mx}", mode.as_deref().unwrap_or("missing"));
    check("MTA-STS policy", status, "Medium", observed, "version STSv1, mode enforce, max_age and at least one mx", Some(evidence))
}

fn tls_rpt_check(domain: &str, lookups: &mut Lookups, checks: &mut Vec<Check>) -> Step<bool> {
    const NAME: &str = "TLS-RPT";
    const EXPECTED: &str = "v=TLSRPTv1 TXT record with rua";
    let answer = lookups.one(format!("_smtp._tls.{domain}"), "TXT")?;
    if answer.broken() {
        checks.push(check(NAME, UNKNOWN, "Low", "TLS-RPT lookup failed", EXPECTED, some(answer.failure())));
        return Ok(false);
    }
    let records = answer.records(|value| starts(value.trim_start(), "v=TLSRPTv1"));
    let Some(record) = records.first() else {
        let why = "TLS-RPT is optional; it reports TLS failures to the domain owner.";
        checks.push(check(NAME, WARN, "Low", "No TLS-RPT record", EXPECTED, some(why)));
        return Ok(false);
    };
    let mut issues = Vec::new();
    let tags = tags(record, &mut issues);
    if records.len() > 1 {
        issues.push("Multiple TLS-RPT records are present.".to_owned());
    }
    if !is_version(&tags, "TLSRPTv1") {
        issues.push("v must be TLSRPTv1.".to_owned());
    }
    match tag(&tags, "rua") {
        Some(value) => check_report_uris(value, "rua", &mut issues),
        None => issues.push("rua tag is missing.".to_owned()),
    }
    let observed = if records.len() == 1 { "TLS-RPT record present".to_owned() } else { format!("{} TLS-RPT records", records.len()) };
    let evidence = unless_empty(&issues).unwrap_or_else(|| "Report URIs are recorded only; nothing is fetched or sent.".to_owned());
    let status = if issues.is_empty() { PASS } else { WARN };
    checks.push(check(NAME, status, "Low", observed, "Exactly one v=TLSRPTv1 record with valid rua", Some(evidence)));
    Ok(true)
}

/// Flags, lower-case tag and value of `0 issue "ca.example"`.
fn caa_parts(data: &str) -> Option<(i64, String, String)> {
    let (flags, rest) = data.trim().split_once(' ')?;
    let (tag, value) = rest.trim_start_matches(' ').split_once(' ')?;
    let flags = digits(flags).filter(|flags| *flags <= i64::from(i32::MAX))?;
    let tag = lower(tag.trim());
    (!tag.is_empty()).then(|| (flags, tag, txt(value.trim_start_matches(' ')).trim().to_owned()))
}

fn caa_check(domain: &str, lookups: &mut Lookups) -> Step<Check> {
    const EXPECTED: &str = "CAA issue or issuewild record";
    let mut failures = Vec::new();
    let mut found = None;
    // The closest name with a CAA record decides.
    let parents = domain.match_indices('.').map(|(dot, _)| &domain[dot + 1..]);
    for owner in std::iter::once(domain).chain(parents) {
        let answer = lookups.one(owner, "CAA")?;
        if answer.broken() {
            failures.push(format!("{owner}: {}", answer.failure()));
            continue;
        }
        let records: Vec<String> = answer.of_type("CAA").map(str::to_owned).collect();
        if !records.is_empty() {
            found = Some((owner, records));
            break;
        }
    }
    let Some((owner, records)) = found else {
        return Ok(if failures.is_empty() {
            let why = "Without CAA any public CA may issue certificates for this domain.";
            check(CAA, WARN, "Medium", "No CAA record in the domain hierarchy", EXPECTED, some(why))
        } else {
            check(CAA, UNKNOWN, "Medium", "CAA lookup failed", EXPECTED, Some(join(&failures)))
        });
    };

    let (mut issues, mut issue, mut wildcard, mut reports) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for data in &records {
        let Some((flags, tag, value)) = caa_parts(data) else {
            issues.push("Malformed CAA record.".to_owned());
            continue;
        };
        if flags > 255 {
            issues.push("CAA flags are out of range.".to_owned());
        }
        if flags != 0 {
            issues.push(format!("CAA {tag} record has the critical flag set."));
        }
        match tag.as_str() {
            "issue" | "issuewild" => {
                let list = if tag == "issue" { &mut issue } else { &mut wildcard };
                match value.split(';').next().unwrap_or("").trim() {
                    "" => list.push("(deny all)".to_owned()),
                    issuer => match text::domain(issuer) {
                        Some(issuer) => list.push(issuer),
                        None => issues.push(format!("Invalid CAA issuer '{}'.", shorten(issuer, 48))),
                    },
                }
            }
            "iodef" => {
                if !safe_report_uri(&value) {
                    issues.push("CAA iodef URI is invalid.".to_owned());
                }
                reports.push(value);
            }
            _ => issues.push(format!("Unknown CAA tag '{}'.", shorten(&tag, 24))),
        }
    }
    let restricted = !(issue.is_empty() && wildcard.is_empty());
    let evidence = if !reports.is_empty() {
        format!("iodef={}. iodef values are reported only and never fetched. {}", reports.join(","), join(&issues)).trim().to_owned()
    } else {
        unless_empty(&issues).unwrap_or_else(|| "CAA records restrict which public CAs may issue certificates.".to_owned())
    };
    Ok(check(
        CAA,
        if restricted && issues.is_empty() { PASS } else { WARN },
        "Medium",
        format!("CAA at {owner}; issue={}; issuewild={}", issue.join(","), wildcard.join(",")),
        "CAA issue or issuewild record in the domain hierarchy",
        Some(evidence),
    ))
}

fn dnssec_check(domain: &str, lookups: &mut Lookups) -> Step<Check> {
    let answers = lookups.all(vec![query(domain, "DS"), query(domain, "DNSKEY")])?;
    let presence: Vec<&str> = answers
        .iter()
        .zip(["DS", "DNSKEY"])
        .map(|(answer, kind)| match (answer.broken(), answer.of_type(kind).next()) {
            (true, _) => "unknown",
            (false, Some(_)) => "present",
            (false, None) => "absent",
        })
        .collect();
    let resolved: Vec<bool> = answers.iter().filter(|answer| !answer.broken()).map(|answer| answer.authenticated).collect();
    let authenticated = resolved.contains(&true);
    let (status, evidence) = if presence.contains(&"unknown") {
        (UNKNOWN, "At least one DNSSEC lookup failed; presence could not be determined. No cryptographic chain validation was performed.")
    } else if presence == ["present"; 2] && authenticated {
        (PASS, "DS and DNSKEY are present and the resolver set the AD flag. Presence and AD only; no cryptographic chain validation was performed.")
    } else {
        (WARN, "DS/DNSKEY presence and the AD flag are reported only; no cryptographic chain validation was performed.")
    };
    let flag = if resolved.is_empty() { "unknown".to_owned() } else { authenticated.to_string() };
    let observed = format!("DS={}; DNSKEY={}; AD={flag}", presence[0], presence[1]);
    Ok(check(DNSSEC, status, "Medium", observed, "DS and DNSKEY present with AD set by the resolver", some(evidence)))
}

fn ptr_check(mail_ip: Option<Ip>, lookups: &mut Lookups) -> Step<Check> {
    const NAME: &str = "PTR";
    let Some(address) = mail_ip else {
        return Ok(check(NAME, UNKNOWN, "Low", "Not evaluated (no mail IP)", "PTR that resolves back to the mail IP", None));
    };
    let expected = format!("PTR for {address} that forward-confirms");
    let answer = lookups.one(text::reverse_name(address), "PTR")?;
    if answer.broken() {
        return Ok(check(NAME, UNKNOWN, "Medium", "PTR lookup failed", expected, some(answer.failure())));
    }
    let names = answer.of_type("PTR").map(|name| lower(name.trim().trim_end_matches('.')));
    let names: Vec<String> = names.filter(|name| queryable(name)).take(MAX_PTR_NAMES).collect();
    if names.is_empty() {
        let why = "Mail servers commonly reject or penalize connections without reverse DNS.";
        return Ok(check(NAME, FAIL, "Medium", "No PTR record", expected, some(why)));
    }
    let kind = address.record_type();
    let forwards = lookups.all(names.iter().map(|name| query(name.as_str(), kind)).collect())?;
    let matches: Vec<Option<bool>> = forwards
        .iter()
        .map(|answer| (!answer.broken()).then(|| answer.of_type(kind).any(|data| text::ip(data.trim()) == Some(address))))
        .collect();
    let details: Vec<String> = names
        .iter()
        .zip(&matches)
        .map(|(name, matched)| match matched {
            Some(matched) => format!("{name}: forward match={}", if *matched { "True" } else { "False" }),
            None => format!("{name}: forward lookup failed"),
        })
        .collect();
    let details = details.join("; ");
    let confirmed = matches.contains(&Some(true));
    let (status, evidence) = if confirmed {
        (PASS, format!("{details}. PTR matches the supplied mail IP."))
    } else if matches.iter().any(Option::is_some) {
        (FAIL, format!("{details}. The PTR name does not resolve back to {address}."))
    } else {
        (UNKNOWN, format!("{details}. Forward confirmation could not be completed."))
    };
    let observed = format!("{} PTR; forward-confirmed={}", names.len(), if confirmed { "yes" } else { "no" });
    Ok(check(NAME, status, "Medium", observed, format!("PTR name resolves back to {address}"), Some(evidence)))
}

fn blocklist_check(mail_ip: Option<Ip>, zones: &[String], lookups: &mut Lookups) -> Step<Check> {
    let skipped = |observed: &str, expected: &str| Ok(check("DNSBL", UNKNOWN, "Low", observed, expected, None));
    let Some(address) = mail_ip else {
        return skipped("Not evaluated (no mail IP)", "No listing on configured DNSBL zones");
    };
    if zones.is_empty() {
        return skipped("No DNSBL zones configured", "At least one DNSBL zone");
    }
    let Ip::V4(v4) = address else {
        return skipped("Not evaluated (IPv6 mail IP)", "No listing on configured IPv4 DNSBL zones");
    };
    let [a, b, c, d] = v4.octets();
    let answers = lookups.all(zones.iter().map(|zone| query(format!("{d}.{c}.{b}.{a}.{zone}"), "A")).collect())?;
    let results: Vec<_> = answers.iter().map(blocklist_state).collect();
    let count = |wanted: &str| results.iter().filter(|(state, _)| *state == wanted).count();
    let (listed, unknown, clean) = (count(FAIL), count(UNKNOWN), count(PASS));
    let status = if listed > 0 {
        FAIL
    } else if unknown > 0 {
        UNKNOWN
    } else {
        PASS
    };
    let details: Vec<String> = zones.iter().zip(&results).map(|(zone, (_, detail))| format!("{zone}: {detail}")).collect();
    let observed = format!("{} zone(s): {listed} listed, {unknown} unknown/error, {clean} clean", zones.len());
    Ok(check("DNSBL", status, "High", observed, "Not listed on configured DNSBL zones", Some(details.join("; "))))
}

fn blocklist_state(answer: &Answer) -> (&'static str, String) {
    if answer.broken() {
        return (UNKNOWN, format!("lookup failed ({})", answer.failure()));
    }
    if answer.empty() {
        return (PASS, "not listed (NXDOMAIN/NODATA)".to_owned());
    }
    let (mut listed, mut error, mut codes) = (false, false, Vec::new());
    for data in answer.of_type("A") {
        let Some(Ip::V4(code)) = text::ip(data.trim()) else {
            error = true;
            continue;
        };
        codes.push(code.to_string());
        // 127.255.255.x means the list refused the question, not that the address is listed.
        match code.octets() {
            [127, 255, 255, 252 | 254 | 255] => error = true,
            [127, ..] => listed = true,
            _ => error = true,
        }
    }
    let codes = codes.join(",");
    if codes.is_empty() {
        (UNKNOWN, "unexpected non-address answer".to_owned())
    } else if listed {
        (FAIL, format!("listed as {codes}"))
    } else if error {
        (UNKNOWN, format!("zone returned {codes} (error/unknown code)"))
    } else {
        (PASS, "not listed".to_owned())
    }
}

fn rdap_check(domain: &str, args: &Value, steps: &mut Steps) -> Step<Check> {
    let unknown = |observed: &str, evidence: &str| check("RDAP", UNKNOWN, "High", observed, "Registration expiration published by RDAP", some(evidence));
    let too_many = unknown("Too many RDAP redirects", "Redirect limit is 3.");
    let (mut url, mut base) = (format!("https://rdap.org/domain/{}", escape(domain)), None);
    for hop in 0..=MAX_REDIRECTS {
        let reply = steps.fetch(json!({
            "url": url,
            "base": base,
            "accept": ["application/rdap+json", "application/json"],
            "maxBytes": RDAP_BYTES,
            "sameDeadline": hop > 0,
        }))?;
        if reply["timedOut"] == true {
            return Ok(unknown("RDAP request timed out", &format!("No response within {} seconds.", seconds(args))));
        }
        if let Some(message) = optional(reply, "failed") {
            return Ok(unknown("RDAP request failed", message));
        }
        if reply["tooLarge"] == true {
            return Ok(unknown("RDAP response exceeded 1 MiB", "Response size is capped."));
        }
        if reply["blocked"].is_string() {
            return Ok(unknown("RDAP redirect blocked", "Only absolute HTTPS redirects are followed."));
        }
        let Some(status) = reply["status"].as_i64() else {
            return Ok(unknown("RDAP response could not be read", "Registration data was unavailable."));
        };
        if is_redirect(status) {
            if hop == MAX_REDIRECTS {
                break;
            }
            let Some(target) = optional(reply, "location") else {
                return Ok(unknown("RDAP redirect blocked", "Only absolute HTTPS redirects are followed."));
            };
            (url, base) = (target.to_owned(), optional(reply, "url").map(str::to_owned));
            continue;
        }
        if !is_success(status) {
            return Ok(unknown(&format!("HTTP {status}"), "RDAP did not return a usable registration record."));
        }
        return Ok(match serde_json::from_str::<Value>(text_of(reply, "body")) {
            Err(_) => unknown("Invalid RDAP JSON", "Registration data was unavailable."),
            Ok(root) if !root.is_object() => unknown("Invalid RDAP response", "Registration data was unavailable."),
            Ok(root) => rdap_result(domain, &root),
        });
    }
    Ok(too_many)
}

/// A member by name, ignoring case.
fn member<'a>(value: &'a Value, name: &str) -> &'a Value {
    value.as_object().and_then(|map| map.iter().find(|(key, _)| same(key, name))).map_or(&Value::Null, |(_, value)| value)
}

fn rdap_result(domain: &str, root: &Value) -> Check {
    let list = |name| member(root, name).as_array().map_or(&[][..], Vec::as_slice);
    let states: Vec<&str> = list("status").iter().filter_map(Value::as_str).filter(|state| !state.is_empty()).collect();
    let evidence = if states.is_empty() { "RDAP status was not published.".to_owned() } else { format!("RDAP status: {}.", states.join(", ")) };
    let expires = list("events")
        .iter()
        .filter(|event| member(event, "eventAction").as_str().is_some_and(|action| same(action, "expiration")))
        .find_map(|event| acme_date(&text::upper(member(event, "eventDate").as_str()?)))
        .and_then(|seconds| DateTime::from_timestamp(seconds, 0));
    let Some(expires) = expires else {
        return check("RDAP", UNKNOWN, "High", format!("{domain}: expiration not published"), "Registration expiration published by RDAP", Some(evidence));
    };
    let days = (expires - Utc::now()).num_milliseconds() as f64 / 86_400_000.0;
    let status = if days < 0.0 {
        FAIL
    } else if days < 30.0 {
        WARN
    } else {
        PASS
    };
    let observed = format!("expires {} ({} day(s))", expires.format("%Y-%m-%d"), days.floor() as i64);
    check("RDAP", status, "High", observed, "Registration expiration published and more than 30 days away", Some(evidence))
}

/// The short record of an audit that is kept as history.
pub fn summary(args: &Value) -> Value {
    let audit = &args["audit"];
    let checks = items(audit, "checks");
    let count = |status: &str| checks.iter().filter(|check| check["status"] == status).count();
    let find = |name: &str| checks.iter().find(|check| same(text_of(check, "check"), name));
    let email = &audit["emailPosture"];
    super::object(json!({
        "domain": lower(text_of(audit, "domain").trim().trim_end_matches('.')),
        "checkedAt": audit["checkedAt"],
        "score": audit["score"],
        "passCount": count(PASS),
        "warnCount": count(WARN),
        "failCount": count(FAIL),
        "unknownCount": count(UNKNOWN),
        "caaPresent": find(CAA).map(|check| matches!(text_of(check, "status"), PASS | WARN)),
        "dnssec": find(DNSSEC).map(|check| format!("{}: {}", text_of(check, "status"), text_of(check, "observed"))),
        "dmarcPolicy": email["dmarcPolicy"],
        "spfPresent": email["spfPresent"],
        "dkimFound": email["dkimKeyFound"],
        "mtaStsPresent": email["mtaStsPresent"],
        "tlsRptPresent": email["tlsRptPresent"],
    }))
}
