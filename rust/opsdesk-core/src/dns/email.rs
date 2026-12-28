//! Quick reading of SPF, DMARC and DKIM records for the zone view. `audit` does the full check.

use std::sync::LazyLock;

use regex::Regex;
use serde_json::{Value, json};

use super::text::{cut, list, lower, same};
use crate::text::unbase64;

static SPF: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)^v=spf1(?:\s|$)").unwrap());
static DMARC: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)^v=DMARC1(?:\s|;|$)").unwrap());
static DKIM: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)(?:^|;)\s*v=DKIM1(?:;|\s|$)").unwrap());

pub fn unquote(value: &str) -> &str {
    let text = value.trim();
    if text.len() >= 2 && text.starts_with('"') && text.ends_with('"') { &text[1..text.len() - 1] } else { text }
}

pub struct Spf {
    pub count: usize,
    pub lookups: usize,
    pub all: String,
    state: &'static str,
}

impl Spf {
    pub fn json(&self) -> Value {
        json!({ "count": self.count, "lookups": self.lookups, "all": self.all, "state": self.state,
            "valid": self.count > 1 || (self.count == 1 && self.lookups <= 10) })
    }
}

pub fn spf<'a>(values: impl IntoIterator<Item = &'a str>) -> Spf {
    let mut records: Vec<&str> = Vec::new();
    for value in values.into_iter().map(unquote) {
        if SPF.is_match(value.trim()) && !records.iter().any(|known| same(known, value)) {
            records.push(value);
        }
    }
    let lookups = records.iter().map(|record| count_lookups(record)).max().unwrap_or(0);
    let state = match (records.len(), lookups) {
        (0, _) => "missing",
        (1, 0..=10) => "ok",
        (1, _) => "too many lookups",
        _ => "multiple",
    };
    Spf { count: records.len(), lookups, all: records.first().map_or(String::new(), |record| all_policy(record)), state }
}

fn terms(record: &str) -> impl Iterator<Item = String> {
    record.split(' ').filter(|term| !term.is_empty()).map(|term| lower(term.trim()))
}

fn count_lookups(record: &str) -> usize {
    const STARTS: [&str; 9] = ["include:", "+include:", "redirect=", "a:", "a/", "mx:", "mx/", "ptr", "exists:"];
    terms(record).filter(|term| term == "a" || term == "mx" || STARTS.iter().any(|start| term.starts_with(start))).count()
}

fn all_policy(record: &str) -> String {
    terms(record).find(|term| term.ends_with("all") && term.len() > 3).unwrap_or_default()
}

/// `name=value` parts. A later part replaces an earlier one with the same name.
pub fn tags(record: &str) -> Vec<(String, String)> {
    let mut tags: Vec<(String, String)> = Vec::new();
    for (name, value) in record.split(';').filter_map(|part| part.split_once('=')).filter(|(name, _)| !name.is_empty()) {
        match tags.iter_mut().find(|(known, _)| same(known, name.trim())) {
            Some(known) => known.1 = value.trim().to_owned(),
            None => tags.push((name.trim().to_owned(), value.trim().to_owned())),
        }
    }
    tags
}

pub fn tag<'a>(tags: &'a [(String, String)], name: &str) -> Option<&'a str> {
    tags.iter().find(|(known, _)| same(known, name)).map(|(_, value)| value.as_str())
}

/// The policies of the first DMARC record: `p` and `sp`, empty when not set.
pub fn dmarc<'a>(values: impl IntoIterator<Item = &'a str>) -> Option<(String, String)> {
    let record = values.into_iter().map(unquote).find(|value| DMARC.is_match(value.trim()))?;
    let tags = tags(record);
    let of = |name| tag(&tags, name).unwrap_or("").to_owned();
    Some((of("p"), of("sp")))
}

pub fn dmarc_json<'a>(values: impl IntoIterator<Item = &'a str>) -> Value {
    let found = dmarc(values);
    let state = match &found {
        None => "missing",
        Some((policy, _)) if matches!(policy.as_str(), "reject" | "quarantine") => "ok",
        Some(_) => "weak",
    };
    let present = found.is_some();
    let (policy, subdomain) = found.unwrap_or_default();
    json!({ "present": present, "policy": policy, "subdomainPolicy": subdomain, "state": state })
}

pub struct Dkim {
    pub present: bool,
    pub kind: String,
    pub bits: usize,
    pub state: &'static str,
}

impl Dkim {
    pub fn json(&self) -> Value {
        json!({ "present": self.present, "keyType": self.kind, "bits": self.bits, "state": self.state })
    }
}

pub fn dkim<'a>(values: impl IntoIterator<Item = &'a str>) -> Dkim {
    let Some(record) = values.into_iter().map(unquote).find(|value| DKIM.is_match(value)) else {
        return Dkim { present: false, kind: String::new(), bits: 0, state: "missing" };
    };
    let tags = tags(record);
    let kind = lower(tag(&tags, "k").unwrap_or("rsa"));
    let key = tag(&tags, "p").unwrap_or("").trim().replace([' ', '\n', '\r', '"', '\\'], "");
    let (bits, state) = if tag(&tags, "p").unwrap_or("").trim().is_empty() {
        (0, "revoked")
    } else if kind == "ed25519" {
        (256, "ok")
    } else {
        match unbase64(&key).map_or(0, |bytes| bytes.len() * 8) {
            0 => (0, "unknown"),
            bits @ 1..2048 => (bits, "weak"),
            bits => (bits, "ok"),
        }
    };
    Dkim { present: true, kind, bits, state }
}

/// Joins an answer's quoted parts and resolves `\"`, `\\` and `\DDD`.
pub fn txt(raw: &str) -> String {
    let text = raw.trim();
    if !text.starts_with('"') {
        return text.to_owned();
    }
    let mut result = String::new();
    let mut rest = text;
    loop {
        rest = rest.trim_start();
        let Some(quoted) = rest.strip_prefix('"') else {
            result.push_str(rest);
            return result;
        };
        rest = quoted;
        loop {
            let mut chars = rest.chars();
            match chars.next() {
                None => return result,
                Some('"') => {
                    rest = chars.as_str();
                    break;
                }
                Some('\\') if rest[1..].starts_with(['"', '\\']) => {
                    result.push(rest.as_bytes()[1] as char);
                    rest = &rest[2..];
                }
                Some('\\') if decimal_escape(rest).is_some() => {
                    result.extend(decimal_escape(rest));
                    rest = &rest[4..];
                }
                Some(c) => {
                    result.push(c);
                    rest = chars.as_str();
                }
            }
        }
    }
}

fn decimal_escape(text: &str) -> Option<char> {
    let digits = text.get(1..4).filter(|digits| digits.bytes().all(|b| b.is_ascii_digit()))?;
    digits.parse::<u8>().ok().map(char::from)
}

/// `text` cut to `maximum`, with dots when something is missing.
pub fn shorten(value: &str, maximum: usize) -> String {
    let short = cut(value, maximum);
    if short.len() == value.len() { value.to_owned() } else { format!("{short}...") }
}

pub fn report_uris(value: &str) -> Vec<&str> {
    list(value, ',')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn txt_joins_quoted_parts() {
        assert_eq!(txt(r#""v=spf1 " "-all""#), "v=spf1 -all");
        assert_eq!(txt(r#""a\"b\\c\100""#), r#"a"b\cd"#);
        assert_eq!(txt(r#""a\999""#), r"a\999");
        assert_eq!(txt(r#""open"#), "open");
        assert_eq!(txt(r#""a" b"#), "ab");
        assert_eq!(txt(r#""é\é""#), r"é\é");
    }
}
