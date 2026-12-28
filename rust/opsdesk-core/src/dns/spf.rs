//! Strict RFC 7208 syntax check of one SPF record.

use super::audit::queryable;
use super::email::shorten;
use super::text::{Ip, digits, ip, lower, same};

#[derive(Clone, Copy, PartialEq)]
pub enum Kind {
    Include,
    A,
    Mx,
    Ptr,
    Exists,
    Redirect,
}

#[derive(Default)]
pub struct Spf {
    pub issues: Vec<String>,
    /// Terms that cost a DNS query, with their domain when they name one.
    pub lookups: Vec<(Kind, Option<String>)>,
    /// `-`, `~`, `?` or `+` in front of `all`.
    pub all: Option<char>,
}

pub fn parse(record: &str) -> Spf {
    let mut spf = Spf::default();
    let mut terms = record.split([' ', '\t']).filter(|term| !term.is_empty());
    if !terms.next().is_some_and(|first| same(first, "v=spf1")) {
        spf.issues.push("Record does not start with v=spf1.".to_owned());
        return spf;
    }
    let mut redirected = false;
    for term in terms {
        if spf.all.is_some() {
            spf.issues.push("Mechanism follows all; all must be last.".to_owned());
            break;
        }
        match term.split_once('=') {
            Some((key, value)) if !key.is_empty() && !key.contains(':') => spf.modifier(term, &lower(key), value.trim(), &mut redirected),
            _ => spf.mechanism(term),
        }
    }
    spf
}

impl Spf {
    fn issue(&mut self, text: String) {
        self.issues.push(text);
    }

    fn check_domain(&mut self, target: &str, term: &str) {
        if !target.contains('%') && !queryable(target) {
            self.issue(format!("Invalid domain in '{}'.", shorten(term, 64)));
        }
    }

    fn modifier(&mut self, term: &str, key: &str, value: &str, redirected: &mut bool) {
        if !is_token(key) {
            return self.issue(format!("Invalid modifier name '{}'.", shorten(key, 32)));
        }
        if value.is_empty() {
            return self.issue(format!("Modifier '{key}' has an empty value."));
        }
        if key == "redirect" {
            if std::mem::replace(redirected, true) {
                self.issue("Duplicate redirect modifier.".to_owned());
            }
            self.check_domain(value, term);
            self.lookups.push((Kind::Redirect, Some(value.to_owned())));
        } else if key == "exp" {
            self.check_domain(value, term);
        }
    }

    fn mechanism(&mut self, term: &str) {
        let (qualifier, term) = match term.chars().next() {
            Some(sign @ ('+' | '-' | '~' | '?')) => (sign, &term[1..]),
            _ => ('+', term),
        };
        if term.is_empty() {
            return self.issue("Mechanism has no name.".to_owned());
        }
        let (name, rest) = term.split_at(term.find([':', '/']).unwrap_or(term.len()));
        match lower(name).as_str() {
            "all" => {
                if !rest.is_empty() {
                    self.issue("The all mechanism cannot have arguments.".to_owned());
                }
                self.all = Some(qualifier);
            }
            "include" => self.required(rest, "include", term, Kind::Include),
            "exists" => self.required(rest, "exists", term, Kind::Exists),
            "a" => self.address(rest, Kind::A, term),
            "mx" => self.address(rest, Kind::Mx, term),
            "ptr" => self.ptr(rest, term),
            family @ ("ip4" | "ip6") => {
                if let Some(network) = self.colon_target(rest, family)
                    && !is_network(&network, family == "ip4")
                {
                    self.issue(format!("Invalid CIDR '{}'.", shorten(&network, 48)));
                }
            }
            other => self.issue(format!("Unknown mechanism '{}'.", shorten(other, 32))),
        }
    }

    fn colon_target(&mut self, rest: &str, mechanism: &str) -> Option<String> {
        let target = rest.strip_prefix(':').filter(|target| !target.is_empty());
        let Some(target) = target else {
            self.issue(format!("Mechanism '{mechanism}' requires a domain after ':'."));
            return None;
        };
        if target.trim().is_empty() {
            self.issue(format!("Mechanism '{mechanism}' has an empty domain."));
            return None;
        }
        Some(target.trim().to_owned())
    }

    fn required(&mut self, rest: &str, mechanism: &str, term: &str, kind: Kind) {
        if let Some(target) = self.colon_target(rest, mechanism) {
            self.check_domain(&target, term);
            self.lookups.push((kind, Some(target)));
        }
    }

    fn optional_target(&mut self, target: &str, term: &str) -> Option<String> {
        let target = target.trim();
        if target.is_empty() {
            self.issue(format!("Mechanism '{term}' has an empty domain."));
            return None;
        }
        self.check_domain(target, term);
        Some(target.to_owned())
    }

    /// `a`, `a:domain`, `a/24`, `a:domain/24//64` and the same for `mx`.
    fn address(&mut self, rest: &str, kind: Kind, term: &str) {
        let (target, prefix) = match rest.strip_prefix(':') {
            Some(value) => {
                let (target, prefix) = value.split_at(value.find('/').unwrap_or(value.len()));
                let Some(target) = self.optional_target(target, term) else { return };
                (Some(target), prefix)
            }
            None => (None, rest),
        };
        if !valid_prefixes(prefix) {
            self.issue(format!("Invalid CIDR in '{}'.", shorten(term, 48)));
        }
        self.lookups.push((kind, target));
    }

    fn ptr(&mut self, rest: &str, term: &str) {
        let target = match rest.strip_prefix(':') {
            Some(target) => {
                let Some(target) = self.optional_target(target, term) else { return };
                Some(target)
            }
            None if rest.is_empty() => None,
            None => return self.issue(format!("Mechanism '{}' has invalid arguments.", shorten(term, 48))),
        };
        self.lookups.push((Kind::Ptr, target));
    }
}

fn is_network(text: &str, v4: bool) -> bool {
    let (address, prefix) = text.split_once('/').map_or((text, None), |(address, prefix)| (address, Some(prefix)));
    ip(address).is_some_and(|address| Ip::is_v4(address) == v4)
        && prefix.is_none_or(|prefix| digits(prefix).is_some_and(|bits| bits <= if v4 { 32 } else { 128 }))
}

/// `/24`, `/24//64` or `//64`; empty is fine.
fn valid_prefixes(text: &str) -> bool {
    if text.is_empty() {
        return true;
    }
    let only_v6 = text.starts_with("//");
    let numbers: Vec<&str> = text.split('/').filter(|part| !part.is_empty()).collect();
    let limits: &[i64] = if only_v6 { &[128] } else { &[32, 128] };
    !numbers.is_empty()
        && numbers.len() <= limits.len()
        && numbers.iter().zip(limits).all(|(number, limit)| digits(number).is_some_and(|bits| bits <= *limit))
}

pub fn is_token(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terms_and_limits() {
        let good = parse("v=spf1 a mx:example.com/24//64 a//64 ip4:192.0.2.0/24 ip6:2001:db8::/32 include:%{d}.example.com ~all");
        assert_eq!((good.issues.len(), good.lookups.len(), good.all), (0, 4, Some('~')));
        for bad in ["a/33", "a//129", "a/", "a/1/2/3", "a:", "ptr/8", "ip4:2001:db8::1", "ip4:192.0.2.1/33", "include", "foo", "-", "x y=1", "=1"] {
            assert!(!parse(&format!("v=spf1 {bad}")).issues.is_empty(), "{bad}");
        }
        assert_eq!(parse("v=spf1 -all a").issues, ["Mechanism follows all; all must be last."]);
    }
}
