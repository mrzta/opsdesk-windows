//! Address and name helpers shared by the DNS modules, next to the general text helpers.

use std::net::{Ipv4Addr, Ipv6Addr};

pub use crate::text::*;

use super::{Failure, Result};

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Ip {
    V4(Ipv4Addr),
    V6(Ipv6Addr, u32),
}

impl Ip {
    pub fn is_v4(self) -> bool {
        matches!(self, Ip::V4(_))
    }
    pub fn record_type(self) -> &'static str {
        if self.is_v4() { "A" } else { "AAAA" }
    }
    /// Loopback, private, link-local, carrier-grade NAT, multicast (IPv6) and unspecified (IPv4) addresses.
    pub fn is_private_or_special(self) -> bool {
        match self {
            Ip::V4(ip) => match ip.octets() {
                [0 | 10 | 127, ..] | [192, 168, ..] | [169, 254, ..] => true,
                [172, b, ..] => (16..=31).contains(&b),
                [100, b, ..] => (64..=127).contains(&b),
                _ => false,
            },
            Ip::V6(ip, _) => {
                let first = ip.segments()[0];
                ip.is_loopback()
                    || ip.to_ipv4_mapped() == Some(Ipv4Addr::LOCALHOST)
                    || first & 0xffc0 == 0xfe80
                    || first & 0xffc0 == 0xfec0
                    || first & 0xff00 == 0xff00
            }
        }
    }
}

impl std::fmt::Display for Ip {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Ip::V4(ip) => write!(f, "{ip}"),
            Ip::V6(ip, scope) => {
                f.write_str(&ipv6_text(ip.segments()))?;
                if *scope != 0 { write!(f, "%{scope}") } else { Ok(()) }
            }
        }
    }
}

fn ipv6_text(s: [u16; 8]) -> String {
    let embedded = (s[..4] == [0; 4] && s[6] != 0 && matches!(s[4..6], [0, 0] | [0, 0xffff] | [0xffff, 0]))
        || (s[4] == 0 && s[5] == 0x5efe);
    if !embedded {
        return groups(&s);
    }
    let head = groups(&s[..6]);
    let colon = if head.ends_with(':') { "" } else { ":" };
    format!("{head}{colon}{}.{}.{}.{}", s[6] >> 8, s[6] & 0xff, s[7] >> 8, s[7] & 0xff)
}

/// Hex groups with the longest run of two or more zeros written as `::`.
fn groups(s: &[u16]) -> String {
    let (mut best, mut run) = ((0, 0), 0);
    for (index, group) in s.iter().enumerate() {
        run = if *group == 0 { run + 1 } else { 0 };
        if run > best.1 {
            best = (index + 1 - run, run);
        }
    }
    let join = |part: &[u16]| part.iter().map(|g| format!("{g:x}")).collect::<Vec<_>>().join(":");
    if best.1 < 2 {
        return join(s);
    }
    format!("{}::{}", join(&s[..best.0]), join(&s[best.0 + best.1..]))
}

/// Accepts what `IPAddress.TryParse` accepts, including short, octal and hex IPv4 forms.
pub fn ip(value: &str) -> Option<Ip> {
    if value.contains(':') { ipv6(value) } else { ipv4(value).map(Ip::V4) }
}

fn ipv4(value: &str) -> Option<Ipv4Addr> {
    let parts: Vec<&str> = value.split('.').collect();
    if parts.len() > 4 {
        return None;
    }
    let mut address = 0u64;
    for (index, part) in parts.iter().enumerate() {
        let (digits, radix) = match part.as_bytes() {
            [b'0', b'x' | b'X', ..] => (&part[2..], 16),
            [b'0', _, ..] => (&part[1..], 8),
            _ => (*part, 10),
        };
        if digits.is_empty() || !digits.chars().all(|c| c.is_digit(radix)) {
            return None;
        }
        let number = digits.chars().try_fold(0u64, |total, c| {
            let next = total * u64::from(radix) + u64::from(c.to_digit(radix)?);
            (next <= u64::from(u32::MAX)).then_some(next)
        })?;
        // The last part fills all remaining bytes.
        let bits = if index + 1 == parts.len() { 8 * (4 - index as u32) } else { 8 };
        if number >= 1 << bits {
            return None;
        }
        address = address << bits | number;
    }
    Some(Ipv4Addr::from(address as u32))
}

fn ipv6(value: &str) -> Option<Ip> {
    let text = match value.strip_prefix('[') {
        Some(rest) => {
            let (address, port) = rest.split_once(']')?;
            if let Some(port) = port.strip_prefix(':') {
                let hex = port.strip_prefix("0x");
                let valid = |c: char| if hex.is_some() { c.is_ascii_hexdigit() } else { c.is_ascii_digit() };
                if !hex.unwrap_or(port).chars().all(valid) {
                    return None;
                }
            } else if !port.is_empty() {
                return None;
            }
            address
        }
        None => value,
    };
    let (address, scope) = text.split_once('%').unwrap_or((text, ""));
    if scope.contains(['/', ']']) {
        return None;
    }
    // Scopes that name a network interface depend on this PC, so only numbers are kept.
    Some(Ip::V6(address.parse().ok()?, scope.parse().unwrap_or(0)))
}

/// Trims, drops the final dots and lower-cases. The name must be a full host name: two or more labels, no underscore.
pub fn domain(value: &str) -> Option<String> {
    crate::dns_migration::normalize_name(value).filter(|name| name.contains('.') && !name.contains('_'))
}

pub fn require_domain(value: &str, label: &str) -> Result<String> {
    domain(value).ok_or_else(|| Failure::argument("value", &format!("{label} is not a valid DNS name.")))
}

pub fn require_ip(value: &str, label: &str) -> Result<Ip> {
    ip(value.trim().trim_matches(['[', ']']))
        .ok_or_else(|| Failure::argument("value", &format!("{label} is not a valid IP address.")))
}

pub fn selector(value: &str) -> Result<String> {
    let text = lower(value.trim());
    let bytes = text.as_bytes();
    let valid = (1..=63).contains(&bytes.len())
        && bytes.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        && bytes[0] != b'-'
        && bytes[bytes.len() - 1] != b'-';
    if valid { Ok(text) } else { Err(Failure::argument("value", "DKIM selector must be a valid DNS label.")) }
}

pub fn reverse_name(address: Ip) -> String {
    match address {
        Ip::V4(ip) => {
            let [a, b, c, d] = ip.octets();
            format!("{d}.{c}.{b}.{a}.in-addr.arpa")
        }
        Ip::V6(ip, _) => {
            let nibbles: Vec<String> = ip.octets().iter().rev().flat_map(|b| [b & 15, b >> 4]).map(|n| format!("{n:x}")).collect();
            format!("{}.ip6.arpa", nibbles.join("."))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_parse_and_print_like_dotnet() {
        let show = |text: &str| ip(text).map(|ip| ip.to_string());
        for (text, expected) in [
            ("192.0.2.1", "192.0.2.1"),
            ("1", "0.0.0.1"),
            ("0x7f.1", "127.0.0.1"),
            ("010.0.0.1", "8.0.0.1"),
            ("2001:DB8:0:0:1:0:0:1", "2001:db8::1:0:0:1"),
            ("2001:db8:0:1:1:1:1:1", "2001:db8:0:1:1:1:1:1"),
            ("::", "::"),
            ("::1", "::1"),
            ("::ffff:192.0.2.1", "::ffff:192.0.2.1"),
            ("::192.0.2.1", "::192.0.2.1"),
            ("[::1]:53", "::1"),
            ("fe80::1%7", "fe80::1%7"),
        ] {
            assert_eq!(show(text).as_deref(), Some(expected), "{text}");
        }
        for text in ["", "1.2.3.4.", "1.2.3.256", "256.1", "1.2.3.4 ", "08.1.1.1", "[::1", "::1/64", "1::2::3", "+1", "é"] {
            assert_eq!(show(text), None, "{text}");
        }
    }
}
