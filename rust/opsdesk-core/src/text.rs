//! Text, number and duration helpers. They follow the .NET rules the results were first built with.

use std::sync::LazyLock;

use regex::Regex;

pub const MAX_OUTPUT: usize = 512 * 1024;

/// Lower-cases character by character, so the text never changes length.
pub fn lower(value: &str) -> String {
    value.chars().map(|c| single(c, c.to_lowercase())).collect()
}

pub fn upper(value: &str) -> String {
    value.chars().map(|c| single(c, c.to_uppercase())).collect()
}

fn single(original: char, mut mapped: impl Iterator<Item = char>) -> char {
    match (mapped.next(), mapped.next()) {
        (Some(c), None) => c,
        _ => original,
    }
}

pub fn same(a: &str, b: &str) -> bool {
    a == b || upper(a) == upper(b)
}

pub fn has(text: &str, part: &str) -> bool {
    upper(text).contains(&upper(part))
}

pub fn has_any(text: &str, parts: &[&str]) -> bool {
    let text = upper(text);
    parts.iter().any(|part| text.contains(&upper(part)))
}

pub fn starts(text: &str, prefix: &str) -> bool {
    upper(text).starts_with(&upper(prefix))
}

/// Length in UTF-16 units, which every size limit is written in.
pub fn len(value: &str) -> usize {
    if value.is_ascii() { value.len() } else { value.encode_utf16().count() }
}

/// The first `maximum` UTF-16 units. A character that would be cut in half is dropped.
pub fn cut(value: &str, maximum: usize) -> &str {
    let mut used = 0;
    for (index, c) in value.char_indices() {
        used += c.len_utf16();
        if used > maximum {
            return &value[..index];
        }
    }
    value
}

pub fn has_control(value: &str) -> bool {
    value.chars().any(char::is_control)
}

pub fn lf(value: &str) -> String {
    value.replace("\r\n", "\n").replace('\r', "\n")
}

fn field(value: &str) -> String {
    value.replace(['\r', '\n'], " ").replace('|', "/").trim().to_owned()
}

/// One line without field separators, at most `maximum` long.
pub fn limit(value: &str, maximum: usize) -> String {
    cut(&field(value), maximum).to_owned()
}

/// Splits on whitespace and drops empty parts, like `Split((char[])null, RemoveEmptyEntries)`.
pub fn tokens(value: &str) -> Vec<&str> {
    value.split_whitespace().collect()
}

/// Splits on a separator, trims the parts and drops empty ones.
pub fn list(value: &str, separator: char) -> Vec<&str> {
    value.split(separator).map(str::trim).filter(|part| !part.is_empty()).collect()
}

pub fn lines(output: &str) -> impl Iterator<Item = &str> {
    cut(output, MAX_OUTPUT).split('\n').map(|line| line.trim_end_matches('\r'))
}

pub fn integer(value: &str) -> Option<i64> {
    value.trim().parse().ok()
}

pub fn non_negative(value: &str) -> Option<i64> {
    integer(value).filter(|number| *number >= 0)
}

/// Digits only: no sign, spaces or separators.
pub fn digits(value: &str) -> Option<i64> {
    value.bytes().all(|b| b.is_ascii_digit()).then(|| value.parse().ok())?
}

/// Case-sensitive order in UTF-16 units, like `StringComparer.Ordinal`.
pub fn ordinal(a: &str, b: &str) -> std::cmp::Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

/// `value` as a file size, like `DiskMetric.FormatBytes`.
pub fn size(bytes: i64) -> String {
    const UNITS: [&str; 6] = ["B", "KB", "MB", "GB", "TB", "PB"];
    let (mut value, mut unit) = (bytes.max(0) as f64, 0);
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    let places = usize::from(unit > 1);
    format!("{value:.places$} {}", UNITS[unit])
}

/// The first 16 bytes as a .NET Guid, whose first three groups are little-endian.
pub fn guid(bytes: &[u8]) -> String {
    let order = [3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15];
    let hex: String = order.iter().map(|index| format!("{:02x}", bytes[*index])).collect();
    [&hex[..8], &hex[8..12], &hex[12..16], &hex[16..20], &hex[20..]].join("-")
}

pub fn base64(value: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = String::with_capacity(value.len().div_ceil(3) * 4);
    for chunk in value.chunks(3) {
        let bits = chunk.iter().fold(0u32, |bits, byte| bits << 8 | u32::from(*byte)) << (8 * (3 - chunk.len()));
        for index in 0..4 {
            let sextet = (bits >> (18 - 6 * index) & 63) as usize;
            text.push(if index <= chunk.len() { ALPHABET[sextet] as char } else { '=' });
        }
    }
    text
}

/// Standard base64 with padding; whitespace is ignored.
pub fn unbase64(value: &str) -> Option<Vec<u8>> {
    let text: Vec<u8> = value.bytes().filter(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n')).collect();
    if text.len() % 4 != 0 {
        return None;
    }
    let padding = text.iter().rev().take_while(|b| **b == b'=').count();
    if padding > 2 {
        return None;
    }
    let mut bytes = Vec::with_capacity(text.len() / 4 * 3);
    let (mut buffer, mut bits) = (0u32, 0);
    for byte in &text[..text.len() - padding] {
        let digit = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        buffer = (buffer << 6 | u32::from(digit)) & 0xffff;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            bytes.push((buffer >> bits) as u8);
        }
    }
    Some(bytes)
}

/// Sort key that ignores case, in UTF-16 order.
pub fn sort_key(value: &str) -> Vec<u16> {
    upper(value).encode_utf16().collect()
}

pub fn float(value: &str) -> Option<f64> {
    value.trim().parse::<f64>().ok().filter(|number| number.is_finite())
}

const TICKS: f64 = 10_000_000.0;
const MAX_SPAN_SECONDS: f64 = 922_337_203_685.477_5 / 2.0;

/// A duration in .NET ticks (100 ns), so rates divide by the same value the UI shows.
#[derive(Clone, Copy)]
pub struct Span(i64);

impl Span {
    pub fn seconds(value: f64) -> Self {
        Span((value.min(MAX_SPAN_SECONDS) * TICKS) as i64)
    }
    pub fn parse(value: &str) -> Option<Self> {
        float(value).filter(|seconds| *seconds >= 0.0).map(Self::seconds)
    }
    pub fn from_ticks(ticks: i64) -> Self {
        Span(ticks)
    }
    pub fn ticks(self) -> i64 {
        self.0
    }
    /// Reads the constant ("c") format that `json` writes.
    pub fn parse_constant(value: &str) -> Option<Self> {
        let (sign, text) = value.strip_prefix('-').map_or((1, value), |rest| (-1, rest));
        let mut clock = text.split(':');
        let (first, minutes, last) = (clock.next()?, digits(clock.next()?)?, clock.next()?);
        let (days, hours) = first.split_once('.').unwrap_or(("0", first));
        let (seconds, fraction) = last.split_once('.').unwrap_or((last, "0"));
        let whole = digits(days)?.checked_mul(86_400)?.checked_add(digits(hours)? * 3600 + minutes * 60 + digits(seconds)?)?;
        Some(Span(sign * whole.checked_mul(10_000_000)?.checked_add(digits(fraction)?)?))
    }
    pub fn total_seconds(self) -> f64 {
        self.0 as f64 / TICKS
    }
    /// The constant ("c") format System.Text.Json reads.
    pub fn json(self) -> String {
        let (seconds, fraction) = (self.0 / 10_000_000, self.0 % 10_000_000);
        let clock = format!("{:02}:{:02}:{:02}", seconds / 3600 % 24, seconds / 60 % 60, seconds % 60);
        let days = if seconds >= 86_400 { format!("{}.", seconds / 86_400) } else { String::new() };
        let fraction = if fraction > 0 { format!(".{fraction:07}") } else { String::new() };
        format!("{days}{clock}{fraction}")
    }
}

static CREDENTIAL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(password|passwd|token|secret|api[_-]?key|authorization)\b\s*[=:]\s*\S+").unwrap()
});

pub fn redact(value: &str) -> String {
    CREDENTIAL.replace_all(value, "${1}=[redacted]").into_owned()
}

pub fn first_error(errors: &[String]) -> Option<String> {
    errors.iter().map(|error| limit(&redact(error), 500)).find(|error| !error.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_never_split_a_character() {
        assert_eq!(cut("a😀b", 2), "a");
        assert_eq!(cut("a😀b", 3), "a😀");
        assert_eq!(limit(" a|b\r\nc ", 6), "a/b  c");
    }

    #[test]
    fn spans_use_the_dotnet_format() {
        assert_eq!(Span::seconds(3600.0).json(), "01:00:00");
        assert_eq!(Span::seconds(90061.5).json(), "1.01:01:01.5000000");
    }

    #[test]
    fn constant_spans_round_trip() {
        for text in ["1.00:00:00", "00:00:01.5000000", "36.12:30:05"] {
            assert_eq!(Span::parse_constant(text).unwrap().json(), text);
        }
        assert_eq!(Span::parse_constant("-00:00:05").unwrap().ticks(), -50_000_000);
        for bad in ["", "1", "a:b:c", "1:2", "99999999999999999.00:00:00"] {
            assert!(Span::parse_constant(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn base64_and_sizes() {
        assert_eq!([b"" as &[u8], b"a", b"ab", b"abc", &[255, 254]].map(base64), ["", "YQ==", "YWI=", "YWJj", "//4="]);
        assert_eq!([-1, 1023, 2048, 1_310_720, i64::MAX].map(size), ["0 B", "1023 B", "2 KB", "1.2 MB", "8192.0 PB"]);
    }

    #[test]
    fn unbase64_needs_padding() {
        assert_eq!(unbase64("AAEC").unwrap(), [0, 1, 2]);
        assert_eq!(unbase64("/w ==").unwrap(), [255]);
        for bad in ["A", "AAA", "A===", "AA=A", "AA!A"] {
            assert!(unbase64(bad).is_none(), "{bad}");
        }
    }
}
