//! Text for notifications. It can show on the lock screen, so private addresses, user folders and secrets are left out.

use std::sync::LazyLock;

use regex::Regex;
use sha2::{Digest, Sha256};

use crate::text::{cut, len};
use crate::time::{DAY_TICKS, HOUR_TICKS, MINUTE_TICKS};

static CREDENTIAL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(\b(?:password|passwd|token|secret|api[_-]?key|authorization)\b\s*)[:=]\s*(?:(?:bearer|basic)\s+)?\S+").unwrap());
static URL_USER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"://[^/\s:@]+:[^/\s@]+@").unwrap());
static PRIVATE_V4: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}|127\.\d{1,3}\.\d{1,3}\.\d{1,3}|169\.254\.\d{1,3}\.\d{1,3})(:\d+)?\b",
    )
    .unwrap()
});
static PRIVATE_V6: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\b(f[cd][0-9a-f]{2}|fe80):[0-9a-f:]+\b").unwrap());
static USER_FOLDER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)([A-Z]:\\Users\\[^\\\s]+|/home/[^/\s]+|/Users/[^/\s]+)").unwrap());

/// One short line without anything private.
pub fn clean(text: &str, maximum: usize) -> String {
    let line = text.replace(['\r', '\n'], " ");
    let line = CREDENTIAL.replace_all(line.trim(), "${1}: hidden");
    let line = URL_USER.replace_all(&line, "://");
    let line = PRIVATE_V4.replace_all(&line, "a private address");
    let line = PRIVATE_V6.replace_all(&line, "a private address");
    let line = USER_FOLDER.replace_all(&line, "a user folder");
    if len(&line) <= maximum { line.into_owned() } else { format!("{}…", cut(&line, maximum.saturating_sub(1)).trim_end()) }
}

/// "5m ago".
pub fn ago(ticks: i64) -> String {
    match ticks {
        ..MINUTE_TICKS => "just now".to_owned(),
        ..HOUR_TICKS => format!("{}m ago", ticks / MINUTE_TICKS),
        ..DAY_TICKS => format!("{}h ago", ticks / HOUR_TICKS),
        _ => format!("{}d ago", ticks / DAY_TICKS),
    }
}

/// Windows allows 64 characters for a tag; ids can be longer.
pub fn tag(id: &str) -> String {
    Sha256::digest(id.as_bytes()).iter().take(16).map(|byte| format!("{byte:02X}")).collect()
}

/// "a, b, c and 2 more".
pub fn names<'a>(subjects: impl ExactSizeIterator<Item = &'a str>, maximum: usize) -> String {
    let count = subjects.len();
    let shown: Vec<String> = subjects.take(3).map(|name| clean(name, maximum)).collect();
    let more = if count > 3 { format!(" and {} more", count - 3) } else { String::new() };
    shown.join(", ") + &more
}
