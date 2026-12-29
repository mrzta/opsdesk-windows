//! What a backup name, path, address or hook may look like.

use serde_json::Value;

use super::super::text::{has_control, len};
use super::{items, text_of};

const DUMP_ROOT: &str = "/var/backups/opsdesk/databases";
const MAX_PATH: usize = 4096;

/// ASCII text of 1 to `maximum` characters, all accepted by `allowed`.
fn token(value: &str, maximum: usize, allowed: impl Fn(u8) -> bool) -> bool {
    (1..=maximum).contains(&value.len()) && value.bytes().all(allowed)
}

fn is_lower_dash(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'
}

/// Plans and sets: 1-32 lowercase letters, digits and dashes, not starting with a dash.
pub fn is_name(value: &str) -> bool {
    token(value, 32, is_lower_dash) && !value.starts_with('-')
}

/// Containers, volumes, databases in hooks and SSH names.
pub fn is_identifier(value: &str) -> bool {
    token(value, 128, |b| b.is_ascii_alphanumeric() || b"_.-".contains(&b)) && value.as_bytes()[0].is_ascii_alphanumeric()
}

pub fn is_database(value: &str) -> bool {
    token(value, 63, |b| b.is_ascii_alphanumeric() || b"_$.-".contains(&b))
        && !matches!(value.as_bytes()[0], b'$' | b'.' | b'-')
}

pub fn is_tag(value: &str) -> bool {
    token(value, 48, |b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

pub fn is_region(value: &str) -> bool {
    value.len() >= 2 && token(value, 30, is_lower_dash)
}

/// The characters of a systemd OnCalendar expression.
pub fn is_schedule(value: &str) -> bool {
    token(value, 80, |b| b.is_ascii_alphanumeric() || b" :*,.-/~".contains(&b))
}

/// The longest time in days between two runs of a systemd OnCalendar expression, as far as it can be told.
pub fn schedule_days(schedule: &str) -> i64 {
    const WEEK: [&str; 7] = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"];
    let schedule = schedule.trim().to_ascii_lowercase();
    let first = schedule.split_whitespace().next().unwrap_or("");
    let day = |name: &str| WEEK.iter().position(|day| name.starts_with(day));
    if day(first).is_some() {
        let mut runs = [false; 7];
        for part in first.split(',') {
            let (from, to) = part.split_once("..").or(part.split_once('-')).unwrap_or((part, part));
            if let (Some(from), Some(to)) = (day(from), day(to)) {
                (0..7).map(|step| (from + step) % 7).take((to + 7 - from) % 7 + 1).for_each(|at| runs[at] = true);
            }
        }
        // The longest row of days without a run, also over the end of the week.
        let longest = (0..14).fold((0, 0), |(row, best), at| if runs[at % 7] { (0, best) } else { (row + 1, best.max(row + 1)) }).1;
        return longest.min(6) + 1;
    }
    match first {
        "weekly" => return 7,
        "monthly" => return 31,
        "quarterly" => return 92,
        "semiannually" | "semi-annually" => return 184,
        "yearly" | "annually" => return 366,
        _ => {}
    }
    let date: Vec<&str> = first.split('-').collect();
    match date[..] {
        [_, month, _] if !month.contains('*') => 366,
        [_, _, day] if !day.contains('*') => {
            let step = day.split_once('/').and_then(|(_, step)| step.parse::<i64>().ok());
            let mut fixed: Vec<i64> = day.split(',').filter_map(|day| day.parse().ok()).collect();
            fixed.sort_unstable();
            let gaps = fixed.windows(2).map(|pair| pair[1] - pair[0]);
            let around = fixed.first().zip(fixed.last()).map_or(31, |(first, last)| first + 31 - last);
            step.unwrap_or_else(|| gaps.chain([around]).max().unwrap_or(31)).clamp(1, 31)
        }
        _ => 1,
    }
}

/// Days the way .NET writes a time span.
pub fn days(count: i64) -> String {
    format!("{count}.00:00:00")
}

pub fn is_snapshot(value: &str) -> bool {
    token(value, 64, |b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

/// Characters that could break out of a repository address.
pub fn is_unsafe(value: &str) -> bool {
    value.chars().any(|c| c.is_control() || "'\"`$\\;&|<> ".contains(c))
}

pub fn is_safe_path(value: &str) -> bool {
    value.starts_with('/')
        && token(value, MAX_PATH, |b| b.is_ascii_alphanumeric() || b"._/@:+%=, -".contains(&b))
        && !value.split('/').any(|segment| segment == "..")
}

fn is_remote(value: &str) -> bool {
    token(value, usize::MAX, |b| b.is_ascii_alphanumeric() || b"._:/@%+=,-".contains(&b))
}

/// `value` has passed `is_remote`, so it holds no query, fragment or brackets.
fn is_http(value: &str, use_http: bool) -> bool {
    let (scheme, rest) = value.split_once("://").unwrap_or((if use_http { "http" } else { "https" }, value));
    let authority = rest.split('/').next().unwrap_or("");
    let authority = authority.strip_prefix('@').unwrap_or(authority);
    let (host, port) = authority.split_once(':').unwrap_or((authority, ""));
    let name = host.strip_suffix('.').unwrap_or(host);
    (scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https"))
        && (port.is_empty() || (port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok()))
        && name.split('.').all(|label| token(label, 63, |b| b.is_ascii_alphanumeric() || b"_-".contains(&b)))
}

fn is_sftp(value: &str) -> bool {
    value.split_once(':').is_some_and(|(login, path)| {
        login.split_once('@').is_some_and(|(user, host)| is_identifier(user) && is_identifier(host)) && is_safe_path(path)
    })
}

fn is_location(value: &str, kind: &str, use_http: bool) -> bool {
    match kind {
        "Local" => is_safe_path(value),
        "Sftp" => is_remote(value) && is_sftp(value),
        "Rest" => is_remote(value) && is_http(value, use_http),
        "S3" | "B2" | "Rclone" => is_remote(value),
        _ => false,
    }
}

fn is_endpoint(value: &str) -> bool {
    is_remote(value) && (!value.contains("://") || is_http(value, false))
}

pub fn distinct(errors: Vec<String>) -> Vec<String> {
    let mut result: Vec<String> = Vec::new();
    for error in errors {
        if !result.contains(&error) {
            result.push(error);
        }
    }
    result
}

/// Problems with a manifest, without repeating any value from it.
pub fn manifest(value: &Value) -> Vec<String> {
    let mut errors = Vec::new();
    let mut check = |valid: bool, message: &str| {
        if !valid {
            errors.push(message.to_owned());
        }
    };
    let number = |value: &Value, name: &str| value[name].as_i64().unwrap_or(0);
    let safe = |name: &str| items(value, name).iter().all(|path| path.as_str().is_some_and(is_safe_path));
    let kind = text_of(value, "repoKind");
    let use_http = value["useHttp"] == true;

    check(number(value, "version") == 1, "Manifest version is not supported.");
    check(is_name(text_of(value, "name")), "Manifest name must be 1-32 lowercase letters, digits or dashes.");
    check(!kind.is_empty(), "Repository kind is not supported.");
    check(
        is_location(text_of(value, "location"), kind, use_http),
        "Repository location is missing or contains unsupported characters.",
    );
    let endpoint = text_of(value, "endpoint");
    check(endpoint.is_empty() || is_endpoint(endpoint), "Repository endpoint is invalid.");
    let region = text_of(value, "region");
    check(region.is_empty() || is_region(region), "Repository region is invalid.");
    if items(value, "paths").is_empty() {
        check(false, "Manifest needs at least one backup path.");
    } else {
        check(safe("paths"), "Manifest contains an unsafe backup path.");
    }
    check(safe("excludes"), "Manifest contains an unsafe exclude path.");
    let tag = text_of(value, "tag");
    check(tag.is_empty() || is_tag(tag), "Manifest tag is invalid.");
    let keep = ["keepDaily", "keepWeekly", "keepMonthly"].map(|name| number(&value["retention"], name));
    check(
        keep.iter().all(|count| (0..=10_000).contains(count)) && keep.iter().sum::<i64>() > 0,
        "Manifest retention is invalid.",
    );
    check(is_schedule(text_of(value, "schedule")), "Manifest schedule is invalid.");
    check(value["target"].is_string(), "Manifest target must be Local or Offsite.");
    check(!value["credentials"].is_null(), "Manifest credential flags are missing.");
    if value["hooks"].is_null() {
        check(false, "Manifest hooks are missing.");
    } else {
        hooks(&value["hooks"]).iter().for_each(|error| check(false, error));
    }
    let verification = &value["verification"];
    if verification.is_null() {
        check(false, "Manifest verification settings are missing.");
    } else if verification["enabled"] == true {
        if !is_schedule(text_of(verification, "schedule")) {
            check(false, "Verification schedule is invalid.");
        } else {
            check(
                (1..=100).contains(&number(verification, "subsetPercent")),
                "Verification read-data subset must be 1-100 percent.",
            );
        }
    }
    distinct(errors)
}

pub fn hooks(value: &Value) -> Vec<String> {
    let mut errors = Vec::new();
    for hook in items(value, "databaseDumps") {
        if hook.is_null() {
            errors.push("Database dump hooks cannot be null.".to_owned());
            continue;
        }
        let target = text_of(hook, "target");
        let matches = match (text_of(hook, "engine"), text_of(hook, "format")) {
            ("PostgreSql", "PostgresCustom") | ("MariaDb", "MariaSqlGzip") => is_identifier(target),
            ("Sqlite", "SqliteSnapshot") => is_safe_path(target),
            _ => false,
        };
        if !matches {
            errors.push("Database dump engine, target or format is invalid.".to_owned());
        }
        let destination = text_of(hook, "destination");
        let inside = destination.strip_prefix(DUMP_ROOT).and_then(|rest| rest.strip_prefix('/'));
        if !is_safe_path(destination) || inside.is_none_or(str::is_empty) {
            errors.push(format!("Database dump destination must be under {DUMP_ROOT}/."));
        }
    }
    for hook in items(value, "containerFreezes") {
        if hook.is_null() {
            errors.push("Container freeze hooks cannot be null.".to_owned());
            continue;
        }
        if !hook["runtime"].is_string() {
            errors.push("Container runtime must be Docker or Podman.".to_owned());
        }
        let names = items(hook, "containers");
        if !(1..=64).contains(&names.len()) {
            errors.push("A container freeze hook needs 1-64 container names.".to_owned());
            continue;
        }
        if !names.iter().all(|name| name.as_str().is_some_and(is_identifier)) {
            errors.push("Container name contains unsupported characters.".to_owned());
        }
        if names.iter().enumerate().any(|(index, name)| names[..index].contains(name)) {
            errors.push("Container freeze hook contains duplicate names.".to_owned());
        }
    }
    distinct(errors)
}

/// True when a path leaves its folder through `..`, also when percent-encoded up to four times.
/// `strict` also refuses control characters that only show up after decoding.
pub fn has_traversal(path: &str, strict: bool) -> bool {
    let mut current = path.to_owned();
    for _ in 0..4 {
        if strict && has_control(&current) || current.split(['/', '\\']).any(|segment| segment.trim() == "..") {
            return true;
        }
        let decoded = unescape(&current);
        if decoded == current {
            return false;
        }
        current = decoded;
    }
    true
}

pub fn is_snapshot_path(path: &str) -> bool {
    path.starts_with('/') && len(path) <= MAX_PATH && !has_traversal(path, true)
}

/// Like `Uri.UnescapeDataString`: bytes that are not UTF-8 keep their percent form.
fn unescape(value: &str) -> String {
    let hex = |b: u8| (b as char).to_digit(16).map(|digit| digit as u8);
    let bytes = value.as_bytes();
    let mut result = String::with_capacity(value.len());
    let mut index = 0;
    while index < bytes.len() {
        let mut run = Vec::new();
        while let [b'%', high, low, ..] = &bytes[index + 3 * run.len()..] {
            let (Some(high), Some(low)) = (hex(*high), hex(*low)) else { break };
            run.push(high << 4 | low);
        }
        if run.is_empty() {
            // Up to the next '%'; the one here, if any, starts no escape.
            let from = index + usize::from(bytes[index] == b'%');
            let next = value[from..].find('%').map_or(value.len(), |at| from + at);
            result.push_str(&value[index..next]);
            index = next;
            continue;
        }
        for chunk in run.utf8_chunks() {
            result.push_str(chunk.valid());
            index += 3 * chunk.valid().len();
            let kept = 3 * chunk.invalid().len();
            result.push_str(&value[index..index + kept]);
            index += kept;
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_characters_are_unsafe() {
        for c in "'\"`$\\;&|<> \n\t".chars() {
            assert!(is_unsafe(&format!("/a{c}b")), "{c:?}");
        }
        assert!(!is_unsafe("user@host:/mnt/a_b-c.d"));
    }

    #[test]
    fn unescape_matches_dotnet() {
        for (text, expected) in [("", ""), ("%2e%2E/é%", "../é%"), ("%c3%a9", "é"), ("%c3x%41", "%c3xA"), ("é%zz%2", "é%zz%2"), ("%ff%41", "%ffA")] {
            assert_eq!(unescape(text), expected, "{text}");
        }
        assert!(has_traversal("/a/%252e%252e/b", false));
        assert!(has_traversal("/a/%2525252525252e", false));
        assert!(!has_traversal("/a/..b/c..", true));
        assert!(has_traversal("/a%00", true) && !has_traversal("/a%00", false));
    }

    #[test]
    fn rest_addresses() {
        for good in ["a/b", "a_b:8000/x", "http://a./", "HTTPS://a:/x", "192.0.2.1"] {
            assert!(is_http(good, false), "{good}");
        }
        for bad in ["", "/a", "a..b", "ftp://a", "u@a", "a:99999", "a:x", "a+b", "http:///a", "a:80:90"] {
            assert!(!is_http(bad, false), "{bad}");
        }
    }
}
