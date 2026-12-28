//! Points in time as System.Text.Json reads and writes them.

use serde_json::Value;

use chrono::{Datelike, FixedOffset, Local, LocalResult, NaiveDate, NaiveDateTime, Offset, TimeDelta, TimeZone};

const SECOND: i64 = 10_000_000;
const DAY: i64 = 86_400 * SECOND;
/// 9999-12-31T23:59:59 as a Unix time.
const LAST_UNIX: i64 = 253_402_300_799;
/// 0001-01-01T00:00:00 as a Unix time.
const FIRST_UNIX: i64 = -62_135_596_800;

pub const MINUTE_TICKS: i64 = 60 * SECOND;
pub const HOUR_TICKS: i64 = 3600 * SECOND;
pub const DAY_TICKS: i64 = DAY;

/// A moment in ticks (100 ns) since 1970 UTC, with the offset it was written in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Moment {
    pub ticks: i64,
    offset_minutes: i32,
}

impl Moment {
    /// `default(DateTimeOffset)`.
    pub const MIN: Moment = Moment { ticks: FIRST_UNIX * SECOND, offset_minutes: 0 };

    pub fn from_unix(seconds: i64) -> Option<Self> {
        (FIRST_UNIX..=LAST_UNIX).contains(&seconds).then(|| Moment { ticks: seconds * SECOND, offset_minutes: 0 })
    }

    pub const fn at(ticks: i64) -> Self {
        Moment { ticks, offset_minutes: 0 }
    }

    /// ISO 8601 with an optional time, fraction and zone. Without a zone it is this PC's local time.
    pub fn parse(text: &str) -> Option<Self> {
        let digits = |range: std::ops::Range<usize>| -> Option<u32> {
            let part = text.get(range)?;
            part.bytes().all(|b| b.is_ascii_digit()).then(|| part.parse().ok())?
        };
        let is = |index: usize, value: u8| text.as_bytes().get(index) == Some(&value);
        if !(is(4, b'-') && is(7, b'-')) {
            return None;
        }
        let year = digits(0..4)?;
        let date = NaiveDate::from_ymd_opt(year as i32, digits(5..7)?, digits(8..10)?).filter(|date| date.year() > 0)?;
        let (mut clock, mut fraction, mut zone) = ((0, 0, 0), 0i64, "");
        if text.len() > 10 {
            if !(is(10, b'T') && is(13, b':')) {
                return None;
            }
            clock = (digits(11..13)?, digits(14..16)?, 0);
            let mut end = 16;
            if is(16, b':') {
                clock.2 = digits(17..19)?;
                end = 19;
                if is(19, b'.') {
                    let count = text.as_bytes()[20..].iter().take_while(|b| b.is_ascii_digit()).count();
                    if !(1..=16).contains(&count) {
                        return None;
                    }
                    let seven: String = text[20..20 + count].chars().chain("0000000".chars()).take(7).collect();
                    fraction = seven.parse().ok()?;
                    end = 20 + count;
                }
            }
            zone = text.get(end..)?;
        }
        let local = date.and_hms_opt(clock.0, clock.1, clock.2)?;
        let offset_minutes = match zone.as_bytes() {
            [] => local_offset(local),
            b"Z" => 0,
            [sign @ (b'+' | b'-'), rest @ ..] if rest.len() == 2 || (rest.len() == 5 && rest[2] == b':') => {
                let start = text.len() - rest.len();
                let hours = digits(start..start + 2)?;
                let minutes = if rest.len() == 5 { digits(start + 3..start + 5)? } else { 0 };
                let total = (hours * 60 + minutes) as i32;
                if minutes > 59 || total > 14 * 60 {
                    return None;
                }
                if *sign == b'-' { -total } else { total }
            }
            _ => return None,
        };
        let seconds = local.and_utc().timestamp() - i64::from(offset_minutes) * 60;
        (FIRST_UNIX..=LAST_UNIX)
            .contains(&seconds)
            .then_some(Moment { ticks: seconds * SECOND + fraction, offset_minutes })
    }

    pub fn json(self) -> String {
        let local = self.ticks + i64::from(self.offset_minutes) * 60 * SECOND;
        let (seconds, fraction) = (local.div_euclid(SECOND), local.rem_euclid(SECOND));
        let clock = chrono::DateTime::from_timestamp(seconds, 0).unwrap_or_default().format("%Y-%m-%dT%H:%M:%S");
        let sign = if self.offset_minutes < 0 { '-' } else { '+' };
        let offset = self.offset_minutes.abs();
        format!("{clock}.{fraction:07}{sign}{:02}:{:02}", offset / 60, offset % 60)
    }

    /// `yyyyMMddTHHmmssZ` in UTC.
    pub fn stamp(self) -> String {
        let time = chrono::DateTime::from_timestamp(self.ticks.div_euclid(SECOND), 0).unwrap_or_default();
        time.format("%Y%m%dT%H%M%SZ").to_string()
    }
}

/// The time in a JSON property, or `None` when there is none.
pub fn moment(value: &Value, name: &str) -> Option<Moment> {
    Moment::parse(value[name].as_str()?)
}

/// The caller's clock, in ticks.
pub fn now(args: &Value) -> i64 {
    moment(args, "now").unwrap_or(Moment::MIN).ticks
}

pub fn age_text(age: i64) -> String {
    match age {
        ..MINUTE_TICKS => "just now".to_owned(),
        ..HOUR_TICKS => format!("{} min", age / MINUTE_TICKS),
        ..DAY_TICKS => format!("{} h", age / HOUR_TICKS),
        _ if age < 90 * DAY_TICKS => format!("{} d", age / DAY_TICKS),
        _ => format!("{} mo", age / (30 * DAY_TICKS)),
    }
}

/// "3 h ago", or "just now".
pub fn ago(age: i64) -> String {
    let text = age_text(age);
    if age < MINUTE_TICKS { text } else { text + " ago" }
}

/// Times that a clock change skips or repeats use the standard offset, like .NET.
fn local_offset(local: NaiveDateTime) -> i32 {
    let seconds = |offset: FixedOffset| offset.local_minus_utc();
    let offset = match Local.from_local_datetime(&local) {
        LocalResult::Single(time) => seconds(time.offset().fix()),
        LocalResult::Ambiguous(a, b) => seconds(a.offset().fix()).min(seconds(b.offset().fix())),
        LocalResult::None => local
            .checked_sub_signed(TimeDelta::hours(3))
            .and_then(|before| Local.from_local_datetime(&before).earliest())
            .map_or(0, |time| seconds(time.offset().fix())),
    };
    offset / 60
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_parse_like_dotnet() {
        let show = |text: &str| Moment::parse(text).map(Moment::json);
        for (text, expected) in [
            ("2026-12-01T02:30:00Z", "2026-12-01T02:30:00.0000000+00:00"),
            ("2026-12-01T02:30:00.123456789+01:00", "2026-12-01T02:30:00.1234567+01:00"),
            ("2026-12-01T02:30-05", "2026-12-01T02:30:00.0000000-05:00"),
            ("0001-01-01T00:00:00Z", "0001-01-01T00:00:00.0000000+00:00"),
        ] {
            assert_eq!(show(text).as_deref(), Some(expected), "{text}");
        }
        assert_eq!(Moment::MIN.json(), "0001-01-01T00:00:00.0000000+00:00");
        assert_eq!(Moment::parse("2026-12-01T02:30:05+01:00").unwrap().stamp(), "20261201T013005Z");
        for bad in ["", "é026-12-01", "2026-12-01é", "2026-13-01", "2026-12-01 02:30:00Z", "2026-12-01T02", "2026-12-01T02:30:60Z",
            "2026-12-01T02:30:00.Z", "2026-12-01T02:30:00+15:00", "2026-12-01T02:30:00+0100", "0001-01-01T00:00:00+01:00", "0000-01-01T00:00:00Z"] {
            assert_eq!(show(bad), None, "{bad}");
        }
    }
}
