//! CrowdSec: commands that change it, and what its command line tool answers.

use std::net::IpAddr;

use serde_json::{Value, json};

use super::{Failure, Result, items, text_of};
use crate::shell_quote;
use crate::text::{digits, has, lower, starts, tokens};
use crate::time::{DAY_TICKS, HOUR_TICKS, MINUTE_TICKS, Moment};

const SECOND_TICKS: i64 = MINUTE_TICKS / 60;

/// An IP address or range, trimmed.
pub fn address(value: &str) -> Result<String> {
    let value = value.trim();
    let (ip, bits) = value.split_once('/').map_or((value, None), |(ip, bits)| (ip, Some(bits)));
    let valid = ip.parse::<IpAddr>().is_ok_and(|ip| {
        bits.is_none_or(|bits| digits(bits).is_some_and(|bits| bits <= if ip.is_ipv4() { 32 } else { 128 }))
    });
    if valid { Ok(value.to_owned()) } else { Err(Failure::argument("value", "Enter an IP address, or a range such as 192.0.2.0/24.")) }
}

/// `cscli` takes an address and a range through different options.
fn target(value: &str) -> Result<String> {
    let value = address(value)?;
    Ok(format!("{} {}", if value.contains('/') { "--range" } else { "--ip" }, shell_quote(&value)))
}

pub fn unban(value: &str) -> Result<String> {
    Ok(format!("cscli decisions delete {}", target(value)?))
}

pub fn lookup(value: &str) -> Result<String> {
    Ok(format!("command -v cscli >/dev/null 2>&1 || {{ echo 'CrowdSec is not installed.' >&2; exit 3; }}\ncscli decisions list -a -o json --limit 0 {}", target(value)?))
}

pub fn search_logs(value: &str) -> Result<String> {
    let value = shell_quote(&address(value)?);
    Ok(format!("journalctl --since '-7 days' --no-pager 2>/dev/null | grep -F -- {value} | tail -n 200"))
}

/// Changes only the `sharing` line of the `online_client` block. The file keeps its owner and mode, and a configuration
/// that CrowdSec rejects is put back.
pub fn set_sharing(on: bool) -> String {
    r#"set -e
umask 077
f=/etc/crowdsec/config.yaml
bak="$f.opsdesk-sharing.bak"; new=$(mktemp); log=$(mktemp)
trap 'rm -f -- "$new" "$log"' EXIT
awk -v value=VALUE '
  function pad(line) { match(line, /^ */); return RLENGTH }
  function put() { printf "%" indent "s%s\n", "", "sharing: " value; done=1 }
  inside && !done && /^ *[^ #]/ {
    if (pad($0) <= base) { put(); inside=0 }
    else {
      if (!seen) { indent=pad($0); seen=1 }
      if (pad($0) == indent && /^ *sharing:/) { put(); next }
    }
  }
  { print }
  !inside && !done && /^ *online_client:/ { inside=1; base=pad($0); indent=base+2 }
  END { if (inside && !done) put(); if (!done) exit 2 }
' "$f" > "$new" || { echo "$f has no online_client section, so there is nothing to change." >&2; exit 1; }
cp -p -- "$f" "$bak"
cat "$new" > "$f"
if command -v crowdsec >/dev/null 2>&1 && ! crowdsec -t >"$log" 2>&1; then
  cat "$bak" > "$f"
  echo 'CrowdSec did not accept the change. The previous configuration is back.' >&2
  head -n 20 "$log" >&2
  exit 5
fi
systemctl reload crowdsec 2>/dev/null || systemctl restart crowdsec
echo 'Sharing is now STATE.'"#
        .replace("VALUE", if on { "true" } else { "false" })
        .replace("STATE", if on { "on" } else { "off" })
}

const BOUNCER: &str = "crowdsec-firewall-bouncer";
const RESUME_FILE: &str = "/run/opsdesk-bouncer-resume";
const RESUME_UNIT: &str = "opsdesk-bouncer-resume";

/// Stops blocking for a while. A timer on the host starts it again, also when OpsDesk is closed.
pub fn pause(seconds: i64) -> String {
    let seconds = seconds.clamp(60, 4 * 3600);
    format!(
        "systemctl stop {RESUME_UNIT}.timer 2>/dev/null || true\n\
         systemctl reset-failed {RESUME_UNIT}.service 2>/dev/null || true\n\
         systemd-run --quiet --unit={RESUME_UNIT} --on-active={seconds}s /bin/sh -c 'rm -f {RESUME_FILE}; systemctl start {BOUNCER}' || exit $?\n\
         echo $(( $(date +%s) + {seconds} )) > {RESUME_FILE}\n\
         if ! systemctl stop {BOUNCER}; then rm -f {RESUME_FILE}; systemctl stop {RESUME_UNIT}.timer; exit 1; fi\n\
         echo 'Blocking is paused.'"
    )
}

pub fn resume() -> String {
    format!("systemctl start {BOUNCER} || exit $?\nsystemctl stop {RESUME_UNIT}.timer 2>/dev/null || true\nrm -f {RESUME_FILE}\necho 'Blocking is on.'")
}

/// CrowdSec writes some times as `2026-12-01 12:21:13.5 +0000 UTC` and others as ISO 8601.
fn time(value: &Value, name: &str) -> Option<Moment> {
    let text = text_of(value, name).trim();
    Moment::parse(text).or_else(|| match tokens(text)[..] {
        [date, clock, zone, ..] if zone.len() == 5 && zone.is_ascii() => Moment::parse(&format!("{date}T{clock}{}:{}", &zone[..3], &zone[3..])),
        _ => None,
    })
}

/// A Go duration such as `3h59m12.5s`, in ticks. It is negative when the ban has ended.
pub fn duration(text: &str) -> Option<i64> {
    let (sign, mut rest) = text.trim().strip_prefix('-').map_or((1.0, text.trim()), |rest| (-1.0, rest));
    let mut total = 0.0;
    if rest.is_empty() {
        return None;
    }
    while !rest.is_empty() {
        let unit_at = rest.find(|c: char| c.is_ascii_alphabetic() || c == 'µ')?;
        let end = rest[unit_at..].find(|c: char| c.is_ascii_digit()).map_or(rest.len(), |index| unit_at + index);
        let number: f64 = rest[..unit_at].parse().ok()?;
        total += number * match &rest[unit_at..end] {
            "d" => DAY_TICKS as f64,
            "h" => HOUR_TICKS as f64,
            "m" => MINUTE_TICKS as f64,
            "s" => SECOND_TICKS as f64,
            "ms" => SECOND_TICKS as f64 / 1e3,
            "us" | "µs" => SECOND_TICKS as f64 / 1e6,
            "ns" => SECOND_TICKS as f64 / 1e9,
            _ => return None,
        };
        rest = &rest[end..];
    }
    (total < 1e17).then_some((sign * total) as i64)
}

/// The JSON array in the output, without any warnings around it.
fn array(text: &str) -> Vec<Value> {
    let (Some(start), Some(end)) = (text.find('['), text.rfind(']')) else { return Vec::new() };
    match text.get(start..=end).map(serde_json::from_str) {
        Some(Ok(Value::Array(values))) => values,
        _ => Vec::new(),
    }
}

fn first<'a>(value: &'a Value, names: &[&str]) -> &'a str {
    names.iter().map(|name| text_of(value, name).trim()).find(|text| !text.is_empty()).unwrap_or("")
}

fn is_community(origin: &str) -> bool {
    origin.eq_ignore_ascii_case("CAPI") || starts(origin, "lists")
}

/// `crowdsecurity/ssh-bf` reads as `ssh-bf`.
pub fn short(scenario: &str) -> &str {
    scenario.rsplit('/').next().unwrap_or(scenario)
}

/// Bans that this host decided on itself, latest first.
pub fn bans(text: &str, now: i64) -> Vec<Value> {
    let mut bans = Vec::new();
    for alert in array(text) {
        let source = &alert["source"];
        let (seen_first, seen_last) = (time(&alert, "start_at"), time(&alert, "stop_at"));
        for decision in items(&alert, "decisions") {
            let ip = first(decision, &["value"]);
            if ip.is_empty() || is_community(text_of(decision, "origin")) {
                continue;
            }
            let ends = time(decision, "until").or_else(|| duration(text_of(decision, "duration")).map(|left| Moment::at(now + left)));
            bans.push((
                seen_last.or(seen_first).map_or(i64::MIN, |time| time.ticks),
                json!({
                    "ip": ip, "scenario": short(first(decision, &["scenario"])), "country": first(source, &["cn"]), "network": first(source, &["as_name"]),
                    "events": alert["events_count"].as_i64().unwrap_or(0), "lastSeen": seen_last.or(seen_first).map(Moment::json), "ends": ends.map(Moment::json),
                }),
            ));
        }
    }
    bans.sort_by_key(|(seen, _)| std::cmp::Reverse(*seen));
    bans.into_iter().map(|(_, ban)| ban).collect()
}

/// The names with the highest counts, as `ssh-bf (12)`.
fn top<'a>(counts: impl Iterator<Item = (&'a str, i64)>) -> Vec<String> {
    let mut totals: Vec<(&str, i64)> = Vec::new();
    for (name, count) in counts.filter(|(name, _)| !name.is_empty()) {
        match totals.iter_mut().find(|(known, _)| *known == name) {
            Some((_, total)) => *total += count,
            None => totals.push((name, count)),
        }
    }
    totals.sort_by_key(|(_, total)| std::cmp::Reverse(*total));
    totals.iter().take(5).map(|(name, total)| format!("{name} ({})", grouped(*total))).collect()
}

/// 15809 as `15,809`.
pub fn grouped(number: i64) -> String {
    let text = number.unsigned_abs().to_string();
    let parts: Vec<&str> = text.as_bytes().rchunks(3).rev().filter_map(|part| std::str::from_utf8(part).ok()).collect();
    format!("{}{}", if number < 0 { "-" } else { "" }, parts.join(","))
}

/// The alerts of the last 7 days as totals. The list itself can be long and is not kept.
pub fn attacks(text: &str, now: i64) -> Value {
    let alerts = array(text);
    let events = |alert: &Value| alert["events_count"].as_i64().unwrap_or(0).max(1);
    // Alerts whose scenario starts with "update" announce a new community list, not an attack.
    let found: Vec<(&Value, i64)> = alerts
        .iter()
        .filter(|alert| !starts(text_of(alert, "scenario"), "update"))
        .filter_map(|alert| Some((alert, now - time(alert, "stop_at")?.ticks)))
        .filter(|(_, age)| *age < 7 * DAY_TICKS)
        .collect();
    let day: Vec<(&Value, i64)> = found.iter().copied().filter(|(_, age)| *age < DAY_TICKS).collect();
    let mut hours = [0i64; 24];
    for (alert, age) in &day {
        hours[23 - (age.max(&0) / HOUR_TICKS) as usize] += events(alert);
    }
    let last_hour = found.iter().filter(|(_, age)| *age < HOUR_TICKS).count();
    json!({
        "day": day.iter().map(|(alert, _)| events(alert)).sum::<i64>(), "week": found.iter().map(|(alert, _)| events(alert)).sum::<i64>(),
        "partial": alerts.len() >= 1000, "hours": hours,
        "scenarios": top(day.iter().map(|(alert, _)| (short(text_of(alert, "scenario")), events(alert)))),
        "attackers": top(day.iter().map(|(alert, _)| (first(&alert["source"], &["ip", "value"]), events(alert)))),
        "countries": top(day.iter().map(|(alert, _)| (first(&alert["source"], &["cn"]), events(alert)))),
        // Three times the usual hour of this week, and enough of them to matter.
        "spike": last_hour >= 5 && last_hour as f64 > 3.0 * found.len() as f64 / (7.0 * 24.0),
    })
}

/// Bouncers with their last contact. `stale` is set when the firewall part has not asked for bans for 5 minutes. Others
/// only ask when they need to, and an old registration does not matter while a newer one works.
pub fn bouncers(text: &str, now: i64) -> (Vec<Value>, bool) {
    let mut firewall_ages = Vec::new();
    let mut found = Vec::new();
    for bouncer in array(text).iter().filter(|bouncer| bouncer["revoked"] != true && !text_of(bouncer, "name").is_empty()) {
        let age = time(bouncer, "last_pull").map(|time| now - time.ticks);
        if has(text_of(bouncer, "type"), "firewall") || has(text_of(bouncer, "name"), "firewall") {
            firewall_ages.push(age);
        }
        let seen = age.map_or("never connected".to_owned(), |age| format!("asked {}", crate::time::ago(age)));
        found.push(json!({ "name": text_of(bouncer, "name"), "seen": seen }));
    }
    let stale = !firewall_ages.is_empty() && firewall_ages.iter().all(|age| age.is_none_or(|age| age > 5 * MINUTE_TICKS));
    (found, stale)
}

/// How many installed rules have an update or were edited by hand.
pub fn hub(text: &str) -> (usize, usize) {
    let text = text.trim();
    let Ok(root) = serde_json::from_str::<Value>(text) else { return (0, 0) };
    let lists: Vec<&Value> = root.as_object().map_or_else(|| vec![&root], |groups| groups.values().collect());
    let count = |word: &str| lists.iter().filter_map(|list| list.as_array()).flatten().filter(|item| lower(text_of(item, "status")).contains(word)).count();
    (count("update"), count("tainted"))
}

/// What a lookup found, as a sentence.
pub fn lookup_result(output: &str, ok: bool, value: &str) -> Value {
    if !ok {
        return json!({ "blocked": null, "text": output.lines().find(|line| !line.trim().is_empty()).unwrap_or("The host did not answer.").trim() });
    }
    let alerts = array(output);
    let mut reasons: Vec<String> = Vec::new();
    for decision in alerts.iter().flat_map(|alert| items(alert, "decisions")) {
        let who = if is_community(text_of(decision, "origin")) { "community list" } else { "this host" };
        let reason = format!("{who}: {}", short(first(decision, &["scenario"])));
        if !reasons.contains(&reason) {
            reasons.push(reason);
        }
    }
    let text = if reasons.is_empty() { format!("{value} is not blocked.") } else { format!("{value} is blocked ({}).", reasons[..reasons.len().min(4)].join("; ")) };
    json!({ "blocked": !reasons.is_empty(), "text": text })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> i64 {
        Moment::parse("2026-12-01T12:00:00Z").unwrap().ticks
    }

    #[test]
    fn addresses_are_checked() {
        for good in ["192.0.2.5", " 192.0.2.0/24 ", "2001:db8::/32", "::1"] {
            assert_eq!(address(good).unwrap(), good.trim());
        }
        for bad in ["", "192.0.2.5; rm -rf /", "-192.0.2.5", "192.0.2.5/99", "192.0.2.5/", "192.0.2.5/+1", "not-an-ip", "1", "192.0.2.5\nid"] {
            assert!(address(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn cscli_gets_the_option_it_needs() {
        assert_eq!(unban("192.0.2.44").unwrap(), "cscli decisions delete --ip '192.0.2.44'");
        assert_eq!(unban("192.0.2.0/24").unwrap(), "cscli decisions delete --range '192.0.2.0/24'");
    }

    #[test]
    fn both_time_formats_are_read() {
        for text in ["2026-12-01T10:00:00Z", "2026-12-01 10:00:00 +0000 UTC", "2026-12-01 11:00:00.000000001 +0100 CET", "2026-12-01 10:00:00.0 +0000 +0000"] {
            assert_eq!(time(&json!({ "t": text }), "t").map(|time| now() - time.ticks), Some(2 * HOUR_TICKS), "{text}");
        }
        for bad in ["", "yesterday", "2026-12-01 10:00:00", "a b é1234 c", "2026-12-01 10:00:00 ééééé UTC"] {
            assert!(time(&json!({ "t": bad }), "t").is_none(), "{bad}");
        }
    }

    #[test]
    fn go_durations_are_read() {
        assert_eq!(duration("3h59m30s"), Some(4 * HOUR_TICKS - 30 * SECOND_TICKS));
        assert_eq!(duration("167h0m0s"), Some(167 * HOUR_TICKS));
        assert_eq!(duration("-1h2m"), Some(-62 * MINUTE_TICKS));
        assert_eq!(duration("1.5ms"), Some(15_000));
        for bad in ["", "-", "5", "h", "1x", "1h5", "é", "1é", "9e99h"] {
            assert_eq!(duration(bad), None, "{bad}");
        }
    }

    #[test]
    fn local_bans_leave_the_community_list_out() {
        let text = r#"level=warning
            [{"source":{"cn":"NL","as_name":"Example AS"},"events_count":12,"start_at":"2026-12-01 10:00:00 +0000 UTC","stop_at":"2026-12-01 10:05:00 +0000 UTC",
              "decisions":[{"origin":"crowdsec","scenario":"crowdsecurity/ssh-bf","value":"198.51.100.7","duration":"3h59m30s"},
                           {"origin":"CAPI","scenario":"x/y","value":"203.0.113.9","duration":"1h"},{"origin":"lists","value":"203.0.113.10"}]}]"#;
        let bans = bans(text, now());
        assert_eq!(bans.len(), 1);
        assert_eq!((&bans[0]["ip"], &bans[0]["scenario"], &bans[0]["events"]), (&json!("198.51.100.7"), &json!("ssh-bf"), &json!(12)));
        assert_eq!(bans[0]["ends"], "2026-12-01T15:59:30.0000000+00:00");
    }

    #[test]
    fn attacks_are_counted_by_hour() {
        let alert = |minutes: i64, events: i64| {
            let time = chrono::DateTime::from_timestamp(now() / 10_000_000 - minutes * 60, 0).unwrap();
            json!({ "scenario": "crowdsecurity/ssh-bf", "events_count": events, "stop_at": time.format("%Y-%m-%d %H:%M:%S +0000 UTC").to_string(), "source": { "ip": "192.0.2.9", "cn": "NL" } })
        };
        let list = json!([alert(10, 6), alert(90, 0), alert(3 * 24 * 60, 5), alert(8 * 24 * 60, 9), { "scenario": "update : +15 bans", "stop_at": "2026-12-01T11:59:00Z" }]);
        let result = attacks(&list.to_string(), now());
        assert_eq!((&result["day"], &result["week"], &result["spike"]), (&json!(7), &json!(12), &json!(false)));
        assert_eq!((&result["hours"][23], &result["hours"][22]), (&json!(6), &json!(1)));
        assert_eq!(result["attackers"], json!(["192.0.2.9 (7)"]));
        let burst: Vec<Value> = (0..8).map(|minutes| alert(minutes, 1)).collect();
        assert_eq!(attacks(&Value::from(burst).to_string(), now())["spike"], true);
        assert_eq!(attacks("not json", now())["day"], 0);
    }

    #[test]
    fn only_a_silent_firewall_bouncer_is_stale() {
        let list = |entries: Value| bouncers(&entries.to_string(), now()).1;
        let fresh = json!({ "name": "cs-firewall-bouncer-2", "last_pull": "2026-12-01T11:59:50Z" });
        let old = json!({ "name": "cs-firewall-bouncer-1", "last_pull": "2026-01-01T00:00:00Z" });
        let web = json!({ "name": "nginx", "type": "crowdsec-nginx-bouncer", "last_pull": "2026-11-01T00:00:00Z" });
        assert!(!list(json!([fresh, old, web])) && !list(json!([web])) && !list(json!([])));
        assert!(list(json!([old, web])) && list(json!([{ "name": "x", "type": "crowdsec-firewall-bouncer" }])));
    }

    #[test]
    fn hub_states_are_counted_in_both_formats() {
        assert_eq!(hub(r#"{"collections":[{"status":"enabled,update-available"},{"status":"enabled,tainted"},{"status":"enabled"}],"x":1}"#), (1, 1));
        assert_eq!(hub(r#"[{"status":"enabled,update-available"}]"#), (1, 0));
        assert_eq!(hub(""), (0, 0));
    }

    #[test]
    fn a_lookup_reads_as_a_sentence() {
        let found = r#"[{"decisions":[{"origin":"CAPI","scenario":"crowdsecurity/ssh-bf"},{"origin":"CAPI","scenario":"crowdsecurity/ssh-bf"}]}]"#;
        assert_eq!(lookup_result(found, true, "192.0.2.1")["text"], "192.0.2.1 is blocked (community list: ssh-bf).");
        assert_eq!(lookup_result("[]", true, "192.0.2.1")["text"], "192.0.2.1 is not blocked.");
        assert_eq!(lookup_result("\nCrowdSec is not installed.\n", false, "x")["text"], "CrowdSec is not installed.");
    }

    #[test]
    fn numbers_are_grouped() {
        assert_eq!([0, 999, 1000, 15809, -1234567].map(grouped), ["0", "999", "1,000", "15,809", "-1,234,567"]);
    }
}
