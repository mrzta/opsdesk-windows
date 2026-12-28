//! Reads the second round trip: CrowdSec, fail2ban, SSH settings, keys and sudo rights of one host.

use serde_json::{Map, Value, json};

use super::{crowdsec, keys};
use crate::text::{digits, list};
use crate::time::{Moment, moment};

/// The rest of every line that starts with `@@tag|`.
fn tagged<'a>(output: &'a str, tag: &str) -> Vec<&'a str> {
    let prefix = format!("@@{tag}|");
    output.lines().filter_map(|line| line.strip_prefix(&prefix)).collect()
}

fn one<'a>(output: &'a str, tag: &str) -> &'a str {
    tagged(output, tag).first().map_or("", |value| value.trim())
}

/// The lines between `@@name_BEGIN` and `@@name_END`.
fn section<'a>(output: &'a str, name: &str) -> &'a str {
    let Some(start) = output.find(&format!("@@{name}_BEGIN")) else { return "" };
    let body = output[start..].split_once('\n').map_or("", |(_, body)| body);
    body.find(&format!("@@{name}_END")).map_or("", |end| &body[..end])
}

fn number(text: &str) -> i64 {
    digits(text.trim()).unwrap_or(0)
}

fn crowdsec_state(output: &str, now: i64) -> Value {
    let (bouncers, stale) = crowdsec::bouncers(section(output, "BOUNCERS"), now);
    let (outdated, tainted) = crowdsec::hub(section(output, "HUB"));
    let lists: Vec<String> = tagged(output, "COMMSC")
        .iter()
        .filter_map(|line| line.split_once('|'))
        .take(5)
        .map(|(count, scenario)| format!("{} ({})", crowdsec::short(scenario.trim()), crowdsec::grouped(number(count))))
        .collect();
    let version = one(output, "CSVER").rsplit([' ', '=']).next().unwrap_or("").trim_matches('"').to_owned();
    let paused = digits(one(output, "CSPAUSE")).and_then(Moment::from_unix).filter(|until| until.ticks > now);
    let enrolled = one(output, "CAPI_ENROLLED") == "1";
    json!({
        "version": version, "service": one(output, "CSSVC"), "firewall": one(output, "CSBSVC"), "pausedUntil": paused.map(Moment::json),
        "bans": crowdsec::bans(section(output, "LOCAL"), now), "attacks": crowdsec::attacks(section(output, "ALERTS"), now),
        "communityCount": number(one(output, "COMM")), "community": lists, "bouncers": bouncers, "bouncerStale": stale,
        // The value can be printed as `&false` or inside a Go expression.
        "enrolled": enrolled, "sharing": enrolled && !one(output, "CAPI_SHARING").to_ascii_lowercase().contains("false"),
        "outdated": outdated, "tainted": tainted,
    })
}

fn fail2ban_state(output: &str) -> Value {
    let head = tagged(output, "F2B");
    let Some(head) = head.first() else { return Value::Null };
    let jails: Vec<Value> = tagged(output, "F2BJ")
        .iter()
        .filter_map(|line| match line.split('|').collect::<Vec<_>>()[..] {
            [name, banned, total, ..] => Some(json!({ "name": name, "banned": number(banned), "total": number(total) })),
            _ => None,
        })
        .collect();
    json!({ "running": head.split('|').nth(1).map(str::trim) == Some("active"), "jails": jails, "day": number(one(output, "F2B24")) })
}

fn sshd(output: &str) -> Value {
    let settings: Map<String, Value> = section(output, "SSHD")
        .lines()
        .filter_map(|line| line.trim().split_once(' '))
        .filter(|(key, _)| key.bytes().all(|b| b.is_ascii_alphanumeric()))
        .map(|(key, value)| (key.to_ascii_lowercase(), value.trim().into()))
        .collect();
    if settings.is_empty() { Value::Null } else { settings.into() }
}

fn authorized(output: &str) -> Vec<Value> {
    let changed: Vec<Vec<&str>> = tagged(output, "AKFILE").iter().map(|line| line.split('|').collect()).collect();
    let used: Vec<Vec<&str>> = tagged(output, "LASTUSE").iter().map(|line| line.splitn(3, '|').collect()).collect();
    let mut found = Vec::new();
    for (user, line) in tagged(output, "AK").iter().filter_map(|line| line.split_once('|')) {
        let Some(mut key) = keys::parse(user, line) else { continue };
        let file = changed.iter().find(|parts| parts[0] == user).and_then(|parts| Moment::from_unix(digits(parts.get(1)?)?));
        let last = used.iter().find(|parts| parts.len() == 3 && parts[0] == user && key["fingerprint"] == parts[1]);
        key["fileChanged"] = file.map(Moment::json).into();
        key["lastUsed"] = last.map(|parts| parts[2].split('T').next().unwrap_or("").trim()).into();
        found.push(key);
    }
    found
}

/// `now` is this PC's clock; the host's own clock is used when it is known, so a wrong clock does not make bans look old.
pub fn read(args: &Value) -> Value {
    let output = super::text_of(args, "output").replace("\r\n", "\n");
    let output = output.as_str();
    let here = moment(args, "now").unwrap_or(Moment::MIN);
    let now = digits(one(output, "NOW")).and_then(Moment::from_unix).unwrap_or(here).ticks;
    json!({
        "readAt": here.json(), "root": one(output, "ROOT") != "0",
        "crowdsec": if one(output, "CS") == "1" { crowdsec_state(output, now) } else { Value::Null }, "fail2ban": fail2ban_state(output),
        "sshd": sshd(output), "keys": authorized(output), "sudo": list(one(output, "SUDOGRP"), ';'),
        "noPassword": tagged(output, "NOPASSWD").iter().map(|line| line.trim()).collect::<Vec<_>>(),
    })
}

/// A complete example of the output, also used by the demo and the tests of the page.
#[cfg(test)]
pub const SAMPLE: &str = r#"@@NOW|1796126400
@@ROOT|1
@@CS|1
@@CSVER|version: v1.6.4
@@CSSVC|active
@@CSBSVC|active
@@LOCAL_BEGIN
[{"id":1,"source":{"cn":"NL","as_name":"Example AS","value":"198.51.100.7"},"events_count":12,"start_at":"2026-12-01 10:00:00 +0000 UTC","stop_at":"2026-12-01 10:05:00 +0000 UTC",
  "decisions":[{"origin":"crowdsec","scenario":"crowdsecurity/ssh-bf","type":"ban","value":"198.51.100.7","duration":"3h59m30s"}]}]
@@LOCAL_END
@@COMM|15809
@@COMMSC|9000|crowdsecurity/http-probing
@@COMMSC|6809|crowdsecurity/ssh-bf
@@ALERTS_BEGIN
[{"scenario":"crowdsecurity/ssh-bf","events_count":12,"stop_at":"2026-12-01 10:05:00 +0000 UTC","source":{"ip":"198.51.100.7","cn":"NL"}}]
@@ALERTS_END
@@BOUNCERS_BEGIN
[{"name":"cs-firewall-bouncer","last_pull":"2026-12-01T11:59:55Z","revoked":false}]
@@BOUNCERS_END
@@HUB_BEGIN
{"collections":[{"status":"enabled,update-available"}]}
@@HUB_END
@@CAPI_SHARING|(func(v bool) *bool { return &v })(false)
@@CAPI_ENROLLED|1
@@F2B|1|active
@@F2BJ|sshd|2|40
@@F2B24|7
@@SSHD_BEGIN
port 22
permitrootlogin no
passwordauthentication yes
@@SSHD_END
@@AKFILE|root|1764500000
@@AK|root|ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl laptop
@@LASTUSE|root|SHA256:x|2026-11-01T10:00:00
@@SUDOGRP|sudo:alice,bob;wheel:;
@@NOPASSWD|alice ALL=(ALL) NOPASSWD: ALL
"#;

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(output: &str) -> Value {
        read(&json!({ "output": output, "now": "2026-12-01T12:00:00Z" }))
    }

    #[test]
    fn every_part_of_the_output_is_read() {
        let deep = sample(SAMPLE);
        let crowdsec = &deep["crowdsec"];
        assert_eq!((&crowdsec["version"], &crowdsec["communityCount"], &crowdsec["outdated"]), (&json!("v1.6.4"), &json!(15809), &json!(1)));
        assert_eq!(crowdsec["community"], json!(["http-probing (9,000)", "ssh-bf (6,809)"]));
        assert_eq!((&crowdsec["enrolled"], &crowdsec["sharing"], &crowdsec["bouncerStale"]), (&json!(true), &json!(false), &json!(false)));
        assert_eq!((&crowdsec["attacks"]["day"], &crowdsec["bans"][0]["ip"]), (&json!(12), &json!("198.51.100.7")));
        assert_eq!(deep["fail2ban"], json!({ "running": true, "jails": [{ "name": "sshd", "banned": 2, "total": 40 }], "day": 7 }));
        assert_eq!((&deep["sshd"]["passwordauthentication"], &deep["keys"][0]["comment"]), (&json!("yes"), &json!("laptop")));
        assert_eq!((&deep["sudo"], deep["noPassword"].as_array().unwrap().len()), (&json!(["sudo:alice,bob", "wheel:"]), 1));
    }

    #[test]
    fn missing_tools_are_empty_not_wrong() {
        let deep = sample("@@CS|0\n");
        assert!(deep["crowdsec"].is_null() && deep["fail2ban"].is_null() && deep["sshd"].is_null() && deep["root"] == true);
        assert!(sample("@@LOCAL_BEGIN").is_object());
    }

    #[test]
    fn a_pause_counts_until_it_ends() {
        let paused = |until: i64| sample(&format!("@@NOW|1000\n@@CS|1\n@@CSPAUSE|{until}\n"))["crowdsec"]["pausedUntil"].clone();
        assert!(paused(1500).is_string() && paused(900).is_null());
    }
}
