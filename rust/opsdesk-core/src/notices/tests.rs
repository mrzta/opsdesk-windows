use serde_json::{Map, Value, json};

use super::channels::{mail_server, mail_subject, missing, request};
use super::collect::{describe_rule, reminders};
use super::words::{clean, tag};
use super::*;

#[test]
fn private_values_are_left_out() {
    for (text, expected) in [
        ("up on 100.64.1.1 and 100.128.1.1", "up on a private address and 100.128.1.1"),
        ("API_KEY = abc, token: x y", "API_KEY : hidden token: hidden y"),
        ("authorization: Basic dXNlcg== end", "authorization: hidden end"),
        ("in /home/alice/app and /Users/bob/x", "in a user folder/app and a user folder/x"), // allowlist: made-up folders
        ("two\r\nlines", "two  lines"),
    ] {
        assert_eq!(clean(text, 200), expected);
    }
    assert_eq!(clean("🚀🚀🚀", 4), "🚀…");
    assert_eq!(tag("storm").len(), 32);
}

#[test]
fn rules_read_like_a_sentence() {
    assert_eq!(describe_rule(&json!({ "metric": "Disk", "threshold": 85.25, "forSeconds": 60 })), "Disk > 85.3% for 60s");
    assert_eq!(describe_rule(&json!({ "metric": "Load1", "threshold": 4, "forSeconds": 5 })), "Load > 4 for 5s");
    assert_eq!(describe_rule(&json!({ "metric": "HostOffline", "forSeconds": 60 })), "Host unreachable for 60s");
}

#[test]
fn only_slow_alerts_that_nobody_muted_are_repeated() {
    let alert = |rule: &str, host: &str, at: &str| json!({ "ruleName": rule, "hostId": host, "timeUtc": at });
    let alerts = json!([
        alert("DDNS", "a", "2026-12-01T00:00:00Z"),
        alert("Monitor", "a", "2026-12-01T00:00:00Z"),
        alert("ACME", "b", "2026-12-01T00:00:00Z"),
        alert("Domain expiry", "c", "2026-12-01T01:30:00Z"),
    ]);
    let due = |minutes: i64| reminders(&json!({ "alerts": alerts, "muted": ["b"], "minutes": minutes, "now": "2026-12-01T02:00:00Z" }));
    assert_eq!(due(120), json!([0]));
    assert_eq!(due(30), json!([0, 3]));
    assert_eq!(due(0), json!([]));
}

#[test]
fn mail_servers_and_subjects() {
    for (text, expected) in [
        ("smtp.example.com", json!({ "host": "smtp.example.com", "port": 587 })),
        ("smtp.example.com:2525", json!({ "host": "smtp.example.com", "port": 2525 })),
        ("[2001:db8::1]:25", json!({ "host": "2001:db8::1", "port": 25 })),
        ("2001:db8::1", json!({ "host": "2001:db8::1", "port": 587 })),
    ] {
        assert_eq!(mail_server(text), expected);
    }
    for text in ["", ":25", "a b", "https://x", "x:0", "x:+25", "x:99999", "[x]:25", "[2001:db8::1]25", "[2001:db8::1"] {
        assert_eq!(mail_server(text), Value::Null, "{text}");
    }
    assert_eq!(mail_subject(" disk full \r\nBcc: x@example.com"), "OpsDesk: disk full");
}

#[test]
fn a_channel_needs_its_fields_and_a_clean_token() {
    let channel = |kind: &str, token: &str| json!({ "kind": kind, "url": "https://ntfy.sh:8443/topic", "target": "room", "token": token, "message": "x" });
    assert_eq!(request(&channel("Url", ""))["title"], "OpsDesk");
    assert_eq!(request(&channel("Url", " tok "))["authorization"], "Bearer tok");
    assert!(request(&channel("Url", "a\nb")).is_null());
    assert!(request(&channel("Pushover", "")).is_null());
    assert!(request(&channel("Email", "tok")).is_null());
    assert_eq!(missing(&channel("Matrix", "")), "The access token is missing.");
    assert_eq!(missing(&channel("Matrix", "tok")), "");
}

#[test]
fn hostile_input_never_panics() {
    let odd = json!(["", "é", "é:é", "host:", "🚀", 1, -1, i64::MAX, i64::MIN, null, true, {}, ["é", null, {}],
        [{ "id": "é", "name": "é", "tags": [1], "online": false, "alerts": [{ "threshold": 1e300 }], "findings": [{ "id": "é", "severity": "Critical", "penalty": 1 }],
           "incident": { "startUtc": "é" }, "budgetAllowed": 1e300, "budgetRemaining": -1e300, "days": i64::MIN, "warnDays": i64::MAX, "domain": "é", "slow": true, "degradedMs": i64::MAX }]]);
    let names = ["id", "ids", "now", "until", "notice", "context", "settings", "facts", "issues", "summary", "job", "title", "status", "done", "failed", "total", "arguments",
        "rule", "alerts", "muted", "minutes", "kind", "url", "target", "token", "message", "hosts", "monitors", "certificates", "failedJobs", "hostKeys", "sources"];
    let source = include_str!("mod.rs");
    let operations: Vec<&str> = source.lines().filter_map(|line| line.trim().strip_prefix('"')?.split_once("\" => ")).map(|(name, _)| name).collect();
    assert!(operations.len() >= 15);
    let mut notices = Notices::default();
    for operation in operations {
        for value in odd.as_array().unwrap() {
            let all: Map<String, Value> = names.iter().map(|name| ((*name).to_owned(), value.clone())).collect();
            for now in ["2026-12-01T00:00:00Z", "0001-01-01T00:00:00Z", "9999-12-31T23:59:59Z"] {
                let _ = notices.call(operation, &json!({ "facts": all, "settings": { "enabled": true, "flapChecks": 0 }, "context": all, "now": now, "issues": value, "arguments": all }));
            }
            let _ = notices.call(operation, &Value::Object(all));
        }
    }
}
