//! Security logic: what a host scan means, how to repair it, who attacks, and who may sign in.
//!
//! C# calls every operation through `opsdesk_security_call` with JSON in and `{"ok": …}` or `{"error": …}` out. Commands run
//! on the host over SSH, which stays with the caller. C# stores reports and readings without looking inside.

use std::os::raw::{c_char, c_int};

use serde_json::Value;

use crate::{bridge, elevation};

mod advice;
mod crowdsec;
mod deep;
mod fixes;
mod keys;
mod scan;
mod scripts;
mod view;

use crate::bridge::{Failure, Result, items, text_of};

fn int(value: &Value, name: &str) -> i64 {
    value[name].as_i64().unwrap_or(0)
}

fn call(operation: &str, args: &Value) -> Result<Value> {
    let (output, value) = (text_of(args, "output"), text_of(args, "value"));
    let elevated = |command: &str| Value::from(elevation::wrap(command, int(args, "elevation") as c_int));
    Ok(match operation {
        "scanCommand" => elevated(&scripts::scan(text_of(args, "nonce"))),
        "report" => advice::report(output, text_of(args, "nonce"), text_of(args, "now")),
        "summary" => advice::summary(args),
        "deepCommand" => elevated(scripts::DEEP),
        "deep" => deep::read(args),
        "view" => view::view(args),
        "issues" => view::issues(args).into(),
        "unban" => elevated(&crowdsec::unban(value)?),
        "lookup" => elevated(&crowdsec::lookup(value)?),
        "lookupResult" => crowdsec::lookup_result(output, args["ok"] == true, value.trim()),
        "searchLogs" => elevated(&crowdsec::search_logs(value)?),
        "sharing" => elevated(&crowdsec::set_sharing(args["on"] == true)),
        "pause" => elevated(&crowdsec::pause(int(args, "seconds"))),
        "resume" => elevated(&crowdsec::resume()),
        "removeKey" => elevated(&keys::remove_script(text_of(args, "user"), text_of(args, "fingerprint"))?),
        "rotation" => view::rotation(args).into(),
        _ => return Err(Failure::operation(&format!("Unknown security operation '{operation}'."))),
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_security_call(operation: *const c_char, args: *const c_char) -> *mut c_char {
    bridge::export(operation, args, call)
}

#[cfg(test)]
mod script_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Map, json};

    #[test]
    fn hostile_input_never_panics() {
        let odd = json!(["", "é", "listen=é é:é\nlisten=tcp [::é]:1\n##END", "@@CS|1\n@@ALERTS_BEGIN\n[{\"stop_at\":\"é é ééééé\"}]\n@@ALERTS_END\n@@AK|é|ssh-rsa AAAAAAAA",
            "@@AK_BEGIN", "@@SSHD_BEGIN", "192.0.2.1/é", -1, i64::MAX, null, true, {}, ["é", null, {}],
            { "name": "é", "report": { "score": i64::MAX, "scannedAt": "é", "facts": { "ports": [{ "port": "é", "public": true }], "sshd": { "é": 1, "permitrootlogin": "é" } }, "findings": [null, { "penalty": i64::MAX }] },
              "deep": { "crowdsec": { "outdated": -5, "attacks": { "day": i64::MIN }, "bans": [{ "events": -3 }] }, "fail2ban": {}, "keys": [{}], "sudo": ["é"], "noPassword": ["é"] } }]);
        let names = ["output", "value", "nonce", "now", "report", "hostId", "hosts", "host", "keyQuery", "user", "fingerprint", "seconds", "on", "ok", "elevation"];
        let source = include_str!("mod.rs");
        let operations: Vec<&str> = source.lines().filter_map(|line| line.trim().strip_prefix('"')?.split_once("\" => ")).map(|(name, _)| name).collect();
        assert!(operations.len() >= 16);
        for operation in operations {
            for value in odd.as_array().unwrap() {
                let all: Map<String, Value> = names.iter().map(|name| ((*name).to_owned(), value.clone())).collect();
                let _ = call(operation, &Value::Object(all));
                for name in names {
                    let mut args = json!({ "output": "root=1\n##END", "now": "2026-12-01T00:00:00Z", "hosts": [value], "host": value, "report": value });
                    args[name] = value.clone();
                    let _ = call(operation, &args);
                }
            }
        }
    }
}
