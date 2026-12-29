//! Backup logic: plans and sets for restic and borg, restores, discovery and how safe the data is.
//!
//! C# calls every operation through `opsdesk_backup_call` with JSON in and `{"ok": …}` or `{"error": …}` out. Commands run
//! on the host over SSH, which stays with the caller.

use std::os::raw::{c_char, c_int};

use serde_json::Value;

use crate::{bridge, elevation};

mod health;
mod overview;
mod parse;
mod plans;
mod restore;
mod rules;
mod scripts;
mod sets;

use crate::bridge::{Failure, Result, items, optional, text_of};

fn int(value: &Value, name: &str) -> i64 {
    value[name].as_i64().unwrap_or(0)
}

/// Text items; a null or a number counts as empty text, which every check refuses.
fn strings<'a>(value: &'a Value, name: &str) -> Vec<&'a str> {
    items(value, name).iter().map(|item| item.as_str().unwrap_or("")).collect()
}

/// Wraps a command in the host's sudo or doas mode.
fn elevated(command: &str, args: &Value) -> String {
    elevation::wrap(command, args["elevation"].as_i64().unwrap_or(0) as c_int)
}

fn call(operation: &str, args: &Value) -> Result<Value> {
    let (plan, set, repo, output) = (&args["plan"], &args["set"], &args["repo"], text_of(args, "output"));
    Ok(match operation {
        "planUrl" => plans::repository_url(plan).into(),
        "planProblems" => plans::problems(plan).into(),
        "planEnvFile" => plans::env_file(plan)?.into(),
        "planScript" => plans::backup_script(plan)?.into(),
        "planService" => plans::service_unit(plan)?.into(),
        "planTimer" => plans::timer_unit(plan)?.into(),
        "planInstall" => plans::install_script(plan)?.into(),
        "planPreview" => plans::preview(plan).into(),
        "planCommand" => plans::command(args)?.into(),
        "manifestProblems" => rules::manifest(&args["manifest"]).into(),
        "hookProblems" => rules::hooks(&args["hooks"]).into(),
        "timerScript" => scripts::TIMERS.into(),
        "timerCommand" => elevated(scripts::TIMERS, args).into(),
        "discoveryScript" => scripts::DISCOVERY.into(),
        "discoveryCommand" => elevated(&format!("{}\n{}", scripts::DISCOVERY, scripts::TIMERS), args).into(),
        "timers" => parse::timer_inventory(output),
        "inventory" => parse::inventory(output),
        "inventorySummary" => parse::inventory_summary(&args["inventory"]).into(),
        "snapshots" => parse::snapshots(output)?.into(),
        "archives" => parse::borg_archives(output).into(),
        "status" => parse::status(output),
        "statuses" => parse::statuses(output).into(),
        "statusCommand" => elevated(&sets::status_command(&strings(args, "names")), args).into(),
        "treeLines" => parse::tree_lines(text_of(args, "engine"), output).into(),
        "scriptRevision" => sets::REVISION.to_string().into(),
        "scheduleEvery" => rules::days(rules::schedule_days(text_of(args, "schedule"))).into(),
        "isName" => rules::is_name(text_of(args, "value")).into(),
        "archivePrefix" => sets::archive_prefix(set, &args["source"], 0).into(),
        "setProblems" => sets::problems(set).into(),
        "setWarnings" => sets::warnings(set).into(),
        "setUrl" => plans::repository_url(repo).into(),
        "setEnvPath" => sets::env_path(set, repo).into(),
        "setEnvFile" => sets::env_file(set, repo, &args["credentials"]).into(),
        "setScript" => sets::backup_script(set)?.into(),
        "setService" => sets::service_unit(set).into(),
        "setTimer" => sets::timer_unit(set).into(),
        "setPreview" => sets::preview(set).into(),
        "setInstall" => sets::install_script(args)?.into(),
        "setDryRun" => sets::dry_run_script(set).into(),
        "setCommand" => sets::command(args)?.into(),
        "isStreamed" => sets::is_streamed(&args["source"]).into(),
        "dumps" => sets::dumps(&args["source"], set).iter().map(sets::Dump::json).collect::<Vec<_>>().into(),
        "planName" => restore::plan_name(text_of(args, "value"))?.into(),
        "snapshotId" => restore::snapshot_id(text_of(args, "value"))?.into(),
        "restorePlan" => restore::plan(args)?,
        "ruleId" => health::rule_id(text_of(args, "hostId"), text_of(args, "timer"))?.into(),
        "classify" => health::classify(args)?,
        "isAlerting" => health::is_alerting(text_of(args, "health")).into(),
        "transition" => health::transition(args["wasAlerting"] == true, text_of(args, "health")).into(),
        "notices" => health::notices(args).into(),
        "coverage" => health::coverage(args).into(),
        "assess" => health::assess(args),
        "summarize" => health::summarize(args),
        "overview" => overview::overview(args),
        "setCard" => overview::set_card(args),
        "adoption" => overview::adoption(args),
        "age" => crate::time::age_text(int(args, "ticks")).into(),
        _ => return Err(Failure::operation(&format!("Unknown backup operation '{operation}'."))),
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_backup_call(operation: *const c_char, args: *const c_char) -> *mut c_char {
    bridge::export(operation, args, call)
}

#[cfg(test)]
mod real_tests;
#[cfg(test)]
mod script_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Map, json};

    fn set() -> Value {
        json!({
            "id": "22222222-2222-2222-2222-222222222222", "name": "nightly", "hostId": "11111111-1111-1111-1111-111111111111",
            "hostName": "web-01", "engine": "Restic", "schedule": "*-*-* 02:30:00", "keepDaily": 7, "checkWeekly": true,
            "sources": [{ "kind": "Path", "name": "it's", "path": "/srv/it's", "enabled": true }],
            "repositories": [{ "id": "33333333-3333-3333-3333-333333333333", "kind": "Local", "engine": "Restic", "location": "/mnt/b" }],
        })
    }

    #[test]
    fn secrets_only_appear_encoded_in_the_installer() {
        let args = json!({ "set": set(), "credentials": { "33333333-3333-3333-3333-333333333333": { "password": "top-secret" } } });
        let script = call("setInstall", &args).unwrap();
        let script = script.as_str().unwrap();
        assert!(!script.contains("top-secret") && script.contains(&crate::text::base64(b"top-secret\n")));
        assert!(!call("setPreview", &args).unwrap().as_str().unwrap().contains("top-secret"));
    }

    #[test]
    fn untrusted_text_stays_quoted() {
        let script = call("setScript", &json!({ "set": set() })).unwrap();
        assert!(script.as_str().unwrap().contains(&crate::shell_quote("/srv/it's")));
        let bad = json!({ "planName": "a;id", "command": "check" });
        assert!(call("planCommand", &bad).is_err());
    }

    #[test]
    fn a_failed_poll_changes_nothing() {
        let timer = json!({ "timer": "x.timer", "active": true, "result": "exit-code", "exitStatus": 1 });
        let args = json!({ "hostId": "h", "timer": timer, "now": "2026-01-01T00:00:00Z", "pollSucceeded": false });
        assert_eq!(call("classify", &args).unwrap()["health"], "Unknown");
        assert_eq!(health::transition(true, "Unknown"), "None");
    }

    #[test]
    fn hostile_input_never_panics() {
        let odd = json!(["", "é", "@@TIMER|é", "[{\"id\":\"é\"},]", "{\"path\":\"/é%c3\",\"type\":\"file\",\"size\":1}", "{\"set\":\"é\",\"started\":9e18}",
            -1, i64::MAX, null, true, {}, ["é", null, {}], { "name": "é", "kind": "Volume", "id": "éééé", "sources": [{ "enabled": true }],
            "repositories": [{ "id": "ééé", "lastCheckOk": false }], "maxNodes": 5, "maxInputBytes": 6, "maxFileBytes": i64::MAX }]);
        let names = ["plan", "set", "repo", "source", "output", "value", "label", "planName", "snapshotId", "path", "remotePath", "destPath", "command",
            "manifest", "hooks", "inventory", "engine", "credentials", "limits", "hostId", "timer", "now", "health", "ageTicks", "targets", "sets", "runs",
            "lastSnapshots", "detected", "item", "items", "ticks", "mode", "target", "freeBytes"];
        let source = include_str!("mod.rs");
        let operations: Vec<&str> = source.lines().filter_map(|line| line.trim().strip_prefix('"')?.split_once("\" => ")).map(|(name, _)| name).collect();
        assert!(operations.len() > 50);
        for operation in operations {
            for value in odd.as_array().unwrap() {
                let all: Map<String, Value> = names.iter().map(|name| ((*name).to_owned(), value.clone())).collect();
                let _ = call(operation, &Value::Object(all));
                for name in names {
                    let mut args = json!({ "set": set(), "repo": set()["repositories"][0], "source": set()["sources"][0], "snapshotId": "a", "sets": [set()] });
                    args[name] = value.clone();
                    let _ = call(operation, &args);
                }
            }
        }
    }
}
