//! Notifications: what needs attention, when to say so, what a click does, and how a message reaches a phone or a chat.
//!
//! C# gathers the state of hosts, monitors and certificates every few seconds and carries out the commands it gets back. It holds one
//! `Planner`, which remembers what was already shown, and calls it through `opsdesk_notices_call` with JSON in and out.

use std::os::raw::c_char;

use serde_json::{Value, json};

use crate::bridge::{self, Failure, Result, items, optional, text_of};
use crate::time::moment;

mod catalogue;
mod channels;
mod clicks;
mod collect;
mod planner;
mod words;

use planner::{Issue, Planner, Round};

fn boolean(value: &Value, name: &str) -> bool {
    value[name] == true
}

/// The planner and when each problem was first seen.
#[derive(Default)]
pub struct Notices {
    planner: Planner,
    first_seen: collect::FirstSeen,
}

impl Notices {
    fn evaluate(&mut self, args: &Value) -> Value {
        let round = Round::read(args);
        let (issues, watch) = collect::collect(&args["facts"], round.settings.number("slaRiskPercent"), round.now, &mut self.first_seen);
        let (commands, badge) = self.planner.evaluate(issues, &watch, &round);
        json!({ "commands": commands, "badge": badge, "remembered": self.planner.changed_ids() })
    }

    fn call(&mut self, operation: &str, args: &Value) -> Result<Value> {
        let (id, planner) = (text_of(args, "id"), &mut self.planner);
        Ok(match operation {
            "evaluate" => self.evaluate(args),
            "seed" => {
                planner.seed(items(args, "ids"));
                Value::Null
            }
            "acknowledge" => {
                planner.acknowledge(id);
                Value::Null
            }
            "snooze" => {
                let notice = optional(args, "notice").map_or_else(|| words::tag(id), str::to_owned);
                planner.snooze(&notice, moment(args, "until").map_or(0, |until| until.ticks)).into()
            }
            "catchUp" => {
                planner.catch_up(crate::time::now(args));
                Value::Null
            }
            "jobProgress" => planner.job_progress(args, &Round::read(args)).into(),
            "jobFinished" => planner.job_finished(args, &Round::read(args)).into(),
            "preview" => preview(args),
            "catalogue" => catalogue::list(),
            "click" => clicks::read(&args["arguments"]),
            "describeRule" => collect::describe_rule(&args["rule"]).into(),
            "reminders" => collect::reminders(args),
            "channelRequest" => channels::request(args),
            "channelMissing" => channels::missing(args).into(),
            "mailServer" => channels::mail_server(text_of(args, "url")),
            "mailSubject" => channels::mail_subject(text_of(args, "message")).into(),
            _ => return Err(Failure::operation(&format!("Unknown notification operation '{operation}'."))),
        })
    }
}

/// Notifications as they would look, without waiting: one for each problem, or one summary.
fn preview(args: &Value) -> Value {
    let round = Round::read(args);
    let issues: Vec<Issue> = items(args, "issues").iter().filter_map(Issue::read).collect();
    if boolean(args, "summary") {
        return vec![planner::summary(&issues.iter().collect::<Vec<_>>(), &round, false)].into();
    }
    issues.iter().map(|issue| planner::issue_toast(issue, false, &round).0).collect()
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_notices_new() -> *mut Notices {
    Box::into_raw(Box::default())
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_notices_free(notices: *mut Notices) {
    if !notices.is_null() {
        drop(unsafe { Box::from_raw(notices) });
    }
}

/// Operations that need no memory work without a planner.
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_notices_call(notices: *mut Notices, operation: *const c_char, args: *const c_char) -> *mut c_char {
    match unsafe { notices.as_mut() } {
        Some(notices) => bridge::export(operation, args, |operation, args| notices.call(operation, args)),
        None => bridge::export(operation, args, |operation, args| Notices::default().call(operation, args)),
    }
}

#[cfg(test)]
mod tests;
