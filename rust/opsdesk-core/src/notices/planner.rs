//! Decides which notifications to show, replace and remove: a problem must last, comes once, and many at once become one summary.

use std::collections::{HashMap, HashSet};

use serde_json::{Map, Value, json};

use super::catalogue::{self, CRITICAL, INFO, Kind, WARNING, known, severity_name};
use super::words::{ago, clean, names, tag};
use super::{boolean, items, optional, text_of};
use crate::time::{MINUTE_TICKS, moment};

const SECOND: i64 = MINUTE_TICKS / 60;
/// More problems than this within the window become one summary.
const STORM_SIZE: usize = 3;
const STORM_WINDOW: i64 = MINUTE_TICKS;
/// New problems wait this long, so that others can join them.
const STORM_HOLD: i64 = 10 * SECOND;
const STORM: &str = "storm";
const NETWORK: &str = "network-lost";
const APP: &str = "opsdesk";

/// One thing that needs attention. The id stays the same from check to check.
#[derive(Clone)]
pub struct Issue {
    pub id: String,
    pub kind: &'static Kind,
    pub severity: u8,
    pub group: String,
    pub subject: String,
    pub reason: String,
    pub target: String,
    pub detected: i64,
    pub environment: Option<String>,
    pub sensitive: bool,
    /// The host or monitor whose snooze and maintenance mute this.
    pub host: Option<String>,
    pub title: Option<String>,
    pub recovered: Option<String>,
    pub diagnosis: Option<String>,
    pub notify: bool,
    /// The host, monitor, backup set, zone or certificate it is about.
    pub source: Option<String>,
    /// The user chose to live with it.
    pub accepted: bool,
}

impl Issue {
    pub fn read(value: &Value) -> Option<Issue> {
        let own = |name: &str| optional(value, name).map(str::to_owned);
        Some(Issue {
            id: own("id")?,
            kind: catalogue::find(text_of(value, "kind"))?,
            severity: catalogue::severity(text_of(value, "severity")),
            group: text_of(value, "group").to_owned(),
            subject: text_of(value, "subject").to_owned(),
            reason: text_of(value, "reason").to_owned(),
            target: text_of(value, "target").to_owned(),
            detected: moment(value, "detectedAt").map_or(0, |time| time.ticks),
            environment: own("environment"),
            sensitive: boolean(value, "sensitive"),
            host: own("hostId"),
            title: own("title"),
            recovered: own("recoveredBody"),
            diagnosis: own("diagnosis"),
            notify: value["notifyAllowed"] != false,
            source: own("source"),
            accepted: boolean(value, "accepted"),
        })
    }
}

/// Which sources can say that a problem is over. Without them "gone" only means that nobody looked.
#[derive(Default)]
pub struct Watch {
    pub sources: HashSet<String>,
    /// Could not be checked this time, so their problems stay as they are.
    pub unknown: HashSet<String>,
}

/// Problems that replace each other on the same source, like a certificate that first expires soon and then very soon.
fn family(kind: &Kind) -> &'static str {
    match kind.name {
        "HostUnreachable" | "HostAuthFailed" => "connection",
        "CertificateSoon" | "CertificateUrgent" => "certificate",
        _ => "",
    }
}

pub struct Settings<'a>(pub &'a Value);

impl Settings<'_> {
    fn enabled(&self) -> bool {
        boolean(self.0, "enabled")
    }
    fn on(&self, kind: &Kind) -> bool {
        self.0["kinds"][kind.name] != false
    }
    fn sound(&self, severity: u8) -> bool {
        boolean(self.0, ["soundInfo", "soundWarning", "soundCritical"][usize::from(severity.min(CRITICAL))])
    }
    pub fn number(&self, name: &str) -> i64 {
        self.0[name].as_i64().unwrap_or(0)
    }
}

/// What is true on this PC right now.
pub struct Round<'a> {
    pub settings: Settings<'a>,
    pub locked: bool,
    pub network_down: bool,
    pub quiet: bool,
    pub muted: HashSet<&'a str>,
    pub now: i64,
}

impl<'a> Round<'a> {
    pub fn read(args: &'a Value) -> Round<'a> {
        let context = &args["context"];
        Round {
            settings: Settings(&args["settings"]),
            locked: boolean(context, "locked"),
            network_down: boolean(context, "networkDown"),
            quiet: boolean(context, "quietHours"),
            muted: items(context, "muted").iter().filter_map(Value::as_str).collect(),
            now: crate::time::now(args),
        }
    }

    fn mutes(&self, issue: &Issue) -> bool {
        issue.host.as_deref().is_some_and(|host| self.muted.contains(host))
    }

    fn redacts(&self, sensitive: bool) -> bool {
        self.locked && boolean(self.settings.0, "hideDetailsWhenLocked") && sensitive
    }
}

struct Tracked {
    issue: Issue,
    tag: String,
    seen: i64,
    shown: bool,
    in_storm: bool,
    redacted: bool,
    acknowledged: bool,
    /// Was shown and then muted, so it comes back when the mute ends.
    muted: bool,
    /// Was shown and is due to come back.
    again: bool,
    shown_severity: u8,
}

#[derive(Default)]
pub struct Planner {
    tracked: Vec<Tracked>,
    last_shown: HashMap<String, (i64, u8)>,
    /// By tag, until when.
    snoozed: HashMap<String, i64>,
    /// In the order they were added.
    remembered: Vec<String>,
    remembered_changed: bool,
    recent: Vec<(String, i64)>,
    pending: Vec<String>,
    pending_since: Option<i64>,
    storm_since: Option<i64>,
    network_shown: bool,
    jobs: HashSet<String>,
    catch_up_until: Option<i64>,
}

fn show(toast: Value) -> Value {
    json!({ "show": toast })
}

fn remove(id: &str, group: &str) -> Value {
    json!({ "remove": { "tag": tag(id), "group": group } })
}

/// What Windows hands back on a click. A snooze names the notification, so that it ends exactly that one for a while.
fn arguments(action: &str, target: &str, snooze: Option<(&str, &str)>) -> Value {
    let mut arguments = Map::new();
    arguments.insert("action".into(), action.into());
    arguments.insert("target".into(), target.into());
    if let Some((time, tag)) = snooze {
        arguments.insert("for".into(), time.into());
        arguments.insert("notice".into(), tag.into());
    }
    arguments.into()
}

impl Planner {
    pub fn seed(&mut self, ids: &[Value]) {
        for id in ids.iter().filter_map(Value::as_str) {
            self.remember_id(id);
        }
        self.remembered_changed = false;
    }

    /// The ids to save, when they changed since the last call.
    pub fn changed_ids(&mut self) -> Option<&[String]> {
        std::mem::take(&mut self.remembered_changed).then_some(&self.remembered)
    }

    fn remember_id(&mut self, id: &str) {
        if !self.remembered.iter().any(|known| known == id) {
            self.remembered.push(id.to_owned());
            self.remembered_changed = true;
        }
    }

    pub fn acknowledge(&mut self, id: &str) {
        if let Some(tracked) = self.tracked.iter_mut().find(|tracked| tracked.issue.id == id) {
            tracked.acknowledged = true;
        }
    }

    /// Keeps a notification away until then; it comes back when the problem is still there. The tag of the summary stands for all its
    /// members. Returns what it was about.
    pub fn snooze(&mut self, notice: &str, until: i64) -> Vec<String> {
        let all = notice == tag(STORM);
        if !all {
            self.snoozed.insert(notice.to_owned(), until);
        }
        let mut subjects = Vec::new();
        for tracked in self.tracked.iter().filter(|tracked| if all { tracked.in_storm } else { tracked.tag == notice }) {
            self.snoozed.insert(tracked.tag.clone(), until);
            subjects.push(clean(&tracked.issue.subject, 60));
        }
        subjects
    }

    /// Lets a problem notify again, as if it were new. Its first notification may still be in the list, so it still counts as shown.
    fn show_again(&mut self, index: usize) {
        let tracked = &mut self.tracked[index];
        (tracked.again, tracked.in_storm, tracked.muted) = (true, false, false);
        let id = &tracked.issue.id;
        self.last_shown.remove(id);
        let before = self.remembered.len();
        self.remembered.retain(|known| known != id);
        self.remembered_changed |= self.remembered.len() < before;
    }

    fn end_snoozes(&mut self, now: i64) {
        let ended: Vec<String> = self.snoozed.iter().filter(|(_, until)| **until <= now).map(|(tag, _)| tag.clone()).collect();
        for tag in ended {
            self.snoozed.remove(&tag);
            if let Some(index) = self.tracked.iter().position(|tracked| tracked.tag == tag && tracked.shown) {
                self.show_again(index);
            }
        }
    }

    /// After a pause (app closed, PC asleep), the monitors found down within the next minute come as one notice.
    pub fn catch_up(&mut self, now: i64) {
        self.catch_up_until = Some(now + MINUTE_TICKS);
    }

    /// Returns what to do now and how many problems the badge on the taskbar shows.
    pub fn evaluate(&mut self, mut issues: Vec<Issue>, watch: &Watch, round: &Round) -> (Vec<Value>, usize) {
        let (settings, now) = (&round.settings, round.now);
        let mut commands = Vec::new();
        self.recent.retain(|(_, at)| now - at <= STORM_WINDOW);
        self.end_snoozes(now);

        let current: HashSet<&str> = issues.iter().map(|issue| issue.id.as_str()).collect();
        let unknown = |issue: &Issue| issue.source.as_ref().is_some_and(|source| watch.unknown.contains(source));
        let kept: Vec<Issue> =
            self.tracked.iter().map(|tracked| &tracked.issue).filter(|issue| unknown(issue) && !current.contains(issue.id.as_str())).cloned().collect();
        issues.extend(kept);
        let badge = issues.iter().filter(|issue| !issue.accepted && issue.severity >= WARNING && !round.mutes(issue)).count();

        let (recovered, storm_shrank) = self.drop_resolved(&issues, watch, &mut commands);
        issues.retain(|issue| !issue.accepted);
        self.network(round, &mut commands);
        let mut ready = self.update(issues, round, &mut commands);
        self.catch_up_notice(&mut ready, round, &mut commands);

        for index in ready {
            let id = &self.tracked[index].issue.id;
            if !self.pending.contains(id) {
                self.pending.push(id.clone());
                self.pending_since.get_or_insert(now);
            }
        }

        let storm = self.storm_since.is_some_and(|since| now - since < STORM_WINDOW);
        let has_members = |planner: &Self| planner.tracked.iter().any(|tracked| tracked.in_storm);
        if !storm && !has_members(self) {
            self.storm_since = None;
        }
        if !self.pending.is_empty() && (storm || self.pending_since.is_some_and(|since| now - since >= STORM_HOLD)) {
            self.release(storm, round, &mut commands);
        } else if storm_shrank && has_members(self) {
            commands.push(show(self.storm_toast(round, true)));
        }
        if storm_shrank && !has_members(self) {
            commands.push(remove(STORM, APP));
            self.storm_since = None;
        }

        if settings.enabled() {
            commands.extend(recovered_toast(&recovered, round).map(show));
        }
        (commands, badge)
    }

    /// Stops following problems that are gone. Returns those that are really over and were shown, and whether one was part of a summary.
    fn drop_resolved(&mut self, issues: &[Issue], watch: &Watch, commands: &mut Vec<Value>) -> (Vec<Issue>, bool) {
        let current: HashSet<&str> = issues.iter().filter(|issue| !issue.accepted).map(|issue| issue.id.as_str()).collect();
        let accepted = |gone: &Issue| issues.iter().any(|issue| issue.accepted && issue.id == gone.id);
        let watched = |gone: &Issue| gone.source.as_ref().is_none_or(|source| watch.sources.contains(source));
        let replaced = |gone: &Issue| !family(gone.kind).is_empty() && issues.iter().any(|issue| issue.source == gone.source && family(issue.kind) == family(gone.kind));
        let (mut recovered, mut storm_shrank) = (Vec::new(), false);
        for tracked in std::mem::take(&mut self.tracked) {
            if current.contains(tracked.issue.id.as_str()) {
                self.tracked.push(tracked);
                continue;
            }
            storm_shrank |= tracked.in_storm;
            self.pending.retain(|id| *id != tracked.issue.id);
            if tracked.shown {
                if !tracked.in_storm {
                    commands.push(remove(&tracked.issue.id, &tracked.issue.group));
                }
                if tracked.issue.kind.recovers && watched(&tracked.issue) && !accepted(&tracked.issue) && !replaced(&tracked.issue) {
                    recovered.push(tracked.issue);
                }
            }
        }
        if self.pending.is_empty() {
            self.pending_since = None;
        }
        (recovered, storm_shrank)
    }

    /// One notice when this PC is offline, instead of one for every host.
    fn network(&mut self, round: &Round, commands: &mut Vec<Value>) {
        if round.network_down && !self.network_shown && round.settings.enabled() {
            self.network_shown = true;
            let body = format!("Host and monitor checks are paused until this PC is back online · {}", ago(0));
            let title = "Warning: OpsDesk lost network connectivity";
            commands.push(show(toast(NETWORK, known("NetworkLost"), WARNING, APP, title, &body, None, "fleet", false, round)));
        } else if !round.network_down && self.network_shown {
            self.network_shown = false;
            commands.push(remove(NETWORK, APP));
        }
    }

    /// Updates what is followed and returns the positions of problems that may notify now.
    fn update(&mut self, issues: Vec<Issue>, round: &Round, commands: &mut Vec<Value>) -> Vec<usize> {
        let (settings, now) = (&round.settings, round.now);
        let flap_checks = settings.number("flapChecks").max(1);
        let cooldown = settings.number("cooldownMinutes").clamp(0, 1_000_000) * MINUTE_TICKS;
        let mut ready = Vec::new();
        let mut done = HashSet::new();
        for issue in issues {
            if !done.insert(issue.id.clone()) {
                continue;
            }
            let index = match self.tracked.iter().position(|tracked| tracked.issue.id == issue.id) {
                Some(index) => {
                    self.tracked[index].issue = issue;
                    index
                }
                None => {
                    let tag = tag(&issue.id);
                    self.tracked.push(Tracked { issue, tag, seen: 0, shown: false, in_storm: false, redacted: false, acknowledged: false, muted: false, again: false, shown_severity: INFO });
                    self.tracked.len() - 1
                }
            };
            let muted = round.mutes(&self.tracked[index].issue);
            if self.tracked[index].muted && !muted {
                self.show_again(index);
            }
            let tracked = &mut self.tracked[index];
            tracked.seen += 1;
            tracked.muted = muted && tracked.shown;
            let issue = &tracked.issue;
            let off = !settings.enabled() || !settings.on(issue.kind) || tracked.acknowledged || !issue.notify;
            let offline = round.network_down && matches!(issue.kind.name, "HostUnreachable" | "HostAuthFailed" | "MonitorDown" | "MonitorDegraded");
            if off || offline || muted || self.snoozed.contains_key(&tracked.tag) || (issue.kind.flapping && tracked.seen < flap_checks) {
                continue;
            }

            if tracked.shown && !tracked.again {
                let worse = issue.severity > tracked.shown_severity;
                if !tracked.in_storm && (worse || (tracked.redacted && !round.locked)) {
                    // Worse than before comes with sound. After unlocking, the full text replaces the hidden one silently.
                    let (toast, redacted) = issue_toast(issue, !worse, round);
                    commands.push(show(toast));
                    tracked.redacted = redacted;
                    if worse {
                        tracked.shown_severity = issue.severity;
                        self.note(index, now);
                    }
                }
                continue;
            }

            if issue.kind.remembered && self.remembered.contains(&issue.id) {
                tracked.shown = true;
                tracked.shown_severity = issue.severity;
                continue;
            }
            let cooling = self.last_shown.get(&issue.id).is_some_and(|(at, severity)| now - at < cooldown && issue.severity <= *severity);
            if !cooling {
                ready.push(index);
            }
        }
        ready
    }

    fn catch_up_notice(&mut self, ready: &mut Vec<usize>, round: &Round, commands: &mut Vec<Value>) {
        let Some(until) = self.catch_up_until else { return };
        if round.now >= until {
            self.catch_up_until = None;
        }
        let down: Vec<usize> = ready.iter().copied().filter(|index| self.tracked[*index].issue.kind.monitor).collect();
        if down.is_empty() {
            return;
        }
        ready.retain(|index| !down.contains(index));
        for index in down {
            self.mark_in_storm(index, round.now);
        }
        let kind = known("CatchUp");
        if !round.settings.on(kind) {
            return;
        }
        let all: Vec<&Issue> = self.tracked.iter().filter(|tracked| tracked.in_storm && tracked.issue.kind.monitor).map(|tracked| &tracked.issue).collect();
        let worst = all.iter().map(|issue| issue.severity).max().unwrap_or(WARNING);
        let title = format!("{}: {} monitor{} not healthy", severity_name(worst), all.len(), if all.len() == 1 { " is" } else { "s are" });
        let body = format!("Found after monitoring was paused: {}", names(all.iter().map(|issue| issue.subject.as_str()), 24));
        commands.push(show(toast("catchup", kind, worst, APP, &title, &body, None, "monitors", false, round)));
    }

    fn mark_in_storm(&mut self, index: usize, now: i64) {
        let tracked = &mut self.tracked[index];
        (tracked.shown, tracked.in_storm, tracked.again) = (true, true, false);
        tracked.shown_severity = tracked.issue.severity;
        self.note(index, now);
    }

    /// Sends what was waiting: one by one, or as a summary when it is a lot.
    fn release(&mut self, storm: bool, round: &Round, commands: &mut Vec<Value>) {
        let now = round.now;
        let waiting = std::mem::take(&mut self.pending);
        self.pending_since = None;
        let batch: Vec<usize> = waiting
            .iter()
            .filter_map(|id| self.tracked.iter().position(|tracked| tracked.issue.id == *id))
            .filter(|index| !self.tracked[*index].acknowledged && !self.snoozed.contains_key(&self.tracked[*index].tag))
            .collect();
        if storm || batch.len() + self.recent.len() > STORM_SIZE {
            if !storm {
                self.storm_since = Some(now);
                // The single notifications of the last minute become part of the summary.
                for (id, _) in &self.recent {
                    if let Some(tracked) = self.tracked.iter_mut().find(|tracked| tracked.issue.id == *id && tracked.shown && !tracked.in_storm) {
                        tracked.in_storm = true;
                        commands.push(remove(id, &tracked.issue.group));
                    }
                }
            }
            for index in batch {
                self.mark_in_storm(index, now);
            }
            commands.push(show(self.storm_toast(round, storm)));
            return;
        }
        for index in batch {
            let tracked = &mut self.tracked[index];
            let (toast, redacted) = issue_toast(&tracked.issue, false, round);
            commands.push(show(toast));
            (tracked.shown, tracked.again) = (true, false);
            tracked.redacted = redacted;
            tracked.shown_severity = tracked.issue.severity;
            self.recent.push((tracked.issue.id.clone(), now));
            self.note(index, now);
        }
    }

    fn note(&mut self, index: usize, now: i64) {
        let issue = &self.tracked[index].issue;
        let (id, severity, keep) = (issue.id.clone(), issue.severity, issue.kind.remembered);
        if keep {
            self.remember_id(&id);
        }
        self.last_shown.insert(id, (now, severity));
    }

    fn storm_toast(&self, round: &Round, silent: bool) -> Value {
        let members: Vec<&Issue> = self.tracked.iter().filter(|tracked| tracked.in_storm).map(|tracked| &tracked.issue).collect();
        summary(&members, round, silent)
    }

    /// Progress of a long job, updated in place.
    pub fn job_progress(&mut self, args: &Value, round: &Round) -> Vec<Value> {
        let kind = known("JobProgress");
        if !round.settings.enabled() || !round.settings.on(kind) {
            return Vec::new();
        }
        let (job, done, total) = (text_of(args, "job"), args["done"].as_i64().unwrap_or(0), args["total"].as_i64().unwrap_or(0));
        let (id, title) = (format!("job:{job}"), clean(text_of(args, "title"), 60));
        let status = clean(text_of(args, "status"), 80);
        let value = (total > 0).then(|| (done as f64 / total as f64).clamp(0.0, 1.0));
        let label = if total > 0 { format!("{done} of {total}") } else { String::new() };
        let progress = json!({ "title": title, "status": status, "value": value, "valueLabel": label });
        if !self.jobs.insert(job.to_owned()) {
            return vec![json!({ "update": { "tag": tag(&id), "group": "jobs", "progress": progress } })];
        }
        let mut toast = toast(&id, kind, INFO, "jobs", &title, &status, None, "jobs", true, round);
        toast["progress"] = progress;
        vec![show(toast)]
    }

    pub fn job_finished(&mut self, args: &Value, round: &Round) -> Vec<Value> {
        let (job, failed, total) = (text_of(args, "job"), args["failed"].as_i64().unwrap_or(0), args["total"].as_i64().unwrap_or(0));
        let mut commands = Vec::new();
        if self.jobs.remove(job) {
            commands.push(remove(&format!("job:{job}"), "jobs"));
        }
        let kind = known(if failed > 0 { "JobFailed" } else { "JobCompleted" });
        if !round.settings.enabled() || !round.settings.on(kind) {
            return commands;
        }
        let (head, body) = match failed {
            ..=0 => ("Job completed", format!("{total} of {total} hosts succeeded")),
            _ => (if failed == total { "Job failed" } else { "Job partly failed" }, format!("{failed} of {total} hosts failed · {}", ago(0))),
        };
        let title = format!("{head}: {}", clean(text_of(args, "title"), 60));
        let severity = if failed > 0 { WARNING } else { INFO };
        commands.push(show(toast(&format!("jobdone:{job}"), kind, severity, "jobs", &title, &body, None, "jobs", false, round)));
        commands
    }
}

#[allow(clippy::too_many_arguments)]
fn toast(id: &str, kind: &Kind, severity: u8, group: &str, title: &str, body: &str, environment: Option<&str>, target: &str, silent: bool, round: &Round) -> Value {
    let tag = tag(id);
    let buttons: Vec<Value> = kind
        .buttons
        .iter()
        .map(|button| json!({ "label": button.label, "arguments": arguments(button.action, target, button.snooze.map(|time| (time, tag.as_str()))) }))
        .collect();
    let urgent = severity == CRITICAL && boolean(round.settings.0, "criticalBreakthrough");
    let hushed = round.quiet && !urgent;
    json!({
        "tag": tag, "group": group, "kind": kind.name, "severity": severity_name(severity), "title": title, "body": body,
        "attribution": environment, "buttons": buttons, "clickArguments": arguments("open", target, None), "urgent": urgent,
        "silent": silent || !round.settings.sound(severity) || hushed, "suppressPopup": hushed,
    })
}

/// The notification for one problem, and whether its details are hidden.
pub fn issue_toast(issue: &Issue, silent: bool, round: &Round) -> (Value, bool) {
    let hidden = round.redacts(issue.sensitive);
    let severity = severity_name(issue.severity);
    let age = ago(round.now - issue.detected);
    let title = match &issue.title {
        _ if hidden => {
            let what = if issue.kind.monitor { "monitor" } else { "host" };
            format!("{severity}: a {} {what}", issue.environment.as_deref().unwrap_or("Production"))
        }
        Some(title) => clean(title, 80),
        None => format!("{severity}: {}", clean(&issue.subject, 60)),
    };
    let body = if hidden {
        format!("Unlock to see details · {age}")
    } else if issue.kind.monitor {
        clean(&issue.reason, 160)
    } else {
        format!("{} · detected {age}", clean(&issue.reason, 140))
    };
    let toast = toast(&issue.id, issue.kind, issue.severity, &issue.group, &title, &body, issue.environment.as_deref(), &issue.target, silent, round);
    (toast, hidden)
}

/// One notification for many problems.
pub fn summary(members: &[&Issue], round: &Round, silent: bool) -> Value {
    let (count, some) = (members.len(), !members.is_empty());
    let worst = members.iter().map(|issue| issue.severity).max().unwrap_or(WARNING);
    let hosts = some && members.iter().all(|issue| matches!(issue.kind.name, "HostUnreachable" | "HostAuthFailed"));
    let monitors = some && members.iter().all(|issue| issue.kind.monitor);
    let near_pc = members.iter().filter(|issue| issue.diagnosis.as_deref() == Some("Network, DNS or proxy issue")).count() * 2 > count;
    let title = format!("{}: {count} {}", severity_name(worst), if hosts { "hosts unreachable" } else if monitors { "monitors failing" } else { "problems at once" });
    let list = names(members.iter().map(|issue| issue.subject.as_str()), 24);
    let body = if round.redacts(members.iter().any(|issue| issue.sensitive)) {
        "Unlock to see details".to_owned()
    } else if hosts {
        format!("{list}. Possibly a network issue near this PC")
    } else if monitors && near_pc {
        format!("{list}. Likely this PC's connection")
    } else {
        list
    };
    let mut environments: Vec<&str> = Vec::new();
    for name in members.iter().filter_map(|issue| issue.environment.as_deref()).filter(|name| !name.is_empty()) {
        if !environments.contains(&name) {
            environments.push(name);
        }
    }
    environments.truncate(3);
    let environments = environments.join(", ");
    let shown = Some(environments.as_str()).filter(|text| !text.is_empty());
    toast(STORM, known("StormSummary"), worst, APP, &title, &body, shown, "fleet", silent, round)
}

/// One "Recovered" for all problems that ended in this round.
fn recovered_toast(recovered: &[Issue], round: &Round) -> Option<Value> {
    let kind = known("Recovered");
    let wanted = |issue: &&Issue| round.settings.on(if issue.kind.monitor { known("MonitorRecovered") } else { kind });
    let recovered: Vec<&Issue> = recovered.iter().filter(wanted).collect();
    let first = *recovered.first()?;
    let single = recovered.len() == 1;
    let (title, body) = if round.redacts(recovered.iter().any(|issue| issue.sensitive)) {
        ("Recovered: a Production host".to_owned(), "Unlock to see details".to_owned())
    } else if single {
        let body = first.recovered.as_ref().map_or_else(|| format!("{} is resolved · {}", clean(&first.reason, 80), ago(0)), |text| clean(text, 120));
        (format!("Recovered: {}", clean(&first.subject, 60)), body)
    } else {
        (format!("Recovered: {} problems", recovered.len()), names(recovered.iter().map(|issue| issue.subject.as_str()), 30))
    };
    let id = if single { first.id.clone() } else { round.now.div_euclid(SECOND).to_string() };
    let (group, target) = if single { (first.group.as_str(), first.target.as_str()) } else { (APP, "fleet") };
    let environment = first.environment.as_deref().filter(|_| single);
    let mut toast = toast(&format!("recovered:{id}"), kind, INFO, group, &title, &body, environment, target, false, round);
    toast["expiresAfter"] = "12:00:00".into();
    Some(toast)
}
