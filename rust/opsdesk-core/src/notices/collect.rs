//! What needs attention, from the state of hosts, monitors, certificates, jobs and host keys.

use std::collections::{HashMap, HashSet};

use serde_json::Value;

use super::catalogue::{self, CRITICAL, Kind, WARNING, known};
use super::planner::{Issue, Watch};
use super::words::ago;
use super::{boolean, items, optional, text_of};
use crate::numbers::short_decimal;
use crate::text::{lower, same};
use crate::time::{DAY_TICKS, HOUR_TICKS, MINUTE_TICKS, moment};

const SECOND: i64 = MINUTE_TICKS / 60;

/// When each problem was first seen, for problems that do not know it themselves.
pub type FirstSeen = HashMap<String, i64>;

fn short(id: &str) -> String {
    id.replace('-', "")
}

fn host_group(id: &str) -> String {
    format!("host-{}", short(id).get(..12).unwrap_or(""))
}

/// Where a problem belongs: the notification group, the environment, and whether it is hidden on the lock screen.
#[derive(Clone, Default)]
struct Place {
    group: String,
    environment: Option<String>,
    production: bool,
}

fn place(host: &Value) -> Place {
    let group = text_of(host, "group");
    let tags = items(host, "tags").iter().filter_map(Value::as_str);
    Place {
        group: host_group(text_of(host, "id")),
        environment: (!group.trim().is_empty() && !same(group, "Default")).then(|| group.to_owned()),
        production: same(group, "Production") || tags.into_iter().any(|tag| same(tag, "prod") || same(tag, "production")),
    }
}

struct Collector<'a> {
    now: i64,
    first_seen: &'a mut FirstSeen,
    issues: Vec<Issue>,
    watch: Watch,
}

impl Collector<'_> {
    fn add(&mut self, id: String, kind: &'static str, severity: u8, place: &Place, subject: &str, reason: String, target: String) -> &mut Issue {
        let detected = *self.first_seen.entry(id.clone()).or_insert(self.now);
        self.put(id, known(kind), severity, place, subject, reason, target, detected)
    }

    #[allow(clippy::too_many_arguments)]
    fn put(&mut self, id: String, kind: &'static Kind, severity: u8, place: &Place, subject: &str, reason: String, target: String, detected: i64) -> &mut Issue {
        self.issues.push(Issue {
            id,
            kind,
            severity,
            group: place.group.clone(),
            subject: subject.to_owned(),
            reason,
            target,
            detected,
            environment: place.environment.clone(),
            sensitive: place.production,
            host: None,
            title: None,
            recovered: None,
            diagnosis: None,
            notify: true,
            source: None,
            accepted: false,
        });
        let last = self.issues.len() - 1;
        &mut self.issues[last]
    }

    fn host(&mut self, host: &Value) {
        let (id, name, place) = (text_of(host, "id"), text_of(host, "name"), place(host));
        let (key, target, start) = (short(id), format!("host:{id}"), self.issues.len());
        self.watch.sources.insert(id.to_owned());
        if host["online"] == false {
            if boolean(host, "unverified") {
                let reason = "Can't connect or sign in. Check the address, port and credentials".to_owned();
                self.add(format!("host-auth:{key}"), "HostAuthFailed", CRITICAL, &place, name, reason, target.clone());
            } else {
                self.add(format!("host-down:{key}"), "HostUnreachable", CRITICAL, &place, name, "Not reachable over SSH".to_owned(), target.clone());
            }
        }
        for rule in items(host, "alerts") {
            let id = format!("metric:{}:{key}", short(text_of(rule, "id")));
            self.add(id, "MetricThreshold", WARNING, &place, name, describe_rule(rule), target.clone());
        }
        for container in items(host, "containers") {
            let id = format!("container:{key}:{}:{}", text_of(container, "containerName"), text_of(container, "kind"));
            let severity = if container["severity"] == "Critical" { CRITICAL } else { WARNING };
            self.add(id, "ContainersUnhealthy", severity, &place, name, text_of(container, "detail").to_owned(), "containers".to_owned());
        }
        for issue in items(host, "security") {
            let id = format!("secposture:{key}:{}", text_of(issue, "tag"));
            let severity = catalogue::severity(text_of(issue, "severity"));
            self.add(id, "SecurityPosture", severity, &place, name, text_of(issue, "title").to_owned(), "security".to_owned());
        }
        let accepted = items(host, "accepted");
        for finding in items(host, "findings") {
            if finding["severity"] != "Critical" || finding["penalty"].as_i64().unwrap_or(0) <= 0 {
                continue;
            }
            let finding_id = text_of(finding, "id");
            let target = if safe_id(finding_id) { format!("finding:{id}/{finding_id}") } else { target.clone() };
            let issue = self.add(format!("finding:{key}:{finding_id}"), "SecurityFinding", CRITICAL, &place, name, text_of(finding, "title").to_owned(), target);
            issue.accepted = accepted.contains(&finding["id"]);
        }
        for issue in &mut self.issues[start..] {
            issue.host = Some(id.to_owned());
            issue.source = Some(id.to_owned());
        }
    }

    fn job(&mut self, job: &Value, hosts: &[Value]) {
        let host_id = text_of(job, "hostId");
        let host = hosts.iter().find(|host| text_of(host, "id") == host_id);
        let place = host.map_or_else(|| Place { group: host_group(host_id), ..Place::default() }, place);
        let at = moment(job, "at").map_or(0, |time| time.ticks);
        let id = format!("jobfail:{}:{}", short(text_of(job, "id")), at.div_euclid(SECOND));
        let reason = format!("{} failed", text_of(job, "job"));
        let issue = self.put(id, known("JobFailed"), WARNING, &place, text_of(job, "hostName"), reason, format!("host:{host_id}"), at);
        issue.host = Some(host_id.to_owned());
    }

    fn monitor(&mut self, monitor: &Value, hosts: &[Value], sla_percent: i64) {
        let (id, name, now) = (text_of(monitor, "id"), text_of(monitor, "name"), self.now);
        let host_id = optional(monitor, "hostId");
        let place = match host_id {
            Some(host_id) => hosts
                .iter()
                .find(|host| text_of(host, "id") == host_id)
                .map_or_else(|| Place { group: host_group(host_id), ..Place::default() }, place),
            None => Place { group: format!("monitor-{}", short(id).get(..12).unwrap_or("")), ..Place::default() },
        };
        let (key, start) = (short(id), self.issues.len());
        self.watch.sources.insert(id.to_owned());
        let target = || format!("monitor:{id}");
        let incident = &monitor["incident"];
        if !incident.is_null() {
            let label = text_of(incident, "diagnosis");
            let since = moment(incident, "startUtc").map_or(now, |time| time.ticks);
            let lasted = duration(now - since);
            let snoozed = moment(incident, "snoozedUntilUtc").is_some_and(|until| until.ticks > now);
            let id = format!("incident:{}", short(text_of(incident, "id")));
            let issue = if boolean(incident, "isOutage") {
                let reason = format!("{label} · {} · since {}", text_of(incident, "firstCause"), relative(now - since).replace(" ago", ""));
                let issue = self.put(id, known("MonitorDown"), CRITICAL, &place, name, reason, target(), since);
                issue.title = Some(format!("Down: {name}"));
                issue.recovered = Some(format!("Back up after {lasted}"));
                issue
            } else {
                let from = if boolean(incident, "failsOnHost") { "the host" } else { "this PC" };
                let reason = format!("Fails from {from} only · {label}");
                let issue = self.put(id, known("MonitorDegraded"), WARNING, &place, name, reason, target(), since);
                issue.title = Some(format!("Degraded: {name}"));
                issue.recovered = Some(format!("Back to normal after {lasted}"));
                issue
            };
            issue.diagnosis = Some(label.to_owned());
            issue.notify = !snoozed;
        } else if boolean(monitor, "slow") {
            let limit = milliseconds(monitor["degradedMs"].as_i64().unwrap_or(0));
            let p95 = monitor["p95Ms"].as_i64().map_or("—".to_owned(), milliseconds);
            let issue = self.put(format!("slow:{key}"), known("MonitorSlow"), WARNING, &place, name, format!("p95 {p95} over {limit} for 15 min"), target(), now);
            issue.title = Some(format!("Slow: {name}"));
            issue.recovered = Some("Response time is back to normal".to_owned());
        }
        let budget = |name: &str| monitor[name].as_f64().unwrap_or(0.0);
        let (allowed, remaining) = (budget("budgetAllowed"), budget("budgetRemaining"));
        if allowed > 0.0 && remaining < allowed * sla_percent as f64 / 100.0 {
            let month = chrono::DateTime::from_timestamp(now.div_euclid(SECOND), 0).unwrap_or_default().format("%Y%m");
            let reason = if remaining > 0.0 { format!("{} of error budget left this month", minutes(remaining)) } else { "The error budget of this month is used up".to_owned() };
            let issue = self.put(format!("sla:{key}:{month}"), known("MonitorSlaRisk"), WARNING, &place, name, reason, target(), now);
            issue.title = Some(format!("SLA at risk: {name}"));
            issue.recovered = Some("The error budget is fine again".to_owned());
        }
        let mode = text_of(monitor, "notify");
        for issue in &mut self.issues[start..] {
            issue.host = Some(host_id.unwrap_or(id).to_owned());
            issue.source = Some(id.to_owned());
            issue.notify &= mode != "Off" && (mode != "CriticalOnly" || issue.severity == CRITICAL);
        }
    }

    fn certificate(&mut self, certificate: &Value, seen: &mut HashSet<String>) {
        let (domain, days) = (text_of(certificate, "domain"), certificate["days"].as_i64());
        let key = lower(domain);
        let source = format!("cert:{key}");
        if domain.trim().is_empty() || seen.contains(&key) {
            return;
        }
        let Some(days) = days else {
            self.watch.unknown.insert(source);
            return;
        };
        seen.insert(key.clone());
        self.watch.unknown.remove(&source);
        self.watch.sources.insert(source.clone());
        if days >= certificate["warnDays"].as_i64().unwrap_or(0).max(7) {
            return;
        }
        let (kind, level, severity) = if days < 7 { ("CertificateUrgent", "urgent", CRITICAL) } else { ("CertificateSoon", "soon", WARNING) };
        let reason = match days {
            ..0 => "Certificate has expired".to_owned(),
            0 => "Certificate expires today".to_owned(),
            _ => format!("Certificate expires in {days} day{}", if days == 1 { "" } else { "s" }),
        };
        let place = Place { group: format!("cert-{key}"), ..Place::default() };
        self.add(format!("cert:{key}:{level}"), kind, severity, &place, domain, reason, format!("cert:{}", text_of(certificate, "id"))).source = Some(source);
    }

    fn host_key(&mut self, change: &Value) {
        let (host, port) = (text_of(change, "host"), change["port"].as_i64().unwrap_or(0));
        let at = moment(change, "at").map_or(self.now, |time| time.ticks);
        let place = Place { group: "hostkey".to_owned(), ..Place::default() };
        let reason = "SSH host key changed. Review before connecting".to_owned();
        self.put(format!("hostkey:{}:{port}", lower(host)), known("HostKeyChanged"), CRITICAL, &place, host, reason, "hostkey".to_owned(), at);
    }
}

/// Fits in a link: letters, digits, dots, dashes and underscores.
pub fn safe_id(id: &str) -> bool {
    (1..=64).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

pub fn collect(facts: &Value, sla_percent: i64, now: i64, first_seen: &mut FirstSeen) -> (Vec<Issue>, Watch) {
    let sources = items(facts, "sources").iter().filter_map(Value::as_str).map(str::to_owned).collect();
    let mut collector = Collector { now, first_seen, issues: Vec::new(), watch: Watch { sources, ..Watch::default() } };
    let hosts = items(facts, "hosts");
    for host in hosts.iter().filter(|host| host["enabled"] != false) {
        collector.host(host);
    }
    collector.issues.extend(items(facts, "issues").iter().filter_map(Issue::read));
    for job in items(facts, "failedJobs") {
        collector.job(job, hosts);
    }
    for monitor in items(facts, "monitors") {
        collector.monitor(monitor, hosts, sla_percent);
    }
    let mut domains = HashSet::new();
    for certificate in items(facts, "certificates") {
        collector.certificate(certificate, &mut domains);
    }
    for change in items(facts, "hostKeys") {
        collector.host_key(change);
    }
    let (issues, watch) = (collector.issues, collector.watch);
    let current: HashSet<&str> = issues.iter().map(|issue| issue.id.as_str()).collect();
    first_seen.retain(|id, _| current.contains(id.as_str()));
    (issues, watch)
}

// ---- Numbers and times ----

fn milliseconds(value: i64) -> String {
    if value < 1000 {
        return format!("{value} ms");
    }
    let text = short_decimal(value as f64 / 1000.0, 2);
    if text.contains('.') { format!("{text} s") } else { format!("{text}.0 s") }
}

fn minutes(value: f64) -> String {
    match value {
        120.0.. => format!("{} h", short_decimal(value / 60.0, 1)),
        1.0.. => format!("{} min", short_decimal(value, 0)),
        _ => format!("{} s", short_decimal(value * 60.0, 0)),
    }
}

fn relative(ticks: i64) -> String {
    if (10 * SECOND..MINUTE_TICKS).contains(&ticks) { format!("{}s ago", ticks / SECOND) } else { ago(ticks) }
}

fn duration(ticks: i64) -> String {
    match ticks {
        DAY_TICKS.. => format!("{}d {}h", ticks / DAY_TICKS, ticks % DAY_TICKS / HOUR_TICKS),
        HOUR_TICKS.. => format!("{}h {}m", ticks / HOUR_TICKS, ticks % HOUR_TICKS / MINUTE_TICKS),
        MINUTE_TICKS.. => format!("{}m", ticks / MINUTE_TICKS),
        _ => format!("{}s", (ticks / SECOND).max(1)),
    }
}

/// "Disk > 90% for 60s".
pub fn describe_rule(rule: &Value) -> String {
    let (metric, seconds) = (text_of(rule, "metric"), rule["forSeconds"].as_i64().unwrap_or(0));
    if metric == "HostOffline" {
        return format!("Host unreachable for {seconds}s");
    }
    let unit = if metric == "Load1" { "" } else { "%" };
    let metric = match metric {
        "Cpu" => "CPU",
        "Load1" => "Load",
        other => other,
    };
    format!("{metric} > {}{unit} for {seconds}s", short_decimal(rule["threshold"].as_f64().unwrap_or(0.0), 1))
}

/// Domain, DDNS and ACME alerts have no live check behind them, so they are repeated while they last. Returns the positions that are due.
pub fn reminders(args: &Value) -> Value {
    let (now, interval) = (crate::time::now(args), args["minutes"].as_i64().unwrap_or(0).clamp(0, 1_000_000) * MINUTE_TICKS);
    let muted = items(args, "muted");
    let due = |alert: &Value| {
        interval > 0
            && matches!(text_of(alert, "ruleName"), "Domain expiry" | "DDNS" | "ACME")
            && moment(alert, "timeUtc").is_some_and(|at| now - at.ticks >= interval)
            && !muted.contains(&alert["hostId"])
    };
    items(args, "alerts").iter().enumerate().filter(|(_, alert)| due(alert)).map(|(index, _)| index).collect()
}
