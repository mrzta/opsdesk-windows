//! Every kind of desktop notification, and which buttons it has. Buttons only open, acknowledge or snooze.

use serde_json::{Value, json};

pub const INFO: u8 = 0;
pub const WARNING: u8 = 1;
pub const CRITICAL: u8 = 2;

#[derive(Clone, Copy)]
pub struct Button {
    pub label: &'static str,
    pub action: &'static str,
    pub snooze: Option<&'static str>,
}

#[derive(Clone, Copy)]
pub struct Kind {
    pub name: &'static str,
    pub label: &'static str,
    pub severity: u8,
    pub buttons: &'static [Button],
    /// Comes from repeated checks, so it must last a few checks before it notifies. Monitors have their own rule for that.
    pub flapping: bool,
    pub monitor: bool,
    /// A single fact that is not repeated after a restart.
    pub remembered: bool,
    /// Whether its end is worth a "Recovered". A failed job that was read or a host key that was refused is not good news.
    pub recovers: bool,
    /// The list in Settings where it can be switched off; empty when it follows its members.
    pub settings: &'static str,
}

const fn open(label: &'static str) -> Button {
    Button { label, action: "open", snooze: None }
}

const fn snooze(label: &'static str, time: &'static str) -> Button {
    Button { label, action: "snooze", snooze: Some(time) }
}

const HOUR: Button = snooze("Snooze 1h", "1h");
const HOST: &[Button] = &[open("Open host"), HOUR];
const MONITOR: &[Button] = &[open("Open monitor"), HOUR];
const BACKUP: &[Button] = &[open("Open Data & Backups"), HOUR];

const fn kind(name: &'static str, label: &'static str, severity: u8, buttons: &'static [Button]) -> Kind {
    Kind { name, label, severity, buttons, flapping: false, monitor: false, remembered: false, recovers: true, settings: "General" }
}

const fn flapping(kind: Kind) -> Kind {
    Kind { flapping: true, ..kind }
}

const fn remembered(kind: Kind) -> Kind {
    Kind { remembered: true, ..kind }
}

const fn no_recovery(kind: Kind) -> Kind {
    Kind { recovers: false, ..kind }
}

const fn monitor(kind: Kind) -> Kind {
    Kind { monitor: true, settings: "Monitors", ..kind }
}

const fn follows(kind: Kind) -> Kind {
    Kind { settings: "", ..kind }
}

pub static KINDS: &[Kind] = &[
    flapping(kind("HostUnreachable", "Host unreachable", CRITICAL, HOST)),
    flapping(kind("HostAuthFailed", "Host sign-in failed", CRITICAL, HOST)),
    no_recovery(kind("HostKeyChanged", "Host key changed", CRITICAL, &[open("Review")])),
    monitor(kind("MonitorDown", "Monitor down", CRITICAL, &[open("Open monitor"), Button { label: "Acknowledge", action: "acknowledge", snooze: None }])),
    remembered(kind("SecurityFinding", "New critical security finding", CRITICAL, &[open("View finding"), open("Accept risk…")])),
    remembered(kind("CertificateUrgent", "Certificate expires within 7 days or expired", CRITICAL, &[open("View certificate")])),
    remembered(kind("CertificateSoon", "Certificate expires within 21 days", WARNING, &[open("View"), snooze("Snooze 1 day", "1d")])),
    flapping(kind("MetricThreshold", "Disk, memory or CPU over threshold", WARNING, HOST)),
    flapping(kind("ContainersUnhealthy", "Containers stopped or restarting", WARNING, &[open("Open containers")])),
    no_recovery(remembered(kind("JobFailed", "Job failed", WARNING, &[open("View results"), open("Retry failed")]))),
    kind("JobCompleted", "Job completed", INFO, &[open("View results")]),
    kind("JobProgress", "Long job progress", INFO, &[]),
    kind("Recovered", "Recovered (back to normal)", INFO, &[]),
    follows(kind("StormSummary", "Several problems at once (summary)", CRITICAL, &[open("Open Fleet"), snooze("Snooze all 1h", "1h")])),
    follows(kind("NetworkLost", "This PC lost network connectivity", WARNING, &[])),
    monitor(kind("MonitorDegraded", "Monitor fails from one vantage only", WARNING, MONITOR)),
    monitor(kind("MonitorSlow", "Monitor latency degraded", WARNING, MONITOR)),
    monitor(kind("MonitorSlaRisk", "Monitor SLA at risk", WARNING, &[open("Open monitor")])),
    Kind { settings: "Monitors", ..kind("MonitorRecovered", "Monitor recovered", INFO, &[]) },
    follows(kind("CatchUp", "Catch-up after monitoring was paused", CRITICAL, &[open("Open monitors")])),
    kind("BackupFailed", "Backup failed or repository check failed", CRITICAL, BACKUP),
    kind("BackupStale", "Snapshot is stale", WARNING, BACKUP),
    kind("BackupRestoreFailed", "Test restore failed", CRITICAL, &[open("Open Data & Backups")]),
    kind("DnsZoneIssue", "DNS zone issue", WARNING, &[open("Open DNS zones"), HOUR]),
    flapping(kind("SecurityPosture", "Security posture (paused protection, stale bouncer, public admin port, scan overdue)", WARNING, &[open("Open Security"), HOUR])),
];

pub fn find(name: &str) -> Option<&'static Kind> {
    KINDS.iter().find(|kind| kind.name == name)
}

/// For names written in this module.
pub fn known(name: &'static str) -> &'static Kind {
    find(name).unwrap_or(&KINDS[0])
}

pub fn severity_name(severity: u8) -> &'static str {
    ["Info", "Warning", "Critical"][usize::from(severity.min(CRITICAL))]
}

pub fn severity(name: &str) -> u8 {
    match name {
        "Critical" => CRITICAL,
        "Warning" => WARNING,
        _ => INFO,
    }
}

pub fn list() -> Value {
    KINDS
        .iter()
        .map(|kind| json!({ "kind": kind.name, "label": kind.label, "severity": severity_name(kind.severity), "settings": kind.settings }))
        .collect()
}
