//! Alert engine, notification policy, webhook/channel request formatting and service import.

use crate::{input_text, return_text};
use regex::Regex;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::os::raw::{c_char, c_int};
use std::ptr;

const TICKS_PER_SECOND: i64 = 10_000_000;
const TICKS_PER_MINUTE: i64 = 60 * TICKS_PER_SECOND;
const MIN_RESOLVE_SECONDS: i64 = 60;
const METRIC_LOAD1: i64 = 3;
const METRIC_HOST_OFFLINE: i64 = 4;
const SEVERITY_CRITICAL: i64 = 2;
const KIND_FIRED: i64 = 0;
const KIND_RESOLVED: i64 = 1;

fn parse(input: *const c_char) -> Option<Value> {
    serde_json::from_str(&input_text(input)?).ok()
}

fn int(value: &Value, name: &str) -> i64 {
    value.get(name).and_then(Value::as_i64).unwrap_or(0)
}

fn boolean(value: &Value, name: &str) -> bool {
    value.get(name).and_then(Value::as_bool).unwrap_or(false)
}

fn string(value: &Value, name: &str) -> String {
    value
        .get(name)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

// ---- Service import -------------------------------------------------------------------------

const WEB_PORTS: [u32; 17] = [
    80, 443, 3000, 5000, 5601, 8000, 8008, 8080, 8081, 8088, 8096, 8123, 8443, 8888, 9000, 9090,
    9443,
];

struct ImportPatterns {
    server: Regex,
    listen_port: Regex,
    apache_named: Regex,
    apache_star: Regex,
    traefik_host: Regex,
    backticked: Regex,
    port_mapping: Regex,
    domain: Regex,
    ipv4: Regex,
}

impl ImportPatterns {
    fn new() -> Option<Self> {
        Some(Self {
            server: Regex::new(r"^server\s*\{").ok()?,
            listen_port: Regex::new(r"(?:^|:)(\d{2,5})(?:\s|$)").ok()?,
            apache_named: Regex::new(r"port\s+(\d+)\s+namevhost\s+(\S+)").ok()?,
            apache_star: Regex::new(r"^\*:(\d+)\s+(\S+)").ok()?,
            traefik_host: Regex::new(r"Host\(([^)]*)\)").ok()?,
            backticked: Regex::new(r"`([^`]+)`").ok()?,
            port_mapping: Regex::new(
                r"(?i)^(?:([0-9.]+|\[?[0-9a-f:]*\]?):)?(\d+)->(\d+)/(tcp|udp)$",
            )
            .ok()?,
            domain: Regex::new(
                r"(?i)^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$",
            )
            .ok()?,
            ipv4: Regex::new(r"^\d+(\.\d+){3}$").ok()?,
        })
    }

    fn is_real_name(&self, name: &str) -> bool {
        let name = name.trim().trim_end_matches('.');
        self.domain.is_match(name)
            && !name.to_ascii_lowercase().ends_with(".local")
            && !self.ipv4.is_match(name)
    }

    fn port_of(&self, spec: &str, fallback: u32) -> u32 {
        self.listen_port
            .captures(spec)
            .and_then(|found| found[1].parse().ok())
            .unwrap_or(fallback)
    }
}

/// Splits `scheme://host[:port]/...` into scheme, lower-case host and explicit non-default port.
fn split_web_url(url: &str) -> Option<(String, String, Option<u32>)> {
    let (scheme, rest) = url.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    let authority = rest.split(['/', '?', '#']).next()?;
    let authority = authority.rsplit('@').next()?;
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => (host, Some(port.parse::<u16>().ok()? as u32)),
        None => (authority, None),
    };
    let default = if scheme == "https" { 443 } else { 80 };
    Some((
        scheme,
        host.to_ascii_lowercase(),
        port.filter(|port| *port != default),
    ))
}

#[derive(Default)]
struct ImportCandidates {
    seen: HashSet<String>,
    items: Vec<Value>,
}

impl ImportCandidates {
    fn http(&mut self, name: &str, target: &str, source: &str, container: Option<&str>) {
        if self.seen.insert(format!("http|{}", target.to_ascii_lowercase())) {
            self.items.push(json!({"kind": 0, "name": name, "target": target, "port": 0,
                "source": source, "container": container}));
        }
    }

    fn tcp(&mut self, name: &str, host: &str, port: u32, container: &str) {
        if self.seen.insert(format!("tcp|{}:{port}", host.to_ascii_lowercase())) {
            self.items.push(json!({"kind": 2, "name": name, "target": host, "port": port,
                "source": "Container port", "container": container}));
        }
    }
}

#[derive(Default)]
struct NginxBlock {
    names: Vec<String>,
    ssl: bool,
    port: u32,
}

impl NginxBlock {
    fn flush(&mut self, patterns: &ImportPatterns, found: &mut ImportCandidates) {
        let block = std::mem::take(self);
        let (scheme, default) = if block.ssl { ("https", 443) } else { ("http", 80) };
        for name in block.names.iter().filter(|name| patterns.is_real_name(name)) {
            let target = if block.port == 0 || block.port == default {
                format!("{scheme}://{name}")
            } else {
                format!("{scheme}://{name}:{}", block.port)
            };
            found.http(name, &target, "nginx site", None);
        }
    }
}

fn import_services(output: &str, host_address: &str) -> Option<Vec<Value>> {
    let patterns = ImportPatterns::new()?;
    let mut found = ImportCandidates::default();
    let mut nginx = NginxBlock::default();
    let mut section = "";

    for raw in output.split('\n') {
        let line = raw.trim();
        if let Some(name) = line.strip_prefix("@@") {
            nginx.flush(&patterns, &mut found);
            section = name;
            continue;
        }
        if line.is_empty() {
            continue;
        }
        match section {
            "NGINX" => {
                if patterns.server.is_match(line) {
                    nginx.flush(&patterns, &mut found);
                } else if let Some(names) = line.strip_prefix("server_name") {
                    nginx.names.extend(
                        names
                            .trim_end_matches(';')
                            .split_whitespace()
                            .map(str::to_owned),
                    );
                } else if let Some(spec) = line.strip_prefix("listen") {
                    let spec = spec.trim_end_matches(';').trim();
                    if spec.contains("ssl") || spec.contains("443") {
                        nginx.ssl = true;
                        nginx.port = patterns.port_of(spec, 443);
                    } else if !nginx.ssl {
                        nginx.port = patterns.port_of(spec, 80);
                    }
                }
            }
            "APACHE" => {
                // "port 443 namevhost example.com (...)" or "*:80 example.com (...)"
                let Some(site) = patterns
                    .apache_named
                    .captures(line)
                    .or_else(|| patterns.apache_star.captures(line))
                else {
                    continue;
                };
                let (Ok(port), name) = (site[1].parse::<u32>(), &site[2]) else {
                    continue;
                };
                if !patterns.is_real_name(name) {
                    continue;
                }
                let scheme = if port == 443 { "https" } else { "http" };
                let target = if matches!(port, 80 | 443) {
                    format!("{scheme}://{name}")
                } else {
                    format!("{scheme}://{name}:{port}")
                };
                found.http(name, &target, "Apache site", None);
            }
            "CADDY" => {
                for address in line.trim_end_matches('{').split([',', ' ']) {
                    let address = address.trim();
                    // Bare ports and snippets are not sites.
                    if address.is_empty() || address.starts_with([':', '(']) {
                        continue;
                    }
                    let url = if address.contains("://") {
                        address.to_owned()
                    } else {
                        format!("https://{address}")
                    };
                    if let Some((scheme, host, port)) = split_web_url(&url)
                        && patterns.is_real_name(&host)
                    {
                        let target = match port {
                            Some(port) => format!("{scheme}://{host}:{port}"),
                            None => format!("{scheme}://{host}"),
                        };
                        found.http(&host, &target, "Caddy site", None);
                    }
                }
            }
            "DOCKER" => {
                let parts = line.splitn(3, '|').collect::<Vec<_>>();
                if parts.len() < 2 {
                    continue;
                }
                let container = parts[0].trim();
                let labels = parts.get(2).copied().unwrap_or_default();
                for rule in patterns.traefik_host.captures_iter(labels) {
                    for host in patterns.backticked.captures_iter(&rule[1]) {
                        if patterns.is_real_name(&host[1]) {
                            found.http(
                                &host[1],
                                &format!("https://{}", &host[1]),
                                "Traefik label",
                                Some(container),
                            );
                        }
                    }
                }
                for mapping in parts[1].split(',').map(str::trim) {
                    let Some(ports) = patterns.port_mapping.captures(mapping) else {
                        continue;
                    };
                    let ip = ports.get(1).map_or("", |ip| ip.as_str());
                    // Loopback-only ports are not reachable from this PC.
                    if !ports[4].eq_ignore_ascii_case("tcp")
                        || ip.starts_with("127.")
                        || matches!(ip, "[::1]" | "::1")
                    {
                        continue;
                    }
                    let (Ok(host_port), Ok(inner_port)) =
                        (ports[2].parse::<u32>(), ports[3].parse::<u32>())
                    else {
                        continue;
                    };
                    if host_port == 22 || inner_port == 22 {
                        continue;
                    }
                    let name = format!("{container} :{host_port}");
                    if WEB_PORTS.contains(&inner_port) || WEB_PORTS.contains(&host_port) {
                        let scheme = if matches!(inner_port, 443 | 8443 | 9443) {
                            "https"
                        } else {
                            "http"
                        };
                        found.http(
                            &name,
                            &format!("{scheme}://{host_address}:{host_port}"),
                            "Container port",
                            Some(container),
                        );
                    } else {
                        found.tcp(&name, host_address, host_port, container);
                    }
                }
            }
            _ => {}
        }
    }
    nginx.flush(&patterns, &mut found);
    Some(found.items)
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_service_import_parse(
    output: *const c_char,
    host: *const c_char,
) -> *mut c_char {
    let (Some(output), Some(host)) = (input_text(output), input_text(host)) else {
        return ptr::null_mut();
    };
    match import_services(&output, &host) {
        Some(items) => return_text(&Value::Array(items).to_string()),
        None => ptr::null_mut(),
    }
}

// ---- Alert engine ---------------------------------------------------------------------------

#[derive(Default)]
struct AlertState {
    breach_since: Option<i64>,
    clear_since: Option<i64>,
    active: bool,
    fired_at: Option<i64>,
    last_remind: Option<i64>,
}

#[derive(Default)]
pub struct AlertEngine {
    reminder_ticks: i64,
    /// Keyed by (rule id, host id).
    states: HashMap<(String, String), AlertState>,
}

/// One metrics frame for one host.
struct Frame<'a> {
    host_name: &'a str,
    host_id: &'a str,
    time: i64,
    online: bool,
    cpu: f64,
    memory: f64,
    disk: f64,
    load: f64,
}

/// Formats like the .NET custom format "0.#": at most one decimal, rounded half away from zero.
fn one_decimal(value: f64) -> String {
    let rounded = (value * 10.0).round() / 10.0;
    if rounded == 0.0 {
        "0".to_owned()
    } else {
        rounded.to_string()
    }
}

fn describe(metric: i64, value: f64, threshold: f64) -> String {
    let name = match metric {
        METRIC_HOST_OFFLINE => return "unreachable".to_owned(),
        0 => "Cpu",
        1 => "Memory",
        2 => "Disk",
        METRIC_LOAD1 => "Load1",
        _ => "Unknown",
    };
    let unit = if metric == METRIC_LOAD1 { "" } else { "%" };
    format!(
        "{name} {}{unit} > {}",
        one_decimal(value),
        one_decimal(threshold)
    )
}

fn elapsed(ticks: i64) -> String {
    let minutes = ticks / TICKS_PER_MINUTE;
    if minutes >= 60 {
        format!("{}h {}m", minutes / 60, minutes % 60)
    } else {
        format!("{}m", minutes.max(1))
    }
}

impl AlertEngine {
    fn evaluate(&mut self, frame: &Frame, rules: &[Value]) -> Vec<Value> {
        let applies = |rule: &Value| {
            boolean(rule, "enabled")
                && rule
                    .get("host_id")
                    .and_then(Value::as_str)
                    .is_none_or(|id| id == frame.host_id)
        };

        // Drop state for rules that were deleted or disabled so it can't leak or resurrect a stale "active" flag.
        let live = rules
            .iter()
            .filter(|rule| applies(rule))
            .map(|rule| string(rule, "id"))
            .collect::<HashSet<_>>();
        self.states
            .retain(|(rule, host), _| host != frame.host_id || live.contains(rule));

        let mut events = Vec::new();
        for rule in rules.iter().filter(|rule| applies(rule)) {
            let metric = int(rule, "metric");
            let offline_rule = metric == METRIC_HOST_OFFLINE;
            // Usage metrics are meaningless for an unreachable host; only the offline rule applies.
            if !frame.online && !offline_rule {
                continue;
            }

            let id = string(rule, "id");
            let name = string(rule, "name");
            let severity = int(rule, "severity");
            let hold_seconds = int(rule, "for_seconds");
            let threshold = rule.get("threshold").and_then(Value::as_f64).unwrap_or(0.0);
            let value = match metric {
                0 => frame.cpu,
                1 => frame.memory,
                2 => frame.disk,
                METRIC_LOAD1 => frame.load,
                _ => 0.0,
            };
            let breaching = if offline_rule {
                !frame.online
            } else {
                value > threshold
            };

            let mut emit = |kind: i64, text: String| {
                events.push(json!({
                    "rule_id": id, "rule_name": name,
                    "host_id": frame.host_id, "host_name": frame.host_name,
                    "kind": kind,
                    // JSON has no NaN or infinity.
                    "value": if value.is_finite() { value } else { 0.0 },
                    "message": format!("{}: {name} {text}", frame.host_name),
                    "time_ticks": frame.time, "severity": severity,
                }));
            };

            let state = self
                .states
                .entry((id.clone(), frame.host_id.to_owned()))
                .or_default();
            if breaching {
                state.clear_since = None;
                let since = *state.breach_since.get_or_insert(frame.time);
                if !state.active {
                    if frame.time - since >= hold_seconds * TICKS_PER_SECOND {
                        state.active = true;
                        state.fired_at = Some(frame.time);
                        state.last_remind = Some(frame.time);
                        emit(
                            KIND_FIRED,
                            format!("({})", describe(metric, value, threshold)),
                        );
                    }
                } else if severity == SEVERITY_CRITICAL
                    && self.reminder_ticks > 0
                    && let Some(last) = state.last_remind
                    && frame.time - last >= self.reminder_ticks
                {
                    state.last_remind = Some(frame.time);
                    let active_for = frame.time - state.fired_at.unwrap_or(last);
                    emit(
                        KIND_FIRED,
                        format!("still active after {}", elapsed(active_for)),
                    );
                }
            } else {
                state.breach_since = None;
                if state.active {
                    // A single dip below the threshold is noise; resolve only once it stays clear.
                    let since = *state.clear_since.get_or_insert(frame.time);
                    if frame.time - since
                        >= hold_seconds.max(MIN_RESOLVE_SECONDS) * TICKS_PER_SECOND
                    {
                        state.active = false;
                        state.clear_since = None;
                        emit(KIND_RESOLVED, "resolved".to_owned());
                    }
                }
            }
        }
        events
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_alert_engine_new(reminder: i64) -> *mut AlertEngine {
    Box::into_raw(Box::new(AlertEngine {
        reminder_ticks: reminder,
        ..Default::default()
    }))
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_alert_engine_free(engine: *mut AlertEngine) {
    if !engine.is_null() {
        unsafe { drop(Box::from_raw(engine)) }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_alert_engine_set_reminder(engine: *mut AlertEngine, reminder: i64) {
    if let Some(engine) = unsafe { engine.as_mut() } {
        engine.reminder_ticks = reminder;
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_alert_engine_remove_host(engine: *mut AlertEngine, host: *const c_char) {
    if let (Some(engine), Some(id)) = (unsafe { engine.as_mut() }, input_text(host)) {
        engine.states.retain(|(_, host), _| *host != id);
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_alert_engine_is_active(
    engine: *mut AlertEngine,
    rule: *const c_char,
    host: *const c_char,
) -> c_int {
    let (Some(engine), Some(rule), Some(host)) =
        (unsafe { engine.as_ref() }, input_text(rule), input_text(host))
    else {
        return 0;
    };
    engine
        .states
        .get(&(rule, host))
        .is_some_and(|state| state.active) as c_int
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_alert_engine_is_rule_active(
    engine: *mut AlertEngine,
    rule: *const c_char,
) -> c_int {
    let (Some(engine), Some(rule)) = (unsafe { engine.as_ref() }, input_text(rule)) else {
        return 0;
    };
    engine
        .states
        .iter()
        .any(|((id, _), state)| *id == rule && state.active) as c_int
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_alert_engine_active_count(engine: *mut AlertEngine) -> c_int {
    unsafe { engine.as_ref() }.map_or(0, |engine| {
        engine.states.values().filter(|state| state.active).count() as c_int
    })
}

/// Returns the raised events as a JSON array, or null when the input is unusable.
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_alert_engine_evaluate(
    engine: *mut AlertEngine,
    name: *const c_char,
    host: *const c_char,
    time: i64,
    online: c_int,
    cpu: f64,
    memory: f64,
    disk: f64,
    load: f64,
    rules: *const c_char,
) -> *mut c_char {
    let (Some(engine), Some(host_name), Some(host_id), Some(Value::Array(rules))) = (
        unsafe { engine.as_mut() },
        input_text(name),
        input_text(host),
        parse(rules),
    ) else {
        return ptr::null_mut();
    };
    let frame = Frame {
        host_name: &host_name,
        host_id: &host_id,
        time,
        online: online != 0,
        cpu,
        memory,
        disk,
        load,
    };
    return_text(&Value::Array(engine.evaluate(&frame, &rules)).to_string())
}

// ---- Notification policy --------------------------------------------------------------------

#[derive(Default)]
pub struct NotificationPolicy {
    last_notified: HashMap<(String, String), i64>,
    announced: HashSet<(String, String)>,
}

fn in_quiet_hours(hour: i64, start: i64, end: i64) -> bool {
    if start == end {
        false
    } else if start < end {
        hour >= start && hour < end
    } else {
        hour >= start || hour < end
    }
}

impl NotificationPolicy {
    /// Returns (toast, webhook).
    fn decide(&mut self, event: &Value, settings: &Value, now: i64, hour: i64) -> (bool, bool) {
        let key = (string(event, "rule_id"), string(event, "host_id"));
        let fired = int(event, "kind") == KIND_FIRED;
        let severity = int(event, "severity");

        if fired {
            // Snooze and planned maintenance mute everything except recoveries.
            let muted = ["snoozed", "maintenance"].iter().any(|list| {
                settings
                    .get(list)
                    .and_then(Value::as_array)
                    .is_some_and(|rows| {
                        rows.iter()
                            .any(|row| string(row, "host_id") == key.1 && int(row, "until_ticks") > now)
                    })
            });
            let cooldown = int(settings, "cooldown_minutes") * TICKS_PER_MINUTE;
            let cooling = self
                .last_notified
                .get(&key)
                .is_some_and(|last| now - last < cooldown);
            if muted || cooling {
                return (false, false);
            }
        } else if !self.announced.remove(&key) {
            // Only announce a recovery for a problem we announced.
            return (false, false);
        }

        let quiet = boolean(settings, "quiet_enabled")
            && in_quiet_hours(hour, int(settings, "quiet_start"), int(settings, "quiet_end"));
        let toast = boolean(settings, "toast_enabled") && !quiet;
        let webhook = (!quiet || severity == SEVERITY_CRITICAL)
            && settings
                .get("targets")
                .and_then(Value::as_array)
                .is_some_and(|targets| {
                    targets
                        .iter()
                        .any(|target| severity >= int(target, "minimum_severity"))
                });

        // A notification nobody receives must not start the cooldown or count as announced.
        if fired && (toast || webhook) {
            self.last_notified.insert(key.clone(), now);
            self.announced.insert(key);
        }
        (toast, webhook)
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_notification_policy_new() -> *mut NotificationPolicy {
    Box::into_raw(Box::default())
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_notification_policy_free(policy: *mut NotificationPolicy) {
    if !policy.is_null() {
        unsafe { drop(Box::from_raw(policy)) }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_in_quiet_hours(hour: c_int, start: c_int, end: c_int) -> c_int {
    in_quiet_hours(hour.into(), start.into(), end.into()) as c_int
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_notification_policy_decide(
    policy: *mut NotificationPolicy,
    event: *const c_char,
    settings: *const c_char,
    now: i64,
    hour: c_int,
) -> *mut c_char {
    let (Some(policy), Some(event), Some(settings)) =
        (unsafe { policy.as_mut() }, parse(event), parse(settings))
    else {
        return ptr::null_mut();
    };
    let (toast, webhook) = policy.decide(&event, &settings, now, hour.into());
    return_text(&json!({"toast": toast, "webhook": webhook}).to_string())
}

// ---- Webhook and channel requests -----------------------------------------------------------

const WEBHOOK_GENERIC: c_int = 0;
const WEBHOOK_NTFY: c_int = 1;
const WEBHOOK_SLACK: c_int = 2;
const WEBHOOK_DISCORD: c_int = 3;
const WEBHOOK_GOTIFY: c_int = 4;
const WEBHOOK_TELEGRAM: c_int = 5;

fn detect_webhook(url: &str) -> c_int {
    let url = url.to_ascii_lowercase();
    let url = url.split('#').next().unwrap_or_default();
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let (location, query) = rest.split_once('?').unwrap_or((rest, ""));
    let (authority, path) = match location.find('/') {
        Some(at) => location.split_at(at),
        None => (location, ""),
    };
    let path = path.trim_end_matches('/');
    let host = authority.rsplit('@').next().unwrap_or_default();
    let host = match host.rsplit_once(':') {
        Some((name, port)) if port.bytes().all(|byte| byte.is_ascii_digit()) => name,
        _ => host,
    };

    if host == "hooks.slack.com" {
        WEBHOOK_SLACK
    } else if matches!(
        host,
        "discord.com" | "discordapp.com" | "ptb.discord.com" | "canary.discord.com"
    ) && path.starts_with("/api/webhooks/")
    {
        WEBHOOK_DISCORD
    } else if host == "api.telegram.org"
        && path.contains("/bot")
        && path.ends_with("/sendmessage")
    {
        WEBHOOK_TELEGRAM
    } else if path.ends_with("/message") && query.contains("token=") {
        WEBHOOK_GOTIFY
    } else if host == "ntfy.sh" || host.starts_with("ntfy.") || host.contains(".ntfy.") {
        WEBHOOK_NTFY
    } else {
        WEBHOOK_GENERIC
    }
}

/// Limits are counted in UTF-16 units, as the services and the .NET side do.
fn truncate(text: &str, max: usize) -> String {
    if text.encode_utf16().count() <= max {
        return text.to_owned();
    }
    let mut used = 0;
    let mut result = text
        .chars()
        .take_while(|character| {
            used += character.len_utf16();
            used < max
        })
        .collect::<String>();
    result.push('…');
    result
}

fn percent_encode(text: &str) -> String {
    text.bytes()
        .map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (byte as char).to_string()
            }
            _ => format!("%{byte:02X}"),
        })
        .collect()
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut result = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        let hex = |at: usize| bytes.get(at).and_then(|byte| (*byte as char).to_digit(16));
        if bytes[index] == b'%'
            && let (Some(high), Some(low)) = (hex(index + 1), hex(index + 2))
        {
            result.push((high * 16 + low) as u8);
            index += 3;
        } else {
            result.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8_lossy(&result).into_owned()
}

fn query_value(url: &str, key: &str) -> Option<String> {
    let query = url.split('#').next()?.split_once('?')?.1;
    query
        .split('&')
        .filter_map(|part| part.split_once('='))
        .find(|(name, _)| name.eq_ignore_ascii_case(key))
        .map(|(_, value)| percent_decode(value))
}

fn json_post(url: &str, body: Value) -> Value {
    json!({"method": "POST", "url": url, "content_type": "application/json",
        "body": body.to_string(), "title_header": Value::Null, "authorization": Value::Null})
}

fn webhook_spec(url: &str, message: &str) -> Value {
    match detect_webhook(url) {
        WEBHOOK_NTFY => json!({"method": "POST", "url": url, "content_type": "text/plain",
            "body": message, "title_header": "OpsDesk", "authorization": Value::Null}),
        WEBHOOK_SLACK => json_post(url, json!({"text": message})),
        WEBHOOK_DISCORD => json_post(url, json!({"content": truncate(message, 2000)})),
        WEBHOOK_GOTIFY => json_post(
            url,
            json!({"title": "OpsDesk", "message": message, "priority": 5}),
        ),
        WEBHOOK_TELEGRAM => json_post(
            url.split(['?', '#']).next().unwrap_or(url),
            json!({"chat_id": query_value(url, "chat_id").unwrap_or_default(),
                "text": truncate(message, 4096)}),
        ),
        _ => json_post(url, json!({"content": message, "text": message})),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_webhook_detect(url: *const c_char) -> c_int {
    input_text(url).map_or(WEBHOOK_GENERIC, |url| detect_webhook(&url))
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_webhook_request(
    url: *const c_char,
    message: *const c_char,
) -> *mut c_char {
    let (Some(url), Some(message)) = (input_text(url), input_text(message)) else {
        return ptr::null_mut();
    };
    return_text(&webhook_spec(&url, &message).to_string())
}

/// `kind` is the C# `ChannelKind`: 0 url, 1 Pushover, 2 Matrix, 3 Apprise. Email has no HTTP request.
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_notification_channel_request(
    kind: c_int,
    url: *const c_char,
    target: *const c_char,
    token: *const c_char,
    message: *const c_char,
    transaction: *const c_char,
) -> *mut c_char {
    let (Some(url), Some(target), Some(token), Some(message), Some(transaction)) = (
        input_text(url),
        input_text(target),
        input_text(token),
        input_text(message),
        input_text(transaction),
    ) else {
        return ptr::null_mut();
    };
    let mut spec = match kind {
        0 => webhook_spec(&url, &message),
        1 => {
            // Pushover takes the token in the form body, not in a header.
            return return_text(
                &json!({"method": "POST", "url": "https://api.pushover.net/1/messages.json",
                    "content_type": "application/x-www-form-urlencoded",
                    "body": format!("token={}&user={}&title=OpsDesk&message={}",
                        percent_encode(&token), percent_encode(&target), percent_encode(&message)),
                    "title_header": Value::Null, "authorization": Value::Null})
                .to_string(),
            );
        }
        2 => {
            let home = url.split(['?', '#']).next().unwrap_or_default();
            let mut spec = json_post(
                &format!(
                    "{}/_matrix/client/v3/rooms/{}/send/m.room.message/{}",
                    home.trim_end_matches('/'),
                    percent_encode(&target),
                    percent_encode(&transaction)
                ),
                json!({"msgtype": "m.text", "body": message}),
            );
            spec["method"] = json!("PUT");
            spec
        }
        3 => json_post(&url, json!({"title": "OpsDesk", "body": message})),
        _ => return ptr::null_mut(),
    };
    if !token.is_empty() {
        spec["authorization"] = json!(format!("Bearer {token}"));
    }
    return_text(&spec.to_string())
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_log_redact(input:*const c_char)->*mut c_char {
    let Some(mut text)=input_text(input)else{return ptr::null_mut()};
    if let Ok(r)=regex::Regex::new(r"(?is)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)") { text=r.replace_all(&text,"***").into_owned(); }
    if let Ok(r)=regex::Regex::new(r#"(?i)([A-Za-z0-9_-]*(?:pass(?:word|wd|phrase)?|secret|token|api[_-]?key|account[_-]?key|private[_-]?key|b2[_-]?key|sas[_-]?token)[A-Za-z0-9_-]*)(\s*[:=]\s*)("[^"]*"|'[^']*'|\S+)"#){text=r.replace_all(&text,"${1}${2}***").into_owned()}
    if let Ok(r)=regex::Regex::new(r"(?i)\b(pass(?:word|wd|phrase)|secret|token)\s+(?!(?:is|was|for|and|or|of|to|in|on|must|should|required|prompt|incorrect|invalid|expired|file|not|too|has|did|failed|mismatch|cache|cached|protected|policy|auth|authentication|store|set|reset)\b)([^\s,;]+)"){text=r.replace_all(&text,"${1} ***").into_owned()}
    if let Ok(r)=regex::Regex::new(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}"){text=r.replace_all(&text,"Bearer ***").into_owned()}
    if let Ok(r)=regex::Regex::new(r"\b(?:AKIA|ASIA)[0-9A-Z]{12,}\b|\bgh[pousr]_[A-Za-z0-9]{20,}\b|\bsk-(?:ant-)?[A-Za-z0-9_-]{16,}|\bAAAAB3NzaC1[A-Za-z0-9+/=]{20,}"){text=r.replace_all(&text,"***").into_owned()}
    if let Ok(r)=regex::Regex::new(r"[A-Za-z0-9+/_-]{40,}={0,2}"){let mut rebuilt=String::new();let mut last=0;for m in r.find_iter(&text){rebuilt.push_str(&text[last..m.start()]);let v=m.as_str();rebuilt.push_str(if v.len()>=200{"***"}else{v});last=m.end()}rebuilt.push_str(&text[last..]);text=rebuilt}
    return_text(&text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;

    #[test]
    fn webhook_detection_preserves_ntfy_and_generic() {
        let ntfy = CString::new("https://ntfy.example.com/topic").unwrap();
        assert_eq!(opsdesk_webhook_detect(ntfy.as_ptr()), 1);
        let generic = CString::new("https://example.com/hook").unwrap();
        assert_eq!(opsdesk_webhook_detect(generic.as_ptr()), 0);
    }

    #[test]
    fn quiet_hours_wrap_midnight() {
        assert_eq!(opsdesk_in_quiet_hours(23, 23, 7), 1);
        assert_eq!(opsdesk_in_quiet_hours(3, 23, 7), 1);
        assert_eq!(opsdesk_in_quiet_hours(12, 23, 7), 0);
    }

    fn rule(threshold: f64) -> Vec<Value> {
        vec![
            json!({"id": "r", "name": "High CPU", "metric": 0, "threshold": threshold,
            "for_seconds": 0, "host_id": null, "enabled": true, "severity": 1}),
        ]
    }

    fn frame(cpu: f64, seconds: i64) -> Frame<'static> {
        Frame {
            host_name: "web",
            host_id: "h",
            time: seconds * TICKS_PER_SECOND,
            online: true,
            cpu,
            memory: 0.0,
            disk: 0.0,
            load: 0.0,
        }
    }

    #[test]
    fn decimal_thresholds_are_honoured_and_described() {
        let mut engine = AlertEngine::default();
        assert!(engine.evaluate(&frame(85.0, 0), &rule(85.5)).is_empty());
        let events = engine.evaluate(&frame(90.25, 1), &rule(85.5));
        assert_eq!(events[0]["message"], "web: High CPU (Cpu 90.3% > 85.5)");
    }

    #[test]
    fn alerts_resolve_only_after_staying_clear() {
        let mut engine = AlertEngine::default();
        assert_eq!(engine.evaluate(&frame(99.0, 0), &rule(90.0)).len(), 1);
        assert!(engine.evaluate(&frame(10.0, 1), &rule(90.0)).is_empty());
        assert!(engine.evaluate(&frame(10.0, 60), &rule(90.0)).is_empty());
        let events = engine.evaluate(&frame(10.0, 61), &rule(90.0));
        assert_eq!(events[0]["message"], "web: High CPU resolved");
    }

    #[test]
    fn webhook_host_ignores_port_and_chat_id_is_decoded() {
        assert_eq!(detect_webhook("https://ntfy.sh:8443/topic"), WEBHOOK_NTFY);
        let spec = webhook_spec("https://api.telegram.org/bot1/sendMessage?chat_id=%2D100", "x");
        assert_eq!(spec["url"], "https://api.telegram.org/bot1/sendMessage");
        assert!(spec["body"].as_str().unwrap().contains("\"-100\""));
    }
}
