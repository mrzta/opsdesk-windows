//! Read-only probes for LAN DNS servers: the shell scripts, and the parsers for their tagged output.

use std::sync::LazyLock;

use chrono::{SecondsFormat, Utc};
use regex::Regex;
use serde_json::{Value, json};

use super::text::{self, Span, float, has, has_any, integer, limit, non_negative};
use super::{Failure, Result, object, optional, text_of};
use crate::{elevation, shell_quote};

pub const KINDS: [&str; 6] = ["Unbound", "Dnsmasq", "CoreDns", "Technitium", "AdGuardHome", "PiHole"];

fn bad(message: &str) -> Failure {
    Failure::argument("value", message)
}

fn bad_target(message: &str) -> Failure {
    Failure::argument("target", message)
}

pub fn container_name(value: &str) -> Result<String> {
    let name = value.trim();
    if !(1..=128).contains(&text::len(name)) || !name.starts_with(|c: char| c.is_ascii_alphanumeric()) {
        return Err(bad("Container name or id is invalid."));
    }
    if !name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-')) {
        return Err(bad("Container name or id contains invalid characters."));
    }
    Ok(name.to_owned())
}

pub fn service_unit(value: &str) -> Result<String> {
    let unit = value.trim();
    if !(3..=128).contains(&text::len(unit)) || unit.starts_with('-') || !(unit.ends_with(".service") || unit.ends_with(".timer")) {
        return Err(bad("Service unit is invalid."));
    }
    if !unit.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '@' | '-')) {
        return Err(bad("Service unit contains invalid characters."));
    }
    Ok(unit.to_owned())
}

pub fn config_path(value: &str) -> Result<String> {
    let path = value.trim();
    let allowed_char = |c: char| c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_' | '.' | '+' | '~' | ' ');
    if !(5..=255).contains(&text::len(path)) || !path.starts_with('/') || path.contains("..") || !path.chars().all(allowed_char) {
        return Err(bad("Configuration path is invalid."));
    }
    let allowed_root = ["/etc/", "/opt/", "/var/", "/run/", "/usr/local/etc/"].iter().any(|root| path.starts_with(root));
    if !allowed_root || is_network_manager_path(path) {
        return Err(bad("Configuration path is outside the allowed read-only roots."));
    }
    Ok(path.to_owned())
}

pub fn endpoint(value: &str) -> Result<String> {
    let endpoint = value.trim();
    if !(3..=255).contains(&text::len(endpoint)) || endpoint.contains(['@', '/']) || text::has_control(endpoint) {
        return Err(bad("Endpoint is invalid."));
    }
    let (host, port) = endpoint.rsplit_once(':').unwrap_or(("", ""));
    let port_ok = port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u32>().is_ok_and(|port| (1..=65535).contains(&port));
    if host.is_empty() || !port_ok {
        return Err(bad("Endpoint must include a valid port."));
    }
    let host = host.trim_matches(['[', ']']);
    let name = |host: &str| !host.is_empty() && host.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'));
    if !name(host) && text::ip(host).is_none() {
        return Err(bad("Endpoint host is invalid."));
    }
    Ok(endpoint.to_owned())
}

pub fn is_network_manager_path(path: &str) -> bool {
    has_any(path, &["NetworkManager", "systemd-resolved"])
}

fn filled<'a>(target: &'a Value, name: &str) -> Option<&'a str> {
    optional(target, name).filter(|value| !value.is_empty())
}

/// The container a target names; its display name when no id is known.
pub fn container_of(target: &Value) -> &str {
    optional(target, "containerId").unwrap_or_else(|| text_of(target, "name"))
}

pub fn validate(target: &Value) -> Result<()> {
    let one_of = |name: &str, values: &[&str], message: &str| {
        if values.contains(&text_of(target, name)) { Ok(()) } else { Err(bad_target(message)) }
    };
    one_of("kind", &KINDS, "Unknown DNS resolver kind.")?;
    one_of("source", &["Host", "Container"], "Unknown DNS resolver source.")?;
    one_of("runtime", &["Native", "Docker", "Podman"], "Unknown DNS resolver runtime.")?;
    let label = |value: &str| !value.trim().is_empty() && text::len(value) <= 160 && !text::has_control(value);
    if !label(text_of(target, "id")) {
        return Err(bad_target("Invalid DNS resolver target id."));
    }
    if !label(text_of(target, "name")) {
        return Err(bad_target("Invalid DNS resolver target name."));
    }
    let native = text_of(target, "runtime") == "Native";
    if text_of(target, "source") == "Container" {
        if native {
            return Err(bad_target("Container targets require Docker or Podman."));
        }
        container_name(container_of(target))?;
    } else if !native {
        return Err(bad_target("Host targets require the native runtime."));
    } else if filled(target, "containerId").is_some() {
        return Err(bad_target("Host targets cannot name a container."));
    }
    filled(target, "serviceUnit").map_or(Ok(String::new()), service_unit)?;
    filled(target, "endpoint").map_or(Ok(String::new()), endpoint)?;
    filled(target, "configPath").map_or(Ok(String::new()), config_path)?;
    Ok(())
}

pub fn mode(args: &Value) -> i32 {
    args["elevation"].as_i64().unwrap_or(0) as i32
}

pub fn runtime_name(runtime: &str) -> &'static str {
    if runtime == "Podman" { "podman" } else { "docker" }
}

pub fn in_container(runtime: &str, container: &str, body: &str) -> String {
    format!("{} exec {} sh -c {} </dev/null", runtime_name(runtime), shell_quote(container), shell_quote(body))
}

pub fn command(args: &Value) -> Result<Value> {
    let target = &args["target"];
    let (script, message) = match text_of(args, "kind") {
        "Unbound" => (include_str!("scripts/unbound.sh"), "UnboundProbe requires an Unbound target."),
        "Dnsmasq" => (include_str!("scripts/dnsmasq.sh"), "DnsmasqProbe requires a dnsmasq target."),
        "CoreDns" => (include_str!("scripts/coredns.sh"), "CoreDnsProbe requires a CoreDNS target."),
        "Technitium" => (include_str!("scripts/technitium.sh"), "TechnitiumProbe requires a Technitium target."),
        "AdGuardHome" => (include_str!("scripts/adguard.sh"), "AdGuardHomeProbe requires an AdGuard Home target."),
        _ => (include_str!("scripts/pihole.sh"), "PiHoleProbe requires a Pi-hole target."),
    };
    if target["kind"] != args["kind"] {
        return Err(bad_target(message));
    }
    validate(target)?;
    let body = text::lf(script);
    let body = if text_of(target, "source") == "Container" {
        in_container(text_of(target, "runtime"), container_of(target), &body)
    } else {
        body
    };
    Ok(elevation::wrap(&body, mode(args)).into())
}

/// What every parser collects before it decides on a status.
#[derive(Default)]
struct Probe {
    errors: Vec<String>,
    rewrites: Vec<Value>,
    upstreams: Vec<Value>,
    version: Option<String>,
    uptime: Option<Span>,
    queries: Option<i64>,
    per_minute: Option<f64>,
    hits: Option<i64>,
    misses: Option<i64>,
    cache_percent: Option<f64>,
    blocked: Option<i64>,
    blocked_percent: Option<f64>,
    unsupported: bool,
    permission: bool,
    config_seen: bool,
}

impl Probe {
    /// `state|message` from a script's STATUS line.
    fn status(&mut self, tag: &str) {
        let (state, message) = tag.split_once('|').unwrap_or((tag, ""));
        let state = text::lower(state.trim());
        self.unsupported |= state == "unsupported";
        self.permission |= state.contains("permission") || state.contains("denied");
        if !message.is_empty() {
            self.errors.push(message.to_owned());
        }
    }

    fn rewrite(&mut self, name: &str, kind: &str, value: &str, source: &str) {
        if let Some(rewrite) = rewrite(name, kind, value, source).filter(|new| !self.rewrites.contains(new)) {
            self.rewrites.push(rewrite);
        }
    }

    fn upstream(&mut self, address: &str, zone: &str, protocol: &str) {
        let known = |old: &Value, new: &Value| old["address"] == new["address"] && old["zone"] == new["zone"];
        if let Some(new) = upstream(address, zone, protocol).filter(|new| !self.upstreams.iter().any(|old| known(old, new))) {
            self.upstreams.push(new);
        }
    }

    fn denied(&self, words: &[&str]) -> bool {
        self.permission || has_any(&self.errors.join("\n"), words)
    }

    fn finish_rates(&mut self) {
        if let (Some(hits), Some(misses)) = (self.hits, self.misses) {
            let total = hits.wrapping_add(misses);
            self.cache_percent = (total > 0).then(|| percent(hits, total));
        }
        let minutes = self.uptime.map_or(0.0, |uptime| uptime.total_seconds() / 60.0);
        self.per_minute = self.queries.filter(|_| minutes > 0.0).map(|queries| queries as f64 / minutes);
    }

    fn finish_blocked(&mut self) {
        if let (None, Some(queries @ 1..), Some(blocked)) = (self.blocked_percent, self.queries, self.blocked) {
            self.blocked_percent = Some(percent(blocked, queries));
        }
        self.blocked_percent = self.blocked_percent.map(|percent| percent.min(100.0));
    }

    /// `fallback` explains a problem that left no message of its own. A healthy resolver reports no error.
    fn result(self, status: &str, fallback: &str, window: &str) -> Value {
        let error = text::first_error(&self.errors).or_else(|| (!fallback.is_empty()).then(|| fallback.to_owned()));
        let finite = |value: Option<f64>| value.filter(|value| value.is_finite());
        json!({
            "status": status,
            "probedAt": Utc::now().to_rfc3339_opts(SecondsFormat::Micros, false),
            "health": object(json!({
                "version": self.version,
                "uptime": self.uptime.map(Span::json),
                "queries": self.queries,
                "queriesPerMinute": finite(self.per_minute),
                "cacheHits": self.hits,
                "cacheMisses": self.misses,
                "cacheHitPercent": self.cache_percent,
                "blockedPercent": self.blocked_percent,
                "queryWindow": window,
                "upstreams": self.upstreams,
                "rewrites": self.rewrites,
                "error": error.filter(|_| status != "Healthy"),
            })),
        })
    }
}

fn percent(part: i64, total: i64) -> f64 {
    (100.0 * part as f64 / total as f64).clamp(0.0, 100.0)
}

fn rewrite(name: &str, kind: &str, value: &str, source: &str) -> Option<Value> {
    let domain = text::domain(name)?;
    let value = value.trim();
    if value.is_empty() || text::len(value) > 255 {
        return None;
    }
    let kind = text::upper(kind.trim());
    let value = match kind.as_str() {
        "CNAME" => text::domain(value)?,
        "A" | "AAAA" => text::ip(value.trim_matches(['[', ']'])).filter(|ip| ip.record_type() == kind)?.to_string(),
        _ => return None,
    };
    Some(json!({ "name": domain, "type": kind, "value": value, "source": source }))
}

fn upstream(address: &str, zone: &str, protocol: &str) -> Option<Value> {
    let address = address.trim().trim_matches('"');
    let unsafe_char = |c: char| c.is_control() || c.is_whitespace() || c == '|';
    if !(1..=255).contains(&text::len(address)) || address.contains(unsafe_char) || carries_credentials(address) {
        return None;
    }
    let zone = text::domain(zone.trim().trim_matches('"'));
    let protocol = match text::lower(protocol.trim()).as_str() {
        "udp" => Some("udp"),
        "tcp" => Some("tcp"),
        "tls" => Some("tls"),
        "https" => Some("https"),
        _ if text::starts(address, "tls://") => Some("tls"),
        _ if text::starts(address, "https://") => Some("https"),
        _ if text::starts(address, "http://") => Some("tcp"),
        _ => None,
    };
    Some(object(json!({ "address": address, "zone": zone, "protocol": protocol })))
}

fn carries_credentials(value: &str) -> bool {
    has_any(value, &["password=", "passwd=", "token=", "secret=", "api_key=", "apikey=", "authorization="])
        || ((text::starts(value, "http://") || text::starts(value, "https://"))
            && value.split_once("://").is_some_and(|(_, rest)| rest.contains('@')))
}

pub fn parse(args: &Value) -> Result<Value> {
    let output = text_of(args, "output");
    Ok(match text_of(args, "kind") {
        "Unbound" => unbound(output),
        "Dnsmasq" => dnsmasq(output),
        "CoreDns" => coredns(output),
        "Technitium" => technitium(output),
        "AdGuardHome" => adguard(output),
        _ => pihole(output),
    })
}

fn content(output: &str) -> impl Iterator<Item = &str> {
    text::lines(output).map(str::trim).filter(|line| !line.is_empty())
}

/// Splits `@@TAG|rest` into the tag and the rest. A line without a tag gives "" and the whole line.
fn tagged<'a>(line: &'a str, prefix: &str) -> (&'a str, &'a str) {
    line.strip_prefix(prefix).and_then(|rest| rest.split_once('|')).unwrap_or(("", line))
}

static UNBOUND_VERSION: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)^\s*version:\s*(\S+)").unwrap());
static UNBOUND_UPTIME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)^\s*uptime:\s*([0-9]+(?:\.[0-9]+)?)").unwrap());

fn unbound(output: &str) -> Value {
    let looks_like_error = |line: &str| {
        has_any(line, &["error", "fatal", "permission denied", "unable to connect", "connection refused", "command not found"])
    };
    let mut probe = Probe::default();
    let mut stats: Vec<(String, &str)> = Vec::new();
    let mut status_error = false;
    for line in content(output) {
        let (tag, rest) = tagged(line, "@@UNBOUND_");
        let rest = rest.trim();
        match tag {
            "STATUS" => {
                // An unsupported state never doubles as a permission problem.
                probe.status(rest);
            }
            "STATUSLINE" => {
                if let Some(found) = UNBOUND_VERSION.captures(rest) {
                    probe.version = Some(limit(&found[1], 80));
                }
                if let Some(uptime) = UNBOUND_UPTIME.captures(rest).and_then(|found| Span::parse(&found[1])) {
                    probe.uptime = Some(uptime);
                }
                if looks_like_error(rest) {
                    probe.errors.push(rest.to_owned());
                    status_error = true;
                }
            }
            "STATSLINE" => match rest.split_once('=').filter(|(key, value)| !key.is_empty() && !value.is_empty()) {
                Some((key, value)) => {
                    let key = key.trim();
                    let valid = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-');
                    if (1..=80).contains(&key.len()) && key.chars().all(valid) {
                        stats.push((key.to_ascii_lowercase(), value.trim()));
                    }
                }
                None if looks_like_error(rest) => probe.errors.push(rest.to_owned()),
                None => {}
            },
            "LOCALDATA" | "LOCAL" => {
                probe.config_seen = true;
                let fields = text::tokens(rest.trim_matches('"'));
                let types = |field: &str| matches!(text::upper(field).as_str(), "A" | "AAAA" | "CNAME");
                if let Some(index) = (1..fields.len().max(1) - 1).find(|index| types(fields[*index])) {
                    probe.rewrite(fields[0], fields[index], fields[index + 1], "unbound");
                }
            }
            "UPSTREAM" => {
                probe.config_seen = true;
                probe.upstream(rest, "", "");
            }
            _ if looks_like_error(line) => probe.errors.push(line.to_owned()),
            _ => {}
        }
    }
    let stat = |key: &str| stats.iter().rev().find(|(name, _)| name == key).map(|(_, value)| *value);
    probe.uptime = probe.uptime.or_else(|| stat("time.up").and_then(Span::parse));
    probe.queries = stat("total.num.queries").and_then(non_negative);
    probe.hits = stat("total.num.cachehits").and_then(non_negative);
    probe.misses = stat("total.num.cachemiss").and_then(non_negative);
    probe.finish_rates();
    let (status, fallback) = if probe.denied(&["permission denied", "access denied", "not authorized"]) {
        ("PermissionDenied", "unbound-control access was denied.")
    } else if probe.unsupported {
        (if probe.config_seen { "Degraded" } else { "Unsupported" }, "unbound-control is not available.")
    } else if probe.queries.is_some() {
        ("Healthy", "")
    } else if status_error && !probe.config_seen {
        ("Unreachable", "Unbound did not return statistics.")
    } else if probe.config_seen || !probe.errors.is_empty() {
        ("Degraded", "Unbound statistics are incomplete.")
    } else {
        ("Unknown", "")
    };
    probe.result(status, fallback, "lifetime")
}

static DNSMASQ_VERSION: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)version\s+([0-9][0-9A-Za-z._-]*)").unwrap());

fn dnsmasq(output: &str) -> Value {
    let mut probe = Probe::default();
    let mut syntax_ok = false;
    for line in content(output) {
        let (tag, rest) = tagged(line, "@@DNSMASQ_");
        match tag {
            "STATUS" => probe.status(rest),
            "VERSION" => {
                let found = DNSMASQ_VERSION.captures(rest).map(|found| limit(&found[1], 80));
                probe.version = probe.version.take().or(found);
            }
            "TEST" => {
                if has(rest, "syntax check OK") {
                    syntax_ok = true;
                } else if has_any(rest, &["bad option", "unknown option", "syntax error", "cannot", "failed", "error"]) {
                    probe.errors.push(rest.trim().to_owned());
                }
            }
            "CONF" => {
                probe.config_seen = true;
                dnsmasq_config(rest.trim(), &mut probe);
            }
            _ if has_any(line, &["permission denied", "access denied"]) => probe.errors.push(line.to_owned()),
            _ => {}
        }
    }
    let (status, fallback) = if probe.denied(&["permission denied", "access denied"]) {
        ("PermissionDenied", "dnsmasq configuration could not be read.")
    } else if probe.unsupported && !probe.config_seen {
        ("Unsupported", "dnsmasq is not installed.")
    } else if syntax_ok {
        ("Healthy", "")
    } else if !probe.errors.is_empty() {
        ("Degraded", "dnsmasq configuration test failed.")
    } else if probe.unsupported {
        ("Degraded", "dnsmasq is not available; configuration was read only.")
    } else if probe.config_seen {
        ("Degraded", "dnsmasq configuration test did not report a result.")
    } else {
        ("Unknown", "")
    };
    probe.result(status, fallback, "unknown")
}

fn dnsmasq_config(line: &str, probe: &mut Probe) {
    let address = |text: &str| text::ip(text.trim_matches(['[', ']']));
    let Some((key, value)) = line.split_once('=') else { return };
    match key {
        "server" => {
            let value = value.trim();
            let (zone, server) = match value.strip_prefix('/') {
                Some(rest) => match rest.rsplit_once('/') {
                    Some(split) => split,
                    None => return,
                },
                None => ("", value),
            };
            if server != "#" {
                probe.upstream(server, zone, "");
            }
        }
        "address" => {
            let parts: Vec<&str> = value.trim().split('/').collect();
            if let [_, names @ .., last] = parts.as_slice()
                && let Some(ip) = address(last.trim())
            {
                for name in names {
                    probe.rewrite(name, ip.record_type(), &ip.to_string(), "dnsmasq");
                }
            }
        }
        "host-record" => {
            let parts = text::list(value, ',');
            let first = parts.iter().position(|part| address(part).is_some()).unwrap_or(parts.len());
            for ip in parts[first..].iter().map_while(|part| address(part)) {
                for name in &parts[..first] {
                    probe.rewrite(name, ip.record_type(), &ip.to_string(), "dnsmasq");
                }
            }
        }
        "cname" => {
            if let [name, target, ..] = text::list(value, ',')[..] {
                probe.rewrite(name, "CNAME", target, "dnsmasq");
            }
        }
        _ => {}
    }
}

static NAME_LABEL: LazyLock<Regex> = LazyLock::new(|| Regex::new("__name__=\"([^\"]+)\"").unwrap());
static VERSION_LABEL: LazyLock<Regex> = LazyLock::new(|| Regex::new("version=\"([^\"]{1,80})\"").unwrap());
static SIMPLE_NAME: LazyLock<Regex> = LazyLock::new(|| Regex::new("^([A-Za-z_:][A-Za-z0-9_:]*)").unwrap());

fn coredns(output: &str) -> Value {
    let mut probe = Probe::default();
    let mut started = None;
    let (mut metrics, mut http_error, mut connection_error) = (false, false, false);
    for line in content(output) {
        let (tag, rest) = tagged(line, "@@COREDNS_");
        match tag {
            "STATUS" => probe.status(rest),
            "METRICS" if rest == "done|" => metrics = true,
            "METRIC" => {
                let rest = rest.trim();
                let connection = has_any(rest, &["failed to connect", "connection refused"]);
                if rest.starts_with('#') {
                    metrics = true;
                } else if connection || text::starts(rest, "curl:") || has_any(rest, &["returned error: 401", "returned error: 403"]) {
                    http_error = true;
                    connection_error |= connection;
                    probe.errors.push(rest.to_owned());
                } else if !rest.is_empty() {
                    metrics = true;
                    coredns_metric(rest, &mut probe, &mut started);
                }
            }
            "UPSTREAM" => {
                probe.config_seen = true;
                probe.upstream(rest, "", "");
            }
            "HOSTS" => {
                probe.config_seen = true;
                if let Some((address, name)) = rest.split_once('|')
                    && let Some(ip) = text::ip(address.trim())
                {
                    probe.rewrite(name, ip.record_type(), &ip.to_string(), "coredns");
                }
            }
            _ => {}
        }
    }
    let now = Utc::now().timestamp() as f64;
    probe.uptime = started.filter(|start| *start > 0.0 && *start < now).map(|start| Span::seconds(now - start));
    probe.finish_rates();
    let (status, fallback) = if probe.denied(&["403", "401", "forbidden", "unauthorized"]) {
        ("PermissionDenied", "CoreDNS metrics access was denied.")
    } else if probe.unsupported && !probe.config_seen {
        ("Unsupported", "curl is not available.")
    } else if probe.queries.is_some() {
        ("Healthy", "")
    } else if connection_error && !probe.config_seen {
        ("Unreachable", "CoreDNS metrics endpoint is unreachable.")
    } else if http_error {
        ("Degraded", "CoreDNS metrics endpoint is unavailable.")
    } else if metrics || probe.config_seen {
        ("Degraded", "CoreDNS metrics are incomplete.")
    } else {
        ("Unknown", "")
    };
    probe.result(status, fallback, "lifetime")
}

/// One Prometheus sample: `name{labels} value [timestamp]`.
fn coredns_metric(line: &str, probe: &mut Probe, started: &mut Option<f64>) {
    let end = match line.find('{') {
        Some(brace) => line[brace..].find('}').map(|close| brace + close + 1),
        None => line.find([' ', '\t']),
    };
    let Some((sample, rest)) = end.map(|end| line.split_at(end)) else { return };
    let sample = sample.trim();
    let Some(value) = rest.trim_start().split([' ', '\t']).next().and_then(float) else { return };
    let first = |regex: &Regex| regex.captures(sample).map(|found| found[1].to_owned());
    let name = match sample.find('{') {
        Some(brace) if brace > 0 => first(&NAME_LABEL).unwrap_or_else(|| sample[..brace].to_owned()),
        _ => first(&SIMPLE_NAME).unwrap_or_else(|| sample.to_owned()),
    };
    let add = |total: &mut Option<i64>| {
        if (0.0..i64::MAX as f64).contains(&value) {
            *total = Some(total.unwrap_or(0).saturating_add(value.round_ties_even() as i64));
        }
    };
    match name.as_str() {
        "coredns_build_info" => {
            let version = first(&VERSION_LABEL).map(|version| limit(&version, 80));
            probe.version = probe.version.take().or(version);
        }
        "coredns_dns_requests_total" => add(&mut probe.queries),
        "coredns_cache_hits_total" => add(&mut probe.hits),
        "coredns_cache_misses_total" => add(&mut probe.misses),
        "process_start_time_seconds" => *started = started.or(Some(value)),
        _ => {}
    }
}

static TECHNITIUM_VERSION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new("<(?:DnsServerVersion|Version)>([^<]{1,80})</").unwrap());

fn technitium(output: &str) -> Value {
    let mut probe = Probe::default();
    let mut zone_seen = false;
    for line in content(output) {
        let (tag, rest) = tagged(line, "@@TECHNITIUM_");
        match tag {
            "STATUS" => probe.status(rest),
            "CONFIG" if rest == "present" => probe.config_seen = true,
            "VERSION" => {
                probe.config_seen = true;
                if probe.version.is_none() {
                    let found = TECHNITIUM_VERSION.captures(rest).map(|found| found[1].to_owned());
                    probe.version = Some(limit(found.as_deref().unwrap_or(rest), 80));
                }
            }
            "UPSTREAM" => {
                probe.config_seen = true;
                let (address, protocol) = rest.split_once('|').unwrap_or((rest, ""));
                probe.upstream(address, "", protocol);
            }
            "ZONE" => {
                zone_seen = true;
                if let [name, kind, value] = rest.splitn(3, '|').collect::<Vec<_>>()[..] {
                    probe.rewrite(name, kind, value, "technitium");
                }
            }
            _ if has_any(line, &["permission denied", "access denied"]) => probe.errors.push(line.to_owned()),
            _ => {}
        }
    }
    let (status, fallback) = if probe.denied(&["permission denied", "access denied"]) {
        ("PermissionDenied", "Technitium configuration could not be read.")
    } else if probe.config_seen || zone_seen {
        ("Degraded", "Technitium runtime statistics are not available.")
    } else if probe.unsupported {
        ("Unsupported", "Technitium DNS Server was not found.")
    } else if !probe.errors.is_empty() {
        ("Degraded", "Technitium data is incomplete.")
    } else {
        ("Unknown", "")
    };
    probe.result(status, fallback, "unknown")
}

/// A JSON object from an API, read by any of several property names (upper or lower case).
struct Fields(serde_json::Map<String, Value>);

impl Fields {
    /// `Err` for malformed JSON, `Ok(None)` when there is nothing to read.
    fn parse(json: &str) -> std::result::Result<Option<Self>, ()> {
        if json.trim().is_empty() {
            return Ok(None);
        }
        match serde_json::from_str(json) {
            Ok(Value::Object(map)) => Ok(Some(Fields(map))),
            Ok(_) => Ok(None),
            Err(_) => Err(()),
        }
    }
    fn find<T>(&self, names: &[&str], read: impl Fn(&Value) -> Option<T>) -> Option<T> {
        self.0.iter().filter(|(key, _)| names.iter().any(|name| text::same(key, name))).find_map(|(_, value)| read(value))
    }
    fn text(&self, names: &[&str]) -> Option<String> {
        self.find(names, |value| value.as_str().map(str::to_owned))
    }
    fn count(&self, names: &[&str]) -> Option<i64> {
        self.find(names, |value| value.as_i64().or_else(|| value.as_str().and_then(integer)).filter(|count| *count >= 0))
    }
    fn number(&self, names: &[&str]) -> Option<f64> {
        self.find(names, |value| value.as_f64().or_else(|| value.as_str().and_then(float)))
    }
}

fn adguard(output: &str) -> Value {
    let mut probe = Probe::default();
    let (mut status_json, mut stats_json) = (String::new(), String::new());
    let (mut api_seen, mut running) = (false, true);
    for line in content(output) {
        let (tag, rest) = tagged(line, "@@ADGUARD_");
        match tag {
            "STATUS" => probe.status(rest),
            "STATUSJSON" | "STATSJSON" => {
                api_seen = true;
                if text::starts(rest, "curl:") || has_any(rest, &["returned error:", "command not found"]) {
                    probe.permission |= has_any(rest, &[" 401", " 403", "unauthorized", "forbidden"]);
                    probe.errors.push(rest.to_owned());
                } else {
                    let json = if tag == "STATUSJSON" { &mut status_json } else { &mut stats_json };
                    json.push_str(rest);
                    json.push('\n');
                }
            }
            "VERSION" => {
                probe.config_seen = true;
                probe.version.get_or_insert_with(|| limit(rest, 80));
            }
            "UPSTREAM" => {
                probe.config_seen = true;
                probe.upstream(rest, "", "");
            }
            "REWRITE" => {
                probe.config_seen = true;
                let (name, answers) = rest.split_once('|').unwrap_or(("", ""));
                for answer in text::list(answers, ',') {
                    let kind = text::ip(answer.trim_matches(['[', ']'])).map_or("CNAME", text::Ip::record_type);
                    probe.rewrite(name, kind, answer, "adguardhome");
                }
            }
            _ if line.starts_with("curl:") || has(line, "returned error:") => {
                probe.permission |= line.contains(" 401") || line.contains(" 403");
                probe.errors.push(line.to_owned());
            }
            _ => {}
        }
    }
    match Fields::parse(&status_json) {
        Ok(Some(fields)) => {
            let version = fields.text(&["version"]).filter(|version| !version.trim().is_empty());
            probe.version = probe.version.take().or(version.map(|version| limit(version.trim_start_matches(['v', 'V']), 80)));
            running = fields.find(&["running"], Value::as_bool).unwrap_or(true);
        }
        Ok(None) => {}
        Err(()) => probe.errors.push("AdGuard Home status returned malformed JSON.".to_owned()),
    }
    match Fields::parse(&stats_json) {
        Ok(Some(fields)) => {
            probe.queries = fields.count(&["num_dns_queries", "dns_queries", "queries", "total_queries"]);
            probe.blocked = fields.count(&["num_blocked_filtering", "blocked_filtering", "blocked", "queries_blocked"]);
            probe.blocked_percent = fields.number(&["blocked_percentage", "percent_blocked"]).map(|value| value.clamp(0.0, 100.0));
        }
        Ok(None) => {}
        Err(()) => probe.errors.push("AdGuard Home statistics returned malformed JSON.".to_owned()),
    }
    probe.finish_blocked();
    if !running {
        probe.errors.push("AdGuard Home is not running.".to_owned());
    }
    let unreachable = has_any(&probe.errors.join("\n"), &["failed to connect", "connection refused"]);
    let (status, fallback) = if probe.denied(&["403", "401", "forbidden", "unauthorized"]) {
        ("PermissionDenied", "AdGuard Home API access was denied.")
    } else if probe.queries.is_some() {
        (if running { "Healthy" } else { "Degraded" }, "")
    } else if probe.unsupported && !probe.config_seen {
        ("Unsupported", "curl is not available.")
    } else if unreachable && !probe.config_seen {
        ("Unreachable", "AdGuard Home API is unreachable.")
    } else if api_seen || probe.config_seen || !probe.errors.is_empty() {
        ("Degraded", "AdGuard Home statistics are incomplete.")
    } else {
        ("Unknown", "")
    };
    let window = if probe.queries.is_some() { "lifetime" } else { "unknown" };
    probe.result(status, fallback, window)
}

static FTL_VERSION: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)FTL version is\s+v?([0-9][0-9A-Za-z._-]*)").unwrap());
static CORE_VERSION: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)Core version is\s+v?([0-9][0-9A-Za-z._-]*)").unwrap());

fn pihole(output: &str) -> Value {
    let mut probe = Probe::default();
    let mut json = String::new();
    let mut window = "unknown";
    let (mut json_seen, mut db_seen) = (false, false);
    for line in content(output) {
        let (tag, rest) = tagged(line, "@@PIHOLE_");
        match tag {
            "STATUS" => probe.status(rest),
            "JSON" => {
                json_seen = true;
                if text::starts(rest, "command not found") || has_any(rest, &["permission denied", "not installed"]) {
                    probe.permission |= has(rest, "permission denied");
                    probe.errors.push(rest.to_owned());
                } else {
                    json.push_str(rest);
                    json.push('\n');
                }
            }
            "VERSIONLINE" => {
                let found = FTL_VERSION.captures(rest).or_else(|| CORE_VERSION.captures(rest));
                probe.version = probe.version.take().or(found.map(|found| limit(&found[1], 80)));
            }
            "CUSTOM" => {
                probe.config_seen = true;
                let mut fields = rest.split('|');
                if let Some(ip) = fields.next().and_then(|address| text::ip(address.trim())) {
                    for name in fields {
                        probe.rewrite(name, ip.record_type(), &ip.to_string(), "pihole");
                    }
                }
            }
            "CNAME" => {
                probe.config_seen = true;
                if let [name, target, ..] = text::list(rest, ',')[..] {
                    probe.rewrite(name, "CNAME", target, "pihole");
                }
            }
            "UPSTREAM" => {
                probe.config_seen = true;
                probe.upstream(rest, "", "udp");
            }
            "DB" => {
                db_seen = true;
                if let [total, blocked, ..] = rest.split('|').collect::<Vec<_>>()[..]
                    && let Some(total) = non_negative(total)
                {
                    probe.queries.get_or_insert(total);
                    probe.blocked = probe.blocked.or(non_negative(blocked));
                    window = "today";
                }
            }
            _ => {}
        }
    }
    match Fields::parse(&json) {
        Ok(Some(fields)) => pihole_json(&fields, &mut probe, &mut window),
        Ok(None) => {}
        Err(()) => probe.errors.push("Pi-hole returned malformed JSON.".to_owned()),
    }
    probe.finish_blocked();
    let blocking_off = probe.errors.iter().any(|error| has(error, "blocking is disabled"));
    let (status, fallback) = if probe.denied(&["permission denied", "access denied", "not permitted"]) {
        ("PermissionDenied", "Pi-hole data could not be read.")
    } else if probe.queries.is_some() {
        (if blocking_off { "Degraded" } else { "Healthy" }, "")
    } else if probe.unsupported && !probe.config_seen {
        ("Unsupported", "pihole is not installed.")
    } else if json_seen || db_seen || probe.config_seen || !probe.errors.is_empty() {
        ("Degraded", "Pi-hole statistics are incomplete.")
    } else {
        ("Unknown", "")
    };
    probe.result(status, fallback, window)
}

fn pihole_json(fields: &Fields, probe: &mut Probe, window: &mut &str) {
    let version = fields.text(&["version"]).filter(|version| !version.trim().is_empty());
    probe.version = probe.version.take().or(version.map(|version| limit(&version, 80)));
    if let Some(queries) = fields.count(&["dns_queries_today", "queries", "dns_queries", "total_queries", "num_dns_queries"]) {
        probe.queries.get_or_insert(queries);
        *window = if fields.find(&["dns_queries_today"], |_| Some(())).is_some() { "today" } else { "lifetime" };
    }
    probe.blocked = probe.blocked.or(fields.count(&["ads_blocked_today", "blocked", "queries_blocked", "num_blocked_filtering"]));
    probe.blocked_percent = fields
        .number(&["ads_percentage_today", "percent_blocked", "blocked_percentage"])
        .map(|value| value.clamp(0.0, 100.0));
    probe.cache_percent = fields
        .number(&["cache_hit_ratio", "cache_hit_percentage"])
        .map(|ratio| (if ratio <= 1.0 { ratio * 100.0 } else { ratio }).clamp(0.0, 100.0));
    if let (None, Some(cached), Some(queries @ 1..)) =
        (probe.cache_percent, fields.count(&["queries_cached", "cache_hits"]), probe.queries)
    {
        probe.cache_percent = Some(percent(cached, queries));
    }
    probe.per_minute = fields.number(&["queries_per_minute", "qpm", "dns_queries_per_minute"]).map(|rate| rate.max(0.0));
    if fields.text(&["status", "protection_status"]).is_some_and(|state| has(&state, "disabled")) {
        probe.errors.push("Pi-hole blocking is disabled.".to_owned());
    }
}
