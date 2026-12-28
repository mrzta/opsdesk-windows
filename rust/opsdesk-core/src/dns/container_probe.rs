//! What DNS looks like from inside a container: resolv.conf, getent and resolvectl.

use std::sync::LazyLock;

use regex::Regex;
use serde_json::{Value, json};

use super::resolvers::{container_name, container_of, validate};
use super::text::{self, has_any, limit, lower, redact, tokens};
use super::{Failure, Result, object, optional, text_of};
use crate::shell_quote;

const TOOLS: [&str; 3] = ["ResolvConf", "Getent", "Resolvectl"];
const GETENT: usize = 1;
const RESOLVECTL: usize = 2;

static OPTION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new("^[a-z0-9][a-z0-9_-]*(?::[a-z0-9][a-z0-9_.-]*)?$").unwrap());

pub fn record_type(value: &str) -> Result<String> {
    let kind = text::upper(value.trim());
    if matches!(kind.as_str(), "A" | "AAAA") {
        Ok(kind)
    } else {
        Err(Failure::argument("type", "Container DNS probes support only A and AAAA."))
    }
}

struct Request {
    runtime: &'static str,
    container: String,
    name: String,
    kind: String,
}

fn request(args: &Value) -> Result<Request> {
    let target = &args["target"];
    let (runtime, container) = if target.is_object() {
        validate(target)?;
        if text_of(target, "source") != "Container" {
            return Err(Failure::argument("target", "Container DNS probes require a container target."));
        }
        (text_of(target, "runtime"), container_of(target))
    } else {
        (text_of(args, "runtime"), text_of(args, "container"))
    };
    let runtime = match runtime {
        "Docker" => "docker",
        "Podman" => "podman",
        _ => return Err(Failure::argument("runtime", "Container DNS probes require Docker or Podman.")),
    };
    Ok(Request {
        runtime,
        container: container_name(container)?,
        name: text::require_domain(text_of(args, "name"), "DNS name")?,
        kind: record_type(text_of(args, "type"))?,
    })
}

pub fn command(args: &Value) -> Result<Value> {
    let Request { runtime, container, name, kind } = request(args)?;
    // The values are validated above and cannot contain braces, so one replacement never feeds another.
    let body = text::lf(include_str!("scripts/container.sh"))
        .replace("{{runtimeName}}", runtime)
        .replace("{{container}}", &container)
        .replace("{{quotedName}}", &shell_quote(&name))
        .replace("{{name}}", &name)
        .replace("{{type}}", &kind);
    Ok(format!("{runtime} exec {} sh -c {} </dev/null 2>&1", shell_quote(&container), shell_quote(&body)).into())
}

/// Error messages, each about one tool or (`None`) the probe as a whole.
#[derive(Default)]
struct Errors(Vec<(Option<usize>, String)>);

impl Errors {
    fn add(&mut self, tool: Option<usize>, message: &str) {
        let entry = (tool, limit(&redact(message), 500));
        if !entry.1.is_empty() && self.0.len() < 12 && !self.0.contains(&entry) {
            self.0.push(entry);
        }
    }
    fn first(&self, tool: Option<usize>) -> Option<&str> {
        self.0.iter().find(|(owner, _)| *owner == tool).map(|(_, message)| message.as_str())
    }
}

/// Values without duplicates (ignoring case), up to a maximum.
struct Unique(Vec<String>, usize);

impl Unique {
    fn add(&mut self, value: String) {
        if self.0.len() < self.1 && !self.0.iter().any(|known| text::same(known, &value)) {
            self.0.push(value);
        }
    }
}

struct Seen {
    states: [&'static str; 3],
    errors: Errors,
}

impl Seen {
    fn observe(&mut self, tool: usize, output: &str) {
        let name = if tool == GETENT { "getent" } else { "resolvectl" };
        let state = self.states[tool];
        if is_permission(output) {
            if state != "TimedOut" {
                self.states[tool] = "PermissionDenied";
            }
            self.errors.add(Some(tool), &format!("{name} access was denied."));
        } else if is_missing(output) {
            if !matches!(state, "TimedOut" | "PermissionDenied") {
                self.states[tool] = "Missing";
            }
            self.errors.add(Some(tool), &format!("{name} is not available."));
        } else if looks_like_error(output) {
            if matches!(state, "Unknown" | "Ok") {
                self.states[tool] = "Failed";
            }
            self.errors.add(Some(tool), output);
        }
    }

    fn tool(&self, tool: usize) -> Value {
        let denied = self.errors.0.iter().find(|(owner, message)| *owner == Some(tool) && has_any(message, &["access was denied"]));
        let error = match denied {
            Some((_, message)) if self.states[tool] == "PermissionDenied" => Some(message.as_str()),
            _ => self.errors.first(Some(tool)),
        };
        object(json!({ "tool": TOOLS[tool], "state": self.states[tool], "error": error }))
    }
}

pub fn parse(args: &Value) -> Result<Value> {
    let Request { runtime, container, name, kind } = request(args)?;
    let mut seen = Seen { states: ["Unknown"; 3], errors: Errors::default() };
    let (mut nameservers, mut search, mut options) = (Unique(vec![], 16), Unique(vec![], 32), Unique(vec![], 32));
    let mut answers = [Unique(vec![], 0), Unique(vec![], 64), Unique(vec![], 64)];
    let mut meta: Option<bool> = None;
    let (mut completed, mut tag_seen, mut denied, mut missing) = (false, false, false, false);

    for line in text::lines(text_of(args, "output")).map(str::trim).filter(|line| !line.is_empty()) {
        let Some(rest) = line.strip_prefix("@@DNSCON|") else {
            denied |= meta.is_none() && is_permission(line);
            missing |= meta.is_none() && is_missing(line);
            continue;
        };
        tag_seen = true;
        let fields: Vec<&str> = rest.split('|').collect();
        if let ["META", values @ ..] = &fields[..] {
            if let [a, b, c, d] = values {
                meta = Some(lower(a.trim()) == runtime && *b == container && *c == name && *d == kind);
            }
            continue;
        }
        if meta != Some(true) {
            continue;
        }
        let tail = rest.split_once('|').map_or("", |(_, tail)| tail);
        match &fields[..] {
            ["TOOL", tool, state, message] => {
                let tool = ["resolv", "getent", "resolvectl"].iter().position(|name| *name == lower(tool.trim()));
                let state = match lower(state.trim()).as_str() {
                    "unknown" => "Unknown",
                    "ok" => "Ok",
                    "missing" => "Missing",
                    "permission" => "PermissionDenied",
                    "failed" => "Failed",
                    "timedout" => "TimedOut",
                    _ => continue,
                };
                if let Some(tool) = tool {
                    seen.states[tool] = state;
                    seen.errors.add(Some(tool), message);
                }
            }
            ["ERROR", _, ..] => seen.errors.add(None, tail),
            ["RESOLVCONF", key, value] => {
                let values = tokens(value);
                match lower(key.trim()).as_str() {
                    _ if values.len() > 34 => {}
                    "nameserver" => {
                        if let [one] = values[..]
                            && let Some((address, _)) = address(one)
                        {
                            nameservers.add(address);
                        }
                    }
                    "search" => values.into_iter().filter_map(search_domain).for_each(|domain| search.add(domain)),
                    "options" => values
                        .into_iter()
                        .map(lower)
                        .filter(|option| OPTION.is_match(option) && !is_credential(option))
                        .for_each(|option| options.add(option)),
                    _ => {}
                }
            }
            ["GETENT", _, ..] => {
                seen.observe(GETENT, tail);
                if let Some((address, _)) = tokens(tail).first().and_then(|one| address(one)).filter(|(_, found)| *found == kind) {
                    answers[GETENT].add(address);
                }
            }
            ["RESOLVECTL", _, ..] => {
                seen.observe(RESOLVECTL, tail);
                let values = tokens(tail);
                let names = |kind: &str| values.iter().any(|value| value.eq_ignore_ascii_case(kind));
                // A line that names only the other record type has nothing for this one.
                let other = if kind == "A" { "AAAA" } else { "A" };
                if !(names(other) && !names(&kind)) {
                    let found = values.iter().filter_map(|value| address(value)).filter(|(_, found)| *found == kind);
                    found.for_each(|(address, _)| answers[RESOLVECTL].add(address));
                }
            }
            ["STATUS", "done"] | ["STATUS", "done", _] => completed = true,
            _ => {}
        }
    }

    match meta {
        None => {
            if denied {
                seen.errors.add(None, "Container runtime access was denied.");
            }
            if missing {
                seen.errors.add(None, "Container runtime was not found.");
            }
            if tag_seen && !denied && !missing {
                seen.errors.add(None, "Container probe metadata was missing or invalid.");
            }
        }
        Some(false) => seen.errors.add(None, "Tagged output belongs to a different container probe."),
        Some(true) if !completed => seen.errors.add(None, "Container probe did not complete."),
        Some(true) => {}
    }
    for tool in [GETENT, RESOLVECTL] {
        if seen.states[tool] != "Ok" {
            answers[tool].0.clear();
        }
    }
    let has_data = [&nameservers, &search, &options, &answers[GETENT], &answers[RESOLVECTL]].iter().any(|list| !list.0.is_empty());
    let status = if meta != Some(true) {
        "Unknown"
    } else if completed && seen.states == ["Ok"; 3] {
        "Healthy"
    } else if has_data || seen.states != ["Unknown"; 3] {
        "Degraded"
    } else {
        "Unknown"
    };
    let tools = [seen.tool(0), seen.tool(GETENT), seen.tool(RESOLVECTL)];
    let error = seen.errors.first(None).or_else(|| tools.iter().find_map(|tool| optional(tool, "error")));
    let list = |values: &Unique| values.0.iter().map(|address| json!({ "address": address, "type": kind })).collect::<Vec<_>>();
    Ok(object(json!({
        "runtime": if runtime == "podman" { "Podman" } else { "Docker" },
        "container": container,
        "name": name,
        "type": kind,
        "nameservers": nameservers.0,
        "searchDomains": search.0,
        "options": options.0,
        "getentAnswers": list(&answers[GETENT]),
        "resolvectlAnswers": list(&answers[RESOLVECTL]),
        "status": status,
        "error": error.filter(|_| status != "Healthy"),
        "resolvConf": tools[0],
        "getent": tools[GETENT],
        "resolvectl": tools[RESOLVECTL],
    })))
}

/// An address with an optional interface scope, and its record type.
fn address(token: &str) -> Option<(String, &'static str)> {
    let token = token.trim_matches(['(', ')', '[', ']', ',', ';']).trim_end_matches('.');
    if text::len(token) > 255 {
        return None;
    }
    let (address, scope) = token.split_once('%').map_or((token, None), |(address, scope)| (address, Some(scope)));
    let ip = text::ip(address)?;
    let Some(scope) = scope else { return Some((ip.to_string(), ip.record_type())) };
    let valid = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-');
    if ip.is_v4() || !(1..=64).contains(&scope.len()) || !scope.chars().all(valid) {
        return None;
    }
    Some((format!("{ip}%{scope}"), "AAAA"))
}

fn is_credential(option: &str) -> bool {
    let name = option.split(':').next().unwrap_or("");
    matches!(name, "password" | "passwd" | "token" | "secret" | "authorization" | "apikey" | "api-key" | "api_key")
}

fn search_domain(token: &str) -> Option<String> {
    let domain = lower(token.trim_end_matches('.'));
    if domain.is_empty() || text::len(&domain) > 253 || text::ip(&domain).is_some() {
        return None;
    }
    let edge = |b: Option<&u8>| b.is_some_and(u8::is_ascii_alphanumeric);
    let valid = |label: &str| {
        let bytes = label.as_bytes();
        bytes.len() <= 63 && edge(bytes.first()) && edge(bytes.last()) && bytes.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-')
    };
    domain.split('.').all(valid).then_some(domain)
}

fn is_permission(value: &str) -> bool {
    has_any(value, &["permission denied", "access denied", "operation not permitted", "not authorized", "authentication failed"])
}

fn is_missing(value: &str) -> bool {
    has_any(value, &["not found", "no such file"])
}

fn looks_like_error(value: &str) -> bool {
    let start = lower(value.trim_start());
    ["error:", "error ", "timeout:"].iter().any(|prefix| start.starts_with(prefix))
        || has_any(value, &[
            ": error",
            "failed to ",
            "command failed",
            "unable to ",
            "could not resolve",
            "name or service not known",
            "temporary failure in name resolution",
            "timed out",
        ])
}
