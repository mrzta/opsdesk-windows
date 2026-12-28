//! Compares what different resolvers answer for the same name.

use serde_json::{Value, json};

use super::text::{self, lower, upper};
use super::{Failure, Result, items, optional, text_of};
use crate::shell_quote;

const TYPES: [&str; 10] = ["A", "AAAA", "CNAME", "MX", "TXT", "NS", "CAA", "SRV", "DS", "DNSKEY"];

pub fn record_type(value: &str) -> Result<String> {
    let kind = upper(value.trim());
    if TYPES.contains(&kind.as_str()) { Ok(kind) } else { Err(Failure::argument("type", "Unsupported DNS record type.")) }
}

fn target(args: &Value) -> Result<(String, String)> {
    Ok((text::require_domain(text_of(args, "domain"), "Domain")?, record_type(text_of(args, "type"))?))
}

pub fn host_command(args: &Value) -> Result<Value> {
    let (name, kind) = target(args)?;
    let script = include_str!("scripts/propagation.sh");
    Ok(script.trim_end().replace("{{name}}", &shell_quote(&name)).replace("{{type}}", &shell_quote(&kind)).into())
}

fn succeeded(observation: &Value) -> bool {
    let result = &observation["result"];
    result["status"] == 0 && optional(result, "error").is_none()
}

/// The answers of one resolver, in a form that does not depend on their order.
fn signature(observation: &Value) -> String {
    let answers = items(&observation["result"], "answers");
    let mut answers: Vec<String> = answers.iter().map(|answer| normalize(text_of(answer, "data"))).collect();
    answers.sort();
    answers.join("|")
}

pub fn normalize(value: &str) -> String {
    lower(value.trim().trim_end_matches('.'))
}

pub fn differences(args: &Value) -> Value {
    let observations = items(args, "observations");
    let mut signatures: Vec<String> = observations.iter().filter(|o| succeeded(o)).map(signature).collect();
    signatures.sort();
    signatures.dedup();
    let mut differences = Vec::new();
    if signatures.len() > 1 {
        differences.push("Public resolvers return different answer sets.");
    }
    if !observations.iter().all(succeeded) {
        differences.push("At least one resolver failed or timed out; result is incomplete.");
    }
    json!(differences)
}

pub fn compare(args: &Value) -> Value {
    let mut differences: Vec<String> = items(args, "differences").iter().filter_map(Value::as_str).map(str::to_owned).collect();
    let public = items(args, "observations").iter().find(|o| succeeded(o)).map(signature);
    let hosts = items(args, "hosts");
    for host in hosts.iter().filter(|host| succeeded(host)) {
        if public.as_ref().is_some_and(|public| *public != signature(host)) {
            let resolver = text_of(host, "resolver");
            differences.push(format!("{resolver} differs from the public answer set (split-horizon or filtering)."));
        }
    }
    if !hosts.iter().all(succeeded) {
        differences.push("The host/authoritative check is incomplete.".to_owned());
    }
    let mut unique: Vec<String> = Vec::new();
    for difference in differences {
        if !unique.contains(&difference) {
            unique.push(difference);
        }
    }
    json!(unique)
}

/// What the host's own tools and the zone's name servers answered.
pub fn parse_host(args: &Value) -> Result<Value> {
    let (name, kind) = target(args)?;
    let answer = |data: &str| json!({ "name": name, "type": kind, "ttl": 0, "data": data });
    let mut servers: Vec<(&str, &str, Vec<Value>, bool)> = Vec::new();
    let mut tools: Vec<(&str, Vec<Value>)> = Vec::new();
    let mut errors: Vec<&str> = Vec::new();

    for line in text_of(args, "output").split('\n').map(str::trim) {
        let fields: Vec<&str> = line.splitn(5, '|').collect();
        match fields[..] {
            ["@@DNS", "NS", server, ip, ..] => servers.push((server, ip, Vec::new(), false)),
            ["@@DNS", "ANS", server, data, ..] => {
                if let Some(found) = servers.iter_mut().find(|found| found.0 == server) {
                    found.2.push(answer(data));
                }
            }
            ["@@DNS", "END", server, ..] => {
                if let Some(found) = servers.iter_mut().find(|found| found.0 == server) {
                    found.3 = true;
                }
            }
            ["@@DNS", "ERROR", message, ..] => errors.push(message.trim()),
            ["@@DNS", "SYS", tool, data, ..] if matches!(kind.as_str(), "A" | "AAAA") => {
                match tools.iter_mut().find(|(known, _)| *known == tool) {
                    Some((_, answers)) => answers.push(answer(data)),
                    None => tools.push((tool, vec![answer(data)])),
                }
            }
            _ => {}
        }
    }

    let observation = |resolver: String, role: &str, authoritative: bool, answers: Vec<Value>, error: Option<&str>| {
        json!({ "resolver": resolver, "role": role, "result": {
            "name": name, "type": kind, "status": if error.is_some() { -1 } else { 0 }, "authoritative": authoritative,
            "authenticatedData": false, "answers": answers, "authority": [], "error": error } })
    };
    let mut observations: Vec<Value> = Vec::new();
    for (tool, answers) in tools {
        observations.push(observation(format!("{tool} (host system)"), "system", false, answers, None));
    }
    for (server, ip, answers, ended) in servers {
        let error = (!ended).then_some("Authoritative response was incomplete.");
        observations.push(observation(format!("{server} ({ip})"), "authoritative", true, answers, error));
    }
    for error in errors.into_iter().take(5) {
        observations.push(observation("host".to_owned(), "error", false, Vec::new(), Some(error)));
    }
    Ok(observations.into())
}
