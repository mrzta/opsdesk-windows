//! DNS logic: resolver discovery and probes, guarded actions, zone health, domain audits and provider data.
//!
//! C# calls every operation through `opsdesk_dns_call` with JSON in and `{"ok": …}` or `{"error": …}` out. Network and
//! file access stay with the caller; anything that needs a lookup returns the queries it wants and is called again.

use std::os::raw::c_char;

use serde_json::{Map, Value};

use crate::bridge;

mod actions;
mod audit;
mod container_probe;
mod discovery;
mod display;
mod doh;
mod email;
mod propagation;
pub(crate) mod providers;
mod resolvers;
mod spf;
mod steps;
mod terraform;
pub(crate) mod text;
mod zones;

pub use crate::bridge::{Failure, Result, items, optional, text_of};

fn call(operation: &str, args: &Value) -> Result<Value> {
    match operation {
        "domain" => text::require_domain(text_of(args, "value"), text_of(args, "label")).map(Value::from),
        "ip" => text::require_ip(text_of(args, "value"), text_of(args, "label")).map(|ip| ip.to_string().into()),
        "isPrivateIp" => Ok(text::ip(text_of(args, "value")).is_some_and(text::Ip::is_private_or_special).into()),
        "validateTarget" => resolvers::validate(&args["target"]).map(|()| Value::Null),
        "validateContainer" => resolvers::container_name(text_of(args, "value")).map(Value::from),
        "validateUnit" => resolvers::service_unit(text_of(args, "value")).map(Value::from),
        "validateConfigPath" => resolvers::config_path(text_of(args, "value")).map(Value::from),
        "validateEndpoint" => resolvers::endpoint(text_of(args, "value")).map(Value::from),
        "resolverCommand" => resolvers::command(args),
        "resolverParse" => resolvers::parse(args),
        "discoveryCommand" => Ok(discovery::command(args)),
        "discoveryParse" => Ok(discovery::parse(text_of(args, "output"))),
        "containerType" => container_probe::record_type(text_of(args, "type")).map(Value::from),
        "containerCommand" => container_probe::command(args),
        "containerParse" => container_probe::parse(args),
        "action" => actions::plan(args),
        "actionForResolver" => actions::for_resolver(args),
        "audit" => steps::finish(audit::run(args)),
        "auditScore" => Ok(audit::score(items(args, "checks")).into()),
        "auditSummary" => Ok(audit::summary(args)),
        "zoneProbe" => steps::finish(zones::probe(args)),
        "zoneHealth" => Ok(zones::analyze(args)),
        "zoneRuleId" => Ok(zones::rule_id(text_of(args, "provider"), text_of(args, "zoneId")).into()),
        "zoneAlert" => Ok(zones::alert(args)),
        "zoneNotices" => Ok(zones::notices(args)),
        "zoneFix" => Ok(zones::recommended(args)),
        "normalizeIp" => Ok(zones::normalize_ip(text_of(args, "value")).into()),
        "relativeName" => Ok(display::relative_name(text_of(args, "name"), text_of(args, "zone")).into()),
        "fqdn" => Ok(display::fqdn(text_of(args, "name"), text_of(args, "zone")).into()),
        "ttl" => Ok(display::ttl(args["value"].as_i64().unwrap_or(0)).into()),
        "recordLabel" => Ok(display::label(text_of(args, "type"), text_of(args, "content")).into()),
        "dkimBits" => Ok(display::dkim_bits(text_of(args, "type"), text_of(args, "content")).into()),
        "spf" => Ok(email::spf(items(args, "values").iter().filter_map(Value::as_str)).json()),
        "dmarc" => Ok(email::dmarc_json(items(args, "values").iter().filter_map(Value::as_str))),
        "dkim" => Ok(email::dkim(items(args, "values").iter().filter_map(Value::as_str)).json()),
        "propagationType" => propagation::record_type(text_of(args, "type")).map(Value::from),
        "propagationCommand" => propagation::host_command(args),
        "propagationParse" => propagation::parse_host(args),
        "propagationDifferences" => Ok(propagation::differences(args)),
        "propagationCompare" => Ok(propagation::compare(args)),
        "normalizeAnswer" => Ok(propagation::normalize(text_of(args, "value")).into()),
        "terraformParse" => Ok(terraform::parse(text_of(args, "state"))),
        "terraformCompare" => Ok(terraform::compare(args)),
        "dohRequest" => doh::request(args),
        "dohResponse" => Ok(doh::response(args)),
        "providerPage" => providers::page(args),
        "providerSort" => Ok(providers::sort(args)),
        "providerError" => Ok(providers::http_error(args).into()),
        "providerRedact" => Ok(providers::redact(text_of(args, "value"), args).into()),
        "providerUrl" => Ok(providers::url(args).into()),
        _ => Err(Failure::operation(&format!("Unknown DNS operation '{operation}'."))),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_dns_call(operation: *const c_char, args: *const c_char) -> *mut c_char {
    bridge::export(operation, args, call)
}

/// An object without its null members, so C# keeps its defaults.
pub fn object(value: Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(map.into_iter().filter(|(_, v)| !v.is_null()).collect::<Map<_, _>>()),
        value => value,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn respond(operation: &str, args: &str) -> Value {
        bridge::respond(operation, args, call)
    }

    fn ok(operation: &str, args: Value) -> Value {
        let mut reply = respond(operation, &args.to_string());
        assert!(reply["error"].is_null(), "{operation}: {reply}");
        reply["ok"].take()
    }

    /// Answers every lookup with `answer` until the operation is done.
    fn run(operation: &str, mut args: Value, answer: impl Fn(&Value) -> Value) -> (Value, usize) {
        let mut replies: Vec<Value> = Vec::new();
        for _ in 0..200 {
            args["replies"] = replies.clone().into();
            let mut step = ok(operation, args.clone());
            if let Some(queries) = step["queries"].as_array() {
                assert!(!queries.is_empty());
                replies.extend(queries.iter().map(&answer));
            } else if step["fetch"].is_object() {
                replies.push(json!({ "failed": "offline" }));
            } else {
                return (step["result"].take(), replies.len());
            }
        }
        panic!("{operation} never finished");
    }

    fn reply(answers: &[(&str, &str)]) -> Value {
        let answers: Vec<Value> = answers.iter().map(|(kind, data)| json!({ "type": kind, "data": data })).collect();
        json!({ "status": 0, "answers": answers })
    }

    #[test]
    fn audit_finishes_and_stays_in_budget() {
        let spf = format!("v=spf1 {} -all", (0..40).map(|i| format!("include:s{i}.example.com ")).collect::<String>());
        let args = json!({ "domain": "example.com", "mailIp": "192.0.2.1", "dkimSelectors": ["k1"], "dnsblZones": ["bl.example.com"], "timeoutSeconds": 10 });
        let (audit, used) = run("audit", args, |query| match query["name"].as_str() {
            Some("example.com") if query["type"] == "TXT" => reply(&[("TXT", &spf)]),
            _ => reply(&[]),
        });
        assert!(used <= 100);
        assert_eq!(audit["emailPosture"]["spfLookupCount"], 40);
        assert_eq!(audit["checks"].as_array().unwrap().last().unwrap()["observed"], "RDAP request failed");
    }

    #[test]
    fn a_lost_lookup_keeps_the_answers_so_far() {
        let args = json!({ "zone": { "name": "example.com" }, "records": [], "resolvers": ["1.1.1.1"] });
        let (probe, _) = run("zoneProbe", args, |query| match query["type"].as_str() {
            Some("NS") => reply(&[("NS", "ns1.example.com.")]),
            _ => json!({ "lost": true }),
        });
        assert_eq!(probe["publicNameServers"], json!(["ns1.example.com."]));
        assert_eq!(probe["querySucceeded"], false);
    }

    #[test]
    fn provider_pages_follow_the_provider() {
        let args = |page: i64, body: &str| json!({ "provider": "Cloudflare", "operation": "zones", "label": "Cloudflare", "page": page, "known": 0, "body": body });
        assert_eq!(ok("providerPage", args(0, ""))["url"], "zones?per_page=50&page=1");
        let body = r#"{"success":true,"result":[{"id":"1","name":"example.com"}],"result_info":{"total_pages":30}}"#;
        assert_eq!(ok("providerPage", args(1, body))["url"], "zones?per_page=50&page=2");
        assert!(ok("providerPage", args(20, body))["url"].is_null());
        assert_eq!(respond("providerPage", &args(1, "{}").to_string())["error"], "Cloudflare returned a zones response without a result array.");
        let bad = json!({ "provider": "Bunny", "operation": "records", "zoneId": "../x", "page": 0 });
        assert_eq!(respond("providerPage", &bad.to_string())["param"], "zoneId");
    }

    #[test]
    fn a_shortened_error_never_shows_part_of_a_secret() {
        let body = json!({ "message": format!("{}top-secret", "x".repeat(295)) }).to_string();
        let error = ok("providerError", json!({ "label": "Test", "status": 500, "body": body, "secrets": ["top-secret"] }));
        assert!(!error.as_str().unwrap().contains("top"));
    }

    #[test]
    fn hostile_input_never_panics() {
        let odd = json!(["", "é", "\"", "@@DNS|NS|é", 1, null, true, {}, ["é"], { "name": "é.", "type": "MX", "content": "" }]);
        let names = ["domain", "value", "name", "zone", "records", "probe", "hosts", "output", "state", "live", "terraform",
            "body", "provider", "operation", "page", "observations", "issues", "healths", "values", "checks", "audit", "replies",
            "content", "type", "zoneId", "zoneName", "mailIp", "dkimSelectors", "secrets", "status"];
        let operations = ["audit", "auditScore", "auditSummary", "zoneProbe", "zoneHealth", "zoneRuleId", "zoneAlert", "zoneNotices",
            "zoneFix", "normalizeIp", "relativeName", "fqdn", "ttl", "recordLabel", "dkimBits", "spf", "dmarc", "dkim", "propagationParse",
            "propagationDifferences", "propagationCompare", "terraformParse", "terraformCompare", "dohRequest", "dohResponse",
            "providerPage", "providerSort", "providerError", "providerUrl"];
        for operation in operations {
            for value in odd.as_array().unwrap() {
                let all: Map<String, Value> = names.iter().map(|name| ((*name).to_owned(), value.clone())).collect();
                respond(operation, &Value::Object(all).to_string());
                for name in names {
                    respond(operation, &json!({ name: value, "domain": "example.com", "zone": { "name": "example.com" } }).to_string());
                }
            }
        }
    }
}
