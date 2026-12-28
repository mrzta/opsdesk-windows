//! Finds DNS servers and related services on a host. The script only reads.

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::resolvers::{KINDS, config_path, container_name, endpoint, is_network_manager_path, mode, service_unit};
use super::text::{self, has_any, limit, lower, redact};
use super::{Result, object};
use crate::elevation;

const RELATED: [&str; 4] = ["Haproxy", "AcmeSh", "Caddy", "Nginx"];
const RELATED_NAMES: [&str; 4] = ["HAProxy", "acme.sh", "Caddy", "nginx"];
const RUNTIMES: [&str; 3] = ["Native", "Docker", "Podman"];
const DNSMASQ: usize = 1;

pub fn command(args: &Value) -> Value {
    elevation::wrap(&text::lf(include_str!("scripts/discovery.sh")), mode(args)).into()
}

/// The same input gives the same id on every scan, so settings and history stay attached to a resolver.
fn id(slug: &str, scope: &str, key: &str) -> String {
    let hash: String = Sha256::digest(lower(key)).iter().take(8).map(|byte| format!("{byte:02x}")).collect();
    format!("{slug}-{scope}-{hash}")
}

#[derive(Clone, Copy, PartialEq)]
enum Evidence {
    Service,
    Config,
    Listener,
    Container,
}

struct Row {
    kind: usize,
    runtime: usize,
    name: String,
    endpoint: Option<String>,
    unit: Option<String>,
    container: Option<String>,
    config: Option<String>,
    evidence: Vec<Evidence>,
}

struct Related {
    kind: usize,
    name: String,
    unit: Option<String>,
    evidence: String,
}

pub fn parse(output: &str) -> Value {
    let mut rows: Vec<(String, Row)> = Vec::new();
    let mut related: Vec<(String, Related)> = Vec::new();
    for line in text::cut(output, text::MAX_OUTPUT).split('\n').map(|line| line.trim_matches(['\r', ' ', '\t'])) {
        let fields: Vec<&str> = line.split('|').collect();
        match fields[0] {
            "@@DNSTARGET" => {
                let Some(row) = target_row(&fields) else { continue };
                let key = if row.container.is_some() {
                    format!("{}|{}|{}", row.kind, row.runtime, lower(&row.name))
                } else {
                    row.kind.to_string()
                };
                match rows.iter_mut().find(|(known, _)| *known == key) {
                    Some((_, known)) => merge(known, row),
                    None => rows.push((key, row)),
                }
            }
            "@@DNSRELATED" => {
                let Some(service) = related_row(&fields) else { continue };
                let key = format!("{}|{}", service.kind, lower(&service.name));
                if !related.iter().any(|(known, _)| *known == key) {
                    related.push((key, service));
                }
            }
            _ => {}
        }
    }

    let mut targets: Vec<_> = rows.into_iter().filter_map(|(_, row)| build(row)).collect();
    targets.sort_by(|a, b| a.0.cmp(&b.0));
    let mut services: Vec<_> = related
        .into_iter()
        .map(|(_, service)| {
            let slug = lower(RELATED[service.kind]);
            let id = id(&slug, "related", &format!("{}|{}", RELATED[service.kind], service.name));
            let value = object(json!({
                "id": id,
                "kind": RELATED[service.kind],
                "name": service.name,
                "serviceUnit": service.unit,
                "evidence": service.evidence,
            }));
            ((service.kind, text::upper(&service.name), id), value)
        })
        .collect();
    services.sort_by(|a, b| a.0.cmp(&b.0));
    let values = |list: Vec<Value>| Value::Array(list);
    json!({
        "targets": values(targets.into_iter().map(|(_, value)| value).collect()),
        "related": values(services.into_iter().map(|(_, value)| value).collect()),
    })
}

/// `Some(None)` for an empty field, `None` when it holds something unsafe.
fn checked(field: &str, check: fn(&str) -> Result<String>) -> Option<Option<String>> {
    if field.trim().is_empty() { Some(None) } else { check(field).ok().map(Some) }
}

fn target_row(fields: &[&str]) -> Option<Row> {
    if fields.len() < 10 {
        return None;
    }
    let word = |index: usize| lower(fields[index].trim());
    let kind = match word(1).as_str() {
        "unbound" => 0,
        "dnsmasq" => DNSMASQ,
        "coredns" => 2,
        "technitium" => 3,
        "adguardhome" | "adguard" => 4,
        "pihole" | "pi-hole" => 5,
        _ => return None,
    };
    let in_container = match word(2).as_str() {
        "host" => false,
        "container" => true,
        _ => return None,
    };
    let runtime = ["native", "docker", "podman"].iter().position(|name| *name == word(3))?;
    let name = redact(&limit(fields[4], 160));
    let endpoint = checked(fields[5], endpoint)?;
    let unit = checked(fields[6], service_unit)?;
    let container = checked(fields[7], container_name)?;
    let config = checked(fields[8], config_path)?;
    let evidence = match word(9).as_str() {
        "service" => Evidence::Service,
        "config" => Evidence::Config,
        "listener" => Evidence::Listener,
        "container" => Evidence::Container,
        _ => return None,
    };
    if in_container {
        let named = container_name(&name).ok()?;
        if runtime == 0 || evidence != Evidence::Container {
            return None;
        }
        let container = container.or(Some(named));
        return Some(Row { kind, runtime, name, endpoint: None, unit: None, container, config: None, evidence: vec![evidence] });
    }
    if runtime != 0 || container.is_some() {
        return None;
    }
    if kind == DNSMASQ && (is_decoy(&name) || (evidence == Evidence::Listener && is_stub(endpoint.as_deref()))) {
        return None;
    }
    Some(Row { kind, runtime, name, endpoint, unit, container, config, evidence: vec![evidence] })
}

fn related_row(fields: &[&str]) -> Option<Related> {
    if fields.len() < 5 {
        return None;
    }
    let kind = match lower(fields[1].trim()).as_str() {
        "haproxy" => 0,
        "acmesh" | "acme.sh" => 1,
        "caddy" => 2,
        "nginx" => 3,
        _ => return None,
    };
    let name = redact(&limit(fields[2], 160));
    let name = if name.is_empty() { RELATED_NAMES[kind].to_owned() } else { name };
    let unit = checked(fields[3], service_unit)?;
    Some(Related { kind, name, unit, evidence: redact(&limit(fields[4], 40)) })
}

/// The first row that knows a detail wins.
fn merge(known: &mut Row, row: Row) {
    if known.name.is_empty() {
        known.name = row.name;
    }
    known.endpoint = known.endpoint.take().or(row.endpoint);
    known.unit = known.unit.take().or(row.unit);
    known.container = known.container.take().or(row.container);
    known.config = known.config.take().or(row.config);
    known.evidence.extend(row.evidence);
}

type SortKey = (usize, bool, usize, String, String);

fn build(row: Row) -> Option<(SortKey, Value)> {
    let kind = KINDS[row.kind];
    let slug = lower(kind);
    let in_container = row.container.is_some();
    let (id, name, endpoint) = if in_container {
        let key = format!("{kind}|Container|{}|{}", RUNTIMES[row.runtime], row.name);
        (id(&slug, "container", &key), row.name, None)
    } else {
        if row.evidence.contains(&Evidence::Container) {
            return None;
        }
        let sure = row.evidence.contains(&Evidence::Service)
            || (row.evidence.contains(&Evidence::Listener) && row.evidence.contains(&Evidence::Config));
        // dnsmasq is often only a helper of NetworkManager, so a config file or an open port alone proves nothing.
        if row.kind == DNSMASQ && (!sure || row.config.as_deref().is_some_and(is_network_manager_path) || is_decoy(&row.name)) {
            return None;
        }
        let shown = row.unit.clone().unwrap_or(if row.name.is_empty() { slug.clone() } else { row.name });
        (id(&slug, "host", &format!("{kind}|Host|{kind}|host")), shown, Some(row.endpoint.unwrap_or_else(|| "local:53".to_owned())))
    };
    let value = object(json!({
        "id": id,
        "kind": kind,
        "name": name,
        "source": if in_container { "Container" } else { "Host" },
        "runtime": RUNTIMES[row.runtime],
        "containerId": row.container,
        "serviceUnit": row.unit,
        "endpoint": endpoint,
        "configPath": row.config,
    }));
    Some(((row.kind, in_container, row.runtime, text::upper(&name), id), value))
}

fn is_decoy(name: &str) -> bool {
    has_any(name, &["networkmanager", "systemd-resolve"])
}

fn is_stub(endpoint: Option<&str>) -> bool {
    let host = endpoint.and_then(|endpoint| endpoint.rsplit_once(':')).map_or("", |(host, _)| host);
    matches!(host.trim_matches(['[', ']']), "127.0.0.53" | "127.0.0.54")
}
