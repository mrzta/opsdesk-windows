//! Fixed commands to check, reload or flush a resolver. Nothing from the caller reaches a command except a validated container name.

use serde_json::{Value, json};

use super::resolvers::{config_path, container_name, container_of, in_container, mode, service_unit, validate};
use super::{Failure, Result, optional, text_of};
use crate::elevation;

struct Service {
    id: &'static str,
    name: &'static str,
    unit: &'static str,
    config: Option<&'static str>,
    check: Option<&'static str>,
}

const fn service(id: &'static str, name: &'static str, unit: &'static str, config: Option<&'static str>, check: Option<&'static str>) -> Service {
    Service { id, name, unit, config, check }
}

const SERVICES: [Service; 10] = [
    service("Unbound", "Unbound", "unbound.service", Some("/etc/unbound/unbound.conf"), Some("unbound-checkconf /etc/unbound/unbound.conf\n")),
    service("Dnsmasq", "dnsmasq", "dnsmasq.service", Some("/etc/dnsmasq.conf"), Some("dnsmasq --test --conf-file=/etc/dnsmasq.conf\n")),
    service("CoreDns", "CoreDNS", "coredns.service", Some("/etc/coredns/Corefile"), None),
    service("AdGuardHome", "AdGuard Home", "AdGuardHome.service", None, None),
    service("PiHole", "Pi-hole", "pihole-FTL.service", None, None),
    service("Technitium", "Technitium DNS Server", "technitium-dns-server.service", None, None),
    service("Caddy", "Caddy", "caddy.service", Some("/etc/caddy/Caddyfile"), Some("caddy validate --config /etc/caddy/Caddyfile\n")),
    service("Haproxy", "HAProxy", "haproxy.service", Some("/etc/haproxy/haproxy.cfg"), Some("haproxy -c -f /etc/haproxy/haproxy.cfg\n")),
    service("Nginx", "nginx", "nginx.service", Some("/etc/nginx/nginx.conf"), Some("nginx -t -c /etc/nginx/nginx.conf\n")),
    service("AcmeSh", "acme.sh", "acme.sh.timer", None, None),
];

const UNBOUND_RELOAD: &str = "if command -v unbound-control >/dev/null 2>&1; then\n  unbound-control reload\nelse\n  systemctl reload unbound.service\nfi\n";
const PIHOLE_RESTART: &str =
    "if command -v pihole >/dev/null 2>&1; then\n  pihole restartdns\nelse\n  systemctl restart pihole-FTL.service\nfi\n";

fn find(args: &Value) -> Result<&'static Service> {
    let id = text_of(args, "service");
    SERVICES.iter().find(|service| service.id == id).ok_or_else(|| Failure::argument("service", "Unknown DNS action service."))
}

pub fn plan(args: &Value) -> Result<Value> {
    let action = text_of(args, "action");
    if !matches!(action, "Validate" | "Reload" | "FlushCache") {
        return Err(Failure::argument("action", "Unknown DNS action."));
    }
    let service = find(args)?;
    if !(0..=3).contains(&mode(args)) {
        return Err(Failure::argument("elevation", "Unknown privilege escalation mode."));
    }
    let runtime = text_of(args, "runtime");
    let container = optional(args, "container").map(container_name).transpose()?;
    match (&container, runtime) {
        (Some(_), "Docker" | "Podman") | (None, "Native") => {}
        (Some(_), _) => return Err(Failure::argument("runtime", "Container actions require Docker or Podman.")),
        (None, _) => return Err(Failure::argument("runtime", "Docker or Podman runtime requires a container.")),
    }
    if let Some(unit) = optional(args, "unit") {
        if container.is_some() {
            return Err(Failure::argument("unit", "Container actions do not accept a systemd unit."));
        }
        if service_unit(unit)? != service.unit {
            return Err(Failure::argument("unit", "Service unit is not the canonical unit for this resolver."));
        }
    }
    if let Some(path) = optional(args, "configPath") {
        let path = config_path(path)?;
        let expected = service.config.ok_or_else(|| Failure::argument("configPath", "This service does not accept a configuration path."))?;
        if path != expected {
            return Err(Failure::argument("configPath", "Configuration path is not the canonical path for this resolver."));
        }
    }

    let name = service.name;
    let (body, summary, steps, reason) = match action {
        "Validate" => (
            service.check.map(str::to_owned),
            format!("Validate {name} configuration (read-only)."),
            vec!["Run the fixed syntax validation.".to_owned()],
            "This resolver has no read-only syntax-check command.",
        ),
        "Reload" if container.is_some() => (
            reload_in_container(service),
            format!("Validate and reload {name} in its container."),
            vec!["Validate inside the container.".to_owned(), "Reload the process without touching host systemd.".to_owned()],
            "In-container reload is not supported for this resolver.",
        ),
        "Reload" => (
            reload_on_host(service),
            format!("Validate (where supported) and reload {name}."),
            if service.check.is_some() {
                vec!["Validate configuration.".to_owned(), format!("Reload {name} through its service manager.")]
            } else {
                vec![format!("Restart {name} through its service manager.")]
            },
            "No guarded reload command is available.",
        ),
        _ => (
            flush(service, container.is_some()),
            format!("Flush {name} cache."),
            if service.id == "Unbound" {
                vec!["Flush the Unbound recursive cache.".to_owned()]
            } else {
                vec!["Validate configuration.".to_owned(), "Reload or restart the resolver to clear its cache.".to_owned()]
            },
            "This resolver has no safe cache-flush command.",
        ),
    };
    let Some(body) = body else {
        return Ok(json!({
            "action": action,
            "service": service.id,
            "command": "",
            "requiresConfirmation": false,
            "summary": format!("No command is available for {name}."),
            "steps": [],
            "unsupportedReason": reason,
        }));
    };
    let body = container.map_or(body.clone(), |container| in_container(runtime, &container, &body));
    Ok(json!({
        "action": action,
        "service": service.id,
        "command": elevation::wrap(&body, mode(args)),
        "requiresConfirmation": action != "Validate",
        "summary": summary,
        "steps": steps,
    }))
}

fn reload_on_host(service: &Service) -> Option<String> {
    let act = match service.id {
        "Unbound" => UNBOUND_RELOAD.to_owned(),
        "PiHole" => PIHOLE_RESTART.to_owned(),
        "AcmeSh" => return None,
        _ => format!("systemctl {} {}\n", if service.check.is_some() { "reload" } else { "restart" }, service.unit),
    };
    Some(format!("set -e\n{}{act}", service.check.unwrap_or("")))
}

fn reload_in_container(service: &Service) -> Option<String> {
    let commands = match service.id {
        "Unbound" => "unbound-control reload\n",
        "Caddy" => "caddy validate --config /etc/caddy/Caddyfile\ncaddy reload --config /etc/caddy/Caddyfile\n",
        "Nginx" => "nginx -t -c /etc/nginx/nginx.conf\nnginx -s reload\n",
        _ => return None,
    };
    Some(format!("set -e\n{commands}"))
}

fn flush(service: &Service, in_container: bool) -> Option<String> {
    match service.id {
        "Unbound" => Some("set -e\nunbound-control flush_zone .\n".to_owned()),
        "Dnsmasq" | "AdGuardHome" | "PiHole" if !in_container => reload_on_host(service),
        _ => None,
    }
}

fn with(args: &Value, service: &str, container: Option<&str>, runtime: &str) -> Value {
    json!({
        "action": args["action"],
        "service": service,
        "container": container,
        "runtime": runtime,
        "elevation": args["elevation"],
    })
}

pub fn for_resolver(args: &Value) -> Result<Value> {
    let target = &args["target"];
    validate(target)?;
    let container = (text_of(target, "source") == "Container").then(|| container_of(target));
    plan(&with(args, text_of(target, "kind"), container, text_of(target, "runtime")))
}

