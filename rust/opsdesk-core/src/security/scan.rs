//! Reads the scan into facts, and judges which listening ports the internet can reach.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::LazyLock;

use regex::Regex;
use serde_json::{Map, Value, json};

use super::{items, text_of};
use crate::text::{digits, has, list, tokens};

/// The values of each key, in output order. With a nonce only lines that carry it count.
fn read(output: &str, nonce: &str) -> HashMap<String, Vec<String>> {
    let prefix = if nonce.is_empty() { String::new() } else { format!("{nonce}:") };
    let mut found: HashMap<String, Vec<String>> = HashMap::new();
    for line in output.lines() {
        let Some((key, value)) = line.strip_prefix(&prefix).and_then(|line| line.split_once('=')) else { continue };
        let key = key.trim();
        if !key.is_empty() && !key.contains(' ') {
            found.entry(key.to_owned()).or_default().push(value.trim().to_owned());
        }
    }
    found
}

/// Where a socket listens, without brackets and interface, and whether it is bound to one interface.
fn address(text: &str) -> (&str, bool) {
    let (host, interface) = text.split_once('%').map_or((text, false), |(host, _)| (host, true));
    (host.trim_matches(['[', ']']), interface)
}

fn unmapped(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

/// `None` for loopback, which only the host itself reaches.
fn reachable(host: &str, interface: bool) -> Option<bool> {
    if matches!(host, "0.0.0.0" | "*" | "::" | "") {
        return Some(!interface);
    }
    let Ok(ip) = host.parse::<IpAddr>().map(unmapped) else {
        return (!host.starts_with("127.")).then_some(false);
    };
    if ip.is_loopback() {
        return None;
    }
    Some(match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            !(v4.is_private() || v4.is_link_local() || (a == 100 && (64..128).contains(&b)))
        }
        IpAddr::V6(v6) => !(is_prefix(v6, 0xfc00, 7) || is_prefix(v6, 0xfe80, 10)),
    })
}

fn is_prefix(ip: Ipv6Addr, prefix: u16, bits: u32) -> bool {
    (ip.segments()[0] ^ prefix) >> (16 - bits) == 0
}

/// One entry per protocol and port. A public listener wins over a private one on the same port.
fn ports(entries: &[String]) -> Vec<Value> {
    let mut ports: Vec<Value> = Vec::new();
    for entry in entries {
        let [protocol, socket, ..] = tokens(entry)[..] else { continue };
        let Some((host, port)) = socket.rsplit_once(':') else { continue };
        let Some(port) = digits(port).filter(|port| *port <= 65535) else { continue };
        let (host, interface) = address(host);
        let Some(public) = reachable(host, interface) else { continue };
        let found = json!({ "protocol": protocol, "address": host, "port": port, "public": public });
        match ports.iter_mut().find(|known| known["protocol"] == protocol && known["port"] == port) {
            Some(known) if public && known["public"] == false => *known = found,
            Some(_) => {}
            None => ports.push(found),
        }
    }
    ports.sort_by_key(|port| port["port"].as_i64());
    ports
}

static PUBLISHED: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?:0\.0\.0\.0|\[::\]|::):(\d+)(?:-(\d+))?->").unwrap());

/// Ports a firewall rule or a Docker mapping names: `80,443/tcp`, `6000:6007/udp`.
fn port_set(ranges: impl Iterator<Item = (String, String)>) -> Vec<i64> {
    let mut ports: Vec<i64> = ranges
        .filter_map(|(first, last)| Some((digits(&first)?, digits(&last)?)))
        .filter(|(first, last)| 0 < *first && first <= last && *last <= 65535)
        .flat_map(|(first, last)| first..=last)
        .collect();
    ports.sort_unstable();
    ports.dedup();
    ports
}

fn allowed(rules: &[String]) -> Vec<i64> {
    let parts = rules.iter().flat_map(|rule| list(rule.split('/').next().unwrap_or(""), ','));
    port_set(parts.filter(|part| !part.is_empty()).map(|part| {
        let (first, last) = part.split_once(':').unwrap_or((part, part));
        (first.to_owned(), last.to_owned())
    }))
}

fn published(lines: &[String]) -> Vec<i64> {
    let found = lines.iter().flat_map(|line| PUBLISHED.captures_iter(line));
    port_set(found.map(|found| (found[1].to_owned(), found.get(2).map_or(&found[1], |last| last.as_str()).to_owned())))
}

/// What the scan found. This stays with the core: C# only stores it and hands it back.
pub fn facts(output: &str, nonce: &str) -> Value {
    let found = read(output, nonce);
    let all = |key: &str| found.get(key).map_or(&[][..], Vec::as_slice);
    let one = |key: &str| all(key).first().map_or("", String::as_str);
    let flag = |key: &str| one(key) == "1";
    let number = |key: &str| digits(one(key)).unwrap_or(0);

    let mut sshd: Vec<(&str, &str)> =
        found.iter().filter_map(|(key, values)| Some((key.strip_prefix("sshd_")?, values.first()?.as_str()))).collect();
    sshd.sort_unstable();
    let mut seen = HashSet::new();
    let ssh_ports: Vec<i64> =
        all("sshd_port").iter().filter_map(|port| digits(port)).filter(|port| (1..=65535).contains(port) && seen.insert(*port)).collect();
    let ufw = has(one("ufw_state"), "active") && !has(one("ufw_state"), "inactive");
    json!({
        "os": one("os"), "root": flag("root"), "privileged": if found.contains_key("priv") { flag("priv") } else { flag("root") },
        "packages": if found.contains_key("pkgmgr") { one("pkgmgr") } else { "apt" },
        "fail2banInstalled": flag("f2b_installed"), "fail2banActive": one("f2b_active") == "active",
        "crowdsecInstalled": flag("cs_installed"), "crowdsecActive": one("cs_active") == "active",
        "bouncers": number("cs_bouncers"), "firewallBouncer": one("cs_fw_bouncer") == "active",
        "ufw": ufw, "firewall": ufw || number("input_drop") > 0, "allowedPorts": allowed(all("ufw_allow")),
        "sshd": sshd.into_iter().map(|(key, value)| (key.to_owned(), value.into())).collect::<Map<String, Value>>(),
        "sshPorts": if ssh_ports.is_empty() { vec![22] } else { ssh_ports },
        "autoUpdates": flag("auto_updates"), "staleServices": number("stale"), "pendingUpdates": number("pending"),
        "securityUpdates": number("sec_updates"), "reboot": flag("reboot"), "failedLogins": number("failed_logins"),
        "ports": ports(all("listen")), "docker": all("docker_public"), "dockerPorts": published(all("docker_public")),
    })
}

const DATABASES: [(i64, &str); 10] = [
    (3306, "MySQL/MariaDB"), (5432, "PostgreSQL"), (6379, "Redis"), (27017, "MongoDB"), (11211, "Memcached"),
    (9200, "Elasticsearch"), (5984, "CouchDB"), (1433, "SQL Server"), (9042, "Cassandra"), (2379, "etcd"),
];
const ADMIN: [(i64, &str); 16] = [
    (8080, "Web admin or alternative HTTP"), (8081, "Web admin"), (8888, "Jupyter or admin"), (9000, "Portainer or admin"),
    (9090, "Prometheus or Cockpit"), (3000, "Grafana or dashboard"), (8006, "Proxmox"), (9443, "Portainer"), (5601, "Kibana"),
    (15672, "RabbitMQ admin"), (10250, "Kubelet"), (8443, "Web admin (TLS)"), (19999, "Netdata"), (9100, "node_exporter"),
    (5900, "VNC"), (3389, "RDP"),
];
const EXPECTED: [(i64, &str); 17] = [
    (80, "HTTP"), (443, "HTTPS"), (25, "SMTP"), (465, "SMTPS"), (587, "Submission"), (993, "IMAPS"), (995, "POP3S"), (143, "IMAP"),
    (110, "POP3"), (4190, "ManageSieve"), (53, "DNS"), (51820, "WireGuard"), (853, "DNS over TLS"), (123, "NTP"), (68, "DHCP client"),
    (546, "DHCPv6 client"), (41641, "Tailscale"),
];
const CLOSE: &str = "Bind it to 127.0.0.1 or add a firewall rule, and reach it through an SSH tunnel.";

pub struct Exposure {
    pub service: &'static str,
    pub level: &'static str,
    pub note: &'static str,
    pub fix: &'static str,
    pub database: bool,
}

pub fn is_risky(level: &str) -> bool {
    matches!(level, "Warning" | "Critical")
}

/// Whether a public listener is expected there. A host firewall lowers it to a question, except for ports that Docker
/// publishes (Docker goes around ufw) or that ufw lets in.
pub fn exposure(port: &Value, facts: &Value, ssh_ports: &[i64]) -> Exposure {
    let number = port["port"].as_i64().unwrap_or(0);
    let known = |table: &[(i64, &'static str)]| table.iter().find(|(port, _)| *port == number).map(|(_, name)| *name);
    let ok = |service, note| Exposure { service, level: "Ok", note, fix: "", database: false };
    let mut found = if port["public"] != true {
        return ok("Local only", "Listens on a private address.");
    } else if ssh_ports.contains(&number) {
        return ok("SSH", "SSH is expected to be reachable.");
    } else if number == 2375 {
        let fix = "Disable the TCP socket or bind it to 127.0.0.1.";
        Exposure { service: "Docker API without TLS", level: "Critical", note: "Anyone who reaches it controls the host.", fix, database: false }
    } else if let Some(service) = known(&DATABASES) {
        Exposure { service, level: "Critical", note: "A database that every network can reach.", fix: CLOSE, database: true }
    } else if let Some(service) = known(&ADMIN) {
        Exposure { service, level: "Warning", note: "An admin page or dashboard that every network can reach.", fix: CLOSE, database: false }
    } else if let Some(service) = known(&EXPECTED) {
        return ok(service, "Expected to be public.");
    } else {
        Exposure { service: "Unknown service", level: "Review", note: "Check that it should be reachable.", fix: CLOSE, database: false }
    };
    let named = |list: &str| items(facts, list).iter().any(|port| *port == number);
    if facts["firewall"] == true && !named("dockerPorts") && !named("allowedPorts") {
        found.level = "Review";
        found.note = "Listens on every network, but the host firewall is on. Check that it blocks this port.";
    }
    found
}

/// Ports of the SSH server, with the one OpsDesk connects to.
pub fn ssh_ports(facts: &Value, configured: i64) -> Vec<i64> {
    let mut ports: Vec<i64> = items(facts, "sshPorts").iter().filter_map(Value::as_i64).collect();
    if configured > 0 && !ports.contains(&configured) {
        ports.push(configured);
    }
    ports
}

pub fn label(port: &Value) -> String {
    format!("{} {}", port["port"], text_of(port, "protocol"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn port<'a>(facts: &'a Value, number: i64) -> &'a Value {
        items(facts, "ports").iter().find(|port| port["port"] == number).unwrap_or(&Value::Null)
    }

    #[test]
    fn only_lines_with_the_nonce_count() {
        let facts = facts("abc:root=1\nabc:sshd_port=2222\nroot=0\nevil:sshd_port=22\r\nabc:bad key=1\nabc:=x", "abc");
        assert_eq!((&facts["root"], &facts["sshPorts"]), (&json!(true), &json!([2222])));
    }

    #[test]
    fn a_public_address_counts_as_public_and_private_ones_do_not() {
        let private = "listen=tcp 10.0.0.5:5432\n"; // allowlist: made-up private address
        let output = private.to_owned()
            + "listen=tcp 0.0.0.0:5432\nlisten=tcp 203.0.113.4:6379\nlisten=tcp [fd00::1]:9000\nlisten=tcp 127.0.0.53%lo:53\n\
             listen=udp 0.0.0.0%docker0:67\nlisten=tcp [::ffff:127.0.0.1]:81\nlisten=tcp 100.64.1.1:82\nlisten=tcp *:443\nlisten=tcp [2001:db8::1]:8006\nlisten=tcp x\nlisten=tcp *:";
        let facts = facts(&output, "");
        let public: Vec<i64> = items(&facts, "ports").iter().filter(|p| p["public"] == true).filter_map(|p| p["port"].as_i64()).collect();
        assert_eq!(public, [443, 5432, 6379, 8006]);
        assert!(port(&facts, 53).is_null() && port(&facts, 81).is_null());
        assert!(port(&facts, 82)["public"] == false && port(&facts, 9000)["public"] == false);
    }

    #[test]
    fn a_firewall_lowers_the_level_unless_docker_or_a_rule_opens_the_port() {
        let base = "listen=tcp *:5432\nlisten=tcp *:6379\nlisten=tcp *:3306\nlisten=tcp *:22\n";
        let open = facts(base, "");
        assert_eq!(exposure(port(&open, 5432), &open, &[22]).level, "Critical");
        let closed = facts(&format!("{base}ufw_state=Status: active\nufw_allow=80,6379/tcp\ndocker_public=db 0.0.0.0:3306->3306/tcp, [::]:3306->3306/tcp"), "");
        let level = |number| exposure(port(&closed, number), &closed, &[22]).level;
        assert_eq!([5432, 6379, 3306, 22].map(level), ["Review", "Critical", "Critical", "Ok"]);
    }

    #[test]
    fn port_ranges_are_read() {
        assert_eq!(allowed(&["6000:6002/udp".into(), "OpenSSH".into(), "9:1".into(), "70000".into()]), [6000, 6001, 6002]);
        assert_eq!(published(&["a 0.0.0.0:5000-5001->5000-5001/tcp".into(), "b 127.0.0.1:1->1/tcp".into()]), [5000, 5001]);
    }
}
