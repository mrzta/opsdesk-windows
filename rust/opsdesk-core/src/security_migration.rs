use serde_json::{Map, Value, json};
use std::collections::{HashMap, HashSet};
use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int};
use std::ptr;

fn input_text(input: *const c_char) -> Option<String> {
    if input.is_null() {
        return None;
    }
    unsafe { CStr::from_ptr(input).to_str().ok().map(str::to_owned) }
}

fn return_text(value: &str) -> *mut c_char {
    CString::new(value)
        .map(CString::into_raw)
        .unwrap_or(ptr::null_mut())
}

fn pm_id(value: &str) -> i32 {
    match value.trim() {
        "apt" => 1,
        "dnf" => 2,
        "yum" => 3,
        "pacman" => 4,
        "apk" => 5,
        _ => 0,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_package_manager_detect(input: *const c_char) -> c_int {
    input_text(input).map(|v| pm_id(&v)).unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_package_manager_update_index(mode: c_int) -> *mut c_char {
    let script = match mode {
        1 => "$SUDO apt-get update -qq",
        2 => "$SUDO dnf makecache -q",
        3 => "$SUDO yum makecache -q",
        4 => "$SUDO pacman -Sy --noconfirm",
        5 => "$SUDO apk update",
        _ => ": no supported package manager",
    };
    return_text(script)
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_package_manager_install(
    mode: c_int,
    packages: *const c_char,
) -> *mut c_char {
    let Some(packages) = input_text(packages) else {
        return ptr::null_mut();
    };
    let script = match mode {
        1 => format!("$SUDO apt-get install -y {packages}"),
        2 => format!("$SUDO dnf install -y {packages}"),
        3 => format!("$SUDO yum install -y {packages}"),
        4 => format!("$SUDO pacman -S --noconfirm --needed {packages}"),
        5 => format!("$SUDO apk add {packages}"),
        _ => format!("echo 'No supported package manager for: {packages}' >&2; exit 1"),
    };
    return_text(&script)
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_package_manager_install_any(packages: *const c_char) -> *mut c_char {
    let Some(packages) = input_text(packages) else {
        return ptr::null_mut();
    };
    return_text(&format!(
        "{{ if command -v apt-get >/dev/null 2>&1; then $SUDO apt-get update -qq && $SUDO apt-get install -y {0}; elif command -v dnf >/dev/null 2>&1; then $SUDO dnf install -y {0}; elif command -v yum >/dev/null 2>&1; then $SUDO yum install -y {0}; elif command -v pacman >/dev/null 2>&1; then $SUDO pacman -S --noconfirm --needed {0}; elif command -v apk >/dev/null 2>&1; then $SUDO apk add {0}; else echo 'No supported package manager found' >&2; exit 1; fi; }}",
        packages
    ))
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_validate_browser_uri(input: *const c_char) -> c_int {
    let Some(value) = input_text(input) else {
        return 1;
    };
    let value = value.trim();
    if value.is_empty() || value.chars().any(char::is_control) {
        return 1;
    }
    let Some((scheme, rest)) = value.split_once("://") else {
        return 1;
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return 2;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return 3;
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_validate_directory_path(input: *const c_char) -> c_int {
    let Some(value) = input_text(input) else {
        return 1;
    };
    let value = value.trim();
    if value.is_empty()
        || value.chars().any(char::is_control)
        || value.trim_start().starts_with("\\\\")
        || value.trim_start().starts_with("//")
    {
        return 1;
    }
    0
}

fn security_map(output: &str, nonce: Option<&str>) -> HashMap<String, Vec<String>> {
    let mut map: HashMap<String, Vec<String>> = HashMap::new();
    let prefix = nonce.filter(|v| !v.is_empty()).map(|v| format!("{v}:"));
    for raw in output.replace('\r', "").split('\n') {
        let raw = if let Some(prefix) = &prefix {
            if let Some(stripped) = raw.strip_prefix(prefix) {
                stripped
            } else {
                continue;
            }
        } else {
            raw
        };
        let Some((key, value)) = raw.split_once('=') else {
            continue;
        };
        let key = key.trim();
        if key.is_empty() || key.contains(' ') {
            continue;
        }
        map.entry(key.to_owned())
            .or_default()
            .push(value.trim().to_owned());
    }
    map
}

fn one(map: &HashMap<String, Vec<String>>, key: &str) -> String {
    map.get(key)
        .and_then(|v| v.first())
        .cloned()
        .unwrap_or_default()
}

fn flag(map: &HashMap<String, Vec<String>>, key: &str) -> bool {
    one(map, key) == "1"
}

fn num(map: &HashMap<String, Vec<String>>, key: &str) -> i64 {
    one(map, key).parse::<i64>().unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_parse_security_facts(
    output: *const c_char,
    nonce: *const c_char,
) -> *mut c_char {
    let Some(output) = input_text(output) else {
        return ptr::null_mut();
    };
    let nonce = if nonce.is_null() {
        None
    } else {
        input_text(nonce)
    }
    .filter(|v| !v.is_empty());
    let map = security_map(&output, nonce.as_deref());

    let mut jails = Vec::new();
    let mut banned = 0_i64;
    if let Some(entries) = map.get("f2b_jail") {
        for entry in entries {
            if let Some((name, count)) = entry.rsplit_once(':') {
                jails.push(name.to_owned());
                banned += count.parse::<i64>().unwrap_or(0);
            }
        }
    }
    let mut attackers = Vec::new();
    if let Some(entries) = map.get("attacker") {
        for entry in entries {
            if let Some((ip, count)) = entry.rsplit_once(':') {
                if let Ok(count) = count.parse::<i64>() {
                    attackers.push(json!({"ip": ip, "count": count}));
                }
            }
        }
    }
    let mut ports = Vec::new();
    let mut seen = HashSet::new();
    if let Some(entries) = map.get("listen") {
        for entry in entries {
            let mut parts = entry.split_whitespace();
            let Some(protocol) = parts.next() else {
                continue;
            };
            let Some(address_port) = parts.next() else {
                continue;
            };
            let Some((address, port_text)) = address_port.rsplit_once(':') else {
                continue;
            };
            let Ok(port) = port_text.parse::<i32>() else {
                continue;
            };
            let address = address.trim_matches(|c| c == '[' || c == ']');
            let public = matches!(address, "0.0.0.0" | "*" | "::" | "");
            if !public && (address.starts_with("127.") || address == "::1") {
                continue;
            }
            if seen.insert((protocol.to_owned(), port)) {
                ports.push(json!({"protocol": protocol, "address": address, "port": port, "public": public}));
            }
        }
    }
    ports.sort_by_key(|p| p["port"].as_i64().unwrap_or(i64::MAX));

    let mut ssh_ports = Vec::new();
    if let Some(entries) = map.get("sshd_port") {
        for entry in entries {
            if let Ok(port) = entry.parse::<i32>() {
                if (1..=65535).contains(&port) && !ssh_ports.contains(&port) {
                    ssh_ports.push(port);
                }
            }
        }
    }
    let mut sshd = Map::new();
    for (key, values) in &map {
        if let Some(name) = key.strip_prefix("sshd_") {
            if let Some(value) = values.first() {
                sshd.insert(name.to_ascii_lowercase(), Value::String(value.to_owned()));
            }
        }
    }
    let ufw = one(&map, "ufw_state");
    let ufw_lower = ufw.to_ascii_lowercase();
    let apt = !map.contains_key("apt") || flag(&map, "apt");
    let pm = map
        .get("pkgmgr")
        .and_then(|v| v.first())
        .map(|v| pm_id(v))
        .unwrap_or(if apt { 1 } else { 0 });

    let result = json!({
        "os": one(&map, "os"), "is_root": flag(&map, "root"),
        "privileged_checks": if map.contains_key("priv") { flag(&map, "priv") } else { flag(&map, "root") },
        "f2b_installed": flag(&map, "f2b_installed"), "f2b_active": one(&map, "f2b_active") == "active",
        "f2b_jails": jails, "f2b_banned": banned,
        "crowdsec_installed": flag(&map, "cs_installed"), "crowdsec_active": one(&map, "cs_active") == "active",
        "crowdsec_decisions": num(&map, "cs_decisions"), "crowdsec_bouncers": num(&map, "cs_bouncers"),
        "firewall_bouncer_active": one(&map, "cs_fw_bouncer") == "active",
        "ufw_installed": flag(&map, "ufw_installed"), "ufw_active": ufw_lower.contains("active") && !ufw_lower.contains("inactive"),
        "input_drop_policies": num(&map, "input_drop"), "sshd": sshd,
        "unattended_upgrades": num(&map, "unattended") > 0, "stale_services": num(&map, "stale"),
        "pending_updates": num(&map, "pending"), "security_updates": num(&map, "sec_updates"),
        "reboot_required": flag(&map, "reboot"), "failed_logins_24h": num(&map, "failed_logins"),
        "accepted_logins_24h": num(&map, "accepted_logins"), "attackers": attackers, "ports": ports,
        "docker_published": map.get("docker_public").cloned().unwrap_or_default(),
        "is_apt": apt, "package_manager": pm, "ssh_ports": ssh_ports
    });
    return_text(&result.to_string())
}

fn trim_array(output: &str) -> Option<&str> {
    let start = output.find('[')?;
    let end = output.rfind(']')?;
    (end >= start).then_some(&output[start..=end])
}

fn json_text(value: &Value, name: &str) -> String {
    value
        .get(name)
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_owned()
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_parse_crowdsec_decisions(input: *const c_char) -> *mut c_char {
    let Some(input) = input_text(input) else {
        return ptr::null_mut();
    };
    let Some(text) = trim_array(&input) else {
        return return_text("[]");
    };
    let Ok(root) = serde_json::from_str::<Value>(text) else {
        return return_text("[]");
    };
    let Some(items) = root.as_array() else {
        return return_text("[]");
    };
    let mut decisions = Vec::new();
    for item in items {
        let entries: Vec<&Value> = item
            .get("decisions")
            .and_then(Value::as_array)
            .map(|v| v.iter().collect())
            .unwrap_or_else(|| vec![item]);
        for decision in entries {
            let mut ip = json_text(decision, "value");
            if ip.is_empty() {
                ip = json_text(decision, "ip")
            }
            if ip.is_empty() {
                continue;
            }
            let mut scenario = json_text(decision, "scenario");
            if scenario.is_empty() {
                scenario = json_text(decision, "reason")
            }
            let mut kind = json_text(decision, "type");
            if kind.is_empty() {
                kind = "ban".to_owned()
            }
            let mut expires = json_text(decision, "expiration");
            if expires.is_empty() {
                expires = json_text(decision, "expires_at")
            }
            let mut origin = json_text(decision, "origin");
            if origin.is_empty() {
                origin = json_text(decision, "source")
            }
            let source = if origin.to_ascii_lowercase().contains("capi")
                || origin.to_ascii_lowercase().contains("lists")
            {
                "Community"
            } else {
                "Local"
            };
            decisions.push(json!({
                "ip": ip, "scenario": if scenario.is_empty() { "(unknown)" } else { &scenario },
                "type": kind, "expires": expires,
                "expired": decision.get("expired").and_then(Value::as_bool).unwrap_or(false),
                "source": source
            }));
        }
    }
    decisions.sort_by(|a, b| {
        a["ip"]
            .as_str()
            .unwrap_or("")
            .cmp(b["ip"].as_str().unwrap_or(""))
    });
    return_text(&Value::Array(decisions).to_string())
}

fn line_field(text: &str, tag: &str) -> String {
    let normalized = text.replace("\r\n", "\n");
    for line in normalized.split('\n') {
        if let Some(value) = line.trim().strip_prefix(tag) {
            return value.trim().to_owned();
        }
    }
    String::new()
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_parse_crowdsec_bouncers(input: *const c_char) -> *mut c_char {
    let Some(input) = input_text(input) else {
        return ptr::null_mut();
    };
    let Some(text) = trim_array(&input) else {
        return return_text("[]");
    };
    let Ok(root) = serde_json::from_str::<Value>(text) else {
        return return_text("[]");
    };
    let mut bouncers = Vec::new();
    if let Some(items) = root.as_array() {
        for item in items {
            let name = json_text(item, "name");
            if name.is_empty() {
                continue;
            }
            let mut last_pull = json_text(item, "last_pull");
            if last_pull.is_empty() {
                last_pull = json_text(item, "lastPull")
            }
            bouncers.push(
                json!({"name": name, "version": json_text(item, "version"), "lastPull": last_pull,
                "active": !item.get("revoked").and_then(Value::as_bool).unwrap_or(false)}),
            );
        }
    }
    bouncers.sort_by(|a, b| {
        a["name"]
            .as_str()
            .unwrap_or("")
            .cmp(b["name"].as_str().unwrap_or(""))
    });
    return_text(&Value::Array(bouncers).to_string())
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_parse_crowdsec_capi_local(input: *const c_char) -> *mut c_char {
    let Some(input) = input_text(input) else {
        return ptr::null_mut();
    };
    let sharing = line_field(&input, "@@CAPI_SHARING|");
    let credentials = line_field(&input, "@@CAPI_CREDENTIALS|");
    let community = line_field(&input, "@@CAPI_COMMUNITY|");
    let enrolled_line = line_field(&input, "@@CAPI_ENROLLED|");
    let enrolled = enrolled_line == "1"
        || (enrolled_line.is_empty() && credentials.starts_with("/etc/crowdsec/"));
    let sharing_on = enrolled && !sharing.eq_ignore_ascii_case("false");
    let pull = !community.eq_ignore_ascii_case("false");
    let detail = if enrolled {
        format!(
            "Enrolled - sharing {} - community blocklist pull {} (local config).",
            if sharing_on { "on" } else { "off" },
            if pull { "on" } else { "off" }
        )
    } else {
        "Not enrolled - no CAPI credentials.".to_owned()
    };
    return_text(&json!({"enrolled": enrolled, "sharing": sharing_on, "pullCommunity": pull, "detail": detail}).to_string())
}

fn valid_ip_or_cidr(value: &str) -> bool {
    if let Some((address, prefix)) = value.split_once('/') {
        let Ok(address) = address.parse::<std::net::IpAddr>() else {
            return false;
        };
        let Ok(bits) = prefix.parse::<u8>() else {
            return false;
        };
        return match address {
            std::net::IpAddr::V4(_) => bits <= 32,
            std::net::IpAddr::V6(_) => bits <= 128,
        };
    }
    value.parse::<std::net::IpAddr>().is_ok()
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_validate_ip_or_cidr(
    input: *const c_char,
    output: *mut *mut c_char,
) -> c_int {
    if output.is_null() {
        return -1;
    }
    unsafe { *output = ptr::null_mut() };
    let Some(value) = input_text(input) else {
        return 1;
    };
    let value = value.trim();
    if value.is_empty()
        || value.len() > 64
        || value.starts_with('-')
        || value.chars().any(char::is_whitespace)
        || !valid_ip_or_cidr(value)
    {
        return 1;
    }
    unsafe { *output = return_text(value) };
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_parse_allowlist_entries(input: *const c_char) -> *mut c_char {
    let Some(input) = input_text(input) else {
        return ptr::null_mut();
    };
    let mut entries = Vec::new();
    for (index, raw) in input.replace("\r\n", "\n").split('\n').enumerate() {
        let mut text = raw.trim();
        if text.is_empty() || text.starts_with('#') {
            continue;
        }
        if let Some(stripped) = text.strip_prefix('-') {
            text = stripped.trim()
        }
        text = text
            .trim_matches(['\'', '"'])
            .trim()
            .trim_end_matches(',')
            .trim()
            .trim_matches(['\'', '"'])
            .trim();
        if valid_ip_or_cidr(text) {
            entries.push(json!({"line": index, "value": text}));
        }
    }
    return_text(&Value::Array(entries).to_string())
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_insert_allowlist_entry(
    text: *const c_char,
    value: *const c_char,
) -> *mut c_char {
    let Some(text) = input_text(text) else {
        return ptr::null_mut();
    };
    let Some(value) = input_text(value) else {
        return ptr::null_mut();
    };
    let value = value.trim();
    if !valid_ip_or_cidr(value) {
        return ptr::null_mut();
    }
    let normalized = text.replace("\r\n", "\n");
    let mut lines = normalized
        .split('\n')
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let mut insert_at = None;
    let mut indent = "    - ".to_owned();
    for (index, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if matches!(trimmed, "ip:" | "cidr:" | "ips:" | "cidrs:") {
            indent = format!("{}  - ", &line[..line.len() - line.trim_start().len()]);
            insert_at = Some(index + 1);
            continue;
        }
        if let Some(current) = insert_at {
            let candidate = trimmed.strip_prefix('-').map(str::trim).unwrap_or("");
            let candidate = candidate
                .trim_matches(['\'', '"'])
                .trim()
                .trim_end_matches(',')
                .trim();
            if valid_ip_or_cidr(candidate) {
                insert_at = Some(index + 1);
            } else if !trimmed.is_empty() && !trimmed.starts_with('#') {
                insert_at = None;
            } else if trimmed.is_empty() {
                insert_at = Some(current);
            }
        }
    }
    let output = if let Some(insert_at) = insert_at {
        lines.insert(insert_at, format!("{indent}\"{value}\""));
        lines.join("\n")
    } else {
        let mut normalized = normalized;
        if !normalized.ends_with('\n') && !normalized.is_empty() {
            normalized.push('\n');
        }
        format!(
            "{normalized}\n# Managed by OpsDesk\nwhitelist:\n  reason: \"managed by OpsDesk\"\n  ip:\n    - \"{value}\"\n"
        )
    };
    return_text(&output)
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_remove_allowlist_entry(
    text: *const c_char,
    value: *const c_char,
) -> *mut c_char {
    let Some(text) = input_text(text) else {
        return ptr::null_mut();
    };
    let Some(value) = input_text(value) else {
        return ptr::null_mut();
    };
    let mut removed = false;
    let mut lines = Vec::new();
    let normalized = text.replace("\r\n", "\n");
    for line in normalized.split('\n') {
        if !removed {
            if let Some(candidate) = line.trim().strip_prefix('-') {
                let candidate = candidate
                    .trim()
                    .trim_matches(['\'', '"'])
                    .trim()
                    .trim_end_matches(',')
                    .trim();
                if candidate.eq_ignore_ascii_case(value.trim()) {
                    removed = true;
                    continue;
                }
            }
        }
        lines.push(line);
    }
    return_text(&lines.join("\n"))
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_parse_sshd(input: *const c_char) -> *mut c_char {
    let Some(input) = input_text(input) else {
        return ptr::null_mut();
    };
    let mut values = Map::new();
    for raw in input.replace("\r\n", "\n").split('\n') {
        let line = raw.trim();
        let Some((key, value)) = line.split_once(' ') else {
            continue;
        };
        if key.bytes().all(|c| c.is_ascii_alphanumeric()) {
            values.insert(key.to_owned(), Value::String(value.trim().to_owned()));
        }
    }
    let weak_tokens = [
        "3des",
        "arcfour",
        "blowfish",
        "cast128",
        "-cbc",
        "hmac-md5",
        "hmac-sha1",
        "diffie-hellman-group1-sha1",
        "diffie-hellman-group14-sha1",
        "ssh-dss",
    ];
    let mut weak = Vec::new();
    for key in ["ciphers", "kexalgorithms", "macs", "hostkeyalgorithms"] {
        if let Some(value) = values.get(key).and_then(Value::as_str) {
            for algorithm in value.split(',').filter(|v| !v.is_empty()) {
                let lower = algorithm.to_ascii_lowercase();
                if weak_tokens
                    .iter()
                    .any(|token| lower.contains(&token.to_ascii_lowercase()))
                    && !weak.contains(&algorithm.to_owned())
                {
                    weak.push(algorithm.to_owned());
                }
            }
        }
    }
    let mut problems = Vec::new();
    if values.get("permitrootlogin").and_then(Value::as_str) == Some("yes") {
        problems.push("Root login with a password is allowed (PermitRootLogin yes).".to_owned());
    }
    if values.get("passwordauthentication").and_then(Value::as_str) == Some("yes") {
        problems.push("Password authentication is enabled.".to_owned());
    }
    if values
        .get("kbdinteractiveauthentication")
        .and_then(Value::as_str)
        == Some("yes")
    {
        problems.push("Keyboard-interactive authentication is enabled.".to_owned());
    }
    if let Some(tries) = values
        .get("maxauthtries")
        .and_then(Value::as_str)
        .and_then(|v| v.parse::<i32>().ok())
    {
        if tries > 4 {
            problems.push(format!("MaxAuthTries is {tries}."));
        }
    }
    if !weak.is_empty() {
        problems.push(format!(
            "Weak algorithms offered: {}",
            weak.iter().take(6).cloned().collect::<Vec<_>>().join(", ")
        ));
    }
    return_text(
        &json!({"values": Value::Object(values), "weak": weak, "problems": problems}).to_string(),
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_summarize_security(input: *const c_char) -> *mut c_char {
    let Some(input) = input_text(input) else {
        return ptr::null_mut();
    };
    let Ok(plan) = serde_json::from_str::<Value>(&input) else {
        return ptr::null_mut();
    };
    let host_id = plan
        .get("hostId")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let score = plan.get("score").and_then(|v| v.as_i64()).unwrap_or(0);
    let grade = plan
        .get("grade")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let mut actionable = Vec::new();
    if let Some(items) = plan.get("findings").and_then(Value::as_array) {
        for item in items {
            let penalty = item.get("penalty").and_then(|v| v.as_i64()).unwrap_or(0);
            if penalty <= 0 {
                continue;
            }
            actionable.push(json!({
                "id": item.get("id").and_then(Value::as_str).unwrap_or(""),
                "title": item.get("title").and_then(Value::as_str).unwrap_or(""),
                "severity": item.get("severity").and_then(|v| v.as_i64()).unwrap_or(0)
            }));
        }
    }
    let high = actionable
        .iter()
        .filter(|v| v["severity"].as_i64().unwrap_or(0) >= 3)
        .count();
    let top = actionable
        .iter()
        .take(3)
        .filter_map(|v| v["title"].as_str())
        .map(str::to_owned)
        .collect::<Vec<_>>();
    return_text(
        &json!({
            "hostId": host_id, "score": score, "grade": grade,
            "issues": actionable.len(), "highIssues": high,
            "topFindings": top, "findings": actionable
        })
        .to_string(),
    )
}
