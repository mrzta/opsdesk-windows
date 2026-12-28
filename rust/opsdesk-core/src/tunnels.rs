use std::net::IpAddr;
use std::os::raw::{c_char, c_int};
use std::ptr;

use crate::{input_text, return_text};

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_tunnel_backoff(failed_attempts: c_int) -> c_int {
    [2, 4, 8, 15, 30, 60][(failed_attempts.max(1) - 1).clamp(0, 5) as usize]
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_tunnel_should_give_up(failed_attempts: c_int) -> c_int {
    (failed_attempts >= 20) as c_int
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_tunnel_is_valid_port(port: c_int, allow_zero: c_int) -> c_int {
    let min = if allow_zero != 0 { 0 } else { 1 };
    (port >= min && port <= 65535) as c_int
}

fn valid_host(value: &str, wildcard: bool) -> bool {
    let value = value.trim();
    if value.is_empty() || value.len() > 253 {
        return false;
    }
    if wildcard && value == "*" {
        return true;
    }
    value
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '[' | ']'))
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_tunnel_is_valid_host(input: *const c_char, wildcard: c_int) -> c_int {
    let Some(value) = input_text(input) else {
        return 0;
    };
    valid_host(&value, wildcard != 0) as c_int
}

fn normalize_bind(input: &str) -> String {
    let mut value = input.trim();
    if value.is_empty() {
        value = "127.0.0.1";
    }
    if value.starts_with('[') && value.ends_with(']') && value.len() > 2 {
        value = &value[1..value.len() - 1];
    }
    if value.eq_ignore_ascii_case("localhost") {
        return "127.0.0.1".to_string();
    }
    if value == "*" {
        return "0.0.0.0".to_string();
    }
    value.to_lowercase()
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_tunnel_normalize_bind(input: *const c_char) -> *mut c_char {
    let Some(value) = input_text(input) else {
        return ptr::null_mut();
    };
    return_text(&normalize_bind(&value))
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_tunnel_is_loopback(input: *const c_char) -> c_int {
    let Some(value) = input_text(input) else {
        return 0;
    };
    normalize_bind(&value)
        .parse::<IpAddr>()
        .is_ok_and(|ip| ip.is_loopback()) as c_int
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_tunnel_bind_warning(
    direction: c_int,
    bind: *const c_char,
) -> *mut c_char {
    let Some(bind) = input_text(bind) else {
        return ptr::null_mut();
    };
    let normalized = normalize_bind(&bind);
    if normalized
        .parse::<IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
    {
        return return_text("");
    }
    if direction == 1 {
        return_text(&format!(
            "Binding the remote listener to {normalized} may expose this forward to other machines on the server's network (requires GatewayPorts on the server)."
        ))
    } else {
        return_text(&format!(
            "Binding to {normalized} exposes this forward to other machines on your network. Anyone who can reach this PC could use it."
        ))
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_tunnel_validate(
    name: *const c_char,
    host_id: *const c_char,
    direction: c_int,
    bind: *const c_char,
    local_port: c_int,
    remote_host: *const c_char,
    remote_port: c_int,
    scheme: *const c_char,
    path: *const c_char,
) -> *mut c_char {
    let name = input_text(name).unwrap_or_default();
    let host_id = input_text(host_id).unwrap_or_default();
    let or_loopback = |value: *const c_char| {
        input_text(value)
            .filter(|text| !text.trim().is_empty())
            .unwrap_or_else(|| "127.0.0.1".to_string())
    };
    let bind = or_loopback(bind);
    let remote_host = or_loopback(remote_host);
    let scheme = input_text(scheme).unwrap_or_default();
    let path = input_text(path).unwrap_or_default();
    let mut error = if name.trim().is_empty() {
        Some("Tunnel name is required.")
    } else if host_id.trim().is_empty() || host_id == "00000000-0000-0000-0000-000000000000" {
        Some("Select a target host for this tunnel.")
    } else if !valid_host(&bind, true) {
        Some("Bind address must be an IP address or host name (no spaces or special characters).")
    } else if direction == 2 {
        if !(0..=65535).contains(&local_port) {
            Some("SOCKS5 port must be between 0 (auto) and 65535.")
        } else {
            None
        }
    } else if !valid_host(&remote_host, false) {
        Some("Target host must be an IP address or host name (no spaces or special characters).")
    } else if !(1..=65535).contains(&remote_port) {
        Some("Remote port must be between 1 and 65535.")
    } else if direction == 0 && !(0..=65535).contains(&local_port) {
        Some("Local port must be between 0 (auto) and 65535.")
    } else if direction == 1 && !(1..=65535).contains(&local_port) {
        Some("Destination port must be between 1 and 65535.")
    } else {
        None
    };
    if error.is_none() {
        let scheme = scheme.trim().to_lowercase();
        if !scheme.is_empty() && scheme != "http" && scheme != "https" {
            error = Some("Launch URL scheme must be empty, http, or https.");
        }
    }
    if error.is_none() && path.chars().any(char::is_control) {
        error = Some("Launch path contains invalid characters.");
    }
    return_text(error.unwrap_or(""))
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_tunnel_build_browser_url(
    direction: c_int,
    bind: *const c_char,
    bound_port: c_int,
    scheme: *const c_char,
    path: *const c_char,
) -> *mut c_char {
    if direction != 0 || bound_port <= 0 {
        return return_text("");
    }
    let Some(bind) = input_text(bind) else {
        return return_text("");
    };
    let scheme = input_text(scheme).unwrap_or_default().trim().to_lowercase();
    if scheme != "http" && scheme != "https" {
        return return_text("");
    }
    let normalized = normalize_bind(&bind);
    let host = if matches!(normalized.as_str(), "0.0.0.0" | "::") {
        "127.0.0.1".to_string()
    } else if normalized.contains(':') {
        format!("[{normalized}]")
    } else {
        normalized
    };
    let mut path = input_text(path).unwrap_or_default().trim().to_string();
    if path.is_empty() {
        path = "/".to_string();
    }
    if !path.starts_with('/') {
        path = format!("/{path}");
    }
    return_text(&format!("{scheme}://{host}:{bound_port}{path}"))
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_tunnel_build_socks_url(
    direction: c_int,
    bind: *const c_char,
    bound_port: c_int,
) -> *mut c_char {
    if direction != 2 || bound_port <= 0 {
        return return_text("");
    }
    let Some(bind) = input_text(bind) else {
        return return_text("");
    };
    let normalized = normalize_bind(&bind);
    let host = if matches!(normalized.as_str(), "0.0.0.0" | "::") {
        "127.0.0.1".to_string()
    } else if normalized.contains(':') {
        format!("[{normalized}]")
    } else {
        normalized
    };
    return_text(&format!("socks5://{host}:{bound_port}"))
}

fn json_string_field(json: &str, key: &str) -> Option<String> {
    let upper = key
        .chars()
        .next()
        .map(|c| c.to_uppercase().to_string())
        .unwrap_or_default();
    let capitalized = format!("{upper}{}", &key[1..]);
    for variant in [key.to_string(), capitalized] {
        let needle = format!("\"{variant}\"");
        let Some(start) = json.find(&needle) else {
            continue;
        };
        let rest = &json[start + needle.len()..];
        let Some(colon) = rest.find(':') else {
            continue;
        };
        let rest = rest[colon + 1..].trim_start();
        if !rest.starts_with('"') {
            continue;
        }
        let rest = &rest[1..];
        let mut escaped = false;
        let mut value = String::new();
        for ch in rest.chars() {
            if escaped {
                value.push(match ch {
                    'n' => '\n',
                    'r' => '\r',
                    't' => '\t',
                    _ => ch,
                });
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                return Some(value);
            } else {
                value.push(ch);
            }
        }
    }
    None
}

fn json_int_field(json: &str, key: &str) -> Option<i32> {
    let upper = key
        .chars()
        .next()
        .map(|c| c.to_uppercase().to_string())
        .unwrap_or_default();
    let capitalized = format!("{upper}{}", &key[1..]);
    for variant in [key.to_string(), capitalized] {
        let needle = format!("\"{variant}\"");
        let Some(start) = json.find(&needle) else {
            continue;
        };
        let rest = &json[start + needle.len()..];
        let Some(colon) = rest.find(':') else {
            continue;
        };
        let rest = rest[colon + 1..].trim_start();
        let number = rest
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '-')
            .collect::<String>();
        if let Ok(value) = number.parse::<i32>() {
            return Some(value);
        }
    }
    None
}

fn split_objects(json: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut start = None;
    for (i, ch) in json.char_indices() {
        match ch {
            '{' => {
                if depth == 0 {
                    start = Some(i);
                }
                depth += 1;
            }
            '}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    if let Some(s) = start {
                        out.push(&json[s..=i]);
                    }
                    start = None;
                }
            }
            _ => {}
        }
    }
    out
}

fn overlap(a: &str, b: &str) -> bool {
    let a = normalize_bind(a);
    let b = normalize_bind(b);
    a == b || matches!(a.as_str(), "0.0.0.0" | "::") || matches!(b.as_str(), "0.0.0.0" | "::")
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_tunnel_find_conflict(
    candidate: *const c_char,
    others: *const c_char,
) -> *mut c_char {
    let Some(candidate) = input_text(candidate) else {
        return return_text("");
    };
    let Some(others) = input_text(others) else {
        return return_text("");
    };
    let id = json_string_field(&candidate, "id").unwrap_or_default();
    let host = json_string_field(&candidate, "hostId").unwrap_or_default();
    let direction = json_string_field(&candidate, "direction")
        .as_deref()
        .map(|v| {
            if v.eq_ignore_ascii_case("Remote") {
                1
            } else if v.eq_ignore_ascii_case("Dynamic") {
                2
            } else {
                0
            }
        })
        .unwrap_or_else(|| json_int_field(&candidate, "direction").unwrap_or(0));
    let bind =
        json_string_field(&candidate, "bindAddress").unwrap_or_else(|| "127.0.0.1".to_string());
    let local = json_int_field(&candidate, "localPort").unwrap_or(0);
    let remote = json_int_field(&candidate, "remotePort").unwrap_or(0);
    let candidate_local = direction != 1;
    let candidate_port = if candidate_local { local } else { remote };
    for other in split_objects(&others) {
        let other_id = json_string_field(other, "id").unwrap_or_default();
        if !id.is_empty() && id.eq_ignore_ascii_case(&other_id) {
            continue;
        }
        let other_direction = json_string_field(other, "direction")
            .as_deref()
            .map(|v| {
                if v.eq_ignore_ascii_case("Remote") {
                    1
                } else if v.eq_ignore_ascii_case("Dynamic") {
                    2
                } else {
                    0
                }
            })
            .unwrap_or_else(|| json_int_field(other, "direction").unwrap_or(0));
        let other_local = other_direction != 1;
        if candidate_local != other_local {
            continue;
        }
        let other_port = if other_local {
            json_int_field(other, "localPort").unwrap_or(0)
        } else {
            json_int_field(other, "remotePort").unwrap_or(0)
        };
        if candidate_port <= 0 || candidate_port != other_port {
            continue;
        }
        if !candidate_local && json_string_field(other, "hostId").unwrap_or_default() != host {
            continue;
        }
        let other_bind =
            json_string_field(other, "bindAddress").unwrap_or_else(|| "127.0.0.1".to_string());
        if overlap(&bind, &other_bind) {
            let conflict = if other_id.is_empty() {
                json_string_field(other, "name").unwrap_or_default()
            } else {
                other_id
            };
            return return_text(&conflict);
        }
    }
    return_text("")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::opsdesk_free_string;
    use std::ffi::{CStr, CString};

    fn text(ptr: *mut c_char) -> String {
        if ptr.is_null() {
            return String::new();
        }
        let value = unsafe { CStr::from_ptr(ptr) }
            .to_string_lossy()
            .into_owned();
        opsdesk_free_string(ptr);
        value
    }

    #[test]
    fn native_tunnel_rules_and_urls() {
        assert_eq!(opsdesk_tunnel_backoff(3), 8);
        assert_eq!(opsdesk_tunnel_should_give_up(20), 1);
        assert_eq!(opsdesk_tunnel_is_valid_port(65535, 0), 1);
        let bind = CString::new("0.0.0.0").unwrap();
        let scheme = CString::new("https").unwrap();
        let path = CString::new("/ui").unwrap();
        assert_eq!(
            text(opsdesk_tunnel_build_browser_url(
                0,
                bind.as_ptr(),
                9000,
                scheme.as_ptr(),
                path.as_ptr()
            )),
            "https://127.0.0.1:9000/ui"
        );
    }

    #[test]
    fn native_tunnel_conflict() {
        let candidate = CString::new(r#"{"id":"11111111-1111-1111-1111-111111111111","hostId":"22222222-2222-2222-2222-222222222222","direction":"Local","bindAddress":"127.0.0.1","localPort":8080,"remotePort":3000}"#).unwrap();
        let others = CString::new(r#"[{"id":"33333333-3333-3333-3333-333333333333","hostId":"22222222-2222-2222-2222-222222222222","direction":"Dynamic","bindAddress":"127.0.0.1","localPort":8080,"remotePort":0}]"#).unwrap();
        assert_eq!(
            text(opsdesk_tunnel_find_conflict(
                candidate.as_ptr(),
                others.as_ptr()
            )),
            "33333333-3333-3333-3333-333333333333"
        );
    }
}
