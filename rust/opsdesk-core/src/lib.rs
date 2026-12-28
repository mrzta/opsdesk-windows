use serde_json::{Value, json};
use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int};
use std::ptr;

mod numbers;
mod containers_migration;
mod databases;
mod dns_migration;
mod docker_migration;
mod elevation;
mod linux_metrics;
mod monitoring_alert_migration;
mod monitoring_migration;
mod security_migration;
mod terminal;
mod tunnels;
mod kubernetes;

pub(crate) fn input_text(input: *const c_char) -> Option<String> {
    if input.is_null() {
        return None;
    }

    unsafe { CStr::from_ptr(input).to_str().ok().map(str::to_owned) }
}

pub(crate) fn return_text(value: &str) -> *mut c_char {
    match CString::new(value) {
        Ok(text) => text.into_raw(),
        Err(_) => ptr::null_mut(),
    }
}

pub(crate) fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\"'\"'"))
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_free_string(value: *mut c_char) {
    if !value.is_null() {
        unsafe {
            drop(CString::from_raw(value));
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_shell_quote(input: *const c_char) -> *mut c_char {
    let Some(value) = input_text(input) else {
        return ptr::null_mut();
    };

    let quoted = shell_quote(&value);
    return_text(&quoted)
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_validate_token(input: *const c_char, output: *mut *mut c_char) -> c_int {
    if output.is_null() {
        return -1;
    }

    unsafe {
        *output = ptr::null_mut();
    }

    let Some(value) = input_text(input) else {
        return 1;
    };

    if value.trim().is_empty() {
        return 1;
    }
    if value.chars().any(char::is_control) {
        return 2;
    }

    let trimmed = value.trim();
    unsafe {
        *output = return_text(trimmed);
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_validate_strict_identifier(
    input: *const c_char,
    output: *mut *mut c_char,
) -> c_int {
    if output.is_null() {
        return -1;
    }

    unsafe {
        *output = ptr::null_mut();
    }

    let mut validated = ptr::null_mut();
    let validation_status = opsdesk_validate_token(input, &mut validated);
    if validation_status != 0 {
        opsdesk_free_string(validated);
        return validation_status;
    }

    let Some(value) = input_text(validated) else {
        opsdesk_free_string(validated);
        return 3;
    };
    opsdesk_free_string(validated);

    if value.starts_with('-')
        || !value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':' | '@' | '/'))
    {
        return 3;
    }

    unsafe {
        *output = return_text(&value);
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_core_version() -> *mut c_char {
    return_text(env!("CARGO_PKG_VERSION"))
}

#[repr(C)]
pub struct OpsDeskMemoryNative {
    pub total: i64,
    pub used: i64,
    pub available: i64,
    pub swap_total: i64,
    pub swap_used: i64,
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_parse_uptime(input: *const c_char, output: *mut i64) -> c_int {
    if input.is_null() || output.is_null() {
        return -1;
    }

    let Some(text) = input_text(input) else {
        return 1;
    };
    unsafe {
        *output = parse_uptime(text);
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_parse_load(
    input: *const c_char,
    load1: *mut f64,
    load5: *mut f64,
    load15: *mut f64,
) -> c_int {
    if input.is_null() || load1.is_null() || load5.is_null() || load15.is_null() {
        return -1;
    }

    let Some(text) = input_text(input) else {
        return 1;
    };
    let (one, five, fifteen) = parse_load(text);
    unsafe {
        *load1 = one;
        *load5 = five;
        *load15 = fifteen;
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_parse_cpu(
    cpu1: *const c_char,
    cpu2: *const c_char,
    output: *mut f64,
) -> c_int {
    if cpu1.is_null() || cpu2.is_null() || output.is_null() {
        return -1;
    }

    let Some(first) = input_text(cpu1) else {
        return 1;
    };
    let Some(second) = input_text(cpu2) else {
        return 1;
    };

    unsafe {
        *output = parse_cpu_percent(first, second);
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_parse_cores(input: *const c_char, output: *mut i32) -> c_int {
    if input.is_null() || output.is_null() {
        return -1;
    }

    let Some(text) = input_text(input) else {
        return 1;
    };
    let cores = text
        .parse::<i32>()
        .ok()
        .filter(|value| *value > 0)
        .unwrap_or(1);
    unsafe {
        *output = cores;
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_parse_memory(
    input: *const c_char,
    output: *mut OpsDeskMemoryNative,
) -> c_int {
    if input.is_null() || output.is_null() {
        return -1;
    }

    let Some(text) = input_text(input) else {
        return 1;
    };
    let lines = text
        .split(['\r', '\n'])
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let memory = parse_memory(&lines);
    unsafe {
        *output = OpsDeskMemoryNative {
            total: memory.total,
            used: memory.used,
            available: memory.available,
            swap_total: memory.swap_total,
            swap_used: memory.swap_used,
        };
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_parse_os_name(input: *const c_char) -> *mut c_char {
    let Some(text) = input_text(input) else {
        return ptr::null_mut();
    };
    let lines = text
        .split(['\r', '\n'])
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect::<Vec<_>>();
    return_text(&parse_os_name(&lines))
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_parse_disks(input: *const c_char) -> *mut c_char {
    let Some(text) = input_text(input) else {
        return ptr::null_mut();
    };
    let lines = text
        .split(['\r', '\n'])
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let disks = parse_disks(&lines);
    let disk_json = disks
        .iter()
        .map(|disk| {
            format!(
                "{{\"file_system\":{},\"mount_point\":{},\"total_bytes\":{},\"used_bytes\":{},\"available_bytes\":{}}}",
                json_string(&disk.file_system),
                json_string(&disk.mount_point),
                disk.total_bytes,
                disk.used_bytes,
                disk.available_bytes
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    return_text(&format!("[{disk_json}]"))
}

#[derive(Default)]
struct MemoryMetric {
    total: i64,
    used: i64,
    available: i64,
    swap_total: i64,
    swap_used: i64,
}

#[derive(Clone)]
struct DiskMetric {
    file_system: String,
    mount_point: String,
    total_bytes: i64,
    used_bytes: i64,
    available_bytes: i64,
}

fn parse_os_name(lines: &[String]) -> String {
    let mut fallback: Option<String> = None;
    for line in lines {
        if let Some((key, value)) = line.split_once('=') {
            let key = key.trim();
            let value = value.trim().trim_matches('"');
            if key.eq_ignore_ascii_case("PRETTY_NAME") && !value.is_empty() {
                return value.to_owned();
            }
            if key.eq_ignore_ascii_case("NAME") {
                fallback = Some(value.to_owned());
            }
        }
    }
    fallback.unwrap_or_else(|| "Linux".to_owned())
}

fn parse_uptime(line: String) -> i64 {
    line.split_whitespace()
        .next()
        .and_then(|value| value.parse::<f64>().ok())
        .filter(|value| value.is_finite())
        .map(|value| value.clamp(0.0, 1e10) as i64)
        .unwrap_or(0)
}

fn parse_load(line: String) -> (f64, f64, f64) {
    let parts = line.split_whitespace().collect::<Vec<_>>();
    let one = parts
        .first()
        .and_then(|value| value.parse::<f64>().ok())
        .filter(|value| value.is_finite())
        .unwrap_or(0.0);
    let five = parts
        .get(1)
        .and_then(|value| value.parse::<f64>().ok())
        .filter(|value| value.is_finite())
        .unwrap_or(0.0);
    let fifteen = parts
        .get(2)
        .and_then(|value| value.parse::<f64>().ok())
        .filter(|value| value.is_finite())
        .unwrap_or(0.0);
    (one, five, fifteen)
}

fn parse_cpu_values(line: &str) -> Option<(u64, u64)> {
    let parts = line.split_whitespace().collect::<Vec<_>>();
    if parts.len() < 5 || !parts[0].eq_ignore_ascii_case("cpu") {
        return None;
    }

    let mut values = Vec::new();
    for value in parts.iter().skip(1) {
        values.push(value.parse::<u64>().ok()?);
    }

    if values.len() < 5 {
        return None;
    }

    let total = values.iter().take(8).sum::<u64>();
    let idle = values[3].saturating_add(values.get(4).copied().unwrap_or(0));
    Some((total, idle))
}

fn parse_cpu_percent(cpu1: String, cpu2: String) -> f64 {
    let (Some((total1, idle1)), Some((total2, idle2))) =
        (parse_cpu_values(&cpu1), parse_cpu_values(&cpu2))
    else {
        return 0.0;
    };
    if total2 <= total1 {
        return 0.0;
    }

    let delta_total = total2 - total1;
    let delta_idle = idle2.saturating_sub(idle1);
    let busy = delta_total.saturating_sub(delta_idle);
    ((100.0 * busy as f64 / delta_total as f64).clamp(0.0, 100.0) * 10.0).round() / 10.0
}

fn parse_memory(lines: &[String]) -> MemoryMetric {
    let mut values: HashMap<String, i64> = HashMap::new();
    for line in lines {
        if let Some((key, rest)) = line.split_once(':') {
            if let Some(kib) = rest
                .split_whitespace()
                .next()
                .and_then(|value| value.parse::<i64>().ok())
                .filter(|value| *value >= 0 && *value <= i64::MAX / 1024)
            {
                values.insert(key.trim().to_ascii_lowercase(), kib * 1024);
            }
        }
    }

    let total = *values.get("memtotal").unwrap_or(&0);
    let available = if let Some(value) = values.get("memavailable") {
        *value
    } else {
        values.get("memfree").copied().unwrap_or(0)
            + values.get("buffers").copied().unwrap_or(0)
            + values.get("cached").copied().unwrap_or(0)
    };
    let used = (total - available).max(0);
    let swap_total = *values.get("swaptotal").unwrap_or(&0);
    let swap_free = *values.get("swapfree").unwrap_or(&0);
    let swap_used = (swap_total - swap_free).max(0);

    MemoryMetric {
        total,
        used,
        available,
        swap_total,
        swap_used,
    }
}

fn parse_disks(lines: &[String]) -> Vec<DiskMetric> {
    if lines.len() <= 1 {
        return Vec::new();
    }

    let header = &lines[0];
    let unit_multiplier = if header.to_ascii_lowercase().contains("1024-blocks")
        || header.to_ascii_lowercase().contains("1k-blocks")
    {
        1024_i64
    } else {
        1_i64
    };

    let mut disks = Vec::new();
    let mut seen_mounts = std::collections::HashSet::new();
    for line in lines.iter().skip(1) {
        let parts = line.split_whitespace().collect::<Vec<_>>();
        if parts.len() < 6 {
            continue;
        }

        let fs = parts[0];
        if fs.to_ascii_lowercase().starts_with("tmpfs")
            || fs.to_ascii_lowercase().starts_with("devtmpfs")
            || fs.to_ascii_lowercase().starts_with("udev")
            || fs.eq_ignore_ascii_case("efivarfs")
            || fs.eq_ignore_ascii_case("none")
        {
            continue;
        }

        let Ok(total) = parts[1].parse::<i64>() else {
            continue;
        };
        let Ok(used) = parts[2].parse::<i64>() else {
            continue;
        };
        let Ok(available) = parts[3].parse::<i64>() else {
            continue;
        };
        if total < 0
            || used < 0
            || available < 0
            || total > i64::MAX / unit_multiplier
            || used > i64::MAX / unit_multiplier
            || available > i64::MAX / unit_multiplier
        {
            continue;
        }

        let mount = parts[5..].join(" ");
        if mount.starts_with("/snap/") || !seen_mounts.insert(mount.clone()) {
            continue;
        }

        disks.push(DiskMetric {
            file_system: fs.to_owned(),
            mount_point: mount.clone(),
            total_bytes: total * unit_multiplier,
            used_bytes: used * unit_multiplier,
            available_bytes: available * unit_multiplier,
        });
    }

    disks.sort_by(|left, right| {
        let left_root = left.mount_point == "/";
        let right_root = right.mount_point == "/";
        right_root
            .cmp(&left_root)
            .then_with(|| left.mount_point.cmp(&right.mount_point))
    });
    disks
}

fn json_string(value: &str) -> String {
    let mut output = String::with_capacity(value.len() + 2);
    output.push('"');
    for character in value.chars() {
        match character {
            '"' => output.push_str("\\\""),
            '\\' => output.push_str("\\\\"),
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            '\t' => output.push_str("\\t"),
            c if c.is_control() => output.push_str(&format!("\\u{:04x}", c as u32)),
            c => output.push(c),
        }
    }
    output.push('"');
    output
}

#[cfg(test)]
fn call_text(function: unsafe extern "C" fn(*const c_char) -> *mut c_char, value: &str) -> String {
    let input = CString::new(value).unwrap();
    let result = unsafe { function(input.as_ptr()) };
    let text = unsafe { CStr::from_ptr(result) }
        .to_string_lossy()
        .into_owned();
    opsdesk_free_string(result);
    text
}

#[cfg(test)]
#[test]
fn shell_quote_matches_posix_style() {
    assert_eq!(
        call_text(opsdesk_shell_quote, "foo'bar;rm -rf /"),
        "'foo'\"'\"'bar;rm -rf /'"
    );
}

#[test]
fn validates_trimmed_tokens_and_rejects_controls() {
    let input = CString::new("  nginx.service  ").unwrap();
    let mut output = ptr::null_mut();
    assert_eq!(opsdesk_validate_token(input.as_ptr(), &mut output), 0);
    assert_eq!(
        unsafe { CStr::from_ptr(output) }.to_string_lossy(),
        "nginx.service"
    );
    opsdesk_free_string(output);

    let control = CString::new("bad\x1btoken").unwrap();
    let mut control_output = ptr::null_mut();
    assert_eq!(
        opsdesk_validate_token(control.as_ptr(), &mut control_output),
        2
    );
}

#[test]
fn strict_identifier_rules() {
    let valid = CString::new("nginx.service").unwrap();
    let mut output = ptr::null_mut();
    assert_eq!(
        opsdesk_validate_strict_identifier(valid.as_ptr(), &mut output),
        0
    );
    opsdesk_free_string(output);

    for invalid in ["-bad", "a;b", "bad\nname"] {
        let input = CString::new(invalid).unwrap();
        let mut invalid_output = ptr::null_mut();
        assert_ne!(
            opsdesk_validate_strict_identifier(input.as_ptr(), &mut invalid_output),
            0
        );
    }
}

#[test]
fn parses_linux_disk_output() {
    let disk_input = CString::new(
            "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 10000000 2500000 7500000 25% /\n",
        )
        .unwrap();
    let disk_output = opsdesk_parse_disks(disk_input.as_ptr());
    let disk_json = unsafe { CStr::from_ptr(disk_output) }.to_string_lossy();
    assert!(disk_json.contains("\"mount_point\":\"/\""));
    assert!(disk_json.contains("\"total_bytes\":10240000000"));
    opsdesk_free_string(disk_output);
}

#[test]
fn elevation_preserves_modes_and_stdin() {
    let command = CString::new("echo hello").unwrap();
    let none = elevation::opsdesk_elevate(command.as_ptr(), 0);
    assert_eq!(
        unsafe { CStr::from_ptr(none) }.to_string_lossy(),
        "echo hello"
    );
    opsdesk_free_string(none);

    let prompt = elevation::opsdesk_elevate(command.as_ptr(), 2);
    let prompt_text = unsafe { CStr::from_ptr(prompt) }.to_string_lossy();
    assert!(prompt_text.contains("sudo -S -p '' bash -c"));
    assert!(prompt_text.contains("exec 0</dev/null"));
    opsdesk_free_string(prompt);
}

#[test]
fn database_discovery_native_parse_is_secret_free_and_stable() {
    let input = CString::new(
        "@@DBTARGET|postgres|host|native|16-main|local:5432|postgresql@16-main.service|||\n\
         @@DBTARGET|mariadb|container|docker|orders-db||docker||||",
    )
    .unwrap();
    let native = databases::opsdesk_database_discovery_parse(input.as_ptr());
    let json = unsafe { CStr::from_ptr(native) }.to_string_lossy();
    assert!(json.contains("\"kind\":\"postgres\""));
    assert!(json.contains("\"source\":\"host\""));
    assert!(json.contains("postgres-host-"));
    assert!(json.contains("\"kind\":\"mariadb\""));
    assert!(!json.to_ascii_lowercase().contains("password"));
    opsdesk_free_string(native);
}

#[test]
fn database_dump_native_marker_and_pairs_parse() {
    let result_input = CString::new(
        "@@DBDUMP|/var/backups/opsdesk/databases/example.dump|2048|aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa|PostgresCustom",
    )
    .unwrap();
    let native = databases::opsdesk_database_parse_dump_result(result_input.as_ptr());
    let json = unsafe { CStr::from_ptr(native) }.to_string_lossy();
    assert!(json.contains("\"success\":true"), "{json}");
    assert!(json.contains("\"bytes\":2048"));
    assert!(json.contains("aaaaaaaaaaaaaaaa"));
    opsdesk_free_string(native);

    let pairs_input = CString::new("reachable=1;active=7;size=123456").unwrap();
    let pairs_native = databases::opsdesk_database_parse_pairs(pairs_input.as_ptr());
    let pairs = unsafe { CStr::from_ptr(pairs_native) }.to_string_lossy();
    assert!(pairs.contains("\"reachable\":\"1\""));
    assert!(pairs.contains("\"active\":\"7\""));
    opsdesk_free_string(pairs_native);
}

#[test]
fn database_postgres_native_parser_projects_posture() {
    let input = CString::new(
        "@@DBPROBE|postgres|status=healthy;version=16.4;uptime=3661;connected=12;active=3;maximum=100;database_bytes=10485760\n\
         @@DBCACHE|source=pg_stat_database;hits=90;misses=10\n\
         @@DBREPLICATION|role=primary;state=streaming;lag_bytes=4096;lag_seconds=1.5",
    )
    .unwrap();
    let native = databases::opsdesk_database_parse_postgres(input.as_ptr());
    let json = unsafe { CStr::from_ptr(native) }.to_string_lossy();
    assert!(json.contains("\"status\":\"healthy\""));
    assert!(json.contains("\"version\":\"16.4\""));
    assert!(json.contains("\"connected\":12"));
    assert!(json.contains("\"lag_bytes\":4096"));
    opsdesk_free_string(native);
}
