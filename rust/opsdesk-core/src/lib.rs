use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int};
use std::ptr;

mod backups;
mod bridge;
mod numbers;
mod containers_migration;
mod databases;
mod dns;
mod dns_migration;
mod docker_migration;
mod elevation;
mod linux_metrics;
mod monitoring_alert_migration;
mod monitoring_migration;
mod notices;
mod security;
#[cfg(test)]
mod test_bash;
mod terminal;
mod text;
mod time;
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
