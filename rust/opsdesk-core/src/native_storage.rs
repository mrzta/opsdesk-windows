use std::collections::VecDeque;
use std::ffi::CStr;
use std::fs;
use std::fs::OpenOptions;
use std::io::Write;
use std::os::raw::{c_char, c_int};
use std::path::Path;

use chrono::DateTime;
use regex::Regex;
use rusqlite::{Connection, params};
use serde_json::{Value, json};

use super::{input_text, return_text};

fn redact(text: &str) -> String {
    let mut text = text.to_owned();
    if let Ok(regex) = Regex::new(r"(?is)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)") {
        text = regex.replace_all(&text, "***").into_owned();
    }
    if let Ok(regex) = Regex::new(r#"(?i)([A-Za-z0-9_-]*(?:pass(?:word|wd|phrase)?|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|account[_-]?key|application[_-]?key|app[_-]?key|b2[_-]?key|sas[_-]?token)[A-Za-z0-9_-]*)(\s*[:=]\s*)("[^"]*"|'[^']*'|\S+)"#) {
        text = regex.replace_all(&text, "$1$2***").into_owned();
    }
    if let Ok(regex) = Regex::new(r"\b(?:AKIA|ASIA)[0-9A-Z]{12,}\b|\bgh[pousr]_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}|\bsk-(?:ant-)?[A-Za-z0-9_-]{16,}") {
        text = regex.replace_all(&text, "***").into_owned();
    }
    let mut output = String::with_capacity(text.len());
    let mut index = 0;
    while index < text.len() {
        let character = text[index..].chars().next().unwrap();
        if character.is_ascii_alphanumeric() || matches!(character, '+' | '/' | '_' | '-') {
            let start = index;
            index += character.len_utf8();
            while index < text.len() {
                let next = text[index..].chars().next().unwrap();
                if next.is_ascii_alphanumeric() || matches!(next, '+' | '/' | '_' | '-') {
                    index += next.len_utf8();
                } else {
                    break;
                }
            }
            let token = &text[start..index];
            let upper = token.bytes().any(|byte| byte.is_ascii_uppercase());
            let lower = token.bytes().any(|byte| byte.is_ascii_lowercase());
            let digit = token.bytes().any(|byte| byte.is_ascii_digit());
            if token.len() >= 200 || (token.len() >= 40 && upper && lower && digit) {
                output.push_str("***");
            } else {
                output.push_str(token);
            }
        } else {
            output.push(character);
            index += character.len_utf8();
        }
    }
    output
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_redact_text(input: *const c_char) -> *mut c_char {
    let Some(text) = input_text(input) else { return std::ptr::null_mut(); };
    return_text(&redact(&text))
}

fn activity_timestamp_ms(entry: &Value) -> Option<i64> {
    entry.get("t").and_then(Value::as_str)
        .and_then(|text| DateTime::parse_from_rfc3339(text).ok())
        .map(|time| time.timestamp_millis())
}

fn load_activity_ring(path: &str) -> Result<VecDeque<Value>, std::io::Error> {
    let mut entries = VecDeque::new();
    match fs::read_to_string(path) {
        Ok(text) => {
            for line in text.lines().filter(|line| !line.trim().is_empty()) {
                if let Ok(entry) = serde_json::from_str::<Value>(line) {
                    entries.push_back(entry);
                }
            }
            Ok(entries)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(entries),
        Err(error) => Err(error),
    }
}

fn prune_activity_ring(entries: &mut VecDeque<Value>, cutoff_ms: i64) -> i64 {
    let mut removed = 0_i64;
    entries.retain(|entry| {
        let keep = activity_timestamp_ms(entry).is_none_or(|time| time >= cutoff_ms);
        if !keep { removed += 1; }
        keep
    });
    removed
}

fn rewrite_activity_ring(path: &str, entries: &VecDeque<Value>) -> bool {
    if let Some(parent) = Path::new(path).parent() && !parent.as_os_str().is_empty() {
        let _ = fs::create_dir_all(parent);
    }
    let tmp = format!("{path}.tmp");
    let text = entries.iter().filter_map(|entry| serde_json::to_string(entry).ok())
        .collect::<Vec<_>>().join("\n");
    let text = if text.is_empty() { String::new() } else { format!("{text}\n") };
    if fs::write(&tmp, text).is_err() { return false; }
    if fs::rename(&tmp, path).is_ok() { return true; }
    if fs::remove_file(path).is_ok() && fs::rename(&tmp, path).is_ok() { return true; }
    let _ = fs::remove_file(&tmp);
    false
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_activity_append(path: *const c_char, entry_json: *const c_char, max_entries: c_int, cutoff_ms: i64) -> c_int {
    let (Some(path), Some(entry_json)) = (input_text(path), input_text(entry_json)) else { return -1; };
    let Ok(mut entry) = serde_json::from_str::<Value>(&entry_json) else { return 1; };
    if let Some(object) = entry.as_object_mut() {
        for key in ["action", "detail"] {
            if let Some(Value::String(text)) = object.get(key) {
                object.insert(key.to_owned(), Value::String(redact(text)));
            }
        }
    }
    let mut entries = match load_activity_ring(&path) { Ok(entries) => entries, Err(_) => return 2 };
    entries.push_back(entry);
    prune_activity_ring(&mut entries, cutoff_ms);
    let mut trimmed = false;
    let max = max_entries.max(1) as usize;
    while entries.len() > max { entries.pop_front(); trimmed = true; }
    if trimmed {
        if rewrite_activity_ring(&path, &entries) { 0 } else { 3 }
    } else {
        if let Some(parent) = Path::new(&path).parent() && !parent.as_os_str().is_empty() {
            let _ = fs::create_dir_all(parent);
        }
        let line = serde_json::to_string(entries.back().unwrap_or(&Value::Null)).unwrap_or_else(|_| "null".to_owned());
        match OpenOptions::new().create(true).append(true).open(&path) {
            Ok(mut file) => if writeln!(file, "{line}").is_ok() { 0 } else { 3 },
            Err(_) => 3,
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_activity_prune(path: *const c_char, cutoff_ms: i64, removed: *mut i64) -> c_int {
    if removed.is_null() { return -1; }
    unsafe { *removed = 0; }
    let Some(path) = input_text(path) else { return 1; };
    let mut entries = match load_activity_ring(&path) { Ok(entries) => entries, Err(_) => return 2 };
    let count = prune_activity_ring(&mut entries, cutoff_ms);
    if count > 0 && !rewrite_activity_ring(&path, &entries) { return 3; }
    unsafe { *removed = count; }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_activity_recent(path: *const c_char, cutoff_ms: i64, count: c_int, output: *mut *mut c_char) -> c_int {
    if output.is_null() { return -1; }
    unsafe { *output = std::ptr::null_mut(); }
    let Some(path) = input_text(path) else { return 1; };
    let mut entries = match load_activity_ring(&path) { Ok(entries) => entries, Err(_) => return 2 };
    prune_activity_ring(&mut entries, cutoff_ms);
    let recent = entries.iter().rev().take(count.max(0) as usize).cloned().collect::<Vec<_>>();
    unsafe { *output = return_text(&Value::Array(recent).to_string()); }
    0
}

fn open_metric_connection(db_path: &str) -> Result<Connection, rusqlite::Error> {
    if let Some(parent) = Path::new(db_path).parent() && !parent.as_os_str().is_empty() {
        let _ = fs::create_dir_all(parent);
    }
    let connection = Connection::open(db_path)?;
    connection.execute_batch(
        "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; \
         CREATE TABLE IF NOT EXISTS samples(host TEXT NOT NULL,ts INTEGER NOT NULL,cpu REAL NOT NULL,mem REAL NOT NULL,disk REAL NOT NULL,rx REAL NOT NULL,tx REAL NOT NULL,load REAL NOT NULL,online INTEGER NOT NULL,PRIMARY KEY(host,ts)); \
         CREATE INDEX IF NOT EXISTS idx_samples_host_ts ON samples(host,ts);",
    )?;
    Ok(connection)
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_metric_insert(db_path: *const c_char, host: *const c_char, ts_ms: i64, cpu: f64, mem: f64, disk: f64, rx: f64, tx: f64, load: f64, online: c_int) -> c_int {
    let (Some(db_path), Some(host)) = (input_text(db_path), input_text(host)) else { return -1; };
    let Ok(connection) = open_metric_connection(&db_path) else { return 1; };
    connection.execute(
        "INSERT OR IGNORE INTO samples(host,ts,cpu,mem,disk,rx,tx,load,online) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
        params![host, ts_ms, cpu, mem, disk, rx, tx, load, online],
    ).map(|_| 0).unwrap_or(2)
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_metric_query(db_path: *const c_char, host: *const c_char, since_ms: i64, output: *mut *mut c_char) -> c_int {
    if output.is_null() { return -1; }
    unsafe { *output = std::ptr::null_mut(); }
    let (Some(db_path), Some(host)) = (input_text(db_path), input_text(host)) else { return 1; };
    let Ok(connection) = open_metric_connection(&db_path) else { return 2; };
    let mut statement = match connection.prepare("SELECT ts,cpu,mem,disk,rx,tx,load,online FROM samples WHERE host=?1 AND ts>=?2 ORDER BY ts") {
        Ok(statement) => statement,
        Err(_) => return 3,
    };
    let rows = match statement.query_map(params![host, since_ms], |row| Ok(json!({
        "ts": row.get::<_,i64>(0)?,
        "cpu": row.get::<_,f64>(1)?,
        "mem": row.get::<_,f64>(2)?,
        "disk": row.get::<_,f64>(3)?,
        "rx": row.get::<_,f64>(4)?,
        "tx": row.get::<_,f64>(5)?,
        "load": row.get::<_,f64>(6)?,
        "online": row.get::<_,i64>(7)? != 0
    }))) { Ok(rows) => rows, Err(_) => return 4 };
    let mut samples = Vec::new();
    for row in rows { if let Ok(sample) = row { samples.push(sample); } }
    unsafe { *output = return_text(&Value::Array(samples).to_string()); }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_metric_prune(db_path: *const c_char, cutoff_ms: i64, removed: *mut i64) -> c_int {
    if removed.is_null() { return -1; }
    unsafe { *removed = 0; }
    let Some(db_path) = input_text(db_path) else { return 1; };
    let Ok(connection) = open_metric_connection(&db_path) else { return 2; };
    match connection.execute("DELETE FROM samples WHERE ts < ?1", params![cutoff_ms]) {
        Ok(count) => { unsafe { *removed = count as i64; } 0 }
        Err(_) => 3,
    }
}

fn parse_update_version(tag: &str) -> Option<(i32,i32,i32,i32,i32)> {
    let mut text = tag.trim().to_owned();
    if text.starts_with(['v','V']) { text.remove(0); }
    if let Some(index) = text.find('+') { text.truncate(index); }
    if text.is_empty() || text.contains('-') { return None; }
    let parts = text.split('.').collect::<Vec<_>>();
    if parts.is_empty() || parts.len()>4 { return None; }
    let mut values=[0_i32;4];
    for (index,part) in parts.iter().enumerate() {
        if part.is_empty() { return None; }
        values[index]=part.parse::<i32>().ok()?;
    }
    Some((values[0],values[1],values[2],values[3],parts.len() as i32))
}

fn safe_update_asset_name(name: &str) -> bool {
    name.len() <= 200 && !name.is_empty() && !name.contains("..")
        && name == Path::new(name).file_name().and_then(|value| value.to_str()).unwrap_or("")
        && !name.chars().any(|character| matches!(character, '/'|'\\'|':'|'<'|'>'|'\"'|'|'|'?'|'*'))
}

fn update_asset_matches_architecture(name: &str, arm64: bool) -> bool {
    let lower=name.to_ascii_lowercase(); let x64=lower.contains("x64"); let arm=lower.contains("arm64");
    if !x64&&!arm { true } else if arm64 { arm } else { x64 }
}

fn parse_update_release(root: &Value, arm64: bool) -> Option<Value> {
    if root.get("draft").and_then(Value::as_bool).unwrap_or(false) || root.get("prerelease").and_then(Value::as_bool).unwrap_or(false) { return None; }
    let raw_tag=root.get("tag_name").and_then(Value::as_str).unwrap_or("").trim();
    let tag=if let Some(rest)=raw_tag.strip_prefix("opsdesk-windows-"){rest.to_owned()}else{raw_tag.to_owned()};
    let (major,minor,build,revision,count)=parse_update_version(&tag)?;
    let version=if count>=4{format!("{major}.{minor}.{build}.{revision}")}else if count==3{format!("{major}.{minor}.{build}")}else if count==2{format!("{major}.{minor}")}else{format!("{major}")};
    let mut installer=None::<String>; let mut installer_name=None::<String>; let mut exe=None::<String>; let mut exe_name=None::<String>; let mut checksums=None::<String>;
    if let Some(Value::Array(assets))=root.get("assets") {
        for asset in assets {
            let name=asset.get("name").and_then(Value::as_str).unwrap_or("");
            let url=asset.get("browser_download_url").and_then(Value::as_str).unwrap_or("");
            if name.is_empty()||url.is_empty()||!safe_update_asset_name(name)||!update_asset_matches_architecture(name,arm64){continue;}
            if name.eq_ignore_ascii_case("SHA256SUMS.txt")||name.eq_ignore_ascii_case("SHA256SUMS"){checksums=Some(url.to_owned());}
            else if name.to_ascii_lowercase().ends_with("-setup.exe"){installer=Some(url.to_owned());installer_name=Some(name.to_owned());}
            else if name.to_ascii_lowercase().ends_with(".exe")&&exe.is_none(){exe=Some(url.to_owned());exe_name=Some(name.to_owned());}
        }
    }
    let page=root.get("html_url").and_then(Value::as_str).unwrap_or("");
    let notes=root.get("body").and_then(Value::as_str).unwrap_or("");
    let normalized_tag=if tag.starts_with('v')||tag.starts_with('V'){tag}else{format!("v{tag}")};
    Some(json!({"tag":normalized_tag,"version":version,"url":if page.is_empty(){"https://github.com/mrzta/opsdesk".to_owned()}else{page.to_owned()},"notes":notes,"installer_url":installer,"exe_url":exe,"checksums_url":checksums,"installer_name":installer_name,"exe_name":exe_name}))
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_update_parse_release(input:*const c_char,arm64:c_int,output:*mut *mut c_char)->c_int {
    if output.is_null(){return -1;} unsafe{*output=std::ptr::null_mut();}
    let Some(json_text)=input_text(input)else{return 1}; let Ok(root)=serde_json::from_str::<Value>(&json_text)else{return 2};
    let parsed=match &root {
        Value::Array(releases)=>{let mut best=None::<Value>;let mut best_version=None::<(i32,i32,i32,i32)>;for release in releases{let Some(tag)=release.get("tag_name").and_then(Value::as_str)else{continue};if !tag.starts_with("opsdesk-windows-v"){continue;}let Some(value)=parse_update_release(release,arm64!=0)else{continue};let Some(version_text)=value.get("version").and_then(Value::as_str)else{continue};let Some((major,minor,build,revision,_))=parse_update_version(version_text)else{continue};let candidate=(major,minor,build,revision);if best_version.map(|current|candidate>current).unwrap_or(true){best=Some(value);best_version=Some(candidate);}}best}
        Value::Object(_)=>parse_update_release(&root,arm64!=0),
        _=>None};
    if let Some(parsed)=parsed{unsafe{*output=return_text(&parsed.to_string());}0}else{1}
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_update_parse_version(input:*const c_char,major:*mut i32,minor:*mut i32,build:*mut i32,revision:*mut i32,count:*mut i32)->c_int {
    if major.is_null()||minor.is_null()||build.is_null()||revision.is_null()||count.is_null(){return -1;}
    let Some(tag)=input_text(input)else{return 1};
    if let Some((mv,mi,bv,rv,cv))=parse_update_version(&tag){unsafe{*major=mv;*minor=mi;*build=bv;*revision=rv;*count=cv;}0}else{1}
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_update_parse_checksums(input:*const c_char,output:*mut *mut c_char)->c_int {
    if output.is_null(){return -1;}unsafe{*output=std::ptr::null_mut();}
    let Some(text)=input_text(input)else{return 1};let mut map=serde_json::Map::new();
    for raw_line in text.lines(){let line=raw_line.trim();if line.is_empty()||line.starts_with('#')||line.len()<66{continue;}let hash=&line[..64];if !hash.chars().all(|c|c.is_ascii_hexdigit()){continue;}let sep=line.as_bytes().get(64).copied();if sep!=Some(b' ')&&sep!=Some(b'\t'){continue;}let mut rest=line[65..].trim_start();if let Some(star)=rest.strip_prefix('*'){rest=star.trim_start();}let file_name=rest.replace('\\',"/");let file_name=file_name.rsplit('/').next().unwrap_or("");if file_name.is_empty()||file_name=="."||file_name==".."{continue;}map.insert(file_name.to_owned(),Value::String(hash.to_ascii_lowercase()));}
    unsafe{*output=return_text(&Value::Object(map).to_string());}0
}
