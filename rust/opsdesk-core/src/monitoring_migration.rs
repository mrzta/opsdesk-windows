use crate::{input_text, return_text};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::os::raw::{c_char, c_int};
use std::ptr;

fn parse_json(input: *const c_char) -> Option<Value> {
    serde_json::from_str(&input_text(input)?).ok()
}
fn i64v(v: &Value) -> i64 {
    v.as_i64()
        .or_else(|| v.as_u64().map(|x| x as i64))
        .unwrap_or(0)
}
fn f64v(v: &Value) -> f64 {
    v.as_f64().unwrap_or(0.0)
}
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_monitor_apply(
    status: c_int,
    failures: c_int,
    down: i64,
    _last: i64,
    result: i64,
    success: c_int,
    retries: c_int,
) -> *mut c_char {
    let (status, failures, down, transition) = if success != 0 {
        let recovered = status == 2;
        (1, 0, Value::Null, if recovered { 2 } else { 0 })
    } else {
        let failures = failures + 1;
        if failures > retries && status != 2 {
            (
                2,
                failures,
                if result == 0 {
                    Value::Null
                } else {
                    json!(result)
                },
                1,
            )
        } else {
            (
                status,
                failures,
                if down == 0 { Value::Null } else { json!(down) },
                0,
            )
        }
    };
    return_text(&json!({"status":status,"failures":failures,"down_since_ms":down,"last_check_ms":result,"transition":transition}).to_string())
}
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_monitor_is_due(
    enabled: c_int,
    interval: c_int,
    last: i64,
    now: i64,
) -> c_int {
    if enabled == 0 {
        0
    } else if last == 0 {
        1
    } else if now - last >= interval.max(5) as i64 * 10_000_000 {
        1
    } else {
        0
    }
}
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_monitor_uptime_percent(input: *const c_char, since: i64) -> f64 {
    let Some(Value::Array(rows)) = parse_json(input) else {
        return -1.0;
    };
    let mut total = 0;
    let mut ok = 0;
    for r in rows {
        if i64v(r.get("time_ticks").unwrap_or(&Value::Null)) >= since {
            total += 1;
            if r.get("success").and_then(Value::as_bool).unwrap_or(false) {
                ok += 1
            }
        }
    }
    if total == 0 {
        -1.0
    } else {
        ok as f64 * 100.0 / total as f64
    }
}
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_monitor_average_latency(input: *const c_char, since: i64) -> c_int {
    let Some(Value::Array(rows)) = parse_json(input) else {
        return -1;
    };
    let values = rows
        .iter()
        .filter(|r| {
            i64v(r.get("time_ticks").unwrap_or(&Value::Null)) >= since
                && r.get("success").and_then(Value::as_bool).unwrap_or(false)
        })
        .map(|r| i64v(r.get("latency_ms").unwrap_or(&Value::Null)))
        .collect::<Vec<_>>();
    if values.is_empty() {
        -1
    } else {
        (values.iter().sum::<i64>() / values.len() as i64) as c_int
    }
}
fn percentile(mut values: Vec<i64>, p: f64) -> Option<i64> {
    if values.is_empty() {
        return None;
    }
    values.sort_unstable();
    let i = (p / 100.0 * values.len() as f64).ceil() as i64 - 1;
    values
        .get(i.clamp(0, values.len() as i64 - 1) as usize)
        .copied()
}
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_monitor_percentile(input: *const c_char, p: f64) -> i64 {
    let Some(Value::Array(rows)) = parse_json(input) else {
        return -1;
    };
    percentile(rows.iter().filter_map(Value::as_i64).collect(), p).unwrap_or(-1)
}
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_monitor_is_slow(
    input: *const c_char,
    threshold: i64,
    from: i64,
) -> c_int {
    let Some(Value::Array(rows)) = parse_json(input) else {
        return 0;
    };
    let mut values = Vec::new();
    for r in rows {
        if i64v(r.get("vantage").unwrap_or(&Value::Null)) == 0
            && r.get("success").and_then(Value::as_bool).unwrap_or(false)
            && !r
                .get("maintenance")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            && i64v(r.get("time_ticks").unwrap_or(&Value::Null)) >= from
        {
            values.push(i64v(r.get("latency_ms").unwrap_or(&Value::Null)))
        }
    }
    if values.len() >= 3 && percentile(values, 95.0).unwrap_or(0) > threshold {
        1
    } else {
        0
    }
}
fn bucket_start(t: i64) -> i64 {
    const B: i64 = 5 * 60 * 10_000_000; // five minutes in .NET ticks
    t - t.rem_euclid(B)
}
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_monitor_downsample(
    input: *const c_char,
    slow: i64,
    gaps_input: *const c_char,
) -> *mut c_char {
    let Some(Value::Array(rows)) = parse_json(input) else {
        return return_text("[]");
    };
    let gaps = parse_json(gaps_input)
        .and_then(|v| v.as_array().cloned())
        .unwrap_or_default();
    let mut groups: HashMap<(i64, i64), Vec<&Value>> = HashMap::new();
    for r in &rows {
        let t = i64v(r.get("time_ticks").unwrap_or(&Value::Null));
        let v = i64v(r.get("vantage").unwrap_or(&Value::Null));
        groups.entry((bucket_start(t), v)).or_default().push(r)
    }
    let mut keys = groups.keys().copied().collect::<Vec<_>>();
    keys.sort_by_key(|k| (k.0, k.1));
    let mut buckets = Vec::new();
    for (start, vantage) in keys {
        let mut up = 0;
        let mut down = 0;
        let mut degraded = 0;
        let mut nodata = 0;
        let mut maint = 0;
        let mut latencies = Vec::new();
        for r in &groups[&(start, vantage)] {
            let t = i64v(r.get("time_ticks").unwrap_or(&Value::Null));
            let gap = gaps.iter().any(|g| {
                t >= i64v(g.get("start_ticks").unwrap_or(&Value::Null))
                    && t < i64v(g.get("end_ticks").unwrap_or(&Value::Null))
            });
            if r.get("maintenance")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                maint += 1
            } else if r.get("skipped").and_then(Value::as_bool).unwrap_or(false) || gap {
                nodata += 1
            } else if r.get("success").and_then(Value::as_bool).unwrap_or(false) {
                let ms = i64v(r.get("latency_ms").unwrap_or(&Value::Null));
                latencies.push(ms);
                if ms > slow { degraded += 1 } else { up += 1 }
            } else {
                down += 1
            }
        }
        let min = latencies.iter().copied().min().unwrap_or(0);
        let max = latencies.iter().copied().max().unwrap_or(0);
        let avg = if latencies.is_empty() {
            0
        } else {
            latencies.iter().sum::<i64>() / latencies.len() as i64
        };
        let p95 = percentile(latencies, 95.0).unwrap_or(0);
        buckets.push(json!({"start_ticks":start,"vantage":vantage,"up":up,"down":down,"degraded":degraded,"no_data":nodata,"maintenance":maint,"min_ms":min,"avg_ms":avg,"p95_ms":p95,"max_ms":max}))
    }
    return_text(&Value::Array(buckets).to_string())
}
fn overlap(a1: i64, a2: i64, b1: i64, b2: i64) -> f64 {
    let s = a1.max(b1);
    let e = a2.min(b2);
    if e > s {
        (e - s) as f64 / 600_000_000.0
    } else {
        0.0
    }
}
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_monitor_uptime(input: *const c_char) -> f64 {
    let Some(v) = parse_json(input) else {
        return -1.0;
    };
    let vantage = i64v(v.get("vantage").unwrap_or(&Value::Null));
    let since = i64v(v.get("since_ticks").unwrap_or(&Value::Null));
    let gaps = v
        .get("gaps")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut raw_from = i64::MAX;
    let mut up = 0_i64;
    let mut down = 0_i64;
    if let Some(Value::Array(raw)) = v.get("raw") {
        for r in raw {
            if i64v(r.get("vantage").unwrap_or(&Value::Null)) != vantage {
                continue;
            }
            let t = i64v(r.get("time_ticks").unwrap_or(&Value::Null));
            raw_from = raw_from.min(t);
            if t < since
                || r.get("maintenance")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                || r.get("skipped").and_then(Value::as_bool).unwrap_or(false)
                || gaps.iter().any(|g| {
                    t >= i64v(g.get("start_ticks").unwrap_or(&Value::Null))
                        && t < i64v(g.get("end_ticks").unwrap_or(&Value::Null))
                })
            {
                continue;
            }
            if r.get("success").and_then(Value::as_bool).unwrap_or(false) {
                up += 1
            } else {
                down += 1
            }
        }
    }
    if let Some(Value::Array(buckets)) = v.get("buckets") {
        for b in buckets {
            if i64v(b.get("vantage").unwrap_or(&Value::Null)) == vantage {
                let s = i64v(b.get("start_ticks").unwrap_or(&Value::Null));
                if s >= since && s < raw_from {
                    up += i64v(b.get("up").unwrap_or(&Value::Null))
                        + i64v(b.get("degraded").unwrap_or(&Value::Null));
                    down += i64v(b.get("down").unwrap_or(&Value::Null))
                }
            }
        }
    }
    if up + down == 0 {
        -1.0
    } else {
        up as f64 * 100.0 / (up + down) as f64
    }
}
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_monitor_error_budget(input: *const c_char) -> *mut c_char {
    let Some(v) = parse_json(input) else {
        return return_text("{\"allowed\":0,\"consumed\":0,\"remaining\":0}");
    };
    let target = f64v(v.get("sla_target").unwrap_or(&Value::Null)).clamp(0.0, 100.0);
    let now = i64v(v.get("now_ticks").unwrap_or(&Value::Null));
    let window = i64v(v.get("window_ticks").unwrap_or(&Value::Null));
    let from = now - window;
    let gaps = v
        .get("gaps")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let gap = gaps
        .iter()
        .map(|g| {
            overlap(
                i64v(g.get("start_ticks").unwrap_or(&Value::Null)),
                i64v(g.get("end_ticks").unwrap_or(&Value::Null)),
                from,
                now,
            )
        })
        .sum::<f64>();
    let allowed = (100.0 - target) / 100.0 * (window as f64 / 600_000_000.0 - gap).max(0.0);
    let mut consumed = 0.0;
    if let Some(Value::Array(ins)) = v.get("incidents") {
        for i in ins {
            let d = i64v(i.get("diagnosis").unwrap_or(&Value::Null));
            if d != 1 && d != 4 {
                continue;
            }
            let s = i64v(i.get("start_ticks").unwrap_or(&Value::Null));
            let e = i.get("end_ticks").and_then(Value::as_i64).unwrap_or(now);
            let mut m = overlap(s, e, from, now);
            for g in &gaps {
                m -= overlap(
                    i64v(g.get("start_ticks").unwrap_or(&Value::Null)).max(s),
                    i64v(g.get("end_ticks").unwrap_or(&Value::Null)).min(e),
                    from,
                    now,
                )
            }
            consumed += m.max(0.0)
        }
    }
    return_text(&json!({"allowed":allowed.max(0.0),"consumed":consumed,"remaining":(allowed-consumed).max(0.0)}).to_string())
}
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_monitor_filter_retained(
    input: *const c_char,
    cutoff: i64,
) -> *mut c_char {
    let Some(Value::Array(rows)) = parse_json(input) else {
        return return_text("[]");
    };
    let kept = rows
        .iter()
        .filter(|r| i64v(r.get("time_ticks").unwrap_or(&Value::Null)) >= cutoff)
        .filter_map(|r| {
            r.get("line")
                .and_then(Value::as_str)
                .map(|s| Value::String(s.to_owned()))
        })
        .collect::<Vec<_>>();
    return_text(&Value::Array(kept).to_string())
}
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_retention_clamp(days: c_int) -> c_int {
    days.clamp(7, 365)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;

    #[test]
    fn native_monitor_apply_and_due() {
        // One retry: the first failure is tolerated, the second one is an outage.
        for (failures, status) in [(0, 1), (1, 2)] {
            let apply = opsdesk_monitor_apply(1, failures, 0, 0, 123, 0, 1);
            let text = unsafe { std::ffi::CStr::from_ptr(apply) }.to_string_lossy();
            assert!(text.contains(&format!("\"status\":{status}")), "{text}");
            crate::opsdesk_free_string(apply);
        }
        assert_eq!(opsdesk_monitor_is_due(1, 60, 0, 1), 1);
    }

    #[test]
    fn host_check_values_keep_their_spaces() {
        let kv = tagged_pairs("tool=curl fail=curl: (7) Failed to connect");
        assert_eq!(kv["tool"], "curl");
        assert_eq!(kv["fail"], "curl: (7) Failed to connect");
        let kv = tagged_pairs("tool=dig answers=192.0.2.1 192.0.2.2 ");
        assert_eq!(kv["answers"], "192.0.2.1 192.0.2.2");
    }

    #[test]
    fn native_retention_clamps_and_filters() {
        assert_eq!(opsdesk_retention_clamp(1), 7);
        assert_eq!(opsdesk_retention_clamp(999), 365);
        let input = CString::new(
            "[{\"time_ticks\":20,\"line\":\"keep\"},{\"time_ticks\":1,\"line\":\"drop\"}]",
        )
        .unwrap();
        let result = opsdesk_monitor_filter_retained(input.as_ptr(), 10);
        let text = unsafe { std::ffi::CStr::from_ptr(result) }.to_string_lossy();
        assert_eq!(text, "[\"keep\"]");
        crate::opsdesk_free_string(result);
    }
}

pub struct IncidentState {
    pc_fails: i32,
    host_fails: i32,
    pc_oks: i32,
    host_oks: i32,
    host_seen: bool,
    last_host_ok: Option<bool>,
    last_pc_cause: String,
    last_host_cause: String,
    open: Option<Value>,
    pc_involved: bool,
    host_involved: bool,
}
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_incident_tracker_new(open: *const c_char) -> *mut IncidentState {
    let open = if open.is_null() {
        None
    } else {
        parse_json(open).filter(Value::is_object)
    };
    let involved = open.is_some();
    Box::into_raw(Box::new(IncidentState {
        pc_fails: 0,
        host_fails: 0,
        pc_oks: 0,
        host_oks: 0,
        host_seen: false,
        last_host_ok: None,
        last_pc_cause: String::new(),
        last_host_cause: String::new(),
        open,
        pc_involved: involved,
        host_involved: involved,
    }))
}
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_incident_tracker_free(t: *mut IncidentState) {
    if !t.is_null() {
        unsafe {
            drop(Box::from_raw(t));
        }
    }
}
fn diagnosis(pc: bool, host: Option<bool>) -> i32 {
    match (pc, host) {
        (true, Some(false)) => 3,
        (true, _) => 0,
        (false, Some(true)) => 2,
        (false, Some(false)) => 1,
        (false, None) => 4,
    }
}
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_incident_tracker_apply(
    t: *mut IncidentState,
    monitor: *const c_char,
    vantage: c_int,
    success: c_int,
    skipped: c_int,
    maintenance: c_int,
    latency: c_int,
    message: *const c_char,
    time: i64,
) -> *mut c_char {
    if t.is_null() {
        return ptr::null_mut();
    }
    let Some(m) = input_text(monitor) else {
        return ptr::null_mut();
    };
    let s = unsafe { &mut *t };
    if maintenance != 0 {
        return return_text(&json!({"change":0,"open":s.open,"closed":Value::Null}).to_string());
    }
    let msg = input_text(message).unwrap_or_default();
    if vantage == 1 {
        if skipped != 0 {
            s.last_host_ok = None;
            s.host_fails = 0;
            s.host_oks = 0
        } else {
            s.host_seen = true;
            s.last_host_ok = Some(success != 0);
            if success != 0 {
                s.host_oks += 1;
                s.host_fails = 0
            } else {
                s.host_fails += 1;
                s.host_oks = 0;
                s.last_host_cause = msg
            }
        }
    } else {
        if success != 0 {
            s.pc_oks += 1;
            s.pc_fails = 0
        } else {
            s.pc_fails += 1;
            s.pc_oks = 0;
            s.last_pc_cause = msg
        }
    }
    let pc = s.pc_fails >= 2;
    let host = s.host_seen && s.last_host_ok.is_some() && s.host_fails >= 2;
    let hv = if host { Some(false) } else { s.last_host_ok };
    let mut change = 0;
    if s.open.is_none() {
        if !pc && !host {
            return return_text("{\"change\":0,\"open\":null,\"closed\":null}");
        }
        s.pc_involved = pc;
        s.host_involved = host;
        let first = if pc {
            s.last_pc_cause.clone()
        } else {
            s.last_host_cause.clone()
        };
        let detected = if pc && host {
            "This PC and host"
        } else if pc {
            "This PC"
        } else {
            "Host"
        };
        s.open = Some(
            json!({"monitor_id":m,"start_ticks":time,"first_cause":first,"detected_from":detected,"diagnosis":diagnosis(!pc,hv),"peak_latency_ms":latency,"end_ticks":Value::Null}),
        );
        change = 1
    } else {
        if let Some(o) = s.open.as_mut() {
            let peak = i64v(o.get("peak_latency_ms").unwrap_or(&Value::Null)).max(latency as i64);
            o["peak_latency_ms"] = json!(peak)
        }
        s.pc_involved |= pc;
        s.host_involved |= host;
        let ph = s.pc_fails == 0 && (!s.pc_involved || s.pc_oks >= 2);
        let hh = s.last_host_ok.is_none()
            || (s.host_fails == 0 && (!s.host_involved || s.host_oks >= 2));
        if ph && hh {
            let mut closed = s.open.take().unwrap_or(Value::Null);
            closed["end_ticks"] = json!(time);
            s.pc_involved = false;
            s.host_involved = false;
            return return_text(
                &json!({"change":3,"open":Value::Null,"closed":closed}).to_string(),
            );
        }
        // Neither vantage is failing any more, so the incident is recovering: keep what was diagnosed.
        if let Some(o) = s.open.as_mut().filter(|_| pc || host) {
            let both = json!("This PC and host");
            if pc && host && o["detected_from"] != both {
                o["detected_from"] = both;
                change = 2
            }
            let now = json!(diagnosis(!pc, hv));
            if o["diagnosis"] != now {
                o["diagnosis"] = now;
                change = 2
            }
        }
    }
    return_text(&json!({"change":change,"open":s.open,"closed":Value::Null}).to_string())
}

fn quote(v: &str) -> String {
    format!("'{}'", v.replace('\'', "'\"'\"'"))
}
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_hostside_command(
    kind: c_int,
    target: *const c_char,
    port: c_int,
    timeout: c_int,
    follow: c_int,
    head: c_int,
) -> *mut c_char {
    let target = input_text(target).unwrap_or_default();
    let timeout = timeout.clamp(1, 60);
    match kind {
        0 | 1 => {
            if !target.starts_with("http://") && !target.starts_with("https://") {
                return ptr::null_mut();
            }
            let u = quote(&target);
            let f = if follow != 0 { "-L " } else { "" };
            let h = if head != 0 { "-I " } else { "" };
            return_text(&format!(
                "if command -v curl >/dev/null 2>&1; then o=$(curl -sS {f}{h}-o /dev/null -w '%{{http_code}} %{{time_total}}' --max-time {timeout} {u} 2>&1); rc=$?; if [ $rc -eq 0 ]; then set -- $o; printf '@@HC tool=curl code=%s secs=%s\\n' \"$1\" \"$2\"; else printf '@@HC tool=curl fail=%s\\n' \"$(printf '%s' \"$o\" | tr '\\n' ' ' | cut -c1-160)\"; fi; elif command -v wget >/dev/null 2>&1; then s=$(date +%s%N); if wget -q --spider -T {timeout} {u} 2>/dev/null; then e=$(date +%s%N); printf '@@HC tool=wget code=200 secs=%s\\n' \"$(( (e - s) / 1000000 ))e-3\"; else printf '@@HC tool=wget fail=%s\\n' 'request failed'; fi; else printf '@@HC tool=none fail=%s\\n' 'neither curl nor wget is installed'; fi"
            ))
        }
        2 => {
            if !(1..=65535).contains(&port) {
                return ptr::null_mut();
            }
            return_text(&format!(
                "s=$(date +%s%N); if command -v nc >/dev/null 2>&1; then if nc -z -w {timeout} 127.0.0.1 {port} 2>/dev/null; then e=$(date +%s%N); printf '@@HC tool=nc ok=1 ms=%s\\n' $(( (e - s) / 1000000 )); else printf '@@HC tool=nc fail=%s\\n' 'port closed'; fi; else if timeout {timeout} bash -c 'exec 3<>/dev/tcp/127.0.0.1/{port}' 2>/dev/null; then e=$(date +%s%N); printf '@@HC tool=bash ok=1 ms=%s\\n' $(( (e - s) / 1000000 )); else printf '@@HC tool=bash fail=%s\\n' 'port closed'; fi; fi"
            ))
        }
        5 => {
            let safe = !target.is_empty()
                && target.len() <= 253
                && target
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
            if !safe {
                return ptr::null_mut();
            }
            let n = quote(&target);
            return_text(&format!(
                "if command -v dig >/dev/null 2>&1; then a=$(dig +short +time={timeout} +tries=1 {n} 2>/dev/null | tr '\\n' ' '); printf '@@HC tool=dig answers=%s\\n' \"$a\"; else a=$(getent hosts {n} 2>/dev/null | awk '{{print $1}}' | tr '\\n' ' '); printf '@@HC tool=getent answers=%s\\n' \"$a\"; fi"
            ))
        }
        _ => ptr::null_mut(),
    }
}
/// Reads `key=value key=value` where a value may hold spaces: it runs until the next ` key=`.
fn tagged_pairs(text: &str) -> HashMap<&str, &str> {
    let mut starts = Vec::new();
    for (equals, _) in text.match_indices('=') {
        let before = &text[..equals];
        let start = before
            .rfind(|c: char| !(c.is_alphanumeric() || c == '_'))
            .map_or(0, |i| i + before[i..].chars().next().map_or(1, char::len_utf8));
        if start < equals && (start == 0 || before[..start].ends_with(char::is_whitespace)) {
            starts.push((start, equals));
        }
    }
    let mut pairs = HashMap::new();
    for (index, (start, equals)) in starts.iter().enumerate() {
        let end = starts.get(index + 1).map_or(text.len(), |next| next.0);
        pairs.insert(&text[*start..*equals], text[equals + 1..end].trim());
    }
    pairs
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_hostside_parse(
    kind: c_int,
    expected: c_int,
    dns_expected: *const c_char,
    stdout: *const c_char,
    ssh_failed: c_int,
    time: i64,
) -> *mut c_char {
    let dns = input_text(dns_expected).unwrap_or_default();
    let mut line: Option<String> = None;
    if let Some(text) = if stdout.is_null() {
        None
    } else {
        input_text(stdout)
    } {
        line = text
            .split(['\r', '\n'])
            .map(str::trim)
            .filter(|l| l.starts_with("@@HC"))
            .last()
            .map(str::to_owned)
    }
    if ssh_failed != 0 || line.is_none() {
        return return_text(&json!({"success":false,"latency_ms":0,"message":"Host unreachable: host check skipped","http_status":Value::Null,"skipped":true,"detail":Value::Null,"time_ticks":time}).to_string());
    }
    let binding = line.unwrap();
    let tail = binding.strip_prefix("@@HC").unwrap_or("").trim();
    let kv = tagged_pairs(tail);
    let tool = kv.get("tool").copied().unwrap_or("?");
    if let Some(fail) = kv.get("fail") {
        let mut short = fail.chars().take(120).collect::<String>();
        if short.len() < fail.len() {
            short.push('…');
        }
        return return_text(&json!({"success":false,"latency_ms":0,"message":format!("{short} (from host, {tool})"),"http_status":Value::Null,"skipped":false,"detail":tool,"time_ticks":time}).to_string());
    }
    match kind{0|1=>{let code=kv.get("code").and_then(|v|v.parse::<i64>().ok()).unwrap_or(0);let secs=kv.get("secs").copied().unwrap_or("");let ms=if secs.ends_with("e-3"){secs[..secs.len()-3].parse::<i64>().unwrap_or(0)}else{(secs.parse::<f64>().unwrap_or(0.0)*1000.0).round_ties_even()as i64}.min(i32::MAX as i64);let ok=if expected>0{code==expected as i64}else{(200..400).contains(&code)};let message=if ok{format!("HTTP {code} from host")}else if code==0{"No response from host".to_owned()}else{format!("HTTP {code} from host")};return_text(&json!({"success":ok,"latency_ms":ms,"message":message,"http_status":if code==0{Value::Null}else{json!(code)},"skipped":false,"detail":tool,"time_ticks":time}).to_string())}2=>{let ms=kv.get("ms").and_then(|v|v.parse::<i64>().ok()).unwrap_or(0);let ok=kv.get("ok").copied()==Some("1");return_text(&json!({"success":ok,"latency_ms":ms,"message":"Port open on host","http_status":Value::Null,"skipped":false,"detail":tool,"time_ticks":time}).to_string())}5=>{let answers=kv.get("answers").copied().unwrap_or("").split_whitespace().collect::<Vec<_>>();if answers.is_empty(){return_text(&json!({"success":false,"latency_ms":0,"message":"Name did not resolve on host","http_status":Value::Null,"skipped":false,"detail":tool,"time_ticks":time}).to_string())}else{let first=answers[0].trim_end_matches('.');let expected=dns.trim().trim_end_matches('.');let matched=expected.is_empty()||answers.iter().any(|a|a.trim_end_matches('.').eq_ignore_ascii_case(expected));let message=if matched{format!("Resolves to {first} on host")}else{format!("Host resolves to {first}, expected {dns}")};return_text(&json!({"success":matched,"latency_ms":0,"message":message,"http_status":Value::Null,"skipped":false,"detail":tool,"time_ticks":time}).to_string())}}_=>return_text(&json!({"success":false,"latency_ms":0,"message":"No host-side check for this type","http_status":Value::Null,"skipped":true,"detail":Value::Null,"time_ticks":time}).to_string())}
}
