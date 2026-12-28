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
    match CString::new(value) {
        Ok(text) => text.into_raw(),
        Err(_) => ptr::null_mut(),
    }
}

#[derive(Clone)]
struct DiskMetric {
    file_system: String,
    mount_point: String,
    total_bytes: i64,
    used_bytes: i64,
    available_bytes: i64,
}

#[derive(Clone)]
struct RunningJob {
    unit: String,
    description: String,
    elapsed_seconds: i64,
}

#[derive(Default)]
struct MemoryMetric {
    total: i64,
    used: i64,
    available: i64,
    swap_total: i64,
    swap_used: i64,
}

pub struct StreamState {
    remote_hostname: String,
    os_name: String,
    kernel_version: String,
    architecture: String,
    cpu_cores: i32,
    cached_disks: Vec<DiskMetric>,
    cached_jobs: Vec<RunningJob>,
    has_prev_cpu: bool,
    prev_cpu_total: u64,
    prev_cpu_idle: u64,
    has_prev_net: bool,
    prev_rx_bytes: u64,
    prev_tx_bytes: u64,
    prev_net_ticks: i64,
}

impl Default for StreamState {
    fn default() -> Self {
        Self {
            remote_hostname: String::new(),
            os_name: "Linux".to_owned(),
            kernel_version: String::new(),
            architecture: String::new(),
            cpu_cores: 1,
            cached_disks: Vec::new(),
            cached_jobs: Vec::new(),
            has_prev_cpu: false,
            prev_cpu_total: 0,
            prev_cpu_idle: 0,
            has_prev_net: false,
            prev_rx_bytes: 0,
            prev_tx_bytes: 0,
            prev_net_ticks: 0,
        }
    }
}

fn is_valid_nonce(nonce: &str) -> bool {
    (8..=64).contains(&nonce.len())
        && nonce
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_nonce_is_valid(input: *const c_char) -> c_int {
    let Some(value) = input_text(input) else {
        return 0;
    };
    c_int::from(is_valid_nonce(&value))
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_nonce_header(name: *const c_char, nonce: *const c_char) -> *mut c_char {
    let Some(name) = input_text(name) else {
        return ptr::null_mut();
    };
    let nonce = if nonce.is_null() {
        None
    } else {
        input_text(nonce)
    };
    match nonce {
        None => return_text(&format!("==={name}===")),
        Some(ref value) if value.is_empty() => return_text(&format!("==={name}===")),
        Some(ref value) if is_valid_nonce(value) => return_text(&format!("==={value}:{name}===")),
        Some(_) => ptr::null_mut(),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_nonce_apply(script: *const c_char, nonce: *const c_char) -> *mut c_char {
    let Some(script) = input_text(script) else {
        return ptr::null_mut();
    };
    let nonce = if nonce.is_null() {
        None
    } else {
        input_text(nonce)
    };
    match nonce {
        None => return_text(&script),
        Some(ref value) if value.is_empty() => return_text(&script),
        Some(ref value) if is_valid_nonce(value) => {
            return_text(&script.replace("\"===", &format!("\"==={value}:")))
        }
        Some(_) => ptr::null_mut(),
    }
}

fn try_parse_header(line: &str, nonce: Option<&str>) -> Option<String> {
    if line.len() <= 6 || !line.starts_with("===") || !line.ends_with("===") {
        return None;
    }
    let mut inner = line[3..line.len() - 3].trim();
    if let Some(nonce) = nonce
        && !nonce.is_empty()
    {
        let prefix = format!("{nonce}:");
        if !inner.starts_with(&prefix) {
            return None;
        }
        inner = inner[prefix.len()..].trim();
    }
    if inner.is_empty() {
        None
    } else {
        Some(inner.to_owned())
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_nonce_try_parse_header(
    line: *const c_char,
    nonce: *const c_char,
    output: *mut *mut c_char,
) -> c_int {
    if output.is_null() {
        return -1;
    }
    unsafe {
        *output = ptr::null_mut();
    }
    let Some(line) = input_text(line) else {
        return 1;
    };
    let nonce = if nonce.is_null() {
        None
    } else {
        input_text(nonce)
    };
    match try_parse_header(&line, nonce.as_deref()) {
        Some(name) => {
            unsafe {
                *output = return_text(&name);
            }
            0
        }
        None => 1,
    }
}

fn truncate_utf16(line: &str) -> String {
    let mut units = 0usize;
    let mut output = String::new();
    for character in line.chars() {
        let character_units = character.len_utf16();
        if units + character_units > 4096 {
            break;
        }
        output.push(character);
        units += character_units;
    }
    output
}

fn split_sections(raw: &str, nonce: Option<&str>) -> HashMap<String, Vec<String>> {
    let mut result: HashMap<String, Vec<String>> = HashMap::new();
    let mut current: Option<String> = None;
    for raw_line in raw.split(['\r', '\n']).filter(|line| !line.is_empty()) {
        let line = truncate_utf16(raw_line.trim());
        if let Some(header) = try_parse_header(&line, nonce) {
            let existing = result
                .keys()
                .find(|key| key.eq_ignore_ascii_case(&header))
                .cloned();
            current = Some(existing.unwrap_or(header));
            result.entry(current.clone().unwrap()).or_default();
            continue;
        }
        if let Some(key) = current.as_ref()
            && let Some(lines) = result.get_mut(key)
            && lines.len() < 5000
        {
            lines.push(line);
        }
    }
    result
}

fn sections_case<'a>(
    sections: &'a HashMap<String, Vec<String>>,
    key: &str,
) -> Option<&'a Vec<String>> {
    sections
        .iter()
        .find(|(existing, _)| existing.eq_ignore_ascii_case(key))
        .map(|(_, lines)| lines)
}

fn get_lines(sections: &HashMap<String, Vec<String>>, key: &str) -> Vec<String> {
    sections_case(sections, key).cloned().unwrap_or_default()
}

fn first_line(sections: &HashMap<String, Vec<String>>, key: &str) -> String {
    sections_case(sections, key)
        .and_then(|lines| lines.first())
        .map(|line| line.trim().to_owned())
        .unwrap_or_default()
}

fn parse_cores(line: String) -> i32 {
    line.parse::<i32>()
        .ok()
        .filter(|value| *value > 0)
        .unwrap_or(1)
}

fn parse_load(line: String) -> (f64, f64, f64) {
    let parts = line.split_whitespace().collect::<Vec<_>>();
    let one = parts
        .first()
        .and_then(|v| v.parse::<f64>().ok())
        .filter(|v| v.is_finite())
        .unwrap_or(0.0);
    let five = parts
        .get(1)
        .and_then(|v| v.parse::<f64>().ok())
        .filter(|v| v.is_finite())
        .unwrap_or(0.0);
    let fifteen = parts
        .get(2)
        .and_then(|v| v.parse::<f64>().ok())
        .filter(|v| v.is_finite())
        .unwrap_or(0.0);
    (one, five, fifteen)
}

fn parse_uptime(line: String) -> f64 {
    line.split_whitespace()
        .next()
        .and_then(|v| v.parse::<f64>().ok())
        .filter(|v| v.is_finite())
        .map(|v| v.clamp(0.0, 1e10))
        .unwrap_or(0.0)
}

fn parse_cpu_sample(line: &str) -> Option<(u64, u64)> {
    let parts = line.split_whitespace().collect::<Vec<_>>();
    if parts.len() < 5 || !parts[0].to_ascii_lowercase().starts_with("cpu") {
        return None;
    }
    let mut values = Vec::new();
    for value in parts.iter().skip(1) {
        values.push(value.parse::<u64>().ok()?);
    }
    let mut total = 0u64;
    for value in values.iter().take(8) {
        total = total.wrapping_add(*value);
    }
    let idle = values[3].wrapping_add(values.get(4).copied().unwrap_or(0));
    Some((total, idle))
}

fn round_one_decimal(value: f64) -> f64 {
    let scaled = value * 10.0;
    let lower = scaled.floor();
    let fraction = scaled - lower;
    let lower_integer = lower as i128;
    let rounded = if fraction > 0.5 || (fraction == 0.5 && lower_integer.rem_euclid(2) != 0) {
        lower + 1.0
    } else {
        lower
    };
    rounded / 10.0
}

fn parse_static_cpu(cpu1: &str, cpu2: &str) -> f64 {
    let (Some((total1, idle1)), Some((total2, idle2))) =
        (parse_cpu_sample(cpu1), parse_cpu_sample(cpu2))
    else {
        return 0.0;
    };
    if total2 <= total1 {
        return 0.0;
    }
    let delta_total = total2.wrapping_sub(total1);
    let delta_idle = if idle2 >= idle1 {
        idle2.wrapping_sub(idle1)
    } else {
        0
    };
    let busy = if delta_total >= delta_idle {
        delta_total.wrapping_sub(delta_idle)
    } else {
        0
    };
    round_one_decimal((100.0 * busy as f64 / delta_total as f64).clamp(0.0, 100.0))
}

fn parse_os_name(lines: &[String]) -> String {
    let mut fallback: Option<String> = None;
    for line in lines {
        if let Some((key, value)) = line.split_once('=') {
            let key = key.trim();
            let value = value.trim().trim_matches('"');
            if key.eq_ignore_ascii_case("PRETTY_NAME") && !value.trim().is_empty() {
                return value.to_owned();
            }
            if key.eq_ignore_ascii_case("NAME") && !value.trim().is_empty() {
                fallback = Some(value.to_owned());
            }
        }
    }
    fallback.unwrap_or_else(|| "Linux".to_owned())
}

fn parse_memory(lines: &[String]) -> MemoryMetric {
    let mut values: HashMap<String, i64> = HashMap::new();
    for line in lines {
        if let Some((key, rest)) = line.split_once(':')
            && let Some(kib) = rest
                .split_whitespace()
                .next()
                .and_then(|value| value.parse::<i64>().ok())
                .filter(|value| *value >= 0 && *value <= i64::MAX / 1024)
        {
            values.insert(key.trim().to_ascii_lowercase(), kib.wrapping_mul(1024));
        }
    }
    let total = *values.get("memtotal").unwrap_or(&0);
    let available = if let Some(value) = values.get("memavailable") {
        *value
    } else {
        values
            .get("memfree")
            .copied()
            .unwrap_or(0)
            .wrapping_add(values.get("buffers").copied().unwrap_or(0))
            .wrapping_add(values.get("cached").copied().unwrap_or(0))
    };
    let used = total.wrapping_sub(available).max(0);
    let swap_total = *values.get("swaptotal").unwrap_or(&0);
    let swap_free = *values.get("swapfree").unwrap_or(&0);
    let swap_used = swap_total.wrapping_sub(swap_free).max(0);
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
    let header = lines[0].to_ascii_lowercase();
    let unit_multiplier = if header.contains("1024-blocks") || header.contains("1k-blocks") {
        1024_i64
    } else {
        1_i64
    };
    let mut disks = Vec::new();
    let mut seen_mounts = HashSet::new();
    for line in lines.iter().skip(1) {
        let parts = line.split_whitespace().collect::<Vec<_>>();
        if parts.len() < 6 {
            continue;
        }
        let fs = parts[0];
        let lower_fs = fs.to_ascii_lowercase();
        if lower_fs.starts_with("tmpfs")
            || lower_fs.starts_with("devtmpfs")
            || lower_fs.starts_with("udev")
            || lower_fs == "efivarfs"
            || lower_fs == "none"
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
            mount_point: mount,
            total_bytes: total * unit_multiplier,
            used_bytes: used * unit_multiplier,
            available_bytes: available * unit_multiplier,
        });
    }
    disks.sort_by(|left, right| {
        right
            .mount_point
            .eq("/")
            .cmp(&left.mount_point.eq("/"))
            .then_with(|| left.mount_point.cmp(&right.mount_point))
    });
    disks
}

fn parse_running_jobs(lines: &[String]) -> Vec<RunningJob> {
    let mut jobs = Vec::new();
    for line in lines {
        let mut parts = line.splitn(3, '|');
        let Some(unit) = parts.next() else { continue };
        let Some(elapsed) = parts.next() else {
            continue;
        };
        if unit.trim().is_empty() {
            continue;
        }
        let elapsed = elapsed.parse::<i64>().unwrap_or(0).max(0);
        jobs.push(RunningJob {
            unit: unit.trim().to_owned(),
            description: parts.next().unwrap_or("").trim().to_owned(),
            elapsed_seconds: elapsed,
        });
    }
    jobs
}

fn is_virtual_interface(interface: &str) -> bool {
    if interface.contains('.') || interface.contains('@') {
        return true;
    }
    if let [b'b' | b'B', b'r' | b'R', b'0'..=b'9', ..] = interface.as_bytes() {
        return true;
    }
    [
        "veth",
        "docker",
        "br-",
        "wg",
        "virbr",
        "vmbr",
        "bond",
        "tap",
        "fwbr",
        "fwpr",
        "fwln",
        "vnet",
        "cni",
        "flannel",
        "cali",
        "tailscale",
        "zt",
        "tun",
        "dummy",
        "macvlan",
        "ifb",
    ]
    .iter()
    .any(|prefix| {
        interface
            .to_ascii_lowercase()
            .starts_with(&prefix.to_ascii_lowercase())
    })
}

fn parse_network_bytes(lines: &[String]) -> (u64, u64, bool) {
    let mut physical_rx = 0u64;
    let mut physical_tx = 0u64;
    let mut found_physical = false;
    let mut fallback_rx = 0u64;
    let mut fallback_tx = 0u64;
    let mut found_fallback = false;
    for line in lines {
        let Some(colon) = line.find(':') else {
            continue;
        };
        if colon <= 0 {
            continue;
        }
        let interface = line[..colon].trim();
        if interface.eq_ignore_ascii_case("lo") {
            continue;
        }
        let nums = line[colon + 1..].split_whitespace().collect::<Vec<_>>();
        if nums.len() < 9 {
            continue;
        }
        let Ok(rx) = nums[0].parse::<u64>() else {
            continue;
        };
        let Ok(tx) = nums[8].parse::<u64>() else {
            continue;
        };
        if is_virtual_interface(interface) {
            fallback_rx = fallback_rx.wrapping_add(rx);
            fallback_tx = fallback_tx.wrapping_add(tx);
            found_fallback = true;
        } else {
            physical_rx = physical_rx.wrapping_add(rx);
            physical_tx = physical_tx.wrapping_add(tx);
            found_physical = true;
        }
    }
    if found_physical {
        (physical_rx, physical_tx, true)
    } else if found_fallback {
        (fallback_rx, fallback_tx, true)
    } else {
        (0, 0, false)
    }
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

fn metrics_json(
    remote_hostname: &str,
    os_name: &str,
    kernel: &str,
    architecture: &str,
    cores: i32,
    cpu_percent: f64,
    l1: f64,
    l5: f64,
    l15: f64,
    memory: &MemoryMetric,
    rx_rate: f64,
    tx_rate: f64,
    uptime_seconds: f64,
    disks: &[DiskMetric],
    jobs: &[RunningJob],
    is_streaming: bool,
) -> String {
    let disks_json = disks.iter().map(|disk| format!(
        "{{\"file_system\":{},\"mount_point\":{},\"total_bytes\":{},\"used_bytes\":{},\"available_bytes\":{}}}",
        json_string(&disk.file_system),
        json_string(&disk.mount_point),
        disk.total_bytes,
        disk.used_bytes,
        disk.available_bytes
    )).collect::<Vec<_>>().join(",");
    let jobs_json = jobs
        .iter()
        .map(|job| {
            format!(
                "{{\"unit\":{},\"description\":{},\"elapsed_seconds\":{}}}",
                json_string(&job.unit),
                json_string(&job.description),
                job.elapsed_seconds
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "{{\"remote_hostname\":{},\"os_name\":{},\"kernel_version\":{},\"architecture\":{},\"cpu_cores\":{},\"cpu_usage_percent\":{},\"load_average1\":{},\"load_average5\":{},\"load_average15\":{},\"memory_total_bytes\":{},\"memory_used_bytes\":{},\"memory_available_bytes\":{},\"swap_total_bytes\":{},\"swap_used_bytes\":{},\"network_rx_bytes_per_sec\":{},\"network_tx_bytes_per_sec\":{},\"uptime_seconds\":{},\"disks\":[{}],\"running_jobs\":[{}],\"is_streaming\":{}}}",
        json_string(remote_hostname),
        json_string(os_name),
        json_string(kernel),
        json_string(architecture),
        cores,
        cpu_percent,
        l1,
        l5,
        l15,
        memory.total,
        memory.used,
        memory.available,
        memory.swap_total,
        memory.swap_used,
        rx_rate,
        tx_rate,
        uptime_seconds,
        disks_json,
        jobs_json,
        if is_streaming { "true" } else { "false" }
    )
}

#[repr(C)]
pub struct NetworkNative {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub found: c_int,
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_parse_running_jobs(input: *const c_char) -> *mut c_char {
    let Some(text) = input_text(input) else {
        return ptr::null_mut();
    };
    let lines = text
        .split(['\r', '\n'])
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let jobs = parse_running_jobs(&lines);
    let json = jobs
        .iter()
        .map(|job| {
            format!(
                "{{\"unit\":{},\"description\":{},\"elapsed_seconds\":{}}}",
                json_string(&job.unit),
                json_string(&job.description),
                job.elapsed_seconds
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    return_text(&format!("[{json}]"))
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_parse_network(input: *const c_char, output: *mut NetworkNative) -> c_int {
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
    let (rx, tx, found) = parse_network_bytes(&lines);
    unsafe {
        *output = NetworkNative {
            rx_bytes: rx,
            tx_bytes: tx,
            found: c_int::from(found),
        }
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_is_virtual_interface(input: *const c_char) -> c_int {
    let Some(value) = input_text(input) else {
        return 0;
    };
    c_int::from(is_virtual_interface(&value))
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_parse_metrics(raw: *const c_char, nonce: *const c_char) -> *mut c_char {
    let Some(raw) = input_text(raw) else {
        return ptr::null_mut();
    };
    let nonce = if nonce.is_null() {
        None
    } else {
        input_text(nonce)
    };
    let sections = split_sections(&raw, nonce.as_deref());
    let uptime = parse_uptime(first_line(&sections, "UPTIME"));
    let (l1, l5, l15) = parse_load(first_line(&sections, "LOAD"));
    let cores = parse_cores(first_line(&sections, "CORES"));
    let cpu = parse_static_cpu(
        &first_line(&sections, "CPU1"),
        &first_line(&sections, "CPU2"),
    );
    let memory = parse_memory(&get_lines(&sections, "MEM"));
    let disks = parse_disks(&get_lines(&sections, "DISK"));
    let uname = get_lines(&sections, "UNAME");
    let os_name = parse_os_name(&get_lines(&sections, "OS"));
    return_text(&metrics_json(
        &first_line(&sections, "HOSTNAME"),
        &os_name,
        uname.first().map(|v| v.trim()).unwrap_or(""),
        uname.get(1).map(|v| v.trim()).unwrap_or(""),
        cores,
        cpu,
        l1,
        l5,
        l15,
        &memory,
        0.0,
        0.0,
        uptime,
        &disks,
        &[],
        false,
    ))
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_metrics_stream_create() -> *mut std::ffi::c_void {
    let state = Box::new(StreamState::default());
    Box::into_raw(state) as *mut std::ffi::c_void
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_metrics_stream_free(session: *mut std::ffi::c_void) {
    if !session.is_null() {
        unsafe {
            drop(Box::from_raw(session as *mut StreamState));
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_metrics_stream_apply_init(
    session: *mut std::ffi::c_void,
    init_block: *const c_char,
    nonce: *const c_char,
) -> c_int {
    if session.is_null() || init_block.is_null() {
        return -1;
    }
    let Some(init_block) = input_text(init_block) else {
        return 1;
    };
    let nonce = if nonce.is_null() {
        None
    } else {
        input_text(nonce)
    };
    let state = unsafe { &mut *(session as *mut StreamState) };
    let sections = split_sections(&init_block, nonce.as_deref());
    state.remote_hostname = first_line(&sections, "HOSTNAME");
    let uname = get_lines(&sections, "UNAME");
    state.kernel_version = uname.first().map(|v| v.trim()).unwrap_or("").to_owned();
    state.architecture = uname.get(1).map(|v| v.trim()).unwrap_or("").to_owned();
    state.os_name = parse_os_name(&get_lines(&sections, "OS"));
    state.cpu_cores = parse_cores(first_line(&sections, "CORES"));
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_metrics_stream_parse_frame(
    session: *mut std::ffi::c_void,
    frame_block: *const c_char,
    nonce: *const c_char,
    now_ticks: i64,
) -> *mut c_char {
    if session.is_null() {
        return ptr::null_mut();
    }
    let Some(frame_block) = input_text(frame_block) else {
        return ptr::null_mut();
    };
    let nonce = if nonce.is_null() {
        None
    } else {
        input_text(nonce)
    };
    let state = unsafe { &mut *(session as *mut StreamState) };
    let sections = split_sections(&frame_block, nonce.as_deref());
    let uptime = parse_uptime(first_line(&sections, "UPTIME"));
    let (l1, l5, l15) = parse_load(first_line(&sections, "LOAD"));
    let mut cpu_percent = 0.0;
    if let Some((total, idle)) = parse_cpu_sample(&first_line(&sections, "CPU")) {
        if state.has_prev_cpu && total > state.prev_cpu_total {
            let delta_total = total.wrapping_sub(state.prev_cpu_total);
            let delta_idle = if idle >= state.prev_cpu_idle {
                idle.wrapping_sub(state.prev_cpu_idle)
            } else {
                0
            };
            let busy = if delta_total >= delta_idle {
                delta_total.wrapping_sub(delta_idle)
            } else {
                0
            };
            cpu_percent =
                round_one_decimal((100.0 * busy as f64 / delta_total as f64).clamp(0.0, 100.0));
        }
        state.prev_cpu_total = total;
        state.prev_cpu_idle = idle;
        state.has_prev_cpu = true;
    }
    let memory = parse_memory(&get_lines(&sections, "MEM"));
    if let Some(disk_lines) = sections_case(&sections, "DISK")
        && disk_lines.len() > 1
    {
        state.cached_disks = parse_disks(disk_lines);
    }
    if let Some(job_lines) = sections_case(&sections, "JOBS") {
        state.cached_jobs = parse_running_jobs(job_lines);
    }
    let mut rx_rate = 0.0;
    let mut tx_rate = 0.0;
    if let Some(net_lines) = sections_case(&sections, "NET") {
        let (rx, tx, found) = parse_network_bytes(net_lines);
        if found {
            if state.has_prev_net {
                let elapsed_ticks = now_ticks.wrapping_sub(state.prev_net_ticks);
                let elapsed_seconds = elapsed_ticks as f64 / 10_000_000.0;
                if elapsed_seconds > 0.1 {
                    if rx >= state.prev_rx_bytes {
                        rx_rate = (rx.wrapping_sub(state.prev_rx_bytes)) as f64 / elapsed_seconds;
                    }
                    if tx >= state.prev_tx_bytes {
                        tx_rate = (tx.wrapping_sub(state.prev_tx_bytes)) as f64 / elapsed_seconds;
                    }
                }
            }
            state.prev_rx_bytes = rx;
            state.prev_tx_bytes = tx;
            state.prev_net_ticks = now_ticks;
            state.has_prev_net = true;
        }
    }
    return_text(&metrics_json(
        &state.remote_hostname,
        &state.os_name,
        &state.kernel_version,
        &state.architecture,
        state.cpu_cores,
        cpu_percent,
        l1,
        l5,
        l15,
        &memory,
        rx_rate,
        tx_rate,
        uptime,
        &state.cached_disks,
        &state.cached_jobs,
        true,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_static_metrics_and_ignores_spoofed_headers() {
        let raw = CString::new(
            "===0a1b2c3d:HOSTNAME===\nprod-web-01\n===HOSTNAME===\nevil\n===0a1b2c3d:UNAME===\n6.12.8-generic\nx86_64\n===0a1b2c3d:OS===\nPRETTY_NAME=\"Ubuntu 24.04.2 LTS\"\n===0a1b2c3d:UPTIME===\n93784.52 340012.11\n===0a1b2c3d:LOAD===\n0.42 0.31 0.19\n===0a1b2c3d:CORES===\n8\n===0a1b2c3d:CPU1===\ncpu 1000 0 500 8000 500 0 0 0 0\n===0a1b2c3d:CPU2===\ncpu 1200 0 600 8650 550 0 0 0 100 0\n===0a1b2c3d:MEM===\nMemTotal: 16384000 kB\nMemAvailable: 8192000 kB\nSwapTotal: 4096000 kB\nSwapFree: 3072000 kB\n===0a1b2c3d:DISK===\nFilesystem 1B-blocks Used Available Capacity Mounted on\n/dev/nvme0n1p2 500000000000 200000000000 300000000000 40% /\n",
        )
        .unwrap();
        let nonce = CString::new("0a1b2c3d").unwrap();
        let result = opsdesk_parse_metrics(raw.as_ptr(), nonce.as_ptr());
        let json = unsafe { CStr::from_ptr(result) }.to_string_lossy();
        assert!(json.contains("\"remote_hostname\":\"prod-web-01\""));
        assert!(json.contains("\"cpu_usage_percent\":30"));
        assert!(json.contains("\"memory_total_bytes\":16777216000"));
        assert!(json.contains("\"mount_point\":\"/\""));
        crate::opsdesk_free_string(result);
    }

    #[test]
    fn streaming_metrics_compute_deltas_and_cache() {
        let nonce = CString::new("0a1b2c3d").unwrap();
        let session = opsdesk_metrics_stream_create();
        let init = CString::new(
            "===0a1b2c3d:HOSTNAME===\nbox\n===0a1b2c3d:UNAME===\n6.12.118+deb13-amd64\nx86_64\n===0a1b2c3d:OS===\nPRETTY_NAME=\"Debian GNU/Linux 13\"\n===0a1b2c3d:CORES===\n8\n",
        )
        .unwrap();
        assert_eq!(
            opsdesk_metrics_stream_apply_init(session, init.as_ptr(), nonce.as_ptr()),
            0
        );

        let frame1 = CString::new(
            "===0a1b2c3d:UPTIME===\n7200.0 14400.0\n===0a1b2c3d:LOAD===\n1.25 1.10 0.95\n===0a1b2c3d:CPU===\ncpu 1000 0 500 8500 0 0 0 0\n===0a1b2c3d:MEM===\nMemTotal: 1048576 kB\nMemAvailable: 524288 kB\n===0a1b2c3d:NET===\n eno1: 1000000 1 0 0 0 0 0 0 2000000 1 0 0 0 0 0 0\n===0a1b2c3d:DISK===\nFilesystem 1B-blocks Used Available Capacity Mounted on\n/dev/md3 1000000000 300000000 700000000 30% /\n===0a1b2c3d:JOBS===\nrestic-backup.service|7322|restic backup\n",
        )
        .unwrap();
        let first = opsdesk_metrics_stream_parse_frame(session, frame1.as_ptr(), nonce.as_ptr(), 0);
        let first_json = unsafe { CStr::from_ptr(first) }.to_string_lossy();
        assert!(first_json.contains("\"remote_hostname\":\"box\""));
        assert!(first_json.contains("\"cpu_usage_percent\":0"));
        assert!(first_json.contains("\"elapsed_seconds\":7322"));
        crate::opsdesk_free_string(first);

        let frame2 = CString::new(
            "===0a1b2c3d:UPTIME===\n7202.0 14404.0\n===0a1b2c3d:LOAD===\n1.50 1.15 0.96\n===0a1b2c3d:CPU===\ncpu 1300 0 600 9100 0 0 0 0\n===0a1b2c3d:MEM===\nMemTotal: 1048576 kB\nMemAvailable: 524288 kB\n===0a1b2c3d:NET===\n eno1: 3000000 1 0 0 0 0 0 0 12000000 1 0 0 0 0 0 0\n",
        )
        .unwrap();
        let second = opsdesk_metrics_stream_parse_frame(
            session,
            frame2.as_ptr(),
            nonce.as_ptr(),
            20_000_000,
        );
        let second_json = unsafe { CStr::from_ptr(second) }.to_string_lossy();
        assert!(second_json.contains("\"cpu_usage_percent\":40"));
        assert!(second_json.contains("\"network_rx_bytes_per_sec\":1000000"));
        assert!(second_json.contains("\"network_tx_bytes_per_sec\":5000000"));
        assert!(second_json.contains("\"mount_point\":\"/\""));
        crate::opsdesk_free_string(second);
        opsdesk_metrics_stream_free(session);
    }

    #[test]
    fn running_jobs_network_and_nonce_framing_match_csharp() {
        let jobs =
            CString::new("restic-backup.service|7322|restic backup\napt-daily.service|bad|\n")
                .unwrap();
        let jobs_json = opsdesk_parse_running_jobs(jobs.as_ptr());
        let jobs_text = unsafe { CStr::from_ptr(jobs_json) }.to_string_lossy();
        assert!(jobs_text.contains("\"elapsed_seconds\":7322"));
        assert!(jobs_text.contains("\"elapsed_seconds\":0"));
        crate::opsdesk_free_string(jobs_json);

        let net = CString::new("eno1: 1000 1 0 0 0 0 0 0 2000 1 0 0 0 0 0 0\nvmbr0: 1000 1 0 0 0 0 0 0 2000 1 0 0 0 0 0 0\n").unwrap();
        let mut network = NetworkNative {
            rx_bytes: 0,
            tx_bytes: 0,
            found: 0,
        };
        assert_eq!(opsdesk_parse_network(net.as_ptr(), &mut network), 0);
        assert_eq!(network.rx_bytes, 1000);
        assert_eq!(network.tx_bytes, 2000);
        assert_eq!(network.found, 1);

        let valid = CString::new("0a1b2c3d").unwrap();
        let invalid = CString::new("ABCDEF12").unwrap();
        assert_eq!(opsdesk_nonce_is_valid(valid.as_ptr()), 1);
        assert_eq!(opsdesk_nonce_is_valid(invalid.as_ptr()), 0);
    }
}
