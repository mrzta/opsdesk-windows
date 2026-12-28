use super::{input_text, return_text};
use crate::numbers::fixed_decimal;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
#[cfg(test)]
use std::ffi::CStr;
use std::os::raw::{c_char, c_int};
use std::ptr;

fn clean(value: &str) -> String {
    value.replace("<no value>", "").trim().to_owned()
}

fn parse_bytes(text: &str) -> i64 {
    let text = text.trim().to_lowercase();
    let units = [
        ("tib", 1024.0_f64.powi(4)),
        ("gib", 1024.0_f64.powi(3)),
        ("mib", 1024.0_f64.powi(2)),
        ("kib", 1024.0),
        ("tb", 1e12),
        ("gb", 1e9),
        ("mb", 1e6),
        ("kb", 1e3),
        ("b", 1.0),
    ];
    for (suffix, factor) in units {
        if text.ends_with(suffix) {
            let number = text[..text.len() - suffix.len()].trim();
            if let Ok(value) = number.parse::<f64>()
                && value >= 0.0
            {
                return (value * factor).round_ties_even() as i64;
            }
            return 0;
        }
    }
    text.parse::<f64>()
        .ok()
        .filter(|value| *value >= 0.0)
        .map(|value| value as i64)
        .unwrap_or(0)
}

fn state_name(value: &str) -> &'static str {
    match value.trim().to_lowercase().as_str() {
        "running" => "running",
        "exited" | "stopped" => "exited",
        "restarting" => "restarting",
        "paused" => "paused",
        "created" | "configured" => "created",
        "dead" | "removing" => "dead",
        _ => "unknown",
    }
}

fn health_name(value: &str) -> &'static str {
    match value.trim().to_lowercase().as_str() {
        "healthy" => "healthy",
        "unhealthy" => "unhealthy",
        "starting" => "starting",
        _ => "none",
    }
}

/// A string or number field as cleaned text; anything else is empty.
fn json_string(element: &Value, name: &str) -> String {
    match element.get(name) {
        Some(Value::String(text)) => clean(text),
        Some(Value::Number(number)) => number.to_string(),
        _ => String::new(),
    }
}

/// Keeps at most `max` bytes without cutting a character in half.
pub(crate) fn capped(text: &str, max: usize) -> &str {
    let mut end = text.len().min(max);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// A name that is safe to use in a script: trimmed, not empty and free of control characters.
pub(crate) fn plain_token(value: &str) -> Option<&str> {
    let trimmed = value.trim();
    (!trimmed.is_empty() && !value.chars().any(char::is_control)).then_some(trimmed)
}

pub(crate) fn int32(text: &str) -> Option<i32> {
    text.trim().parse().ok()
}

fn int64(text: &str) -> i64 {
    text.trim().parse().unwrap_or(0)
}

/// `inf` and `NaN` cannot travel through JSON, so they count as "no sample".
pub(crate) fn percent(text: &str) -> f64 {
    text.trim()
        .trim_end_matches('%')
        .parse()
        .ok()
        .filter(|value: &f64| value.is_finite())
        .unwrap_or(0.0)
}

fn strip_sha(id: &str) -> &str {
    id.strip_prefix("sha256:").unwrap_or(id)
}

fn split_list(text: &str) -> Vec<&str> {
    text.split(',').map(str::trim).filter(|item| !item.is_empty()).collect()
}

#[derive(PartialEq)]
struct Port {
    host_ip: String,
    host: i32,
    container: i32,
    proto: String,
}

/// 0.0.0.0 and :: publish the same port twice; keep the first.
fn add_port(ports: &mut Vec<Port>, port: Port) {
    if !ports.iter().any(|known| {
        known.host == port.host && known.container == port.container && known.proto == port.proto
    }) {
        ports.push(port);
    }
}

fn ports_json(ports: &[Port]) -> Vec<Value> {
    ports
        .iter()
        .map(|port| {
            json!({"host_ip": port.host_ip, "host_port": port.host,
                "container_port": port.container, "proto": port.proto})
        })
        .collect()
}

fn read_bindings(map: Option<&Value>) -> Vec<Port> {
    let mut ports = Vec::new();
    for (key, bindings) in map.and_then(Value::as_object).into_iter().flatten() {
        let mut parts = key.split('/');
        let Some(container) = parts.next().and_then(int32) else {
            continue;
        };
        let proto = parts.next().filter(|proto| !proto.is_empty()).unwrap_or("tcp");
        for binding in bindings.as_array().into_iter().flatten() {
            let Some(host) = int32(&json_string(binding, "HostPort")).filter(|port| *port > 0) else {
                continue;
            };
            let ip = json_string(binding, "HostIp");
            let host_ip = if ip.is_empty() { "0.0.0.0".to_owned() } else { ip };
            add_port(&mut ports, Port { host_ip, host, container, proto: proto.to_owned() });
        }
    }
    ports
}

fn json_int32(element: &Value, name: &str) -> i32 {
    element
        .get(name)
        .and_then(Value::as_i64)
        .and_then(|value| i32::try_from(value).ok())
        .unwrap_or(0)
}

fn inspect_from_element(element: &Value, pod_names: &HashMap<String, String>) -> Option<Value> {
    if !element.is_object() {
        return None;
    }
    let id = json_string(element, "Id");
    let name = json_string(element, "Name").trim_start_matches('/').to_owned();
    if id.is_empty() || name.is_empty() {
        return None;
    }
    // Indexing a missing or non-object value gives Null, which reads as empty everywhere below.
    let config = &element["Config"];
    let state = &element["State"];
    let host = &element["HostConfig"];
    let network = &element["NetworkSettings"];

    let label = |keys: &[&str]| -> String {
        keys.iter()
            .filter_map(|key| config["Labels"].get(*key).and_then(Value::as_str))
            .map(clean)
            .find(|value| !value.is_empty())
            .unwrap_or_default()
    };

    let mut project = label(&["com.docker.compose.project", "io.podman.compose.project"]);
    if project.is_empty() {
        // Podman pods group like stacks when there is no compose project.
        project = pod_names
            .get(&json_string(element, "Pod"))
            .map(|name| clean(name))
            .filter(|name| !name.is_empty())
            .unwrap_or_else(|| json_string(element, "PodName"));
    }

    let health = [&state["Health"], &state["Healthcheck"]]
        .into_iter()
        .find(|value| value.is_object())
        .unwrap_or(&Value::Null);

    // Live bindings first; a stopped container only has the configured ones.
    let mut ports = read_bindings(network.get("Ports"));
    if ports.is_empty() {
        ports = read_bindings(host.get("PortBindings"));
    }
    ports.sort_by(|left, right| left.host.cmp(&right.host).then_with(|| left.proto.cmp(&right.proto)));

    let networks = network["Networks"]
        .as_object()
        .map(|map| map.keys().cloned().collect::<Vec<_>>())
        .unwrap_or_default();
    let mounts = element["Mounts"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|mount| {
            let kind = json_string(mount, "Type");
            let name = json_string(mount, "Name");
            json!({
                "type": if kind.is_empty() { "bind".to_owned() } else { kind },
                "source": if name.is_empty() { json_string(mount, "Source") } else { name },
                "destination": json_string(mount, "Destination"),
            })
        })
        .collect::<Vec<_>>();

    let image = json_string(config, "Image");
    Some(json!({
        "id": id,
        "name": name,
        "image": if image.is_empty() { json_string(element, "ImageName") } else { image },
        "image_id": strip_sha(&json_string(element, "Image")),
        "state": state_name(&json_string(state, "Status")),
        "health": health_name(&json_string(health, "Status")),
        "exit_code": json_int32(state, "ExitCode"),
        "oom_killed": state["OOMKilled"].as_bool().unwrap_or(false),
        "restart_count": json_int32(element, "RestartCount"),
        "started_at": json_string(state, "StartedAt"),
        "finished_at": json_string(state, "FinishedAt"),
        "restart_policy": json_string(&host["RestartPolicy"], "Name"),
        "project": project,
        "service": label(&["com.docker.compose.service", "io.podman.compose.service"]),
        "working_dir": label(&["com.docker.compose.project.working_dir"]),
        "config_files": label(&["com.docker.compose.project.config_files"]),
        "ports": ports_json(&ports),
        "networks": networks,
        "mounts": mounts,
        "mem_limit_bytes": host["Memory"].as_i64().unwrap_or(0).max(0),
    }))
}

/// Containers from one or more concatenated JSON arrays (xargs may split a long id list).
/// Truncated output keeps what parsed.
fn parse_inspect(text: &str, pod_names: &HashMap<String, String>) -> Vec<Value> {
    let mut containers = Vec::new();
    for value in serde_json::Deserializer::from_str(text)
        .into_iter::<Value>()
        .map_while(Result::ok)
    {
        match &value {
            Value::Array(items) => containers.extend(
                items.iter().filter_map(|item| inspect_from_element(item, pod_names)),
            ),
            single => containers.extend(inspect_from_element(single, pod_names)),
        }
    }
    containers
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_container_parse_inspect(
    input: *const c_char,
    pod_names_json: *const c_char,
) -> *mut c_char {
    let Some(json_text) = input_text(input) else {
        return ptr::null_mut();
    };
    let pod_names = input_text(pod_names_json)
        .and_then(|text| serde_json::from_str::<HashMap<String, String>>(&text).ok())
        .unwrap_or_default();
    return_text(&Value::Array(parse_inspect(&json_text, &pod_names)).to_string())
}

/// One `@@C` row (the pre-JSON format older probes printed).
fn container_row(f: &[&str]) -> Option<Value> {
    let name = f[2].trim_start_matches('/');
    if name.is_empty() {
        return None;
    }
    let mut ports = Vec::new();
    for item in split_list(f[17]) {
        let parts = item.split('~').collect::<Vec<_>>();
        if parts.len() < 3 {
            continue;
        }
        let mut target = parts[2].split('/');
        let (Some(host), Some(container)) = (
            int32(parts[1]).filter(|port| *port > 0),
            target.next().and_then(int32),
        ) else {
            continue;
        };
        let proto = target.next().unwrap_or("tcp").to_owned();
        add_port(&mut ports, Port { host_ip: parts[0].to_owned(), host, container, proto });
    }
    ports.sort_by_key(|port| port.host);
    let mounts = split_list(f[19])
        .into_iter()
        .map(|item| item.split('~').collect::<Vec<_>>())
        .filter(|parts| parts.len() >= 3)
        .map(|parts| json!({"type": parts[0], "source": parts[1], "destination": parts[2]}))
        .collect::<Vec<_>>();
    Some(json!({
        "id": f[1],
        "name": name,
        "image": f[3],
        "image_id": strip_sha(f[4]),
        "state": state_name(f[5]),
        "health": health_name(f[6]),
        "exit_code": int32(f[7]).unwrap_or(0),
        "oom_killed": f[8] == "true",
        "restart_count": int32(f[9]).unwrap_or(0),
        "started_at": f[10],
        "finished_at": f[11],
        "restart_policy": clean(f[12]),
        "project": clean(f[13]),
        "service": clean(f[14]),
        "working_dir": clean(f[15]),
        "config_files": clean(f[16]),
        "ports": ports_json(&ports),
        "networks": split_list(f[18]),
        "mounts": mounts,
        "mem_limit_bytes": int64(f[20]).max(0),
    }))
}

fn classify_error(error: &str) -> &'static str {
    let lower = error.to_lowercase();
    let has = |needle: &str| lower.contains(needle);
    if has("permission denied")
        || has("got permission")
        || has("a password is required")
        || has("not in the sudoers")
    {
        "needs_elevation"
    } else if has("cannot connect to the docker daemon")
        || has("is the docker daemon running")
        || has("connection refused")
        || (has("no such file or directory") && has(".sock"))
        || has("cannot connect to podman")
    {
        "daemon_down"
    } else {
        "other"
    }
}

fn pair_bytes(text: &str) -> (i64, i64) {
    let mut parts = text.split('/');
    let first = parts.next().map_or(0, parse_bytes);
    (first, parts.next().map_or(0, parse_bytes))
}

const MAX_INVENTORY_BYTES: usize = 16_000_000;

/// Takes the raw inspect JSON out of the tagged output.
fn split_inspect_json(text: &str) -> (String, String) {
    let Some(begin) = text.find("@@JSON-BEGIN") else {
        return (text.to_owned(), String::new());
    };
    let Some(start) = text[begin..].find('\n').map(|offset| begin + offset) else {
        return (text.to_owned(), String::new());
    };
    let end = text[begin..].find("@@JSON-END").map(|offset| begin + offset);
    let json = text.get(start..end.unwrap_or(text.len())).unwrap_or("");
    let rest = format!("{}{}", &text[..begin], end.map_or("", |end| &text[end..]));
    (rest, json.to_owned())
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_container_parse_inventory(
    output: *const c_char,
    std_err: *const c_char,
) -> *mut c_char {
    let Some(output) = input_text(output) else {
        return ptr::null_mut();
    };
    let std_err = input_text(std_err).unwrap_or_default();
    let (text, inspect) = split_inspect_json(capped(&output, MAX_INVENTORY_BYTES));

    let mut runtime = None::<&str>;
    let mut user = "";
    let mut root = false;
    let (mut cores, mut memory) = (1, 0);
    let mut failure = None::<String>;
    let mut containers = Vec::<Value>::new();
    let mut stats = Vec::<Value>::new();
    let mut images = Vec::<Value>::new();
    let mut image_ids = HashSet::new();
    let mut volumes = Vec::<Value>::new();
    let mut networks = Vec::<Value>::new();
    let mut pods = HashMap::<String, String>::new();

    for raw in text.lines().take(60_000) {
        let fields = raw.trim_end_matches('\r').split('|').collect::<Vec<_>>();
        match fields.as_slice() {
            ["@@ENGINE", engine, engine_user, uid, ..] => {
                runtime = Some(match *engine {
                    "docker" => "docker",
                    "podman" => "podman",
                    _ => "none",
                });
                user = engine_user;
                root = *uid == "0";
            }
            ["@@HOST", core_count, bytes, ..] => {
                cores = int32(core_count).unwrap_or(1).max(1);
                memory = int64(bytes).max(0);
            }
            ["@@ERR"] => failure = Some("engine query failed".to_owned()),
            ["@@ERR", rest @ ..] => failure = Some(rest.join("|")),
            ["@@C", ..] if fields.len() >= 21 => containers.extend(container_row(&fields)),
            ["@@POD", id, name, ..] if !id.is_empty() => {
                pods.insert((*id).to_owned(), clean(name));
            }
            ["@@S", id, cpu, mem_usage, net_io, block_io, pids, ..] => {
                let (rx, tx) = pair_bytes(net_io);
                let (read, write) = pair_bytes(block_io);
                stats.push(json!({
                    "id": id,
                    "cpu_percent": percent(cpu),
                    "mem_bytes": pair_bytes(mem_usage).0,
                    "net_rx_bytes": rx,
                    "net_tx_bytes": tx,
                    "block_read_bytes": read,
                    "block_write_bytes": write,
                    "pids": int32(pids).unwrap_or(0),
                }));
            }
            // Images are keyed by ID, so one image with many tags counts once.
            ["@@I", id, size, created, tags, digests, ..] if image_ids.insert(strip_sha(id)) => {
                images.push(json!({
                    "id": strip_sha(id),
                    "size_bytes": int64(size),
                    "created": created,
                    "tags": split_list(tags),
                    "digests": split_list(digests),
                }));
            }
            ["@@V", name, driver, mountpoint, ..] => {
                volumes.push(json!({"name": name, "driver": driver, "mountpoint": mountpoint}));
            }
            ["@@N", name, driver, scope, subnets, ..] => {
                networks.push(json!({
                    "name": name,
                    "driver": driver,
                    "scope": scope,
                    "subnets": subnets.split(' ').filter(|s| !s.is_empty()).collect::<Vec<_>>(),
                }));
            }
            _ => {}
        }
    }

    let (error, error_text) = match (runtime, failure) {
        (None, _) => {
            let detail = std_err.trim();
            ("other", if detail.is_empty() { "No answer from the host." } else { detail }.to_owned())
        }
        (Some("none"), _) => ("not_installed", "Docker or Podman is not installed.".to_owned()),
        (Some(_), Some(failure)) => (classify_error(&failure), failure),
        (Some(_), None) => ("none", String::new()),
    };
    if error == "none" {
        let mut seen = containers
            .iter()
            .filter_map(|container| container["id"].as_str().map(str::to_owned))
            .collect::<HashSet<_>>();
        for container in parse_inspect(&inspect, &pods) {
            if seen.insert(container["id"].as_str().unwrap_or("").to_owned()) {
                containers.push(container);
            }
        }
    } else {
        // A failed query must not look like a host with nothing on it plus stray rows.
        for list in [&mut containers, &mut stats, &mut images, &mut volumes, &mut networks] {
            list.clear();
        }
    }
    if matches!(runtime, None | Some("none")) {
        root = false;
        (cores, memory) = (1, 0);
    }
    return_text(
        &json!({
            "runtime": runtime.unwrap_or("none"),
            "user": user,
            "root": root,
            "error": error,
            "error_text": error_text,
            "host": {"cores": cores, "mem_total_bytes": memory},
            "containers": containers,
            "stats": stats,
            "images": images,
            "volumes": volumes,
            "networks": networks,
        })
        .to_string(),
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_container_parse_bytes(input: *const c_char) -> i64 {
    input_text(input)
        .map(|text| parse_bytes(&text))
        .unwrap_or(0)
}
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_container_format_bytes(value: f64) -> *mut c_char {
    let value = if value.is_finite() {
        value.max(0.0)
    } else {
        0.0
    };
    let text = if value < 1000.0 {
        format!("{} B", fixed_decimal(value, 0))
    } else {
        let names = ["kB", "MB", "GB", "TB", "PB"];
        let mut scaled = value;
        let mut index = -1_i32;
        while scaled >= 1000.0 && index < 4 {
            scaled /= 1000.0;
            index += 1;
        }
        format!("{} {}", fixed_decimal(scaled, 1), names[index as usize])
    };
    return_text(&text)
}
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_container_format_percent(value: f64) -> *mut c_char {
    return_text(&if value >= 10.0 {
        format!("{}%", fixed_decimal(value, 0))
    } else {
        format!("{}%", fixed_decimal(value, 1))
    })
}
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_container_image_tag(input: *const c_char) -> *mut c_char {
    let Some(image) = input_text(input) else {
        return ptr::null_mut();
    };
    if image.trim().is_empty() {
        return return_text("");
    }
    let mut value = image.split('@').next().unwrap_or("").to_owned();
    let last = value.rsplit('/').next().unwrap_or(&value);
    if !last.contains(':') {
        value.push_str(":latest");
    }
    return_text(&value)
}
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_container_strip_sha(input: *const c_char) -> *mut c_char {
    let Some(value) = input_text(input) else {
        return ptr::null_mut();
    };
    return_text(value.strip_prefix("sha256:").unwrap_or(&value))
}
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_container_short_id(input: *const c_char) -> *mut c_char {
    let Some(value) = input_text(input) else {
        return ptr::null_mut();
    };
    return_text(&strip_sha(&value).chars().take(12).collect::<String>())
}
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_container_clean(input: *const c_char) -> *mut c_char {
    let Some(value) = input_text(input) else {
        return ptr::null_mut();
    };
    return_text(&clean(&value))
}
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_container_middle_truncate(
    input: *const c_char,
    max: c_int,
) -> *mut c_char {
    let Some(value) = input_text(input) else {
        return ptr::null_mut();
    };
    let max = max.max(0) as usize;
    let units = |text: &str| text.encode_utf16().count();
    if max < 5 || units(&value) <= max {
        return return_text(&value);
    }
    if let (Some(first), Some(last)) = (value.find('/'), value.rfind('/'))
        && first > 0
        && last > first
    {
        let candidate = format!("{}/…/{}", &value[..first], &value[last + 1..]);
        if units(&candidate) <= max {
            return return_text(&candidate);
        }
    }
    let keep_end = (max - 1) / 2 + (max - 1) % 2;
    let keep_start = max - 1 - keep_end;
    // Counted in UTF-16 units like the UI, but never cutting a character in half.
    let fit = |characters: &mut dyn Iterator<Item = char>, limit: usize| {
        let mut used = 0;
        characters
            .take_while(|character| {
                used += character.len_utf16();
                used <= limit
            })
            .collect::<Vec<_>>()
    };
    let start = fit(&mut value.chars(), keep_start);
    let end = fit(&mut value.chars().rev(), keep_end);
    return_text(
        &start
            .into_iter()
            .chain(['…'])
            .chain(end.into_iter().rev())
            .collect::<String>(),
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_container_state(input: *const c_char) -> *mut c_char {
    let Some(value) = input_text(input) else {
        return ptr::null_mut();
    };
    return_text(state_name(&value))
}
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_container_health(input: *const c_char) -> *mut c_char {
    let Some(value) = input_text(input) else {
        return ptr::null_mut();
    };
    return_text(health_name(&value))
}

const INVENTORY_SCRIPT: &str = r##"E=docker
if ! command -v docker >/dev/null 2>&1; then
  if command -v podman >/dev/null 2>&1; then E=podman; else echo "@@ENGINE|none|$(id -un)|$(id -u)"; exit 0; fi
fi
echo "@@ENGINE|$E|$(id -un)|$(id -u)"
echo "@@HOST|$(nproc 2>/dev/null || echo 1)|$(awk '/^MemTotal/{print $2*1024}' /proc/meminfo 2>/dev/null)"
ids=$($E ps -aq --no-trunc 2>&1 </dev/null); rc=$?
if [ $rc -ne 0 ]; then printf '@@ERR|%s\n' "$(printf '%s' "$ids" | tr '\n|' '  ' | cut -c1-300)"; exit 0; fi
if [ -n "$ids" ]; then
  # Raw JSON, not --format: Docker 29 templates fail a whole container on any missing field (no healthcheck, bind mounts).
  echo "@@JSON-BEGIN"
  printf '%s\n' "$ids" | xargs $E inspect 2>/dev/null
  echo "@@JSON-END"
  [ "$E" = podman ] && $E ps -a --no-trunc --format '@@POD|{{.ID}}|{{.PodName}}' 2>/dev/null </dev/null
fi
$E stats --no-stream --no-trunc --format '@@S|{{.ID}}|{{.CPUPerc}}|{{.MemUsage}}|{{.NetIO}}|{{.BlockIO}}|{{.PIDs}}' 2>/dev/null </dev/null
$E image ls -q --no-trunc 2>/dev/null </dev/null | sort -u | xargs -r $E image inspect --format '@@I|{{.Id}}|{{.Size}}|{{.Created}}|{{join .RepoTags ","}}|{{join .RepoDigests ","}}' 2>/dev/null
$E volume ls -q 2>/dev/null </dev/null | xargs -r $E volume inspect --format '@@V|{{.Name}}|{{.Driver}}|{{.Mountpoint}}' 2>/dev/null
if [ "$E" = podman ]; then
  nfmt='@@N|{{.Name}}|{{.Driver}}||{{range .Subnets}}{{.Subnet}} {{end}}'
else
  nfmt='@@N|{{.Name}}|{{.Driver}}|{{.Scope}}|{{range .IPAM.Config}}{{.Subnet}} {{end}}'
fi
$E network ls -q 2>/dev/null </dev/null | xargs -r $E network inspect --format "$nfmt" 2>/dev/null"##;

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_container_inventory_script() -> *mut c_char {
    return_text(INVENTORY_SCRIPT)
}
const DISK_SCRIPT: &str = r##"E=docker
command -v docker >/dev/null 2>&1 || { command -v podman >/dev/null 2>&1 && E=podman; }
$E system df --format '@@DF|{{.Type}}|{{.TotalCount}}|{{.Active}}|{{.Size}}|{{.Reclaimable}}' 2>/dev/null </dev/null
$E system df -v 2>/dev/null </dev/null | awk '/^Local Volumes space usage/{f=1;next} f&&/^$/{f=0} f&&NF>=3&&$1!="VOLUME"{print "@@VS|"$1"|"$2"|"$3}'"##;

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_container_disk_script() -> *mut c_char {
    return_text(DISK_SCRIPT)
}
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_container_parse_disk(input: *const c_char) -> *mut c_char {
    let Some(output) = input_text(input) else {
        return ptr::null_mut();
    };
    let mut categories = Vec::new();
    let mut volumes = Vec::new();
    for line in output.lines() {
        let fields = line.trim_end_matches('\r').split('|').collect::<Vec<_>>();
        match fields.as_slice() {
            [tag, type_name, total, active, size, reclaimable, ..] if *tag == "@@DF" => {
                let reclaimable = reclaimable.trim().split(' ').next().unwrap_or("0");
                categories.push(json!({
                    "type": type_name,
                    "total": int32(total).unwrap_or(0),
                    "active": int32(active).unwrap_or(0),
                    "size_bytes": parse_bytes(size),
                    "reclaimable_bytes": parse_bytes(reclaimable),
                }));
            }
            [tag, name, links, size, ..] if *tag == "@@VS" => {
                volumes.push(json!({
                    "name": name,
                    "size_bytes": parse_bytes(size),
                    "links": int32(links).unwrap_or(0),
                }));
            }
            _ => {}
        }
    }
    return_text(&json!({"categories": categories, "volumes": volumes}).to_string())
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_container_count_parse(input: *const c_char) -> *mut c_char {
    let Some(output) = input_text(input) else {
        return ptr::null_mut();
    };
    let mut saw_marker = false;
    let mut engine = false;
    let mut running = 0;
    let mut stopped = 0;
    let mut error = None::<String>;
    for raw in output.replace('\r', "").split('\n') {
        let line = raw.trim();
        if let Some(engine_name) = line.strip_prefix("@@engine ") {
            saw_marker = true;
            engine = !engine_name.ends_with("none");
        } else if saw_marker {
            if let Some(text) = line.strip_prefix("@@error") {
                let detail = text.chars().skip(1).collect::<String>();
                error = Some(if detail.is_empty() {
                    "engine query failed".to_owned()
                } else {
                    detail
                });
            } else if line.eq_ignore_ascii_case("running") {
                running += 1;
            } else if !line.is_empty() {
                stopped += 1;
            }
        }
    }
    if !saw_marker {
        return ptr::null_mut();
    }
    return_text(
        &json!({"engine_found": engine, "running": running, "stopped": stopped, "error": error})
            .to_string(),
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_container_count_script(_mode: c_int) -> *mut c_char {
    return_text(
        "probe() { out=$(\"$1\" ps -a --format '{{.State}}' </dev/null 2>&1); rc=$?; if [ \"$rc\" -eq 0 ]; then printf '%s\\n' \"$out\"; else printf '@@error %s\\n' \"$(printf '%s' \"$out\" | tr '\\n' ' ' | cut -c1-160)\"; fi; }; if command -v docker >/dev/null 2>&1; then printf '@@engine docker\\n'; probe docker; elif command -v podman >/dev/null 2>&1; then printf '@@engine podman\\n'; probe podman; else printf '@@engine none\\n'; fi",
    )
}
/// Explicit per-name removal; there is no prune form for volumes. Empty when no usable name is left.
fn volume_remove(engine: &str, names: &[String]) -> String {
    let names = names
        .iter()
        .filter(|name| !name.is_empty() && !name.contains(' ') && !name.chars().any(char::is_control))
        .map(|name| super::shell_quote(name))
        .collect::<Vec<_>>();
    if names.is_empty() {
        String::new()
    } else {
        format!("{engine} volume rm -- {}", names.join(" "))
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_container_volume_remove(
    engine: *const c_char,
    names: *const c_char,
) -> *mut c_char {
    let (Some(engine), Some(names)) = (input_text(engine), input_text(names)) else {
        return ptr::null_mut();
    };
    let Ok(names) = serde_json::from_str::<Vec<String>>(&names) else {
        return ptr::null_mut();
    };
    if engine != "docker" && engine != "podman" {
        return ptr::null_mut();
    }
    return_text(&volume_remove(&engine, &names))
}
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_container_cleanup_freed(input: *const c_char) -> i64 {
    let Some(output) = input_text(input) else {
        return 0;
    };
    let line = output
        .lines()
        .rfind(|line| line.starts_with("@@SIZES|"));
    let Some(line) = line else { return 0 };
    let fields = line.trim_end_matches('\r').split('|').collect::<Vec<_>>();
    if fields.len() < 3 {
        return 0;
    }
    let sum = |value: &str| {
        value.split(' ').map(parse_bytes).fold(0_i64, i64::saturating_add)
    };
    sum(fields[1]).saturating_sub(sum(fields[2])).max(0)
}
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_container_cleanup_script(
    selected: *const c_char,
    runtime: c_int,
    volumes: *const c_char,
) -> *mut c_char {
    let Some(items) = input_text(selected)
        .and_then(|text| serde_json::from_str::<Vec<Value>>(&text).ok())
    else {
        return ptr::null_mut();
    };
    // `null` means "the volumes each item lists".
    let Some(chosen) = input_text(volumes)
        .and_then(|text| serde_json::from_str::<Option<Vec<String>>>(&text).ok())
    else {
        return ptr::null_mut();
    };
    let engine = if runtime == 1 { "podman" } else { "docker" };
    let sizes = format!(
        "$({engine} system df --format '{{{{.Size}}}}' 2>/dev/null | tr '\\n' ' ')\n"
    );
    let mut script = format!("set +e\nbefore={sizes}");
    for item in items {
        let title = item["title"].as_str().unwrap_or("");
        let mut command = item["command"].as_str().unwrap_or("").to_owned();
        if item["kind"].as_i64() == Some(4) {
            let names = chosen.clone().unwrap_or_else(|| {
                serde_json::from_value(item["volumes"].clone()).unwrap_or_default()
            });
            command = volume_remove(engine, &names);
            if command.is_empty() {
                continue;
            }
        }
        script.push_str(&format!(
            "echo '== {}'\necho '$ {}'\n{command} 2>&1 </dev/null\n",
            title.replace('\'', "'\\''"),
            command.replace('\'', "'\\''")
        ));
    }
    script.push_str(&format!("after={sizes}echo \"@@SIZES|$before|$after\"\n"));
    return_text(&script)
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_container_stack_script(
    stacks: *const c_char,
    stop: c_int,
) -> *mut c_char {
    let Some(stacks) = input_text(stacks)
        .and_then(|text| serde_json::from_str::<Vec<Value>>(&text).ok())
    else {
        return ptr::null_mut();
    };
    let mut script = String::from(
        "E=docker; command -v docker >/dev/null 2>&1 || E=podman\nstop=0; failed=''\n",
    );
    for stack in stacks {
        let quoted = |field: &str| {
            stack[field].as_str().and_then(plain_token).map(super::shell_quote)
        };
        let (Some(name), Some(dir)) = (quoted("name"), quoted("working_dir")) else {
            return ptr::null_mut();
        };
        script.push_str("if [ $stop -eq 0 ]; then\n");
        script.push_str(&format!("  echo \"@@STACK|\"{name}\"|start\"\n"));
        script.push_str(&format!("  $E ps -a --filter label=com.docker.compose.project={name} --format '@@OLD|'{name}'|{{{{.Image}}}}|{{{{.ID}}}}' </dev/null 2>/dev/null\n"));
        script.push_str(&format!("  if (cd {dir} && $E compose pull --ignore-buildable 2>&1 && $E compose up -d --remove-orphans 2>&1) </dev/null; then\n"));
        script.push_str(&format!("    echo \"@@STACK|\"{name}\"|ok\"\n  else\n"));
        script.push_str(&format!("    rc=$?; echo \"@@STACK|\"{name}\"|fail|$rc\"; failed=\"$failed {name}\"\n"));
        if stop == 1 {
            script.push_str("    stop=1\n");
        }
        script.push_str("  fi\nfi\n");
    }
    script.push_str("if [ -n \"$failed\" ]; then echo \"FAILED stacks:$failed\"; exit 1; fi\necho \"All stacks updated\"\n");
    return_text(&script)
}
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_container_stack_parse(
    output: *const c_char,
    planned: *const c_char,
) -> *mut c_char {
    let (Some(output), Some(planned)) = (input_text(output), input_text(planned)) else {
        return ptr::null_mut();
    };
    let Ok(planned) = serde_json::from_str::<Vec<String>>(&planned) else {
        return ptr::null_mut();
    };
    let mut state = HashMap::new();
    let mut errors = HashMap::<String, Vec<String>>::new();
    let mut old = HashMap::<String, Vec<(String, String)>>::new();
    let mut current = None::<String>;
    for raw in output.lines() {
        let line = raw.trim_end_matches('\r');
        let fields = line.split('|').collect::<Vec<_>>();
        if fields.len() >= 3 && fields[0] == "@@STACK" {
            current = Some(fields[1].to_owned());
            state.insert(
                fields[1].to_owned(),
                match fields[2] {
                    "ok" => "updated",
                    "fail" => "failed",
                    _ => "pending",
                }
                .to_owned(),
            );
        } else if fields.len() >= 4 && fields[0] == "@@OLD" {
            old.entry(fields[1].to_owned())
                .or_default()
                .push((fields[2].to_owned(), fields[3].to_owned()));
        } else if let Some(stack) = &current {
            if !line.trim().is_empty()
                && !line.starts_with("FAILED stacks")
                && state.get(stack).map(String::as_str) != Some("updated")
            {
                let list = errors.entry(stack.clone()).or_default();
                list.push(line.trim().to_owned());
                if list.len() > 6 {
                    list.remove(0);
                }
            }
        }
    }
    let mut stacks = Vec::new();
    for name in planned {
        let stack_state = state
            .get(&name)
            .cloned()
            .unwrap_or_else(|| "not_run".to_owned());
        let error = if stack_state == "failed" {
            errors
                .get(&name)
                .map(|items| {
                    items
                        .iter()
                        .rev()
                        .take(3)
                        .rev()
                        .cloned()
                        .collect::<Vec<_>>()
                        .join("\n")
                })
                .unwrap_or_default()
        } else {
            String::new()
        };
        let old_images = old
            .get(&name)
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .map(|(image, id)| json!({"image": image, "old_id": id}))
            .collect::<Vec<_>>();
        stacks.push(
            json!({"stack": name, "state": stack_state, "error": error, "old_images": old_images}),
        );
    }
    let failed = stacks
        .iter()
        .filter(|item| item["state"] == "failed")
        .count();
    let updated = stacks
        .iter()
        .filter(|item| item["state"] == "updated")
        .count();
    let outcome = if failed == 0 {
        "success"
    } else if updated > 0 {
        "partial"
    } else {
        "failed"
    };
    return_text(&json!({"outcome": outcome, "stacks": stacks}).to_string())
}
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_container_stack_rollback(
    dir: *const c_char,
    old: *const c_char,
) -> *mut c_char {
    let (Some(dir), Some(old)) = (input_text(dir), input_text(old)) else {
        return ptr::null_mut();
    };
    let Ok(items) = serde_json::from_str::<Vec<Value>>(&old) else {
        return ptr::null_mut();
    };
    let mut script = String::from("E=docker; command -v docker >/dev/null 2>&1 || E=podman\n");
    let mut seen = HashSet::new();
    for item in &items {
        let image = item["image"].as_str().unwrap_or("");
        let id = item["old_id"].as_str().unwrap_or("");
        if seen.insert((image, id)) && !image.is_empty() && !id.is_empty() && !image.chars().any(char::is_control) {
            script.push_str(&format!(
                "$E image inspect {} >/dev/null 2>&1 && $E tag {} {}\n",
                super::shell_quote(id),
                super::shell_quote(id),
                super::shell_quote(image)
            ));
        }
    }
    script.push_str(&format!(
        "cd {} && $E compose up -d --force-recreate\n",
        super::shell_quote(&dir)
    ));
    return_text(&script)
}
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_container_update_script(images: *const c_char) -> *mut c_char {
    let Some(images) = input_text(images) else {
        return ptr::null_mut();
    };
    let Ok(images) = serde_json::from_str::<Vec<String>>(&images) else {
        return ptr::null_mut();
    };
    let mut script = String::from("E=docker; command -v docker >/dev/null 2>&1 || E=podman\n");
    let mut seen = HashSet::new();
    for image in images.into_iter().take(40) {
        if seen.insert(image.clone())
            && !image.is_empty()
            && !image.chars().any(char::is_control)
            && !image.starts_with('-')
        {
            let q = super::shell_quote(&image);
            script.push_str(&format!("d=$(timeout 20 $E buildx imagetools inspect {q} 2>/dev/null </dev/null | awk '/^Digest:/{{print $2; exit}}')\n"));
            script.push_str(&format!("[ -z \"$d\" ] && command -v skopeo >/dev/null 2>&1 && d=$(timeout 20 skopeo inspect --format '{{{{.Digest}}}}' docker://{q} 2>/dev/null </dev/null)\n"));
            script.push_str(&format!("printf '@@U|%s|%s\\n' {q} \"$d\"\nsleep 0.3\n"));
        }
    }
    return_text(&script)
}
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_container_update_remote_parse(output: *const c_char) -> *mut c_char {
    let Some(output) = input_text(output) else {
        return ptr::null_mut();
    };
    let mut updates = Vec::new();
    let mut seen = HashSet::new();
    for line in output.lines() {
        let fields = line.trim_end_matches('\r').split('|').collect::<Vec<_>>();
        if fields.len() >= 3 && fields[0] == "@@U" && seen.insert(fields[1].to_owned()) {
            updates.push(json!({"image": fields[1], "digest": fields[2]}));
        }
    }
    return_text(&serde_json::to_string(&updates).unwrap_or_else(|_| "[]".to_owned()))
}
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_container_update_compare(
    remote: *const c_char,
    local: *const c_char,
) -> *mut c_char {
    let remote = input_text(remote).unwrap_or_default();
    let local = input_text(local).unwrap_or_else(|| "[]".to_owned());
    let Ok(local) = serde_json::from_str::<Vec<String>>(&local) else {
        return ptr::null_mut();
    };
    let remote = remote.trim();
    if remote.is_empty() || local.is_empty() {
        return return_text("unknown");
    }
    let up_to_date = local.iter().any(|digest| {
        digest
            .split_once('@')
            .map_or(digest.as_str(), |(_, hash)| hash)
            .eq_ignore_ascii_case(remote)
    });
    return_text(if up_to_date {
        "up_to_date"
    } else {
        "available"
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;

    fn call_text(
        function: unsafe extern "C" fn(*const c_char) -> *mut c_char,
        value: &str,
    ) -> String {
        let input = CString::new(value).unwrap();
        let pointer = unsafe { function(input.as_ptr()) };
        let text = if pointer.is_null() {
            String::new()
        } else {
            unsafe { CStr::from_ptr(pointer) }
                .to_string_lossy()
                .into_owned()
        };
        if !pointer.is_null() {
            unsafe { super::super::opsdesk_free_string(pointer) };
        }
        text
    }

    #[test]
    fn container_formats_and_inventory_marker() {
        assert_eq!(parse_bytes("236.9MiB"), 248_407_654);
        assert_eq!(parse_bytes("2MiB"), 2 * 1024 * 1024);
        assert_eq!(state_name("exited"), "exited");
        assert_eq!(health_name("unhealthy"), "unhealthy");

        let count_input = CString::new("@@engine docker\nrunning\nexited\n").unwrap();
        let count_pointer = opsdesk_container_count_parse(count_input.as_ptr());
        let count = unsafe { CStr::from_ptr(count_pointer) }.to_string_lossy();
        assert!(count.contains("\"running\":1"));
        assert!(count.contains("\"stopped\":1"));
        unsafe { super::super::opsdesk_free_string(count_pointer) };
    }

    #[test]
    fn inventory_scripts_use_lf_and_stdin_guards() {
        let pointer = opsdesk_container_inventory_script();
        let script = unsafe { CStr::from_ptr(pointer) }
            .to_string_lossy()
            .into_owned();
        assert!(!script.contains('\r'));
        assert!(script.contains("</dev/null"));
        // Double quotes, or the shell prints the variables instead of their values.
        assert!(script.contains("echo \"@@ENGINE|$E|$(id -un)|$(id -u)\""));
        assert!(script.contains("@@N|{{.Name}}"));
        unsafe { super::super::opsdesk_free_string(pointer) };
    }

    #[test]
    fn shortening_never_cuts_a_character_in_half() {
        let shorten = |text: &str, max| {
            let input = CString::new(text).unwrap();
            let pointer = opsdesk_container_middle_truncate(input.as_ptr(), max);
            let output = unsafe { CStr::from_ptr(pointer) }.to_string_lossy().into_owned();
            super::super::opsdesk_free_string(pointer);
            output
        };
        assert_eq!(shorten("日本語日本語日本語", 5), "日本…本語");
        assert_eq!(shorten("registry.example.com/team/app:1", 28), "registry.example.com/…/app:1");
        assert_eq!(call_text(opsdesk_container_short_id, "日本語日本語日本語日本語日本語"), "日本語日本語日本語日本語");
    }

    #[test]
    fn a_failed_query_is_never_an_empty_inventory() {
        for (line, kind) in [
            ("user is not in the sudoers file", "needs_elevation"),
            ("Is the docker daemon running?", "daemon_down"),
            ("daemon says no", "other"),
        ] {
            assert_eq!(classify_error(line), kind);
        }
    }

    #[test]
    fn inspect_json_pod_names_and_ports() {
        let input = CString::new(
            r#"[{"Id":"a","Name":"web","Image":"sha256:x","Pod":"pod1","RestartCount":0,"State":{"Status":"running"},"Config":{"Image":"nginx","Labels":{"com.docker.compose.service":"web"}},"HostConfig":{"RestartPolicy":{"Name":"always"}},"NetworkSettings":{"Ports":{"80/tcp":[{"HostIp":"","HostPort":"8080"}]},"Networks":{"bridge":{}}},"Mounts":[]}] "#,
        )
        .unwrap();
        let pods = CString::new(r#"{"pod1":"blog"}"#).unwrap();
        let pointer = opsdesk_container_parse_inspect(input.as_ptr(), pods.as_ptr());
        let output = unsafe { CStr::from_ptr(pointer) }.to_string_lossy();
        assert!(output.contains("\"project\":\"blog\""));
        assert!(output.contains("\"host_port\":8080"));
        unsafe { super::super::opsdesk_free_string(pointer) };
    }
}
