use super::containers_migration::{capped, int32, percent, plain_token};
use super::{input_text, return_text, shell_quote};
use regex::Regex;
use serde_json::{Value, json};
use std::collections::HashSet;
use std::ffi::c_char;
use std::os::raw::c_int;
use std::ptr;
use std::sync::LazyLock;

fn lf(value: &str) -> String {
    value.replace("\r\n", "\n").replace('\r', "\n")
}

/// Like `plain_token`, but also refuses a leading `-` (an option in disguise).
fn token(value: &str) -> Option<String> {
    plain_token(value).filter(|value| !value.starts_with('-')).map(str::to_owned)
}

/// Letters, digits and `._-:@/` only, for unit names.
fn strict_token(value: &str) -> Option<String> {
    token(value).filter(|value| {
        value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':' | '@' | '/'))
    })
}

fn tagged_lines(output: &str) -> impl Iterator<Item = Vec<&str>> {
    capped(output, 4_000_000)
        .lines()
        .map(|line| line.trim_end_matches('\r'))
        .filter(|line| line.starts_with("@@"))
        .take(20_000)
        .map(|line| line.split('|').collect())
}

const OVERVIEW_SCRIPT: &str = r##"docker system df --format '@@DF|{{.Type}}|{{.TotalCount}}|{{.Active}}|{{.Size}}|{{.Reclaimable}}' 2>/dev/null
docker stats --no-stream --format '@@STAT|{{.Name}}|{{.CPUPerc}}|{{.MemUsage}}|{{.MemPerc}}|{{.NetIO}}|{{.BlockIO}}' 2>/dev/null
docker volume ls --format '@@VOL|{{.Name}}|{{.Driver}}' 2>/dev/null
docker volume ls -q -f dangling=true 2>/dev/null | sed 's/^/@@DANGLING|/'
docker images --format '@@IMG|{{.Repository}}|{{.Tag}}|{{.ID}}|{{.Size}}|{{.CreatedSince}}' 2>/dev/null"##;

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_docker_depth_overview() -> *mut c_char {
    return_text(OVERVIEW_SCRIPT)
}

const STATS_SCRIPT: &str = r##"docker stats --no-stream --format '@@STAT|{{.Name}}|{{.CPUPerc}}|{{.MemUsage}}|{{.MemPerc}}|{{.NetIO}}|{{.BlockIO}}' 2>/dev/null"##;

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_docker_stats_only() -> *mut c_char {
    return_text(STATS_SCRIPT)
}

const UPDATE_CHECK_SCRIPT: &str = r##"command -v docker >/dev/null || exit 0
docker ps --format '{{.Names}}|{{.Image}}' | while IFS='|' read -r n i; do
  local_d=$(docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$i" 2>/dev/null </dev/null | sed 's/.*@//')
  if [ -z "$local_d" ]; then echo "@@UPD|$n|$i|unknown"; continue; fi
  remote_d=$(timeout 25 docker buildx imagetools inspect "$i" --format '{{.Manifest.Digest}}' 2>/dev/null </dev/null)
  if [ -z "$remote_d" ]; then echo "@@UPD|$n|$i|unknown"
  elif printf '%s\n' "$local_d" | grep -qx "$remote_d"; then echo "@@UPD|$n|$i|current"
  else echo "@@UPD|$n|$i|update"; fi
done"##;

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_docker_image_update_check() -> *mut c_char {
    return_text(UPDATE_CHECK_SCRIPT)
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_docker_prune(kind: c_int) -> *mut c_char {
    return_text(match kind {
        0 => "docker image prune -f 2>&1",
        1 => "docker container prune -f 2>&1",
        2 => "docker builder prune -f 2>&1",
        3 => "docker volume prune -f 2>&1",
        _ => "",
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_docker_prune_description(kind: c_int) -> *mut c_char {
    return_text(match kind {
        0 => "Removes untagged images that no container uses.",
        1 => "Removes every stopped container (their writable layers are lost).",
        2 => "Removes unused build cache. Safe, but the next build is slower.",
        3 => {
            "Permanently DELETES every volume not attached to a container, including data of stopped stacks. This cannot be undone."
        }
        _ => "",
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_docker_pull_image(input: *const c_char) -> *mut c_char {
    let Some(value) = input_text(input).and_then(|v| token(&v)) else {
        return ptr::null_mut();
    };
    return_text(&format!("docker pull {} 2>&1", shell_quote(&value)))
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_docker_volume_inspect(input: *const c_char) -> *mut c_char {
    let Some(value) = input_text(input).and_then(|v| token(&v)) else {
        return ptr::null_mut();
    };
    let q = shell_quote(&value);
    return_text(&format!(
        "docker volume inspect -- {q} 2>&1; echo; docker ps -a --filter volume={q} --format 'used by: {{{{.Names}}}} ({{{{.Status}}}})'"
    ))
}


fn parse_int(value: &str) -> i32 {
    int32(value).unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_docker_parse_overview(input: *const c_char) -> *mut c_char {
    let Some(output) = input_text(input) else {
        return ptr::null_mut();
    };
    let mut usage = Vec::new();
    let mut stats = Vec::new();
    let mut volumes = Vec::<(String, String)>::new();
    let mut dangling = HashSet::new();
    let mut images = Vec::new();
    for fields in tagged_lines(&output) {
        match fields.as_slice() {
            [tag, type_name, total, active, size, reclaimable, ..] if *tag == "@@DF" => {
                usage.push(json!({
                    "type": type_name,
                    "total": parse_int(total),
                    "active": parse_int(active),
                    "size": size,
                    "reclaimable": reclaimable,
                }));
            }
            [tag, name, cpu, mem_usage, mem_percent, net_io, block_io, ..] if *tag == "@@STAT" => {
                stats.push(json!({
                    "name": name,
                    "cpu_percent": percent(cpu),
                    "mem_usage": mem_usage,
                    "mem_percent": percent(mem_percent),
                    "net_io": net_io,
                    "block_io": block_io,
                }));
            }
            [tag, name, driver, ..] if *tag == "@@VOL" => {
                volumes.push(((*name).to_owned(), (*driver).to_owned()));
            }
            [tag, name, ..] if *tag == "@@DANGLING" => {
                dangling.insert((*name).to_owned());
            }
            [tag, repository, tag_name, id, size, age, ..] if *tag == "@@IMG" => {
                let is_dangling = *repository == "<none>" || *tag_name == "<none>";
                let display = if is_dangling {
                    (*id).to_owned()
                } else {
                    format!("{repository}:{tag_name}")
                };
                images.push(json!({
                    "repository": repository,
                    "tag": tag_name,
                    "id": id,
                    "size": size,
                    "age": age,
                    "is_dangling": is_dangling,
                    "display": display,
                }));
            }
            _ => {}
        }
    }
    stats.sort_by(|left, right| {
        right["cpu_percent"]
            .as_f64()
            .unwrap_or(0.0)
            .partial_cmp(&left["cpu_percent"].as_f64().unwrap_or(0.0))
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    let volumes = volumes
        .into_iter()
        .map(|(name, driver)| {
            json!({
                "name": name,
                "driver": driver,
                "dangling": dangling.contains(&name),
            })
        })
        .collect::<Vec<_>>();
    return_text(
        &json!({
            "usage": usage,
            "stats": stats,
            "volumes": volumes,
            "images": images,
        })
        .to_string(),
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_docker_parse_updates(input: *const c_char) -> *mut c_char {
    let Some(output) = input_text(input) else {
        return ptr::null_mut();
    };
    let mut updates = Vec::new();
    for fields in tagged_lines(&output) {
        if fields.len() >= 4 && fields[0] == "@@UPD" {
            updates.push(json!({
                "container": fields[1],
                "image": fields[2],
                "state": match fields[3] { "current" => "current", "update" => "update", _ => "unknown" },
            }));
        }
    }
    return_text(&serde_json::to_string(&updates).unwrap_or_else(|_| "[]".to_owned()))
}

fn compose_flags(stack: &str, config: &str) -> Option<String> {
    let stack = token(stack)?;
    plain_token(config)?;
    let mut files = Vec::new();
    for file in config
        .split(',')
        .map(str::trim)
        .filter(|file| !file.is_empty())
    {
        files.push(token(file)?);
    }
    if files.is_empty() {
        return None;
    }
    let first = &files[0];
    let dir = if let Some(slash) = first.rfind('/') {
        if slash == 0 { "/" } else { &first[..slash] }
    } else {
        "."
    };
    let file_args = files
        .iter()
        .map(|file| format!("-f {}", shell_quote(file)))
        .collect::<Vec<_>>()
        .join(" ");
    Some(format!(
        "-p {} --project-directory {} {file_args}",
        shell_quote(&stack),
        shell_quote(dir)
    ))
}

fn compose_simple(stack: *const c_char, config: *const c_char, verb: &str) -> *mut c_char {
    let (Some(stack), Some(config)) = (input_text(stack), input_text(config)) else {
        return ptr::null_mut();
    };
    let Some(flags) = compose_flags(&stack, &config) else {
        return ptr::null_mut();
    };
    return_text(&format!("docker compose {flags} {verb} 2>&1"))
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_docker_compose_flags(
    stack: *const c_char,
    config: *const c_char,
) -> *mut c_char {
    let (Some(stack), Some(config)) = (input_text(stack), input_text(config)) else {
        return ptr::null_mut();
    };
    match compose_flags(&stack, &config) {
        Some(flags) => return_text(&flags),
        None => ptr::null_mut(),
    }
}
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_docker_compose_up(
    stack: *const c_char,
    config: *const c_char,
) -> *mut c_char {
    compose_simple(stack, config, "up -d --remove-orphans")
}
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_docker_compose_down(
    stack: *const c_char,
    config: *const c_char,
) -> *mut c_char {
    compose_simple(stack, config, "down --remove-orphans")
}
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_docker_compose_pull(
    stack: *const c_char,
    config: *const c_char,
) -> *mut c_char {
    compose_simple(stack, config, "pull")
}
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_docker_compose_services(
    stack: *const c_char,
    config: *const c_char,
) -> *mut c_char {
    compose_simple(stack, config, "ps --services")
}
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_docker_compose_pull_recreate(
    stack: *const c_char,
    config: *const c_char,
) -> *mut c_char {
    let (Some(stack), Some(config)) = (input_text(stack), input_text(config)) else {
        return ptr::null_mut();
    };
    let Some(flags) = compose_flags(&stack, &config) else {
        return ptr::null_mut();
    };
    return_text(&format!(
        "docker compose {flags} pull 2>&1 && docker compose {flags} up -d --remove-orphans 2>&1"
    ))
}
/// No service means the whole stack; an empty name is a mistake and must not widen the action to it.
fn service_suffix(service: *const c_char) -> Option<String> {
    if service.is_null() {
        return Some(String::new());
    }
    let service = input_text(service)?;
    Some(format!(" {}", shell_quote(plain_token(&service)?)))
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_docker_compose_restart(
    stack: *const c_char,
    config: *const c_char,
    service: *const c_char,
) -> *mut c_char {
    let (Some(stack), Some(config)) = (input_text(stack), input_text(config)) else {
        return ptr::null_mut();
    };
    let Some(flags) = compose_flags(&stack, &config) else {
        return ptr::null_mut();
    };
    let Some(suffix) = service_suffix(service) else {
        return ptr::null_mut();
    };
    return_text(&format!("docker compose {flags} restart{suffix} 2>&1"))
}
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_docker_compose_logs(
    stack: *const c_char,
    config: *const c_char,
    service: *const c_char,
    tail: c_int,
) -> *mut c_char {
    let (Some(stack), Some(config)) = (input_text(stack), input_text(config)) else {
        return ptr::null_mut();
    };
    let Some(flags) = compose_flags(&stack, &config) else {
        return ptr::null_mut();
    };
    let Some(suffix) = service_suffix(service) else {
        return ptr::null_mut();
    };
    return_text(&format!(
        "docker compose {flags} logs --tail {}{suffix} 2>&1",
        tail.clamp(1, 2000)
    ))
}
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_docker_compose_config_check(
    staged: *const c_char,
    project: *const c_char,
) -> *mut c_char {
    let Some(staged) = input_text(staged).and_then(|value| token(&value)) else {
        return ptr::null_mut();
    };
    let dir = if project.is_null() {
        None
    } else {
        input_text(project)
    };
    let dir = match dir {
        Some(value) if !value.trim().is_empty() => token(&value),
        _ => Some(match staged.rfind('/') {
            Some(0) => "/".to_owned(),
            Some(index) => staged[..index].to_owned(),
            None => "/tmp".to_owned(),
        }),
    };
    let Some(dir) = dir else {
        return ptr::null_mut();
    };
    return_text(&format!(
        "docker compose --project-directory {} -f {} config -q 2>&1",
        shell_quote(&dir),
        shell_quote(&staged)
    ))
}

fn container_name(input: *const c_char) -> Option<String> {
    input_text(input).and_then(|value| token(&value))
}
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_docker_container_inspect(input: *const c_char) -> *mut c_char {
    let Some(value) = container_name(input) else {
        return ptr::null_mut();
    };
    return_text(&format!("docker inspect {} 2>&1", shell_quote(&value)))
}
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_docker_container_env(input: *const c_char) -> *mut c_char {
    let Some(value) = container_name(input) else {
        return ptr::null_mut();
    };
    return_text(&format!(
        "docker inspect --format '{{{{range .Config.Env}}}}{{{{println .}}}}{{{{end}}}}' -- {} 2>&1",
        shell_quote(&value)
    ))
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_docker_compose_mask_env(input: *const c_char) -> *mut c_char {
    let Some(text) = input_text(input) else {
        return ptr::null_mut();
    };
    let mut lines = Vec::new();
    for line in text.replace("\r\n", "\n").split('\n') {
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            lines.push(line.to_owned());
        } else if let Some(eq) = line.find('=').filter(|eq| *eq > 0) {
            lines.push(format!("{}=••••••••", &line[..eq]));
        } else {
            lines.push(line.to_owned());
        }
    }
    return_text(&lines.join("\n"))
}
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_docker_compose_exceeds_limit(input: *const c_char) -> c_int {
    let Some(text) = input_text(input) else {
        return 0;
    };
    c_int::from(text.len() > 262144)
}
fn qbash(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_docker_compose_install_private(
    staged: *const c_char,
    dest: *const c_char,
) -> *mut c_char {
    let (Some(staged), Some(dest)) = (input_text(staged), input_text(dest)) else {
        return ptr::null_mut();
    };
    let staged = qbash(&staged);
    let dest = qbash(&dest);
    return_text(&format!(
        "[ ! -L {dest} ] && mv -f -- {staged} {dest} && chmod 600 -- {dest} || {{ rm -f -- {staged}; exit 1; }}"
    ))
}
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_docker_compose_rollback(
    compose: *const c_char,
    env: *const c_char,
) -> *mut c_char {
    let (Some(compose), Some(env)) = (input_text(compose), input_text(env)) else {
        return ptr::null_mut();
    };
    let swap = |file: &str| {
        let q = qbash(file);
        format!(
            "f={q}; b=\"$f.bak\"; if [ -f \"$b\" ]; then t=\"$f.swap.$$\"; if [ -e \"$f\" ]; then mv -f -- \"$f\" \"$t\" || exit 1; fi; mv -f -- \"$b\" \"$f\" || exit 1; if [ -e \"$t\" ]; then mv -f -- \"$t\" \"$b\" || exit 1; fi; echo \"Rolled back $f\"; n=$((n+1)); fi"
        )
    };
    return_text(&format!(
        "n=0; {}; {}; if [ \"$n\" -eq 0 ]; then echo 'No .bak backups found.' >&2; exit 1; fi",
        swap(&compose),
        swap(&env)
    ))
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_docker_forensics_inspect(
    container: *const c_char,
    json_text: *const c_char,
) -> *mut c_char {
    let (Some(container), Some(json_text)) = (input_text(container), input_text(json_text)) else {
        return ptr::null_mut();
    };
    if json_text.len() > 8_000_000 {
        return ptr::null_mut();
    }
    let Ok(root) = serde_json::from_str::<Value>(&json_text) else {
        return ptr::null_mut();
    };
    let Some(first) = root.as_array().and_then(|array| array.first()) else {
        return ptr::null_mut();
    };
    let Some(state) = first.get("State").and_then(Value::as_object) else {
        return ptr::null_mut();
    };
    let exit = state
        .get("ExitCode")
        .and_then(|value| match value {
            Value::String(text) => int32(text),
            number => number.as_i64().and_then(|value| i32::try_from(value).ok()),
        })
        .unwrap_or(0);
    let oom = state
        .get("OOMKilled")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let finished = state
        .get("FinishedAt")
        .and_then(Value::as_str)
        .unwrap_or("");
    let error = state.get("Error").and_then(Value::as_str).unwrap_or("");
    let mut health_status = String::new();
    let mut log = Vec::new();
    if let Some(health) = state.get("Health").and_then(Value::as_object) {
        health_status = health
            .get("Status")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        if let Some(items) = health.get("Log").and_then(Value::as_array) {
            for item in items {
                if let Some(output) = item.get("Output").and_then(Value::as_str) {
                    log.push(output.chars().take(4000).collect::<String>());
                }
            }
        }
    }
    let start = log.len().saturating_sub(5);
    let log = log[start..].to_vec();
    return_text(
        &json!({
            "name": container,
            "exit_code": exit,
            "oom_killed": oom,
            "error": error,
            "finished_at": finished,
            "health_status": health_status,
            "health_log": log,
        })
        .to_string(),
    )
}
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_docker_forensics_env_masked(input: *const c_char) -> *mut c_char {
    let Some(output) = input_text(input) else {
        return ptr::null_mut();
    };
    let mut values = Vec::new();
    for line in output.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(eq) = line.find('=') {
            let name = line[..eq].trim();
            if name.is_empty() {
                continue;
            }
            let value = if line[eq + 1..].is_empty() { "" } else { "***" };
            values.push(json!({"name": name, "value": value}));
        } else {
            values.push(json!({"name": line, "value": ""}));
        }
    }
    return_text(&serde_json::to_string(&values).unwrap_or_else(|_| "[]".to_owned()))
}
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_docker_forensics_services(input: *const c_char) -> *mut c_char {
    let Some(output) = input_text(input) else {
        return ptr::null_mut();
    };
    let services = output
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>();
    return_text(&serde_json::to_string(&services).unwrap_or_else(|_| "[]".to_owned()))
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_docker_crash_summary(input: *const c_char) -> *mut c_char {
    let Some(json_text) = input_text(input) else {
        return ptr::null_mut();
    };
    let Ok(report) = serde_json::from_str::<Value>(&json_text) else {
        return ptr::null_mut();
    };
    let exit = report["exit_code"].as_i64().unwrap_or(0) as i32;
    let oom = report["oom_killed"].as_bool().unwrap_or(false);
    let health = report["health_status"].as_str().unwrap_or("");
    let finished = report["finished_at"].as_str().unwrap_or("");
    let mut suffix = String::new();
    if !health.trim().is_empty() {
        suffix.push_str(&format!(" Health: {health}."));
    }
    if !finished.trim().is_empty() && !finished.starts_with("0001-01-01") {
        suffix.push_str(&format!(" Finished at {finished}."));
    }
    let base = if oom {
        format!(
            "Killed by out-of-memory (OOMKilled, exit {exit}). The container exceeded its memory limit — raise the limit or fix the leak."
        )
    } else {
        match exit {
            137 => "Exit 137: SIGKILL (often OOM or docker kill — check host dmesg for the OOM-killer).".to_owned(),
            143 => "Exit 143: SIGTERM (orderly stop — redeploy, scale-down, or docker stop).".to_owned(),
            1 => "Exit 1: app error — check logs (docker logs) for the exception.".to_owned(),
            0 => "Exited cleanly (code 0).".to_owned(),
            125 => "Exit 125: the container engine itself failed (bad run option, port clash or missing image).".to_owned(),
            126 => "Exit 126: command found but not executable (permissions or wrong architecture).".to_owned(),
            127 => "Exit 127: command not found (wrong entrypoint/CMD or missing binary in the image).".to_owned(),
            134 => "Exit 134: SIGABRT (abort/assertion failure in the app or a native library).".to_owned(),
            139 => "Exit 139: SIGSEGV (segmentation fault — native crash, often a bad library or architecture).".to_owned(),
            255 => "Exit 255: exit status out of range, usually a fatal error in the entrypoint script.".to_owned(),
            129..=159 => format!("Exit {exit}: terminated by signal {}.", exit - 128),
            _ => format!("Exit {exit}: abnormal termination — check logs and health status."),
        }
    };
    return_text(&format!("{base}{suffix}"))
}

fn quadlet_spec(input: &str) -> Option<Value> {
    serde_json::from_str::<Value>(input).ok()
}
fn quadlet_pattern(pattern: &str) -> Regex {
    Regex::new(pattern).expect("constant pattern")
}
static QUADLET_NAME: LazyLock<Regex> =
    LazyLock::new(|| quadlet_pattern(r"^[a-z0-9][a-z0-9_.-]{0,62}$"));
static QUADLET_IMAGE: LazyLock<Regex> =
    LazyLock::new(|| quadlet_pattern(r"^[A-Za-z0-9][A-Za-z0-9._\-/:@]{0,254}$"));
static QUADLET_PORT: LazyLock<Regex> = LazyLock::new(|| {
    quadlet_pattern(r"^([0-9]{1,3}(\.[0-9]{1,3}){3}:)?[0-9]{1,5}:[0-9]{1,5}(/(tcp|udp))?$")
});
static QUADLET_VOLUME: LazyLock<Regex> = LazyLock::new(|| {
    quadlet_pattern(
        r"^(/[A-Za-z0-9._\-/]*|[A-Za-z0-9][A-Za-z0-9_.-]*):/[A-Za-z0-9._\-/]*(:[a-zA-Z,]+)?$",
    )
});
static QUADLET_ENV: LazyLock<Regex> =
    LazyLock::new(|| quadlet_pattern(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$"));

/// Why a unit cannot be written, in words for the person filling in the form.
fn quadlet_problem(spec: &Value) -> Option<String> {
    let text = |value: &Value| value.as_str().unwrap_or("").to_owned();
    let items = |field: &str| spec[field].as_array().cloned().unwrap_or_default();
    if !QUADLET_NAME.is_match(&text(&spec["name"])) {
        return Some("Name must be lowercase letters, digits, '_', '.', '-' (max 63).".to_owned());
    }
    if !QUADLET_IMAGE.is_match(&text(&spec["image"])) {
        return Some("Image reference has invalid characters.".to_owned());
    }
    for port in items("ports").iter().map(text) {
        if !QUADLET_PORT.is_match(&port) {
            return Some(format!("Invalid port mapping '{port}' (use [ip:]host:container[/proto])."));
        }
    }
    for volume in items("volumes").iter().map(text) {
        if !QUADLET_VOLUME.is_match(&volume) || volume.contains("..") {
            return Some(format!("Invalid volume '{volume}' (use /host/path:/ctr/path[:opts] or name:/ctr/path)."));
        }
    }
    for item in items("env") {
        let (key, value) = (text(&item["key"]), text(&item["value"]));
        if !QUADLET_ENV.is_match(&key) {
            return Some(format!("Invalid environment name '{key}'."));
        }
        if value.contains(['\n', '\r', '\0']) {
            return Some(format!("Environment value for {key} contains a line break."));
        }
        // systemd expands % specifiers and $ variables; refuse rather than guess the escaping.
        if value.contains(['%', '$']) {
            return Some(format!("Environment value for {key} contains '%' or '$', which systemd would expand. Set it in the image or an EnvironmentFile instead."));
        }
    }
    None
}

/// The problem with a unit, or null when it is fine.
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_docker_quadlet_problem(input: *const c_char) -> *mut c_char {
    let problem = match input_text(input).and_then(|text| quadlet_spec(&text)) {
        Some(spec) => quadlet_problem(&spec),
        None => Some("Quadlet specification is invalid.".to_owned()),
    };
    problem.map_or(ptr::null_mut(), |problem| return_text(&problem))
}
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_docker_quadlet_render(input: *const c_char) -> *mut c_char {
    let Some(input) = input_text(input) else {
        return ptr::null_mut();
    };
    let Some(spec) = quadlet_spec(&input) else {
        return ptr::null_mut();
    };
    if quadlet_problem(&spec).is_some() {
        return ptr::null_mut();
    }
    let name = spec["name"].as_str().unwrap_or("");
    let image = spec["image"].as_str().unwrap_or("");
    let rootless = spec["rootless"].as_bool().unwrap_or(false);
    let mut output = format!(
        "[Unit]\nDescription={name} (managed by OpsDesk)\nAfter=network-online.target\nWants=network-online.target\n\n[Container]\nImage={image}\nContainerName={name}\n"
    );
    if let Some(ports) = spec["ports"].as_array() {
        for port in ports.iter().filter_map(Value::as_str) {
            output.push_str(&format!("PublishPort={port}\n"));
        }
    }
    if let Some(volumes) = spec["volumes"].as_array() {
        for volume in volumes.iter().filter_map(Value::as_str) {
            output.push_str(&format!("Volume={volume}\n"));
        }
    }
    if let Some(env) = spec["env"].as_array() {
        for item in env {
            let key = item["key"].as_str().unwrap_or("");
            let value = item["value"]
                .as_str()
                .unwrap_or("")
                .replace('\\', "\\\\")
                .replace('"', "\\\"");
            output.push_str(&format!("Environment=\"{key}={value}\"\n"));
        }
    }
    if spec["auto_update"].as_bool().unwrap_or(true) {
        output.push_str("AutoUpdate=registry\n");
    }
    let restart = match spec["restart"].as_str().unwrap_or("always") {
        "no" => "no",
        "on-failure" => "on-failure",
        _ => "always",
    };
    output.push_str(&format!(
        "\n[Service]\nRestart={restart}\nTimeoutStartSec=300\n\n"
    ));
    output.push_str(&format!(
        "[Install]\nWantedBy={}\n",
        if rootless {
            "default.target"
        } else {
            "multi-user.target"
        }
    ));
    return_text(&lf(&output))
}
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_docker_quadlet_validate(
    staged: *const c_char,
    name: *const c_char,
    rootless: c_int,
) -> *mut c_char {
    let (Some(staged), Some(name)) = (input_text(staged), input_text(name)) else {
        return ptr::null_mut();
    };
    let spec = json!({"name":name,"image":"x","rootless":rootless==1,"ports":[],"volumes":[],"env":[],"restart":"always","auto_update":true});
    if quadlet_problem(&spec).is_some() {
        return ptr::null_mut();
    }
    let q = shell_quote(&staged);
    let find = "g=''; for c in /usr/libexec/podman/quadlet /usr/lib/podman/quadlet /usr/lib/systemd/system-generators/podman-system-generator; do [ -x \"$c\" ] && { g=$c; break; }; done; ";
    let suffix = if rootless == 1 {
        " -dryrun -user"
    } else {
        " -dryrun"
    };
    return_text(&format!(
        "{find}[ -n \"$g\" ] || {{ echo 'Quadlet generator not found - Podman 4.4+ is required.'; exit 3; }}; d=$(mktemp -d) && trap 'rm -rf \"$d\"' EXIT && cp -- {q} \"$d/{name}.container\" && QUADLET_UNIT_DIRS=\"$d\" \"$g\"{suffix} 2>&1"
    ))
}
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_docker_quadlet_action(
    unit: *const c_char,
    verb: *const c_char,
    rootless: c_int,
) -> *mut c_char {
    let (Some(unit), Some(verb)) = (input_text(unit), input_text(verb)) else {
        return ptr::null_mut();
    };
    let Some(unit) = strict_token(&unit) else {
        return ptr::null_mut();
    };
    if verb != "start" && verb != "stop" && verb != "restart" && verb != "status" {
        return ptr::null_mut();
    }
    let ctl = if rootless == 1 {
        "export XDG_RUNTIME_DIR=\"${XDG_RUNTIME_DIR:-/run/user/$(id -u)}\"; systemctl --user"
    } else {
        "systemctl"
    };
    let u = shell_quote(&unit);
    let script = if verb == "status" {
        format!("{ctl} --no-pager status {u} 2>&1 | head -n 40")
    } else {
        format!("{ctl} {verb} {u} 2>&1 && {ctl} is-active {u} 2>&1")
    };
    return_text(&script)
}
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_docker_quadlet_logs(unit: *const c_char, rootless: c_int) -> *mut c_char {
    let Some(unit) = input_text(unit).and_then(|v| strict_token(&v)) else {
        return ptr::null_mut();
    };
    let prefix = if rootless == 1 {
        "export XDG_RUNTIME_DIR=\"${XDG_RUNTIME_DIR:-/run/user/$(id -u)}\"; journalctl --user"
    } else {
        "journalctl"
    };
    return_text(&format!(
        "{prefix} -u {} -n 200 --no-pager 2>&1",
        shell_quote(&unit)
    ))
}
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_docker_quadlet_install(
    staged: *const c_char,
    spec_json: *const c_char,
    start: c_int,
) -> *mut c_char {
    let (Some(staged), Some(spec_json)) = (input_text(staged), input_text(spec_json)) else {
        return ptr::null_mut();
    };
    let Some(spec) = quadlet_spec(&spec_json) else {
        return ptr::null_mut();
    };
    if quadlet_problem(&spec).is_some() {
        return ptr::null_mut();
    }
    let name = spec["name"].as_str().unwrap_or("");
    let rootless = spec["rootless"].as_bool().unwrap_or(false);
    let staged = shell_quote(&staged);
    let dir = if rootless {
        "\"$HOME/.config/containers/systemd\"".to_owned()
    } else {
        shell_quote("/etc/containers/systemd")
    };
    let dest = if rootless {
        format!("\"$HOME/.config/containers/systemd/{name}.container\"")
    } else {
        format!("{dir}/{name}.container")
    };
    let unit = shell_quote(&format!("{name}.service"));
    let ctl = if rootless {
        "export XDG_RUNTIME_DIR=\"${XDG_RUNTIME_DIR:-/run/user/$(id -u)}\"; systemctl --user"
    } else {
        "systemctl"
    };
    let mut script = format!(
        "set -e; mkdir -p {dir}; if [ -e {dest} ]; then echo 'A unit named {name} already exists - refusing to overwrite.'; rm -f -- {staged}; exit 4; fi; install -m 0600 -- {staged} {dest}; rm -f -- {staged}; {ctl} daemon-reload;"
    );
    if start == 1 {
        script.push_str(&format!(
            " {ctl} start {unit}; {ctl} --no-pager status {unit} 2>&1 | head -n 12"
        ));
    } else {
        script.push_str(&format!(" echo 'Installed {name}.container'"));
    }
    return_text(&lf(&script))
}

const TOPOLOGY_SCRIPT: &str = r##"OPSDESK_ENGINE=docker; if ! command -v docker >/dev/null 2>&1 && command -v podman >/dev/null 2>&1; then docker() { podman "$@"; }; OPSDESK_ENGINE=podman; fi; p=0; command -v podman >/dev/null 2>&1 && p=1
echo "@@ENGINE|${OPSDESK_ENGINE:-docker}|$p|$(id -un)|$(id -u)"
if command -v docker >/dev/null 2>&1; then
  docker ps -a -q --filter status=exited --filter status=dead --filter status=restarting 2>/dev/null | head -n 60 | while read -r id; do
    docker inspect --format '@@CRASH|{{.Name}}|{{.Config.Image}}|{{.State.Status}}|{{.State.ExitCode}}|{{.State.OOMKilled}}|{{.State.FinishedAt}}|{{.RestartCount}}|{{json .State}}' "$id" 2>/dev/null </dev/null
  done
  if [ "${OPSDESK_ENGINE:-docker}" = podman ]; then
    nfmt='@@NET|{{.Name}}|{{.Driver}}||{{range .Subnets}}{{.Subnet}} {{end}}|0'
  else
    nfmt='@@NET|{{.Name}}|{{.Driver}}|{{.Scope}}|{{range .IPAM.Config}}{{.Subnet}} {{end}}|{{len .Containers}}'
  fi
  docker network ls -q 2>/dev/null | while read -r id; do
    docker network inspect --format "$nfmt" "$id" 2>/dev/null </dev/null
  done
fi
ip -o -4 route show 2>/dev/null | awk '$1 ~ "/" && $3 !~ /^(docker|br-|veth|cni|podman)/ {print "@@HOSTNET|"$1"|"$3}'
seen=""
for f in "$HOME/.docker/config.json" /root/.docker/config.json "${XDG_RUNTIME_DIR:-/nonexistent}/containers/auth.json" "$HOME/.config/containers/auth.json" /run/containers/0/auth.json; do
  [ -r "$f" ] || continue
  case " $seen " in *" $f "*) continue;; esac
  seen="$seen $f"
  echo "@@REGFILE|$f"
  tr -d '\n\r' < "$f" | sed -E 's/("(auth|Auth|identitytoken|registrytoken|password|Password|username|Username|email|Email)"[[:space:]]*:[[:space:]]*)"([^"\\]|\\.)*"/\1"x"/g' | sed 's/^/@@REGJSON|/'
  echo
done
q_scan() {
  [ -d "$2" ] || return 0
  find "$2" -maxdepth 2 -type f \( -name '*.container' -o -name '*.volume' -o -name '*.network' -o -name '*.pod' -o -name '*.kube' \) 2>/dev/null | head -n 80 | while read -r f; do
    b=$(basename "$f"); n="${b%.*}"; e="${b##*.}"
    case "$e" in volume) u="$n-volume.service";; network) u="$n-network.service";; pod) u="$n-pod.service";; *) u="$n.service";; esac
    if [ "$1" = user ]; then s=$(systemctl --user is-active "$u" 2>/dev/null </dev/null); else s=$(systemctl is-active "$u" 2>/dev/null </dev/null); fi
    echo "@@QUADLET|$1|$f|$e|$u|${s:-unknown}"
  done
}
q_scan system /etc/containers/systemd
[ "$(id -u)" = 0 ] || q_scan user "$HOME/.config/containers/systemd"
echo "@@LINGER|$(loginctl show-user "$(id -un)" -p Linger --value 2>/dev/null || echo unknown)""##;

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_docker_topology_scan() -> *mut c_char {
    return_text(TOPOLOGY_SCRIPT)
}

fn volume_name_ok(name: &str) -> bool {
    name.len() <= 128
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_docker_volume_browse(name: *const c_char) -> *mut c_char {
    let Some(name) = container_name(name) else {
        return ptr::null_mut();
    };
    if !volume_name_ok(&name) {
        return ptr::null_mut();
    }
    let q = shell_quote(&name);
    return_text(&format!(
        "mp=$(docker volume inspect --format '{{{{.Mountpoint}}}}' -- {q} 2>/dev/null); if [ -z \"$mp\" ] || [ ! -d \"$mp\" ]; then echo 'This volume has no local mountpoint (non-local driver or no access).' >&2; exit 1; fi; echo \"Mountpoint: $mp\"; timeout 20 du -sh -- \"$mp\" 2>/dev/null | cut -f1 | sed 's/^/Total size: /'; echo; if find \"$mp\" -maxdepth 0 -printf '' 2>/dev/null; then find \"$mp\" -mindepth 1 -maxdepth 3 -printf '%y %M %u:%g %10s %TY-%Tm-%Td %TH:%TM  %P\\n' 2>/dev/null | head -n 500; else ls -lAR -- \"$mp\" 2>/dev/null | head -n 500; fi; echo; echo '(first 500 entries, 3 levels deep)'"
    ))
}
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_docker_volume_export(
    name: *const c_char,
    dest: *const c_char,
) -> *mut c_char {
    let (Some(name), Some(dest)) = (input_text(name), input_text(dest)) else {
        return ptr::null_mut();
    };
    if !volume_name_ok(&name)
        || !dest.starts_with('/')
        || dest.contains("..")
    {
        return ptr::null_mut();
    }
    let q = shell_quote(&name);
    let dir = shell_quote(&dest);
    return_text(&format!(
        "umask 077; mp=$(docker volume inspect --format '{{{{.Mountpoint}}}}' -- {q} 2>/dev/null); if [ -z \"$mp\" ] || [ ! -d \"$mp\" ]; then echo 'This volume has no local mountpoint (non-local driver or no access).' >&2; exit 1; fi; dest={dir}; mkdir -p -- \"$dest\" || exit 1; ts=$(date +%Y%m%d-%H%M%S); if command -v zstd >/dev/null 2>&1; then out=\"$dest/{name}-$ts.tar.zst\"; tar -C \"$mp\" --zstd -cf \"$out.part\" . ; else out=\"$dest/{name}-$ts.tar.gz\"; tar -C \"$mp\" -czf \"$out.part\" . ; fi; rc=$?; if [ $rc -ne 0 ]; then rm -f -- \"$out.part\"; echo \"Export failed (tar exit $rc)\" >&2; exit $rc; fi; mv -- \"$out.part\" \"$out\" || exit 1; ls -lh -- \"$out\"; sha256sum -- \"$out\""
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;

    fn text(function: unsafe extern "C" fn(*const c_char) -> *mut c_char, value: &str) -> String {
        let input = CString::new(value).unwrap();
        let output = unsafe { function(input.as_ptr()) };
        let text = if output.is_null() {
            String::new()
        } else {
            unsafe { std::ffi::CStr::from_ptr(output) }
                .to_string_lossy()
                .into_owned()
        };
        if !output.is_null() {
            unsafe { super::super::opsdesk_free_string(output) };
        }
        text
    }

    fn no_arg_text(function: unsafe extern "C" fn() -> *mut c_char) -> String {
        let output = unsafe { function() };
        let text = if output.is_null() {
            String::new()
        } else {
            unsafe { std::ffi::CStr::from_ptr(output) }
                .to_string_lossy()
                .into_owned()
        };
        if !output.is_null() {
            unsafe { super::super::opsdesk_free_string(output) };
        }
        text
    }

    #[test]
    fn docker_scripts_are_lf_and_pull_is_quoted() {
        let overview = no_arg_text(opsdesk_docker_depth_overview);
        assert!(!overview.contains('\r'));
        let update = no_arg_text(opsdesk_docker_image_update_check);
        assert!(!update.contains('\r'));
        assert!(update.contains("echo \"@@UPD|$n|$i|update\""));
        let topology = no_arg_text(opsdesk_docker_topology_scan);
        assert!(!topology.contains('\r'));
        assert!(topology.contains("@@REGJSON|"));

        let image = CString::new("a/b:1").unwrap();
        let pull = opsdesk_docker_pull_image(image.as_ptr());
        let pull_text = unsafe { std::ffi::CStr::from_ptr(pull) }
            .to_string_lossy()
            .into_owned();
        assert_eq!(pull_text, "docker pull 'a/b:1' 2>&1");
        unsafe { super::super::opsdesk_free_string(pull) };
    }

    #[test]
    fn compose_pull_recreate_preserves_pull_before_up() {
        let stack = CString::new("web").unwrap();
        let config = CString::new("/srv/app/compose.yaml").unwrap();
        let result = opsdesk_docker_compose_pull_recreate(stack.as_ptr(), config.as_ptr());
        let text = unsafe { std::ffi::CStr::from_ptr(result) }
            .to_string_lossy()
            .into_owned();
        assert!(text.contains(" pull 2>&1 && docker compose "));
        assert!(text.contains(" up -d --remove-orphans 2>&1"));
        unsafe { super::super::opsdesk_free_string(result) };
    }

    #[test]
    fn compose_mask_env_hides_values_only() {
        let result = text(
            opsdesk_docker_compose_mask_env,
            "DB_PASS=s3cret\n# comment\nbare\n",
        );
        assert!(result.contains("DB_PASS=••••••••"));
        assert!(result.contains("# comment"));
        assert!(result.contains("bare"));
        assert!(!result.contains("s3cret"));
    }
}
