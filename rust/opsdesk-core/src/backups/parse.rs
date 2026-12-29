//! Reads what hosts, restic and borg print: timers, tools, snapshots, file listings and run status.

use serde_json::{Value, json};

use super::rules::{days, is_snapshot_path, schedule_days};
use super::{Failure, Result, items, text_of};
use crate::text::{cut, float, has_control, integer, ordinal, same, size, starts};
use crate::time::Moment;

fn rows(output: &str) -> impl Iterator<Item = &str> {
    output.split('\n').map(|line| line.trim_end_matches('\r'))
}

/// The fields after the tag, when there are exactly `count`; the last one keeps its separators.
fn fields<'a>(line: &'a str, tag: &str, count: usize) -> Option<Vec<&'a str>> {
    let fields: Vec<&str> = line.strip_prefix(tag)?.splitn(count, '|').collect();
    (fields.len() == count).then_some(fields)
}

/// `@seconds` as systemd prints it; anything else means "never".
fn unix(value: &str) -> Option<String> {
    let seconds = integer(value.trim().strip_prefix('@')?).filter(|seconds| *seconds > 0)?;
    Moment::from_unix(seconds).map(Moment::json)
}

fn timers(output: &str) -> Vec<Value> {
    let calendars: Vec<Vec<&str>> = rows(output).filter_map(|line| fields(line, "@@CALENDAR|", 2)).collect();
    let every = |timer: &str| {
        let calendar = calendars.iter().find(|f| f[0] == timer && !f[1].trim().is_empty())?;
        Some(days(schedule_days(calendar[1])))
    };
    let timer = |f: Vec<&str>| {
        json!({
            "timer": f[0], "service": f[1], "active": f[2] == "active", "next": unix(f[3]), "lastRun": unix(f[4]), "result": f[5],
            "exitStatus": integer(f[6]).and_then(|exit| i32::try_from(exit).ok()).unwrap_or(0),
            "running": matches!(f[7], "active" | "activating"), "description": f[8].trim(), "every": every(f[0]),
        })
    };
    rows(output).filter_map(|line| fields(line, "@@TIMER|", 9)).map(timer).collect()
}

pub fn timer_inventory(output: &str) -> Value {
    let version = rows(output).filter_map(|line| line.strip_prefix("@@RESTIC|")).last().map(str::trim);
    let version = version.filter(|version| !version.is_empty() && *version != "missing");
    json!({ "timers": timers(output), "resticVersion": version })
}

/// Parses JSON up to `depth` levels deep, optionally with commas before a closing bracket.
fn document(text: &str, trailing_commas: bool, depth: usize) -> Option<Value> {
    let (mut level, mut deepest) = (0usize, 0);
    let (mut quoted, mut escaped, mut previous) = (false, false, 0u8);
    let mut comma: Option<usize> = None;
    let mut dropped = Vec::new();
    for (index, byte) in text.bytes().enumerate() {
        if quoted {
            (quoted, escaped) = (escaped || byte != b'"', !escaped && byte == b'\\');
            continue;
        }
        match byte {
            b' ' | b'\t' | b'\r' | b'\n' => continue,
            b'"' => quoted = true,
            b'[' | b'{' => {
                level += 1;
                deepest = deepest.max(level);
            }
            b']' | b'}' => {
                level = level.saturating_sub(1);
                dropped.extend(comma);
            }
            _ => {}
        }
        comma = (byte == b',' && !matches!(previous, 0 | b',' | b'[' | b'{')).then_some(index);
        previous = byte;
    }
    if deepest > depth {
        return None;
    }
    if !trailing_commas || dropped.is_empty() {
        return serde_json::from_str(text).ok();
    }
    let mut clean = text.as_bytes().to_vec();
    dropped.into_iter().for_each(|index| clean[index] = b' ');
    serde_json::from_slice(&clean).ok()
}

fn strings<'a>(value: &'a Value, name: &str) -> Vec<&'a str> {
    items(value, name).iter().filter_map(Value::as_str).collect()
}

fn newest_first(mut found: Vec<(Moment, Value)>) -> Vec<Value> {
    found.sort_by_key(|(time, _)| std::cmp::Reverse(time.ticks));
    found.into_iter().map(|(_, value)| value).collect()
}

fn time_of(value: &Value) -> Moment {
    Moment::parse(text_of(value, "time")).unwrap_or(Moment::MIN)
}

/// `restic snapshots --json`, also after warning lines. The error carries restic's own message.
pub fn snapshots(output: &str) -> Result<Vec<Value>> {
    let trimmed = output.trim();
    if trimmed.is_empty() {
        return Err(Failure::operation("No output from restic."));
    }
    let mut start = 0;
    while start < output.len() {
        let end = output[start..].find('\n').map_or(output.len(), |at| start + at);
        let line = output[start..end].trim();
        if line == "null" {
            return Ok(Vec::new());
        }
        if line.starts_with('[')
            && let Some(Value::Array(found)) = document(&output[start..], true, 64)
        {
            let snapshot = |e: &Value| {
                let time = time_of(e);
                let value = json!({ "id": text_of(e, "id"), "time": time.json(), "host": text_of(e, "hostname"),
                    "paths": strings(e, "paths"), "tags": strings(e, "tags") });
                (time, value)
            };
            return Ok(newest_first(found.iter().filter(|e| e.is_object()).map(snapshot).collect()));
        }
        start = end + 1;
    }
    Err(Failure::operation(cut(trimmed, 300)))
}

/// `borg list --json`: one document with all archives, also after warning lines. Single lines are read as well.
pub fn borg_archives(output: &str) -> Vec<Value> {
    let starts = output.match_indices('{').map(|(at, _)| at).filter(|at| output[..*at].trim_end_matches([' ', '\t']).ends_with(['\n', '\r']) || *at == 0);
    let whole = starts.take(20).find_map(|at| {
        let end = output.rfind('}')?;
        document(output.get(at..=end)?, false, 64).filter(|root| root["archives"].is_array())
    });
    let archive = |e: Value| {
        let name = Some(text_of(&e, "archive")).filter(|name| !name.is_empty()).unwrap_or(text_of(&e, "name"));
        // Borg prints the server's local time without a zone. The names OpsDesk gives have the time in UTC.
        let stamp = name.rsplit('-').next().filter(|stamp| stamp.len() == 16 && stamp.is_ascii() && stamp.ends_with('Z'));
        let stamp = stamp.map(|s| format!("{}-{}-{}T{}:{}:{}Z", &s[..4], &s[4..6], &s[6..8], &s[9..11], &s[11..13], &s[13..15]));
        let time = stamp.and_then(|stamp| Moment::parse(&stamp)).unwrap_or_else(|| time_of(&e));
        (!name.is_empty()).then(|| (time, json!({ "id": name, "time": time.json(), "host": "", "paths": [], "tags": [] })))
    };
    newest_first(match whole {
        Some(root) => items(&root, "archives").iter().cloned().filter_map(archive).collect(),
        None => json_lines(output).filter_map(archive).collect(),
    })
}

fn json_lines(output: &str) -> impl Iterator<Item = Value> {
    output.split('\n').map(str::trim).filter(|line| line.starts_with('{')).filter_map(|line| document(line, false, 64))
}

/// One line of a status file. Scripts from before OpsDesk 2.2.9 wrote the repositories without quotes, so those are left out.
fn status_line(line: &str) -> Option<Value> {
    let line = line.trim();
    if !line.starts_with('{') || !line.ends_with('}') {
        return None;
    }
    let root = document(line, false, 64)
        .or_else(|| document(&format!("{}}}", line.split_once(",\"repositories\":")?.0), false, 64))
        .filter(|root| !text_of(root, "set").is_empty())?;
    let time = |name: &str| root[name].as_i64().filter(|seconds| *seconds > 0).and_then(Moment::from_unix).map(Moment::json);
    let repository = |e: &Value| json!({ "name": text_of(e, "name"), "ok": e["ok"] == true, "checked": e["checked"].as_bool() });
    let result = Some(text_of(&root, "result")).filter(|result| !result.is_empty()).unwrap_or("failed");
    Some(json!({ "set": root["set"], "startedUtc": time("started"), "finishedUtc": time("finished"), "result": result,
        "repositories": items(&root, "repositories").iter().map(repository).collect::<Vec<_>>() }))
}

/// The status of every set, from the output of `status_command`.
pub fn statuses(output: &str) -> Vec<Value> {
    output.lines().filter_map(status_line).collect()
}

/// The last complete line of a status file.
pub fn status(output: &str) -> Value {
    output.split('\n').rev().find_map(status_line).into()
}

/// Keeps the first of every value with the same key.
fn distinct_by(values: Vec<Value>, key: impl Fn(&Value) -> String) -> Vec<Value> {
    let mut seen = std::collections::HashSet::new();
    values.into_iter().filter(|value| seen.insert(key(value))).collect()
}

pub fn inventory(output: &str) -> Value {
    let (mut tools, mut configs, mut volumes, mut paths) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    let mut repositories: Vec<&str> = Vec::new();
    let mut legacy = Vec::new();
    let mut version = "";
    for line in rows(output) {
        if let Some(f) = fields(line, "@@TOOL|", 3) {
            tools.push(json!({ "name": f[0], "version": f[1], "path": f[2] }));
            if f[0] == "restic" && !f[1].is_empty() {
                version = f[1];
            }
        } else if let Some(f) = fields(line, "@@CONFIG|", 3) {
            let repository = f[2].trim();
            configs.push(json!({ "kind": f[0], "path": f[1], "repository": repository }));
            if !repository.is_empty() && !repositories.contains(&repository) {
                repositories.push(repository);
            }
        } else if let Some(f) = fields(line, "@@LEGACY|", 3) {
            let modified = float(f[2]).filter(|unix| *unix > 0.0).and_then(|unix| Moment::from_unix(unix as i64));
            if let Some(time) = modified {
                legacy.push((time, json!({ "path": f[0], "bytes": integer(f[1]).unwrap_or(0), "modifiedUtc": time.json() })));
            }
        } else if let Some(f) = fields(line, "@@VOLUME|", 3).filter(|f| !f[0].is_empty()) {
            volumes.push(json!({ "name": f[0], "bytes": integer(f[1]).unwrap_or(0).max(0), "mountpoint": f[2] }));
        } else if let Some(path) = line.strip_prefix("@@PATH|").map(str::trim) {
            if path.starts_with('/') && !has_control(path) {
                paths.push(json!({ "path": path }));
            }
        }
    }
    json!({
        "tools": tools,
        "configs": distinct_by(configs, |c| format!("{}|{}|{}", text_of(c, "kind"), text_of(c, "path"), text_of(c, "repository"))),
        "repositories": repositories,
        "legacyDumps": newest_first(legacy),
        "volumes": distinct_by(volumes, |v| text_of(v, "name").to_owned()),
        "paths": distinct_by(paths, |p| text_of(p, "path").to_owned()),
        "timers": timers(output),
        "resticVersion": version,
    })
}

/// One line for the page subtitle.
pub fn inventory_summary(inventory: &Value) -> String {
    let installed = |name: &str| {
        items(inventory, "tools").iter().any(|tool| {
            let path = text_of(tool, "path");
            text_of(tool, "name") == name && !path.is_empty() && !same(path, "missing")
        })
    };
    let configured = |kind: &str| installed(kind) || items(inventory, "configs").iter().any(|c| text_of(c, "kind") == kind);
    let version = text_of(inventory, "resticVersion");
    let version = if starts(version, "restic ") { &version["restic ".len()..] } else { version };
    let mut text = if installed("restic") { format!("restic {version}") } else { "restic missing".to_owned() };
    for (shown, name) in [(installed("borg"), "borg"), (configured("borgmatic"), "borgmatic"), (configured("resticprofile"), "resticprofile")] {
        if shown {
            text += &format!(" · {name}");
        }
    }
    for (name, label) in [("legacyDumps", "legacy dump(s)"), ("timers", "timer(s)")] {
        if !items(inventory, name).is_empty() {
            text += &format!(" · {} {label}", items(inventory, name).len());
        }
    }
    text
}

struct Node {
    kind: &'static str,
    path: String,
    size: i64,
}

impl Node {
    fn parse(line: &str) -> Option<Node> {
        if !line.starts_with('{') {
            return None;
        }
        let root = document(line, true, 8)?;
        if root.get("struct_type").is_some_and(|kind| kind != "node") {
            return None;
        }
        let kind = match text_of(&root, "type") {
            "struct" | "dir" => "Struct",
            "file" => "File",
            "symlink" => "Symlink",
            _ => return None,
        };
        let path = text_of(&root, "path");
        let size = match root.get("size") {
            Some(size) => size.as_i64().filter(|size| *size >= 0)?,
            None if kind == "Struct" => 0,
            None => return None,
        };
        is_snapshot_path(path).then(|| Node { kind, path: path.to_owned(), size })
    }
    fn is_file(&self) -> bool {
        self.kind == "File"
    }
}

struct Limits {
    nodes: i64,
    input: i64,
    files: i64,
}

struct Tree {
    nodes: Vec<Node>,
    truncated: bool,
    file_bytes: i64,
    ignored: usize,
}

fn read_tree(output: &str, limits: &Limits) -> Tree {
    let within = output.floor_char_boundary(usize::try_from(limits.input).unwrap_or(usize::MAX).min(output.len()));
    let mut tree = Tree { nodes: Vec::new(), truncated: within < output.len(), file_bytes: 0, ignored: 0 };
    let mut lines = output[..within].split('\n').map(str::trim).filter(|line| !line.is_empty());
    while (tree.nodes.len() as i64) < limits.nodes {
        let Some(line) = lines.next() else { return tree };
        let Some(node) = Node::parse(line) else {
            tree.ignored += 1;
            continue;
        };
        if node.is_file() {
            if node.size > limits.files - tree.file_bytes {
                tree.truncated = true;
                return tree;
            }
            tree.file_bytes += node.size;
        }
        tree.nodes.push(node);
    }
    // Reaching the limit only cuts something off when another complete node follows.
    tree.truncated = tree.truncated || lines.any(|line| Node::parse(line).is_some());
    tree
}

/// The last part of the path, indented by its depth.
fn indented(path: &str) -> String {
    let depth = path.matches('/').count().min(12);
    format!("{}{}", "  ".repeat(depth), path.rsplit('/').next().unwrap_or(""))
}

/// A file listing of either engine as indented lines for the browse dialog.
pub fn tree_lines(engine: &str, output: &str) -> Vec<String> {
    if engine == "Restic" {
        let limits = Limits { nodes: 10_000, input: 8 * 1024 * 1024, files: 64 * 1024 * 1024 * 1024 };
        let mut seen = std::collections::HashSet::new();
        let normal = |path: &str| path.replace('\\', "/").trim_start_matches('/').to_owned();
        let mut nodes = read_tree(output, &limits).nodes;
        nodes.retain(|node| seen.insert(normal(&node.path)));
        nodes.sort_by(|a, b| ordinal(&a.path, &b.path));
        let line = |node: &Node| {
            let end = if node.is_file() { format!("  ({})", size(node.size)) } else { "/".to_owned() };
            indented(&normal(&node.path)) + &end
        };
        return nodes.iter().map(line).collect();
    }
    let line = |e: Value| {
        let path = text_of(&e, "path");
        let folder = text_of(&e, "type") == "d" || path.ends_with('/');
        let end = if folder { "/".to_owned() } else { format!("  ({})", size(e["size"].as_i64().unwrap_or(0))) };
        (!path.is_empty()).then(|| indented(path) + &end)
    };
    let mut lines: Vec<String> = json_lines(output).filter_map(line).collect();
    lines.sort_by(|a, b| ordinal(a, b));
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commas_and_depth_follow_the_options() {
        assert!(document("[1, ]", true, 64).is_some() && document("[1,]", false, 64).is_none());
        assert!(document("[,]", true, 64).is_none() && document("[1,,]", true, 64).is_none());
        assert_eq!(document(r#"{"a":",]\"",}"#, true, 1).unwrap()["a"], ",]\"");
        assert!(document("[[1]]", true, 1).is_none() && document("]", true, 1).is_none());
    }

    #[test]
    fn snapshots_after_warnings() {
        let found = snapshots("warning\n[{\"id\":\"a\",\"time\":\"2026-01-01T00:00:00Z\"},{\"id\":\"b\",\"time\":\"2026-01-02T00:00:00Z\"}]").unwrap();
        assert_eq!(found[0]["id"], "b");
        assert!(snapshots("null").unwrap().is_empty());
        assert!(snapshots("[broken\nFatal: é").is_err());
    }
}
