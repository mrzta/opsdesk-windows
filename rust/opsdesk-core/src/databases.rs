//! Database discovery, guarded dumps and probe parsing.
//!
//! The shell scripts run on servers with real data: the tests in `DatabaseDumpSafetyTests` execute them.

use crate::elevation;
use crate::{input_text, return_text, shell_quote};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::os::raw::{c_char, c_int};
use std::ptr;

const DUMP_ROOT: &str = "/var/backups/opsdesk/databases/";

const PREAMBLE: &str = r##"umask 077
D={{DEST}}
OUTDIR=${D%/*}
dump_user=${SUDO_USER:-$DOAS_USER}
dump_group=''
if [ -n "$dump_user" ] && id "$dump_user" >/dev/null 2>&1; then
  dump_group=$(id -gn "$dump_user" 2>/dev/null || true)
fi
T=''
T2=''
dump_cleanup() {
  rc=$?
  trap - EXIT HUP INT TERM
  if [ -n "$T" ]; then rm -f -- "$T"; fi
  if [ -n "$T2" ]; then rm -f -- "$T2"; fi
  exit "$rc"
}
trap dump_cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
dump_require() {
  if [ "$1" -ne 0 ]; then
    printf '%s\n' "Database dump failed: $2 (exit $1)." >&2
    exit "$1"
  fi
}
dump_fail() {
  printf '%s\n' "$1" >&2
  exit 1
}
dump_refuse_existing() {
  if [ -e "$D" ] || [ -L "$D" ]; then
    dump_fail 'Refusing to overwrite an existing database dump.'
  fi
}
dump_publish() {
  P=$1
  [ -f "$P" ] && [ -s "$P" ] || dump_fail 'Database dump artifact is empty or invalid.'
  if [ -n "$dump_group" ]; then
    chown root:"$dump_group" -- "$P" 2>/dev/null || true
    chmod 0640 -- "$P" || dump_fail 'Could not secure database dump artifact.'
  else
    chmod 0600 -- "$P" || dump_fail 'Could not secure database dump artifact.'
  fi
  B=$(wc -c < "$P") || dump_fail 'Could not measure database dump artifact.'
  B=$(printf '%s' "$B" | tr -d '[:space:]')
  case "$B" in ''|*[!0-9]*) dump_fail 'Invalid database dump size.';; esac
  [ "$B" -gt 0 ] || dump_fail 'Database dump artifact is empty.'
  H=$(sha256sum < "$P") || dump_fail 'Could not hash database dump artifact.'
  H=${H%% *}
  [ "${#H}" -eq 64 ] || dump_fail 'Invalid database dump checksum.'
  case "$H" in *[!0-9a-fA-F]*) dump_fail 'Invalid database dump checksum.';; esac
  dump_refuse_existing
  ln -T -- "$P" "$D" || dump_fail 'Could not atomically publish database dump without overwriting.'
  printf '@@DBDUMP|%s|%s|%s|%s\n' "$D" "$B" "$H" {{FORMAT}}
}
mkdir -p -- "$OUTDIR"
dump_require "$?" 'mkdir'
if [ -n "$dump_group" ]; then
  install -d -m 0710 -o root -g "$dump_group" /var/backups/opsdesk /var/backups/opsdesk/databases 2>/dev/null || true
  chgrp "$dump_group" -- "$OUTDIR" 2>/dev/null || true
  chmod 0710 -- "$OUTDIR" 2>/dev/null || true
fi
T=$(mktemp "$OUTDIR/.opsdesk-dump.XXXXXXXX")
dump_require "$?" 'mktemp'"##;

const PG_PEER: &str = r##"PGU=''
if [ "$(id -u)" -eq 0 ] && command -v runuser >/dev/null 2>&1 && id postgres >/dev/null 2>&1; then
  PGU='runuser -u postgres --'
fi"##;

/// A container knows its own user and password. They are read there and never leave it.
const PG_LOGIN: &str = r##"export PGUSER="${PGUSER:-${POSTGRES_USER:-postgres}}" PGPASSWORD="${PGPASSWORD:-${POSTGRES_PASSWORD:-}}"
"##;
const MARIA_LOGIN: &str = r##"P=${MYSQL_ROOT_PASSWORD:-${MARIADB_ROOT_PASSWORD:-}}
[ -z "$P" ] || export MYSQL_PWD="$P"
"##;
const MONGO_LOGIN: &str = r##"set --
if [ -n "${MONGO_INITDB_ROOT_USERNAME:-}" ]; then
  umask 077; F=$(mktemp); trap 'rm -f "$F"' EXIT
  printf 'password: %s\n' "$MONGO_INITDB_ROOT_PASSWORD" > "$F"
  set -- --username "$MONGO_INITDB_ROOT_USERNAME" --config "$F" --authenticationDatabase admin
fi
"##;
/// The database an image creates at its first start.
const PG_OWN: &str = "\"${POSTGRES_DB:-${POSTGRES_USER:-postgres}}\"";
const MARIA_OWN: &str =
    "\"${MYSQL_DATABASE:-${MARIADB_DATABASE:?this container has no default database; add it on this page with its database name}}\"";

const PG_DUMP: &str = r##"{{PEER}}
$PGU pg_dump -Fc {{DB}}"##;

const PG_RESTORE_FILE: &str = r##"{{PEER}}
$PGU pg_restore --list "$1""##;

const PG_RESTORE_STDIN: &str = r##"{{PEER}}
$PGU pg_restore --list"##;

const PG_MAIN: &str = r##"dump_refuse_existing
RT={{RT}}
C={{C}}
if [ -n "$C" ]; then
  "$RT" exec -- "$C" sh -c {{DUMP}} > "$T"
else
  sh -c {{DUMP}} > "$T"
fi
dump_require "$?" 'pg_dump'
if [ -n "$C" ]; then
  "$RT" exec -i -- "$C" sh -c {{RESTORE_STDIN}} < "$T" >/dev/null
else
  sh -c {{RESTORE}} sh "$T" >/dev/null
fi
dump_require "$?" 'pg_restore'
dump_publish "$T""##;

const MARIA_DUMP: &str = r##"D=mariadb-dump
command -v mariadb-dump >/dev/null 2>&1 || D=mysqldump
"$D" --single-transaction {{DB}}"##;

const MARIA_MAIN: &str = r##"dump_refuse_existing
RT={{RT}}
C={{C}}
if [ -n "$C" ]; then
  "$RT" exec -- "$C" sh -c {{DUMP}} > "$T"
else
  sh -c {{DUMP}} > "$T"
fi
dump_require "$?" 'mariadb-dump/mysqldump'
[ -s "$T" ] || dump_fail 'MariaDB SQL dump is empty.'
T2=$(mktemp "$OUTDIR/.opsdesk-dump.XXXXXXXX")
dump_require "$?" 'mktemp'
gzip -c -- "$T" > "$T2"
dump_require "$?" 'gzip'
gzip -t -- "$T2"
dump_require "$?" 'gzip -t'
dump_publish "$T2""##;

const SQLITE_MAIN: &str = r##"S={{SRC}}
SRC=$(readlink -f -- "$S" 2>/dev/null)
dump_require "$?" 'readlink'
[ -f "$SRC" ] && [ -r "$SRC" ] || dump_fail 'SQLite source is not a readable file.'
if [ -e "$D" ] || [ -L "$D" ]; then
  DST=$(readlink -f -- "$D" 2>/dev/null || true)
  if [ "$SRC" = "$DST" ] || [ "$S" -ef "$D" ]; then
    dump_fail 'SQLite source and destination are the same file.'
  fi
fi
dump_refuse_existing
SQLITE_PATH=$(printf '%s' "$T" | sed "s/'/''/g")
dump_require "$?" 'sqlite path'
SQLITE_PATH="'$SQLITE_PATH'"
sqlite3 -readonly "$SRC" ".backup $SQLITE_PATH"
dump_require "$?" 'sqlite3 .backup'
CHECK=$(sqlite3 -readonly "$T" 'PRAGMA quick_check;' 2>/dev/null)
dump_require "$?" 'sqlite3 quick_check'
[ "$CHECK" = 'ok' ] || dump_fail 'SQLite backup failed quick_check.'
dump_publish "$T""##;

const REDIS_MAIN: &str = r##"dump_refuse_existing
RT={{RT}}
C={{C}}
rcli() {
  if [ -n "$C" ]; then
    "$RT" exec -- "$C" redis-cli "$@" </dev/null
  else
    redis-cli "$@" </dev/null
  fi
}
redis_field() {
  printf '%s\n' "$1" | tr -d '\r' | sed -n "s/^$2://p" | head -n 1
}
INFO=$(rcli INFO persistence 2>/dev/null)
dump_require "$?" 'redis-cli'
BUSY=$(redis_field "$INFO" rdb_bgsave_in_progress)
case "$BUSY" in
  0) ;;
  1) dump_fail 'A Redis background save is already in progress.';;
  *) dump_fail 'Redis background save status is unavailable.';;
esac
REPLY=$(rcli BGSAVE 2>&1)
dump_require "$?" 'BGSAVE'
case "$REPLY" in
  'Background saving started') ;;
  *) dump_fail 'Redis BGSAVE did not start.';;
esac
DONE=0
I=0
while [ "$I" -lt 120 ]; do
  INFO=$(rcli INFO persistence 2>/dev/null)
  dump_require "$?" 'redis-cli'
  BUSY=$(redis_field "$INFO" rdb_bgsave_in_progress)
  STATUS=$(redis_field "$INFO" rdb_last_bgsave_status)
  case "$BUSY" in
    0)
      [ "$STATUS" = 'ok' ] || dump_fail 'Redis BGSAVE failed.'
      DONE=1
      break
      ;;
    1) ;;
    *) dump_fail 'Redis background save status is unavailable.';;
  esac
  I=$((I + 1))
  sleep 1
done
[ "$DONE" -eq 1 ] || dump_fail 'Redis BGSAVE timed out.'
DIR=$(rcli --raw CONFIG GET dir 2>/dev/null)
dump_require "$?" 'redis-cli CONFIG GET dir'
DIR=$(printf '%s\n' "$DIR" | tail -n 1 | tr -d '\r')
FILE=$(rcli --raw CONFIG GET dbfilename 2>/dev/null)
dump_require "$?" 'redis-cli CONFIG GET dbfilename'
FILE=$(printf '%s\n' "$FILE" | tail -n 1 | tr -d '\r')
case "$DIR" in /*) ;; *) dump_fail 'Redis RDB directory is not absolute.';; esac
case "$FILE" in ''|.|..|*/*) dump_fail 'Redis RDB filename is invalid.';; esac
R="$DIR/$FILE"
if [ -n "$C" ]; then
  "$RT" cp -- "$C:$R" "$T"
else
  [ -f "$R" ] && [ -r "$R" ] && [ -s "$R" ] || dump_fail 'Redis RDB is missing or empty.'
  cp -- "$R" "$T"
fi
dump_require "$?" 'RDB copy'
[ -s "$T" ] || dump_fail 'Redis RDB copy is empty.'
if command -v redis-check-rdb >/dev/null 2>&1; then
  redis-check-rdb "$T" >/dev/null
  dump_require "$?" 'redis-check-rdb'
fi
dump_publish "$T""##;

const MONGO_DUMP: &str = r##"mongodump {{DB}}--archive --gzip"##;

const MONGO_MAIN: &str = r##"dump_refuse_existing
RT={{RT}}
C={{C}}
if [ -n "$C" ]; then
  "$RT" exec -- "$C" sh -c {{DUMP}} > "$T"
else
  sh -c {{DUMP}} > "$T"
fi
dump_require "$?" 'mongodump'
dump_publish "$T""##;

const DISCOVERY: &str = r##"emit() {
  ek=$1; es=$2; er=$3; en=$4; ee=$5; ev=$6; ec=$7; ed=$8
  clean() { printf '%s' "$1" | tr '\r\n|' '   ' | cut -c1-160; }
  printf '@@DBTARGET|%s|%s|%s|%s|%s|%s|%s|%s|%s\n' "$ek" "$es" "$er" "$(clean "$en")" "$(clean "$ee")" "$(clean "$ev")" "$(clean "$ec")" "$(clean "$ed")" ""
}
bounded() {
  if command -v timeout >/dev/null 2>&1; then timeout 5s "$@" </dev/null; else "$@" </dev/null; fi
}

if command -v pg_lsclusters >/dev/null 2>&1; then
  bounded pg_lsclusters --no-header 2>/dev/null | head -n 32 |
  while read -r pv pc pp ps po prest; do
    [ -n "$pc" ] || continue
    case "$pp" in ''|*[!0-9]*) continue;; esac
    emit postgres host native "$pc" "local:$pp" "postgresql@$pv-$pc.service" "" "" ""
  done
fi

if command -v systemctl >/dev/null 2>&1; then
  bounded systemctl list-units --all --type=service --no-legend --plain 2>/dev/null |
  head -n 4096 | awk '{print $1}' |
  while read -r unit; do
    case "$unit" in
      postgresql.service|postgresql@*.service|postgresql-*.service)
        emit postgres host native "$unit" "local:5432" "$unit" "" "" "";;
      mariadb.service|mysql.service|mysqld.service|mariadb@*.service|mysql@*.service)
        emit mariadb host native "$unit" "local:3306" "$unit" "" "" "";;
      redis.service|redis-server.service|valkey.service|valkey-server.service|*redis*.service|*valkey*.service)
        emit redis host native "$unit" "local:6379" "$unit" "" "" "";;
      mongod.service|mongodb.service|mongos.service)
        emit mongo host native "$unit" "local:27017" "$unit" "" "" "";;
    esac
  done
fi

if command -v ss >/dev/null 2>&1; then
  bounded ss -H -lntp 2>/dev/null | head -n 512 |
  while read -r ls lr lt local peer process; do
    port=${local##*:}
    case "$port" in
      5432)
        case "$process" in
          *'"postgres"'*|*'"postmaster"'*|'') emit postgres host native "postgres-$port" "local:$port" "" "" "" "";;
        esac;;
      3306)
        case "$process" in
          *'"mariadbd"'*|*'"mysqld"'*|'') emit mariadb host native "mariadb-$port" "local:$port" "" "" "" "";;
        esac;;
      6379)
        case "$process" in
          *'"redis-server"'*|*'"valkey-server"'*|'') emit redis host native "redis-$port" "local:$port" "" "" "" "";;
        esac;;
      27017)
        case "$process" in
          *'"mongod"'*|*'"mongos"'*|'') emit mongo host native "mongo-$port" "local:$port" "" "" "" "";;
        esac;;
    esac
  done
fi

if command -v docker >/dev/null 2>&1; then
  bounded docker ps --all --no-trunc --format '{{.ID}}|{{.Names}}|{{.Image}}' 2>/dev/null | head -n 128 |
  awk -F'|' '
    function engine_of(image, name, n, parts, i, base) {
      base=tolower(image); sub(/^.*\//, "", base); sub(/[:@].*$/, "", base)
      if (base=="postgres" || base=="postgresql") return "postgres"
      if (base=="mariadb" || base=="mysql") return "mariadb"
      if (base=="redis" || base=="valkey" || base=="keydb") return "redis"
      if (base=="mongo" || base=="mongodb") return "mongo"
      n=split(tolower(name), parts, /[^a-z0-9]+/)
      for (i=1; i<=n; i++) {
        if (parts[i]=="postgres" || parts[i]=="postgresql") return "postgres"
        if (parts[i]=="mariadb" || parts[i]=="mysql") return "mariadb"
        if (parts[i]=="redis" || parts[i]=="valkey") return "redis"
        if (parts[i]=="mongo" || parts[i]=="mongodb") return "mongo"
      }
      return ""
    }
    { k=engine_of($3, $2); if (k!="") print k "|" $1 "|" $2 "|" $3 }
  ' |
  while IFS='|' read -r kind cid cname image; do
    [ -n "$cid$cname" ] || continue
    emit "$kind" container docker "$cname" "" "" "$cid" "" ""
  done
fi

if command -v podman >/dev/null 2>&1; then
  bounded podman ps --all --no-trunc --format '{{.ID}}|{{.Names}}|{{.Image}}' 2>/dev/null | head -n 128 |
  awk -F'|' '
    function engine_of(image, name, n, parts, i, base) {
      base=tolower(image); sub(/^.*\//, "", base); sub(/[:@].*$/, "", base)
      if (base=="postgres" || base=="postgresql") return "postgres"
      if (base=="mariadb" || base=="mysql") return "mariadb"
      if (base=="redis" || base=="valkey" || base=="keydb") return "redis"
      if (base=="mongo" || base=="mongodb") return "mongo"
      n=split(tolower(name), parts, /[^a-z0-9]+/)
      for (i=1; i<=n; i++) {
        if (parts[i]=="postgres" || parts[i]=="postgresql") return "postgres"
        if (parts[i]=="mariadb" || parts[i]=="mysql") return "mariadb"
        if (parts[i]=="redis" || parts[i]=="valkey") return "redis"
        if (parts[i]=="mongo" || parts[i]=="mongodb") return "mongo"
      }
      return ""
    }
    { k=engine_of($3, $2); if (k!="") print k "|" $1 "|" $2 "|" $3 }
  ' |
  while IFS='|' read -r kind cid cname image; do
    [ -n "$cid$cname" ] || continue
    emit "$kind" container podman "$cname" "" "" "$cid" "" ""
  done
fi"##;

/// Replaces `{{NAME}}` in one pass, so a value that itself contains `{{...}}` is never expanded.
fn fill(template: &str, values: &[(&str, &str)]) -> String {
    let mut output = String::with_capacity(template.len() + 256);
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        output.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let end = after.find("}}").expect("template placeholder is closed");
        let name = &after[..end];
        let (_, value) = values
            .iter()
            .find(|(key, _)| *key == name)
            .expect("template placeholder has a value");
        output.push_str(value);
        rest = &after[end + 2..];
    }
    output.push_str(rest);
    output
}

// ---------------------------------------------------------------- shared parsing helpers

/// Insertion-ordered, case-insensitive map: probe notes list keys in the order the server sent them.
#[derive(Default)]
struct Fields(Vec<(String, String)>);

impl Fields {
    fn get(&self, key: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v.as_str())
    }
    fn set(&mut self, key: &str, value: &str) {
        match self.0.iter_mut().find(|(k, _)| k.eq_ignore_ascii_case(key)) {
            Some(entry) => entry.1 = value.to_owned(),
            None => self.0.push((key.to_owned(), value.to_owned())),
        }
    }
    fn has(&self, key: &str) -> bool {
        self.get(key).is_some()
    }
    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    fn text(&self, key: &str, maximum: usize) -> String {
        clean(self.get(key).unwrap_or(""), maximum)
    }
    /// The value for `key`, or `None` when it is missing or empty.
    fn tag(&self, key: &str) -> Option<&str> {
        self.get(key).filter(|v| !v.is_empty())
    }
    fn long(&self, key: &str) -> Option<i64> {
        self.get(key).and_then(long)
    }
    fn int(&self, key: &str) -> Option<i32> {
        self.long(key).and_then(|v| i32::try_from(v).ok())
    }
    fn double(&self, key: &str) -> Option<f64> {
        self.get(key).and_then(double)
    }
    /// Serialised by hand because `serde_json::Map` would sort the keys.
    fn to_json(&self) -> String {
        let members = self
            .0
            .iter()
            .map(|(k, v)| format!("{}:{}", json!(k), json!(v)))
            .collect::<Vec<_>>();
        format!("{{{}}}", members.join(","))
    }
}

fn limit(value: &str, maximum: usize) -> String {
    value.chars().take(maximum).collect()
}

fn field(value: &str) -> String {
    value
        .replace(['\r', '\n'], " ")
        .replace('|', "/")
        .trim()
        .to_owned()
}

fn clean(value: &str, maximum: usize) -> String {
    limit(&field(value), maximum)
}

fn some(value: String) -> Option<String> {
    (!value.is_empty()).then_some(value)
}

fn any_long(value: &str) -> Option<i64> {
    value.trim().parse().ok()
}

fn long(value: &str) -> Option<i64> {
    any_long(value).filter(|v| *v >= 0)
}

fn int(value: &str) -> Option<i32> {
    value.trim().parse().ok().filter(|v| *v >= 0)
}

fn double(value: &str) -> Option<f64> {
    value
        .trim()
        .parse::<f64>()
        .ok()
        .filter(|v| v.is_finite() && *v >= 0.0)
}

fn contains_any(text: &str, needles: &[&str]) -> bool {
    needles.iter().any(|n| text.contains(n))
}

fn starts_with_any(text: &str, needles: &[&str]) -> bool {
    needles.iter().any(|n| text.starts_with(n))
}

fn digits(value: &str) -> bool {
    value.chars().all(|c| c.is_ascii_digit())
}

fn is_field_key(key: &str, maximum: usize) -> bool {
    !key.is_empty()
        && key.len() <= maximum
        && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Up to `places` decimals without trailing zeros.
fn decimal(value: f64, places: i32) -> String {
    let scale = 10f64.powi(places);
    let text = format!("{:.*}", places as usize, (value * scale).round() / scale);
    text.trim_end_matches('0').trim_end_matches('.').to_owned()
}

/// `k=v;k=v` with lower-case keys; the last duplicate wins.
fn pairs(payload: &str) -> Fields {
    let mut result = Fields::default();
    for segment in payload.split(';') {
        if let Some((key, value)) = segment.split_once('=') {
            let key = key.trim().to_lowercase();
            if !key.is_empty() && !key.chars().any(char::is_whitespace) {
                result.set(&key, value.trim());
            }
        }
    }
    result
}

/// The stricter form used by the SQL probes: identifier keys only.
fn strict_pairs(payload: &str) -> Fields {
    let mut result = pairs(payload);
    result.0.retain(|(key, _)| is_field_key(key, usize::MAX));
    result
}

fn payload(line: &str) -> &str {
    line.split_once('|').map_or("", |(_, rest)| rest)
}

/// Accepts both `@@DBPROBE|kind|pairs` and `@@DBPROBE|pairs`.
fn probe_values(line: &str, kind: &str) -> Fields {
    let f = line.split('|').collect::<Vec<_>>();
    if f.len() >= 3 && f[1].trim().eq_ignore_ascii_case(kind) {
        strict_pairs(f[2])
    } else {
        strict_pairs(payload(line))
    }
}

fn status_of(value: &str) -> &'static str {
    match value.trim().to_ascii_lowercase().as_str() {
        "healthy" => "healthy",
        "degraded" => "degraded",
        "unreachable" => "unreachable",
        "permission" | "permission-denied" | "permission_denied" => "permission-denied",
        "unsupported" => "unsupported",
        _ => "unknown",
    }
}

/// The Redis, SQLite and MongoDB probes also report a bare `denied`.
fn status_or_denied(value: &str) -> &'static str {
    if value.trim().eq_ignore_ascii_case("denied") {
        "permission-denied"
    } else {
        status_of(value)
    }
}

fn status_name(status: &str) -> &'static str {
    match status {
        "healthy" => "Healthy",
        "degraded" => "Degraded",
        "unreachable" => "Unreachable",
        "permission-denied" => "PermissionDenied",
        "unsupported" => "Unsupported",
        _ => "Unknown",
    }
}

fn first_error(errors: &[String]) -> Option<String> {
    errors.iter().find(|e| !e.is_empty()).map(|e| limit(e, 500))
}

fn kind_of(value: &str) -> Option<&'static str> {
    match value.trim().to_ascii_lowercase().as_str() {
        "postgres" | "postgresql" => Some("postgres"),
        "mariadb" | "mysql" => Some("mariadb"),
        "redis" | "valkey" => Some("redis"),
        "sqlite" => Some("sqlite"),
        "mongo" | "mongodb" => Some("mongo"),
        _ => None,
    }
}

fn blockers(value: &str) -> Vec<String> {
    let mut result: Vec<String> = Vec::new();
    for blocker in value.split(',').map(str::trim) {
        if blocker.is_empty() || !digits(blocker) {
            continue;
        }
        let blocker = limit(blocker, 32);
        if !result.contains(&blocker) && result.len() < 16 {
            result.push(blocker);
        }
    }
    result
}

fn hit_ratio(hits: Option<i64>, misses: Option<i64>) -> Option<f64> {
    let (hits, misses) = (hits? as f64, misses? as f64);
    (hits + misses > 0.0).then(|| hits / (hits + misses))
}

fn update<T>(target: &mut Option<T>, value: Option<T>) {
    if value.is_some() {
        *target = value;
    }
}

/// Takes the first key with a usable value, but only while nothing is known yet for the later names.
fn update_first<T>(target: &mut Option<T>, values: &Fields, keys: &[&str], parse: fn(&str) -> Option<T>) {
    for key in keys {
        update(target, values.get(key).and_then(parse));
        if target.is_some() {
            return;
        }
    }
}

fn update_text(target: &mut String, values: &Fields, key: &str, maximum: usize) {
    let value = values.text(key, maximum);
    if !value.is_empty() {
        *target = value;
    }
}

fn update_optional(target: &mut Option<String>, values: &Fields, key: &str, maximum: usize) {
    update(target, some(values.text(key, maximum)));
}

// ---------------------------------------------------------------- dumps

fn valid_name(value: &str) -> Option<&str> {
    let name = value.trim();
    let safe = |c: char| c.is_ascii_alphanumeric() || "_.-".contains(c);
    ((1..=63).contains(&name.len()) && name.chars().all(safe) && !name.starts_with(['-', '.'])).then_some(name)
}

fn valid_file(value: &str) -> Option<&str> {
    let path = value.trim();
    (path.starts_with('/') && !path.contains("..") && !path.chars().any(char::is_control))
        .then_some(path)
}

fn valid_destination(value: &str) -> Option<&str> {
    let path = valid_file(value)?;
    (path.starts_with(DUMP_ROOT) && !path.contains('|') && !path.ends_with('/')).then_some(path)
}

struct Dump<'a> {
    kind: &'a str,
    container: Option<&'a str>,
    runtime: &'a str,
    database: &'a str,
    file: &'a str,
    format: &'a str,
    destination: &'a str,
}

fn dump_script(dump: &Dump) -> Option<String> {
    let destination = valid_destination(dump.destination)?;
    let expected = match dump.kind {
        "postgres" => "PostgresCustom",
        "mariadb" => "MariaSqlGzip",
        "sqlite" => "SqliteSnapshot",
        "redis" => "RedisRdb",
        "mongo" => "MongoArchive",
        _ => return None,
    };
    if dump.format != expected {
        return None;
    }
    let runtime = shell_quote(dump.runtime);
    let container = dump.container.map_or_else(|| "''".to_owned(), shell_quote);
    let preamble = fill(
        PREAMBLE,
        &[
            ("DEST", &shell_quote(destination)),
            ("FORMAT", &shell_quote(expected)),
        ],
    );
    // Without a name a container's own database is meant. On the host itself nothing says which one.
    let inside = dump.container.is_some();
    let database = |own: &str| match dump.database.trim() {
        "" if inside => Some(own.to_owned()),
        name => valid_name(name).map(shell_quote),
    };
    let login = |script: &'static str| if inside { script } else { "" };
    let main = match dump.kind {
        "postgres" => {
            let database = database(PG_OWN)?;
            let peer = format!("{}{PG_PEER}", login(PG_LOGIN));
            let body = |template| shell_quote(&fill(template, &[("PEER", &peer), ("DB", &database)]));
            fill(
                PG_MAIN,
                &[
                    ("RT", &runtime),
                    ("C", &container),
                    ("DUMP", &body(PG_DUMP)),
                    ("RESTORE", &body(PG_RESTORE_FILE)),
                    ("RESTORE_STDIN", &body(PG_RESTORE_STDIN)),
                ],
            )
        }
        "mariadb" | "mongo" => {
            let (body, main) = if dump.kind == "mongo" {
                // Without a name mongodump takes every database.
                let name = database("").map(|name| if name.is_empty() { name } else { format!("--db {name} ") })?;
                let own = if inside { MONGO_DUMP.replace("mongodump ", "mongodump \"$@\" ") } else { MONGO_DUMP.to_owned() };
                (login(MONGO_LOGIN).to_owned() + &fill(&own, &[("DB", &name)]), MONGO_MAIN)
            } else {
                (login(MARIA_LOGIN).to_owned() + &fill(MARIA_DUMP, &[("DB", &database(MARIA_OWN)?)]), MARIA_MAIN)
            };
            let body = shell_quote(&body);
            fill(main, &[("RT", &runtime), ("C", &container), ("DUMP", &body)])
        }
        "sqlite" => {
            let source = valid_file(dump.file)?;
            if dump.container.is_some() || source == destination {
                return None;
            }
            fill(SQLITE_MAIN, &[("SRC", &shell_quote(source))])
        }
        _ => fill(REDIS_MAIN, &[("RT", &runtime), ("C", &container)]),
    };
    Some(format!("{preamble}\n{main}"))
}

/// Null for input that must not become a script; the caller turns that into an argument error.
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_database_dump_command(
    kind: *const c_char,
    source: *const c_char,
    runtime: *const c_char,
    name: *const c_char,
    database: *const c_char,
    container: *const c_char,
    file: *const c_char,
    format: *const c_char,
    destination: *const c_char,
    elevation: c_int,
) -> *mut c_char {
    let text = |value| input_text(value).unwrap_or_default();
    let (kind, source, runtime, name) = (text(kind), text(source), text(runtime), text(name));
    let (database, container, file) = (text(database), text(container), text(file));
    let (format, destination) = (text(format), text(destination));
    if source == "file" && kind != "sqlite" {
        return ptr::null_mut();
    }
    let or_name = |value: &str| if value.is_empty() { name.clone() } else { value.to_owned() };
    let container = (source == "container").then(|| or_name(&container));
    let script = dump_script(&Dump {
        kind: &kind,
        container: container.as_deref(),
        runtime: if runtime == "podman" { "podman" } else { "docker" },
        database: &database,
        file: &file,
        format: &format,
        destination: &destination,
    });
    script.map_or(ptr::null_mut(), |s| return_text(&elevation::wrap(&s, elevation)))
}

fn dump_result(output: &str) -> Option<Value> {
    output.split('\n').rev().find_map(|raw| {
        let f = raw
            .trim_end_matches('\r')
            .strip_prefix("@@DBDUMP|")?
            .split('|')
            .collect::<Vec<_>>();
        let [path, bytes, hash, format] = f[..] else {
            return None;
        };
        let format = match format.trim().to_ascii_lowercase().as_str() {
            "postgrescustom" => "PostgresCustom",
            "mariasqlgzip" => "MariaSqlGzip",
            "sqlitesnapshot" => "SqliteSnapshot",
            "redisrdb" => "RedisRdb",
            "mongoarchive" => "MongoArchive",
            _ => return None,
        };
        if !digits(bytes) || hash.len() != 64 || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        let bytes = bytes.parse::<i64>().ok().filter(|v| *v > 0)?;
        (valid_destination(path)? == path).then(|| {
            json!({"success":true,"format":format,"remote_path":path,"bytes":bytes,
                "sha256":hash.to_ascii_lowercase(),"error":null})
        })
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_database_parse_dump_result(input: *const c_char) -> *mut c_char {
    let result = dump_result(&input_text(input).unwrap_or_default()).unwrap_or_else(|| {
        json!({"success":false,"format":"PostgresCustom","remote_path":null,"bytes":null,
            "sha256":null,"error":"No valid database dump marker was found."})
    });
    return_text(&result.to_string())
}

// ---------------------------------------------------------------- discovery

#[derive(Clone)]
struct Target {
    kind: &'static str,
    source: &'static str,
    runtime: &'static str,
    name: String,
    container: String,
    service: String,
    endpoint: String,
    database: String,
}

/// Names inside the hashed id. They must stay as they are: saved dump and backup sets refer to these ids.
fn id_name(value: &str) -> &'static str {
    match value {
        "postgres" => "Postgres",
        "mariadb" => "MariaDb",
        "redis" => "Redis",
        "mongo" => "Mongo",
        "docker" => "Docker",
        "podman" => "Podman",
        _ => "Native",
    }
}

fn default_port(kind: &str) -> &'static str {
    match kind {
        "postgres" => "5432",
        "mariadb" => "3306",
        "redis" => "6379",
        "mongo" => "27017",
        _ => "0",
    }
}

fn port_of(endpoint: &str) -> Option<&str> {
    let port = &endpoint[endpoint.rfind(':')? + 1..];
    (!port.is_empty() && port.len() <= 5 && digits(port)).then_some(port)
}

fn optional_field(value: Option<&str>, maximum: usize) -> Option<String> {
    some(clean(value.unwrap_or(""), maximum)).filter(|v| v != "-")
}

impl Target {
    fn parse(line: &str) -> Option<Target> {
        let f = line.split('|').collect::<Vec<_>>();
        let positional = f.len() >= 5 && !f[1].contains('=');
        let values = if positional {
            Fields::default()
        } else {
            let mut values = Fields::default();
            for segment in payload(line).split(';') {
                if let Some((key, value)) = segment.split_once('=')
                    && !key.is_empty()
                {
                    values.set(key.trim(), value.trim());
                }
            }
            values
        };
        let at = |index: usize, key: &str| {
            if positional {
                f.get(index).copied()
            } else {
                values.get(key)
            }
        };
        let kind = kind_of(at(1, "kind")?).filter(|k| *k != "sqlite")?;
        let source = match at(2, "source")?.trim().to_ascii_lowercase().as_str() {
            "host" => "host",
            "container" => "container",
            _ => return None,
        };
        let runtime = match at(3, "runtime")?.trim().to_ascii_lowercase().as_str() {
            "native" => "native",
            "docker" => "docker",
            "podman" => "podman",
            _ => return None,
        };
        let name = some(clean(at(4, "name")?, 160))?;
        let mut endpoint = optional_field(at(5, "endpoint"), 255).filter(|v| !v.contains('@'));
        let service = optional_field(at(6, "service"), 200);
        let mut container = optional_field(at(7, "container"), 160);
        let database = optional_field(at(8, "database"), 63);
        let file = optional_field(at(9, "file"), 200);
        if source == "container" {
            if runtime == "native" {
                return None;
            }
            container.get_or_insert_with(|| name.clone());
        } else {
            if runtime != "native" || container.is_some() || file.is_some() {
                return None;
            }
            endpoint.get_or_insert_with(|| format!("local:{}", default_port(kind)));
        }
        Some(Target {
            kind,
            source,
            runtime,
            name,
            container: container.unwrap_or_default(),
            service: service.unwrap_or_default(),
            endpoint: endpoint.unwrap_or_default(),
            database: database.unwrap_or_default(),
        })
    }

    fn key(&self) -> String {
        if self.source == "container" {
            format!("{}|container|{}", self.runtime, self.container.to_lowercase())
        } else {
            let port = port_of(&self.endpoint).unwrap_or(default_port(self.kind));
            format!("{}|host|{port}", self.kind)
        }
    }

    fn id(&self) -> String {
        let (discriminator, place) = if self.source == "container" {
            let runtime = id_name(self.runtime);
            (format!("{runtime}|container|{}", self.name.to_lowercase()), self.runtime)
        } else {
            let place = port_of(&self.endpoint).unwrap_or(&self.endpoint).to_lowercase();
            (format!("{}|host|{place}", id_name(self.kind)), "host")
        };
        let hex = Sha256::digest(discriminator.as_bytes())
            .iter()
            .take(8)
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        format!("{}-{place}-{hex}", self.kind)
    }

    /// Kind, source and runtime in the order the app lists them, then name and id.
    fn order(&self) -> (usize, usize, usize, String, String) {
        let rank = |all: &[&str], value| all.iter().position(|v| *v == value).unwrap_or(all.len());
        (
            rank(&["postgres", "mariadb", "redis", "sqlite", "mongo"], self.kind),
            rank(&["host", "container"], self.source),
            rank(&["native", "docker", "podman"], self.runtime),
            self.name.to_uppercase(),
            self.id(),
        )
    }
}

fn discover(output: &str) -> Vec<Target> {
    let mut targets: Vec<Target> = Vec::new();
    for raw in output.split('\n') {
        let line = raw.trim_matches(['\r', ' ', '\t']);
        if !line.starts_with("@@DBTARGET|") {
            continue;
        }
        let Some(target) = Target::parse(line) else {
            continue;
        };
        // One daemon shows up as a cluster, a unit and a listening port: keep one row and fill its gaps.
        match targets.iter_mut().find(|t| t.key() == target.key()) {
            Some(known) => {
                for (mine, theirs) in [
                    (&mut known.service, &target.service),
                    (&mut known.database, &target.database),
                ] {
                    if mine.is_empty() {
                        mine.clone_from(theirs);
                    }
                }
            }
            None => targets.push(target),
        }
    }
    targets.sort_by_key(Target::order);
    targets
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_database_discovery_command(mode: c_int) -> *mut c_char {
    return_text(&elevation::wrap(DISCOVERY, mode))
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_database_discovery_parse(input: *const c_char) -> *mut c_char {
    let targets = discover(&input_text(input).unwrap_or_default())
        .iter()
        .map(|t| {
            json!({"id":t.id(),"kind":t.kind,"source":t.source,"runtime":t.runtime,"name":t.name,
                "container_id":t.container,"service_unit":t.service,"endpoint":t.endpoint,
                "database":t.database,"file_path":null})
        })
        .collect::<Vec<_>>();
    return_text(&Value::Array(targets).to_string())
}

// ---------------------------------------------------------------- simple health lines

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_database_parse_pairs(input: *const c_char) -> *mut c_char {
    return_text(&pairs(&input_text(input).unwrap_or_default()).to_json())
}

// ---------------------------------------------------------------- PostgreSQL

fn classify_postgres(output: &str) -> &'static str {
    let text = output.to_lowercase();
    let missing = text.contains("does not exist");
    if contains_any(&text, &["permission denied", "authentication failed", "no pg_hba.conf"])
        || (text.contains("role") && missing)
    {
        "permission-denied"
    } else if contains_any(
        &text,
        &[
            "connection refused",
            "could not connect",
            "timed out",
            "timeout expired",
            "network is unreachable",
            "no such file or directory",
            "server closed the connection",
        ],
    ) || (text.contains("database") && missing)
    {
        "unreachable"
    } else if missing
        || contains_any(
            &text,
            &["command not found", "not supported", "unsupported", "undefined function"],
        )
    {
        "unsupported"
    } else {
        "unknown"
    }
}

fn query_row(f: &[&str], blocked_by: Vec<String>) -> Option<Value> {
    let at = |index: usize, maximum| clean(f.get(index).copied().unwrap_or(""), maximum);
    let id = some(at(1, 80))?;
    Some(json!({"id":id,"user":some(at(2,160)),
        "state":some(at(3,80)).unwrap_or_else(|| "unknown".to_owned()),
        "age":f.get(4).and_then(|v| double(v)),"wait":some(at(5,160)),"blockers":blocked_by}))
}

struct TableHealth {
    name: String,
    dead: Option<i64>,
    ratio: Option<f64>,
    vacuum: Option<i64>,
    analyze: Option<i64>,
}

fn parse_postgres(output: &str) -> Value {
    let mut status = None;
    let mut version = String::new();
    let mut error = None;
    let (mut uptime, mut ratio, mut lag_seconds) = (None, None, None);
    let (mut connected, mut active, mut maximum) = (None, None, None);
    let (mut database_bytes, mut hits, mut misses, mut lag_bytes) = (None, None, None, None);
    let mut cache_source = String::new();
    let (mut role, mut state) = ("unknown".to_owned(), "unknown".to_owned());
    let (mut source, mut last_error) = (None, None);
    let mut items = Vec::new();
    let mut tables: Vec<TableHealth> = Vec::new();
    let mut queries = Vec::new();
    let (mut table_bytes, mut table_index_bytes, mut index_bytes) = (None, None, None);
    let add = |total: &mut Option<i64>, value: i64| {
        *total = Some(total.unwrap_or(0).saturating_add(value));
    };
    for raw in output.split('\n').take(4096) {
        let line = raw.trim_matches(['\r', ' ', '\t']);
        if line.starts_with("@@DBPROBE|") {
            let v = probe_values(line, "postgres");
            update(&mut status, v.get("status").map(status_of));
            update_text(&mut version, &v, "version", 80);
            update_optional(&mut error, &v, "error", 240);
            update(&mut uptime, v.double("uptime"));
            update(&mut connected, v.get("connected").and_then(int));
            update(&mut active, v.get("active").and_then(int));
            update_first(&mut maximum, &v, &["maximum", "max_connections", "maxc", "max"], int);
            update_first(&mut database_bytes, &v, &["database_bytes", "size_bytes", "size"], long);
        } else if line.starts_with("@@DBCACHE|") {
            let v = strict_pairs(payload(line));
            update(&mut hits, v.long("hits"));
            update(&mut misses, v.long("misses"));
            update(&mut ratio, v.double("ratio"));
            update_text(&mut cache_source, &v, "source", 80);
        } else if line.starts_with("@@DBREPLICATION|") {
            let v = strict_pairs(payload(line));
            update_text(&mut role, &v, "role", 40);
            update_text(&mut state, &v, "state", 80);
            update(&mut lag_bytes, v.long("lag_bytes"));
            update(&mut lag_seconds, v.double("lag_seconds"));
            update_optional(&mut source, &v, "source", 160);
            update_optional(&mut last_error, &v, "last_error", 240);
        } else if line.starts_with("@@DBSTORAGE|") {
            let f = line.split('|').collect::<Vec<_>>();
            if f.len() < 4 {
                continue;
            }
            let name = clean(f[2], 240);
            let Some(bytes) = long(f[3]).filter(|_| !name.is_empty()) else {
                continue;
            };
            let number = |index: usize| f.get(index).and_then(|v| long(v));
            let index = number(4);
            match f[1].trim().to_ascii_lowercase().as_str() {
                "table" => {
                    let dead = number(5);
                    items.push(json!({"name":name,"bytes":bytes,"index_bytes":index,"dead_tuples":dead}));
                    add(&mut table_bytes, bytes);
                    add(&mut table_index_bytes, index.unwrap_or(0));
                    tables.push(TableHealth {
                        name,
                        dead,
                        ratio: f.get(8).and_then(|v| double(v)),
                        vacuum: number(6),
                        analyze: number(7),
                    });
                }
                "index" => {
                    let index = index.unwrap_or(bytes);
                    items.push(json!({"name":name,"bytes":bytes,"index_bytes":index}));
                    add(&mut index_bytes, index);
                }
                _ => {}
            }
            if items.len() >= 32 {
                break;
            }
        } else if line.starts_with("@@DBQUERY|") {
            let f = line.split('|').collect::<Vec<_>>();
            if f.len() < 4 {
                continue;
            }
            queries.extend(query_row(&f, blockers(f.get(6).copied().unwrap_or(""))));
            if queries.len() >= 20 {
                break;
            }
        }
    }
    // The table that needs a vacuum most: highest dead ratio, then most dead tuples, then first listed.
    let score = |t: &TableHealth| (t.ratio.unwrap_or(f64::NEG_INFINITY), t.dead.unwrap_or(i64::MIN));
    let mut worst: Option<&TableHealth> = None;
    for table in &tables {
        if worst.is_none_or(|w| score(table) > score(w)) {
            worst = Some(table);
        }
    }
    let mut notes = Vec::new();
    if let Some(table) = worst {
        notes.push(format!("table={}", table.name));
        if let Some(age) = table.vacuum {
            notes.push(format!("vacuum_age_seconds={age}"));
        }
        if let Some(age) = table.analyze {
            notes.push(format!("analyze_age_seconds={age}"));
        }
        if let Some(ratio) = table.ratio {
            notes.push(format!("dead_tuple_ratio={}", decimal(ratio, 2)));
        }
    }
    json!({"status":status.unwrap_or_else(|| classify_postgres(output)),"error":error,"version":version,
        "uptime":uptime,"connected":connected,"active":active,"maximum":maximum,
        "available":maximum.zip(connected).map(|(m, c): (i32, i32)| (m - c).max(0)),
        "database_bytes":database_bytes,"table_bytes":table_bytes,
        "index_bytes":table_index_bytes.or(index_bytes),
        "cache_hits":hits,"cache_misses":misses,"cache_ratio":ratio.or(hit_ratio(hits, misses)),
        "cache_source":cache_source,"replication_role":role,"replication_state":state,
        "lag_bytes":lag_bytes,"lag_seconds":lag_seconds,"replication_source":source,
        "replication_last_error":last_error,"maintenance_dead":worst.and_then(|t| t.dead),
        "maintenance_ratio":worst.and_then(|t| t.ratio),"maintenance_vacuum":worst.and_then(|t| t.vacuum),
        "maintenance_analyze":worst.and_then(|t| t.analyze),"maintenance_notes":notes.join(";"),
        "items":items,"queries":queries})
}

// ---------------------------------------------------------------- MariaDB

fn classify_mariadb(output: &str) -> &'static str {
    let text = output.to_lowercase();
    if contains_any(&text, &["access denied", "permission denied", "authentication"]) {
        "permission-denied"
    } else if contains_any(
        &text,
        &[
            "can't connect",
            "connection refused",
            "lost connection",
            "timed out",
            "no such file",
            "unknown database",
        ],
    ) {
        "unreachable"
    } else if contains_any(
        &text,
        &[
            "command not found",
            "not supported",
            "unsupported",
            "does not exist",
            "doesn't exist",
            "unknown variable",
        ],
    ) {
        "unsupported"
    } else {
        "unknown"
    }
}

fn parse_mariadb(output: &str) -> Value {
    let mut status = None;
    let mut version = String::new();
    let mut error = None;
    let (mut uptime, mut behind) = (None, None);
    let (mut connected, mut running, mut maximum) = (None, None, None);
    let (mut hits, mut misses) = (None, None);
    let (mut role, mut state) = ("unknown".to_owned(), "unknown".to_owned());
    let (mut source, mut last_error) = (None, None);
    let (mut gtid_mode, mut gtid_position, mut gtid) = (String::new(), String::new(), String::new());
    let (mut database_bytes, mut index_bytes, mut free_bytes) = (None, None, None);
    let mut table_totals: Option<(i64, i64)> = None;
    let (mut items, mut queries, mut notes) = (Vec::new(), Vec::new(), Vec::new());
    for raw in output.split('\n').take(4096) {
        let line = raw.trim_matches(['\r', ' ', '\t']);
        let f = line.split('|').collect::<Vec<_>>();
        if line.starts_with("@@DBPROBE|") {
            let v = probe_values(line, "mariadb");
            update(&mut status, v.get("status").map(status_of));
            update_text(&mut version, &v, "version", 100);
            update_optional(&mut error, &v, "error", 240);
            update(&mut uptime, v.double("uptime"));
            update_first(&mut connected, &v, &["connected", "threads_connected"], int);
            update_first(&mut running, &v, &["running", "threads_running"], int);
            update_first(&mut maximum, &v, &["maximum", "max_connections", "maxc", "max"], int);
            update(&mut hits, v.long("hits"));
            update(&mut misses, v.long("misses"));
        } else if line.starts_with("@@DBMYSTATUS|") && f.len() >= 3 {
            let value = clean(f[2], 200);
            match f[1].trim().to_ascii_lowercase().as_str() {
                "uptime" => update(&mut uptime, double(&value)),
                "threads_connected" => update(&mut connected, int(&value)),
                "threads_running" => update(&mut running, int(&value)),
                "innodb_buffer_pool_read_requests" => update(&mut hits, long(&value)),
                "innodb_buffer_pool_reads" => update(&mut misses, long(&value)),
                "gtid_mode" => gtid_mode = value,
                "gtid_current_pos" => gtid_position = value,
                _ => {}
            }
        } else if line.starts_with("@@DBREPLICATION|") {
            let v = strict_pairs(payload(line));
            let yes = |key| v.text(key, 40).eq_ignore_ascii_case("yes");
            update_text(&mut role, &v, "role", 40);
            update_text(&mut state, &v, "state", 80);
            if state == "unknown" {
                state = match (yes("io"), yes("sql")) {
                    (true, true) => "connected",
                    (false, false) => "disconnected",
                    _ => "connecting",
                }
                .to_owned();
            }
            if role == "unknown" {
                role = "standby".to_owned();
            }
            update_text(&mut gtid, &v, "gtid", 160);
            update_first(&mut behind, &v, &["behind", "seconds_behind", "lag_seconds"], double);
            update_optional(&mut source, &v, "source", 160);
            update_optional(&mut last_error, &v, "last_error", 240);
        } else if line.starts_with("@@DBSTORAGE|") && f.len() >= 4 {
            let number = |index: usize| f.get(index).and_then(|v| long(v));
            match f[1].trim().to_ascii_lowercase().as_str() {
                "total" => {
                    update(&mut database_bytes, number(2));
                    update(&mut index_bytes, number(3));
                    update(&mut free_bytes, number(4));
                }
                "table" => {
                    let name = clean(f[2], 240);
                    let Some(bytes) = number(3).filter(|_| !name.is_empty()) else {
                        continue;
                    };
                    items.push(json!({"name":name,"bytes":bytes,"index_bytes":number(4)}));
                    let (data, index) = table_totals.unwrap_or_default();
                    table_totals = Some((
                        data.saturating_add(bytes),
                        index.saturating_add(number(4).unwrap_or(0)),
                    ));
                }
                _ => {}
            }
            if items.len() >= 32 {
                break;
            }
        } else if line.starts_with("@@DBQUERY|") && f.len() >= 4 {
            queries.extend(query_row(&f, Vec::new()));
            if queries.len() >= 20 {
                break;
            }
        } else if line.starts_with("@@DBLOCK|") {
            let v = strict_pairs(payload(line));
            let Some(request) = some(v.text("request", 80)) else {
                continue;
            };
            queries.push(json!({"id":request,"user":null,"state":"lock-wait","age":null,
                "wait":"innodb-lock-wait","blockers":[v.text("blocker", 80)]}));
            if queries.len() >= 20 {
                break;
            }
        } else if line.starts_with("@@DBNOTE|") {
            let v = strict_pairs(payload(line));
            let (section, state) = (v.text("section", 80), v.text("status", 80));
            if !section.is_empty() && !state.is_empty() {
                notes.push(format!("{section}={state}"));
            }
        }
    }
    if !gtid_mode.is_empty() && !gtid_position.is_empty() {
        gtid = format!("{gtid_mode}:{gtid_position}");
    } else if gtid.is_empty() {
        gtid = if gtid_mode.is_empty() { gtid_position } else { gtid_mode };
    }
    if !gtid.is_empty() {
        let note = format!("gtid={}", clean(&gtid, 160));
        state = if state == "unknown" { note.clone() } else { format!("{state};{note}") };
        notes.push(note);
    }
    json!({"status":status.unwrap_or_else(|| classify_mariadb(output)),"error":error,"version":version,
        "uptime":uptime,"connected":connected,"active":running,"maximum":maximum,
        "available":maximum.zip(connected).map(|(m, c): (i32, i32)| (m - c).max(0)),
        "database_bytes":database_bytes,"table_bytes":table_totals.map(|t| t.0),
        "index_bytes":index_bytes.or(table_totals.map(|t| t.1)),"free_bytes":free_bytes,
        "cache_hits":hits,"cache_misses":misses,"cache_ratio":hit_ratio(hits, misses),
        "cache_source":"Innodb_buffer_pool","replication_role":role,"replication_state":state,
        "lag_seconds":behind,"replication_source":source,"replication_last_error":last_error,
        "maintenance_notes":notes.join(";"),"items":items,"queries":queries})
}

// ---------------------------------------------------------------- Redis

fn redis_key(key: &str) -> &str {
    match key {
        "version" => "redis_version",
        "uptime" => "uptime_in_seconds",
        "connected" => "connected_clients",
        "blocked" | "active" => "blocked_clients",
        "maximum" | "max_connections" => "maxclients",
        "available" => "available_clients",
        "hits" => "keyspace_hits",
        "misses" => "keyspace_misses",
        "ratio" => "hit_ratio",
        "state" => "replication_state",
        "lag_bytes" => "replication_lag_bytes",
        "lag_seconds" => "replication_lag_seconds",
        "source" => "replication_source",
        _ => key,
    }
}

fn redis_permission(text: &str) -> bool {
    contains_any(
        text,
        &[
            "noauth",
            "noperm",
            "wrongpass",
            "authentication required",
            "invalid username-password",
            "permission denied",
            "acl permission",
        ],
    )
}

fn redis_unreachable(text: &str) -> bool {
    text.starts_with("error:")
        || contains_any(
            text,
            &[
                "timed out",
                "timeout",
                "could not connect",
                "connection refused",
                "connection reset",
                "network is unreachable",
                "no route to host",
                "i/o error",
                "err ",
            ],
        )
}

fn is_replica_key(key: &str) -> bool {
    let key = key.to_ascii_lowercase();
    if let Some(rest) = key.strip_prefix("slave") {
        // The first character is not checked, so `slave_repl_offset` still fails on the rest.
        return !rest.is_empty() && digits(&rest[rest.chars().next().map_or(0, char::len_utf8)..]);
    }
    key.strip_prefix("replica").is_some_and(digits)
}

fn replica_item<'a>(value: &'a str, key: &str) -> &'a str {
    value
        .split(',')
        .filter_map(|part| part.split_once('='))
        .find(|(k, _)| !k.is_empty() && k.trim().eq_ignore_ascii_case(key))
        .map_or("", |(_, v)| v.trim())
}

fn parse_redis(output: &str) -> Value {
    let text = limit(output, 512 * 1024);
    let lower = text.to_lowercase();
    let mut fields = Fields::default();
    let mut errors: Vec<String> = Vec::new();
    let (mut started, mut ended, mut unsupported) = (false, false, false);
    let mut tagged = None;
    for line in text.split('\n').map(str::trim).filter(|l| !l.is_empty()) {
        if line == "@@OPSDESK_REDIS_BEGIN" || line.starts_with("@@OPSDESK_REDIS_SECTION|") {
            started = true;
        } else if line == "@@OPSDESK_REDIS_END" {
            ended = true;
        } else if let Some(rest) = line.strip_prefix("@@OPSDESK_REDIS_STATUS|") {
            let (kind, message) = rest.split_once('|').unwrap_or((rest, ""));
            unsupported |= kind.eq_ignore_ascii_case("unsupported");
            if !message.is_empty() {
                errors.push(field(message));
            }
        } else if line.starts_with("@@DBCACHE|") || line.starts_with("@@DBREPLICATION|") {
            for (key, value) in &pairs(payload(line)).0 {
                if is_field_key(redis_key(key), 96) {
                    fields.set(redis_key(key), value);
                }
            }
        } else if let Some(rest) = line.strip_prefix("@@DBPROBE|") {
            let Some((kind, values)) = rest.split_once('|') else {
                continue;
            };
            if !kind.eq_ignore_ascii_case("redis") && !kind.eq_ignore_ascii_case("valkey") {
                continue;
            }
            for (key, value) in &pairs(values).0 {
                match key.as_str() {
                    "status" => tagged = Some(status_or_denied(value)),
                    "error" => errors.push(clean(value, 500)),
                    _ if is_field_key(redis_key(key), 96) => fields.set(redis_key(key), value),
                    _ => {}
                }
            }
        } else if line.starts_with('#') {
        } else if let Some((key, value)) = line.split_once(':').filter(|(k, _)| is_field_key(k, 96)) {
            fields.set(key, value.trim());
        } else {
            let line_lower = line.to_lowercase();
            if line_lower == "err"
                || starts_with_any(
                    &line_lower,
                    &[
                        "(error)",
                        "err ",
                        "error:",
                        "timeout",
                        "timed out",
                        "connection error",
                        "noauth",
                        "noperm",
                        "wrongpass",
                        "could not connect",
                        "connection refused",
                        "redis-cli:",
                        "valkey-cli:",
                    ],
                )
            {
                errors.push(field(line));
            }
        }
    }

    let combined = errors.join("\n").to_lowercase();
    let or_error = |fallback: &str| Some(first_error(&errors).unwrap_or_else(|| fallback.to_owned()));
    let version = fields.text("redis_version", 80);
    let link = fields.text("master_link_status", 40).to_lowercase();
    let save_failed = fields.text("rdb_last_bgsave_status", 40).eq_ignore_ascii_case("err");
    let missing_client = contains_any(&lower, &["redis-cli", "valkey-cli"])
        && contains_any(&lower, &["command not found", "not installed"]);
    let (status, error) = if unsupported || missing_client {
        ("unsupported", or_error("Redis/Valkey client is not installed."))
    } else if redis_permission(&combined) || redis_permission(&lower) {
        (
            "permission-denied",
            or_error("Redis/Valkey authentication or ACL permission was denied."),
        )
    } else if redis_unreachable(&combined) || redis_unreachable(&lower) || (started && !ended) {
        ("unreachable", or_error("Redis/Valkey probe timed out or returned an error."))
    } else if let Some(status) = tagged {
        let error = (status != "healthy")
            .then(|| or_error(&format!("Redis/Valkey probe reported {}.", status_name(status))));
        (status, error.flatten())
    } else {
        let core = !version.is_empty()
            && ["uptime_in_seconds", "connected_clients", "used_memory", "role"]
                .iter()
                .all(|key| fields.has(key));
        let loading = fields.get("loading").and_then(any_long) == Some(1);
        if core && link != "down" && !save_failed && !loading {
            ("healthy", None)
        } else {
            (
                if fields.is_empty() { "unknown" } else { "degraded" },
                Some("Redis/Valkey INFO data is incomplete or unhealthy.".to_owned()),
            )
        }
    };

    let role = fields.text("role", 40).to_lowercase();
    let replicas = fields
        .0
        .iter()
        .filter(|(key, _)| is_replica_key(key))
        .collect::<Vec<_>>();
    let online = |value: &str| replica_item(value, "state").eq_ignore_ascii_case("online");
    let replication_state = if role == "slave" || role == "replica" {
        match link.as_str() {
            "" => "unknown".to_owned(),
            "up" => "streaming".to_owned(),
            _ => link.clone(),
        }
    } else if let Some(state) = some(fields.text("replication_state", 80)) {
        state
    } else if role != "master" {
        "unknown".to_owned()
    } else {
        let count = fields.int("connected_slaves").unwrap_or(replicas.len() as i32);
        if count == 0 {
            "primary".to_owned()
        } else if !replicas.is_empty() && replicas.iter().all(|(_, v)| online(v)) {
            "streaming".to_owned()
        } else {
            "degraded".to_owned()
        }
    };
    let master_offset = fields.long("master_repl_offset");
    let lag_bytes = fields.long("replication_lag_bytes").or_else(|| {
        let master = master_offset?;
        if let Some(local) = fields.long("slave_repl_offset") {
            return Some((master - local).max(0));
        }
        (!replicas.is_empty()).then(|| {
            replicas
                .iter()
                .filter(|(_, v)| online(v))
                .filter_map(|(_, v)| long(replica_item(v, "offset")))
                .map(|offset| master - offset)
                .max()
                .unwrap_or(0)
                .max(0)
        })
    });
    let lag_seconds = fields.double("replication_lag_seconds").or_else(|| {
        replicas
            .iter()
            .filter(|(_, v)| online(v))
            .filter_map(|(_, v)| double(replica_item(v, "lag")))
            .reduce(f64::max)
    });
    let source = some(fields.text("replication_source", 160)).or_else(|| {
        let mut host = some(fields.text("master_host", 160))?;
        if host.contains(':') && !host.starts_with('[') {
            host = format!("[{host}]");
        }
        Some(match some(fields.text("master_port", 10)) {
            Some(port) => format!("{host}:{port}"),
            None => host,
        })
    });

    let mut notes = Vec::new();
    for key in [
        "connected_clients",
        "blocked_clients",
        "maxclients",
        "master_link_status",
        "connected_slaves",
        "aof_enabled",
        "aof_rewrite_in_progress",
        "rdb_bgsave_in_progress",
        "rdb_last_save_time",
        "rdb_last_bgsave_status",
        "loading",
    ] {
        if let Some(value) = fields.get(key) {
            notes.push(format!("{key}={}", field(value)));
        }
    }
    if let Some(offset) = fields.get("master_repl_offset") {
        notes.push(format!("master_repl_offset={offset}"));
    }
    for (key, value) in replicas.iter().take(10) {
        notes.push(format!("{key}={}", field(value)));
    }
    let keyspaces = fields
        .0
        .iter()
        .filter(|(k, _)| k.strip_prefix("db").is_some_and(|n| !n.is_empty() && digits(n)))
        .take(10)
        .map(|(k, v)| format!("keyspace {k} {}", field(v)))
        .collect::<Vec<_>>();
    if keyspaces.is_empty() {
        notes.push(format!("replication_state={replication_state}"));
    }
    notes.extend(keyspaces);

    let truthy = |key| {
        fields
            .get(key)
            .is_some_and(|v| matches!(v.trim(), "1" | "true" | "yes" | "on"))
    };
    let persistence = truthy("aof_enabled")
        || truthy("persistence")
        || fields.long("rdb_last_save_time").is_some_and(|v| v > 0)
        || fields.get("rdb_bgsave_in_progress").and_then(any_long) == Some(1)
        || save_failed;
    let used = fields.long("used_memory");
    let (hits, misses) = (fields.long("keyspace_hits"), fields.long("keyspace_misses"));
    let (connected, maximum) = (fields.int("connected_clients"), fields.int("maxclients"));
    let available = match (maximum, connected) {
        (Some(m), Some(c)) if m > 0 => Some((m - c).max(0)),
        _ => fields.int("available_clients"),
    };
    json!({"status":status,"error":error,"version":version,"uptime":fields.long("uptime_in_seconds"),
        "connected":connected,"active":fields.int("blocked_clients"),"maximum":maximum,"available":available,
        "database_bytes":used,"cache_hits":hits,"cache_misses":misses,
        "cache_ratio":hit_ratio(hits, misses).or(fields.double("hit_ratio")),"cache_source":"redis_info",
        "replication_role":some(role).unwrap_or_else(|| "unknown".to_owned()),
        "replication_state":replication_state,"lag_bytes":lag_bytes,"lag_seconds":lag_seconds,
        "replication_source":source,
        "replication_last_error":(!link.is_empty() && link != "up").then(|| format!("Master link is {link}")),
        "maintenance_notes":limit(&notes.join(";"), 4096),
        "redis_used":used,"redis_rss":fields.long("used_memory_rss"),"redis_peak":fields.long("used_memory_peak"),
        "redis_limit":fields.long("maxmemory"),"redis_policy":fields.text("maxmemory_policy", 80),
        "redis_fragmentation":fields.double("mem_fragmentation_ratio"),
        "redis_evicted":fields.long("evicted_keys"),"redis_persistence":persistence})
}

// ---------------------------------------------------------------- SQLite

fn sqlite_error(line: &str) -> bool {
    let lower = line.to_lowercase();
    starts_with_any(&lower, &["error", "runtime error", "parse error", "*** in database"])
        || contains_any(
            &lower,
            &[
                "unable to open database",
                "database disk image",
                "permission denied",
                "btreeinitpage",
                "integrity check",
                "timed out",
                "database is locked",
                "database is busy",
            ],
        )
}

fn parse_sqlite(output: &str) -> Value {
    let text = limit(output, 512 * 1024);
    let lower = text.to_lowercase();
    let mut fields = Fields::default();
    let (mut errors, mut quick, mut items) = (Vec::new(), Vec::new(), Vec::new());
    let (mut started, mut ended, mut in_quick) = (false, false, false);
    let (mut unsupported, mut missing, mut permission) = (false, false, false);
    let mut tagged = None;
    let (mut tagged_bytes, mut tagged_free) = (None, None);
    for line in text.split('\n').map(str::trim).filter(|l| !l.is_empty()) {
        let f = line.split('|').collect::<Vec<_>>();
        if line == "@@OPSDESK_SQLITE_BEGIN" {
            started = true;
        } else if line == "@@OPSDESK_SQLITE_END" {
            ended = true;
            in_quick = false;
        } else if let Some(rest) = line.strip_prefix("@@DBPROBE|") {
            let Some((_, values)) = rest
                .split_once('|')
                .filter(|(kind, _)| kind.eq_ignore_ascii_case("sqlite"))
            else {
                continue;
            };
            for (key, value) in &pairs(values).0 {
                match key.as_str() {
                    "status" => tagged = Some(status_or_denied(value)),
                    "error" => errors.push(clean(value, 500)),
                    _ if is_field_key(key, 64) => fields.set(key, value),
                    _ => {}
                }
            }
        } else if line.starts_with("@@DBSTORAGE|") {
            if f.len() >= 3 && f[1].eq_ignore_ascii_case("total") {
                tagged_bytes = long(f[2]);
                if let Some(free) = f.get(4) {
                    tagged_free = long(free);
                }
            } else if f.len() >= 4
                && f[1].eq_ignore_ascii_case("table")
                && let Some(bytes) = long(f[3])
            {
                items.push(json!({"name":clean(f[2], 160),"bytes":bytes}));
            }
        } else if line == "@@OPSDESK_SQLITE_QUICK_CHECK" {
            in_quick = true;
        } else if line == "@@OPSDESK_SQLITE_DBSTAT" {
            in_quick = false;
        } else if let Some(rest) = line.strip_prefix("@@OPSDESK_SQLITE_STATUS|") {
            let (kind, message) = rest.split_once('|').unwrap_or((rest, ""));
            unsupported |= kind.eq_ignore_ascii_case("unsupported");
            missing |= kind.eq_ignore_ascii_case("missing");
            permission |= kind.eq_ignore_ascii_case("permission");
            if !message.is_empty() {
                errors.push(field(message));
            }
        } else if line.starts_with("dbstat|") {
            if f.len() == 3
                && let Some(bytes) = long(f[2])
            {
                items.push(json!({"name":clean(f[1], 160),"bytes":bytes}));
            }
        } else if in_quick {
            quick.push(clean(line, 1000));
        } else if let Some((key, value)) = line.split_once('=').filter(|(k, _)| is_field_key(k, 64)) {
            fields.set(key, value.trim());
        } else if line.eq_ignore_ascii_case("ok") {
            quick.push("ok".to_owned());
        } else {
            let line_lower = line.to_lowercase();
            // dbstat is an optional SQLite build feature, so its absence is not an error.
            let no_dbstat = line_lower.contains("no such table") && line_lower.contains("dbstat");
            if !no_dbstat && sqlite_error(line) {
                errors.push(clean(line, 1000));
            }
        }
    }

    let combined = errors.join("\n").to_lowercase();
    let or_error = |fallback: &str| Some(first_error(&errors).unwrap_or_else(|| fallback.to_owned()));
    let is_ok = |line: &&String| line.eq_ignore_ascii_case("ok");
    let failed_check = quick.iter().rfind(|l| !is_ok(l));
    let corrupt = failed_check.is_some()
        || contains_any(&combined, &["malformed", "corrupt", "database disk image", "integrity check"]);
    let (status, error) = if unsupported
        || (lower.contains("sqlite3") && contains_any(&lower, &["command not found", "not installed"]))
    {
        ("unsupported", or_error("sqlite3 is not installed."))
    } else if permission
        || contains_any(
            &combined,
            &[
                "permission denied",
                "access denied",
                "not authorized",
                "unable to open database file",
                "readonly database",
            ],
        )
    {
        ("permission-denied", or_error("SQLite file access was denied."))
    } else if missing {
        ("unreachable", or_error("SQLite database file is missing."))
    } else if contains_any(&combined, &["timed out", "timeout"]) || (started && !ended) {
        ("unreachable", or_error("SQLite probe timed out or returned incomplete output."))
    } else if corrupt {
        ("degraded", or_error(failed_check.map_or("SQLite integrity check failed.", |l| l)))
    } else if contains_any(&combined, &["database is locked", "database is busy"]) {
        ("degraded", or_error("SQLite database is busy."))
    } else if !errors.is_empty() {
        (
            if fields.is_empty() { "unreachable" } else { "degraded" },
            or_error("SQLite probe returned an error."),
        )
    } else if let Some(status) = tagged {
        let error = (status != "healthy")
            .then(|| format!("SQLite probe reported {}.", status_name(status)));
        (status, error)
    } else {
        let complete = fields.has("sqlite_version")
            && fields.long("page_count").is_some()
            && fields.long("page_size").is_some_and(|v| v > 0)
            && fields.long("freelist_count").is_some()
            && !fields.text("journal_mode", 40).is_empty();
        if complete && quick.iter().any(|l| is_ok(&l)) {
            ("healthy", None)
        } else {
            (
                if fields.is_empty() && quick.is_empty() { "unknown" } else { "degraded" },
                Some("SQLite probe data is incomplete.".to_owned()),
            )
        }
    };

    let (pages, page_size) = (fields.long("page_count"), fields.long("page_size"));
    let free_pages = fields.long("freelist_count");
    let bytes = |count: Option<i64>| count?.checked_mul(page_size?);
    let dbstat = if items.is_empty() { "unavailable" } else { "available" };
    items.truncate(5);
    json!({"status":status,"error":error,"version":fields.text("sqlite_version", 80),
        "database_bytes":bytes(pages).or(tagged_bytes),"free_bytes":bytes(free_pages).or(tagged_free),
        "free_ratio":free_pages.zip(pages.filter(|p| *p > 0)).map(|(f, p)| f as f64 / p as f64),
        "replication_role":"n/a","replication_state":"n/a",
        "maintenance_notes":format!("busy_timeout={};query_only={};dbstat={dbstat}",
            fields.text("busy_timeout", 20), fields.text("query_only", 20)),
        "items":items})
}

// ---------------------------------------------------------------- MongoDB

fn mongo_tags(text: &str) -> Fields {
    let mut tags = Fields::default();
    for line in text.split('\n').map(str::trim) {
        let mut merge = |values: &str| {
            for (key, value) in &pairs(values).0 {
                tags.set(key, value);
            }
        };
        if let Some(rest) = line.strip_prefix("@@DBPROBE|") {
            if let Some((kind, values)) = rest.split_once('|')
                && kind_of(kind) == Some("mongo")
            {
                merge(values);
            }
        } else if let Some(rest) = line.strip_prefix("@@DBREPLICATION|") {
            merge(rest);
        } else if let Some(rest) = line.strip_prefix("@@DBSTORAGE|total|") {
            for (key, value) in ["database_bytes", "index_bytes", "free_bytes"].iter().zip(rest.split('|')) {
                tags.set(key, value);
            }
        }
    }
    tags
}

fn json_object_at(text: &str, start: usize) -> Option<Value> {
    let (mut depth, mut in_string, mut escaped) = (0, false, false);
    for (offset, byte) in text.as_bytes()[start..].iter().enumerate() {
        match byte {
            _ if escaped => escaped = false,
            b'\\' if in_string => escaped = true,
            b'"' => in_string = !in_string,
            _ if in_string => {}
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return serde_json::from_str(&text[start..=start + offset]).ok();
                }
            }
            _ => {}
        }
    }
    None
}

fn mongo_json(text: &str) -> Option<Value> {
    const MARKER: &str = "@@OPSDESK_MONGO_JSON";
    if let Some(marker) = text.find(MARKER) {
        let after = &text[marker + MARKER.len()..];
        let start = text.len() - after.trim_start().len();
        return text[start..].starts_with('{').then(|| json_object_at(text, start))?;
    }
    text.match_indices('{')
        .take(16)
        .find_map(|(start, _)| json_object_at(text, start))
}

fn find<'a>(parent: Option<&'a Value>, names: &[&str], test: fn(&Value) -> bool) -> Option<&'a Value> {
    names.iter().find_map(|name| parent?.get(name).filter(|v| test(v)))
}

fn object<'a>(parent: Option<&'a Value>, names: &[&str]) -> Option<&'a Value> {
    find(parent, names, Value::is_object)
}

fn array<'a>(parent: Option<&'a Value>, names: &[&str]) -> Option<&'a Vec<Value>> {
    find(parent, names, Value::is_array)?.as_array()
}

fn json_text(parent: Option<&Value>, maximum: usize, names: &[&str]) -> String {
    names
        .iter()
        .find_map(|name| match parent?.get(name)? {
            Value::String(text) => Some(clean(text, maximum)),
            Value::Number(number) => Some(limit(&number.to_string(), maximum)),
            _ => None,
        })
        .unwrap_or_default()
}

fn json_long(parent: Option<&Value>, names: &[&str]) -> Option<i64> {
    names.iter().find_map(|name| {
        let value = parent?.get(name)?;
        value
            .as_i64()
            .or_else(|| any_long(value.as_str()?))
            .or_else(|| any_long(value.get("$numberLong")?.as_str()?))
            .filter(|v| *v >= 0)
    })
}

fn json_int(parent: Option<&Value>, names: &[&str]) -> Option<i32> {
    json_long(parent, names).and_then(|v| i32::try_from(v).ok())
}

fn json_double(parent: Option<&Value>, names: &[&str]) -> Option<f64> {
    names.iter().find_map(|name| {
        let value = parent?.get(name)?;
        value
            .as_f64()
            .filter(|v| v.is_finite() && *v >= 0.0)
            .or_else(|| double(value.as_str()?))
    })
}

fn json_bool(parent: Option<&Value>, name: &str) -> Option<bool> {
    match parent?.get(name)? {
        Value::Bool(value) => Some(*value),
        Value::Number(number) => number.as_f64().map(|v| v != 0.0),
        Value::String(text) => match text.trim().to_ascii_lowercase().as_str() {
            "true" | "1" => Some(true),
            "false" | "0" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

fn optime_millis(member: Option<&Value>) -> Option<i64> {
    let text = json_text(member, 80, &["optimeDate"]);
    let date = chrono::DateTime::parse_from_rfc3339(&text)
        .map(|d| d.timestamp_millis())
        .or_else(|_| {
            chrono::NaiveDateTime::parse_from_str(&text, "%Y-%m-%dT%H:%M:%S%.f")
                .map(|d| d.and_utc().timestamp_millis())
        });
    if let Ok(date) = date {
        return Some(date);
    }
    let optime = object(member, &["optime"]);
    json_long(optime, &["ts", "t"])
        .or_else(|| json_long(object(optime, &["$timestamp"]), &["t"]))?
        .checked_mul(1000)
}

#[derive(Default)]
struct Replication {
    role: String,
    state: String,
    lag_seconds: Option<f64>,
    source: Option<String>,
    last_error: Option<String>,
}

fn mongo_replication(root: Option<&Value>, role: String) -> Replication {
    let hello = object(root, &["hello", "isMaster"]);
    let replication = object(root, &["replication", "replSetGetStatus"]);
    let either = |maximum, name| {
        some(json_text(replication, maximum, &[name]))
            .unwrap_or_else(|| json_text(hello, maximum, &[name]))
    };
    let set_name = either(120, "setName");
    let primary = either(200, "primary");
    let role = if !role.is_empty() {
        role
    } else if replication.is_none() && hello.is_none() {
        "unknown".to_owned()
    } else if set_name.is_empty() {
        "standalone".to_owned()
    } else {
        match json_bool(hello, "isWritablePrimary") {
            Some(true) => "primary",
            Some(false) => "secondary",
            None => "replica",
        }
        .to_owned()
    };
    let Some(members) = array(replication, &["members"]) else {
        let has_status = object(root, &["serverStatus", "status"]).is_some()
            || root.is_some_and(|r| r.get("version").is_some());
        let state = if set_name.is_empty() && has_status { "standalone" } else { "unknown" };
        return Replication {
            role,
            state: state.to_owned(),
            source: some(primary),
            ..Default::default()
        };
    };
    let members = members
        .iter()
        .filter(|m| m.is_object())
        .take(50)
        .map(|m| {
            let m = Some(m);
            (
                json_text(m, 200, &["name"]),
                json_int(m, &["health"]),
                json_text(m, 80, &["state", "stateStr"]),
                optime_millis(m),
            )
        })
        .collect::<Vec<_>>();
    let primary_time = members
        .iter()
        .filter(|m| m.2.eq_ignore_ascii_case("PRIMARY"))
        .filter_map(|m| m.3)
        .max()
        .or_else(|| {
            members
                .iter()
                .filter(|m| !primary.is_empty() && m.0 == primary)
                .filter_map(|m| m.3)
                .max()
        });
    let lag_seconds = primary_time.and_then(|time| {
        members
            .iter()
            .filter_map(|m| m.3)
            .map(|optime| ((time - optime) as f64 / 1000.0).max(0.0))
            .reduce(f64::max)
    });
    let unhealthy = members
        .iter()
        .filter(|m| m.1 != Some(1))
        .map(|m| if m.0.is_empty() { "unknown member" } else { m.0.as_str() })
        .collect::<Vec<_>>();
    let last_error = if !unhealthy.is_empty() {
        let names = unhealthy[..unhealthy.len().min(5)].join(",");
        Some(format!("Unhealthy members: {names}"))
    } else if primary_time.is_none() {
        Some("No primary member optime was available.".to_owned())
    } else {
        None
    };
    Replication {
        role,
        state: if last_error.is_some() { "degraded" } else { "healthy" }.to_owned(),
        lag_seconds,
        source: Some(primary),
        last_error,
    }
}

fn mongo_errors(root: Option<&Value>, text: &str, tags: &Fields) -> Vec<String> {
    let mut messages = tags.tag("error").map(|e| limit(e, 500)).into_iter().collect::<Vec<_>>();
    for error in array(root, &["errors"]).into_iter().flatten() {
        let source = json_text(Some(error), 80, &["source"]);
        let message = json_text(Some(error), 300, &["message", "errmsg"]);
        if message.is_empty() {
            continue;
        }
        messages.push(if source.is_empty() { message } else { format!("{source}: {message}") });
    }
    messages.truncate(10);
    for line in text.split('\n').map(str::trim) {
        if messages.len() >= 10 {
            break;
        }
        let lower = line.to_lowercase();
        if starts_with_any(
            &lower,
            &["mongoservererror:", "mongonetworkerror:", "mongoerror:", "error:", "uncaught "],
        ) || contains_any(
            &lower,
            &["econnrefused", "authentication failed", "not authorized", "server selection timeout"],
        ) {
            messages.push(clean(line, 500));
        }
    }
    messages
}

fn mongo_queries(root: Option<&Value>, text: &str) -> Vec<Value> {
    let mut queries = Vec::new();
    for line in text.split('\n').map(str::trim) {
        if !line.starts_with("@@DBQUERY|") {
            continue;
        }
        let f = line.split('|').collect::<Vec<_>>();
        if f.len() < 5 {
            continue;
        }
        let Some(id) = some(clean(f[1], 120)) else {
            continue;
        };
        queries.push(json!({"id":id,"user":some(clean(f[2], 160)),
            "state":some(clean(f[3], 80)).unwrap_or_else(|| "active".to_owned()),"age":double(f[4]),
            "wait":some(clean(f.get(5).copied().unwrap_or(""), 160)),
            "blockers":blockers(f.get(6).copied().unwrap_or(""))}));
    }
    let operations = array(root, &["operations", "longQueries", "inprog"])
        .or_else(|| array(object(root, &["currentOp"]), &["inprog"]));
    for operation in operations.into_iter().flatten().filter(|o| o.is_object()) {
        let operation = Some(operation);
        let Some(id) = some(json_text(operation, 120, &["opid", "id"])) else {
            continue;
        };
        let state = if json_bool(operation, "waiting") == Some(true) {
            "waiting".to_owned()
        } else {
            some(json_text(operation, 80, &["op"])).unwrap_or_else(|| "active".to_owned())
        };
        queries.push(json!({"id":id,"user":null,"state":state,
            "age":json_double(operation, &["secs_running", "ageSeconds"]),
            "wait":some(json_text(operation, 160, &["waitState", "waitEvent"])),"blockers":[]}));
    }
    queries.truncate(20);
    queries
}

fn mongo_notes(root: Option<&Value>, cache: Option<&Value>, last_error: Option<&str>) -> String {
    let mut notes = Vec::new();
    for (key, projected, raw) in [
        ("wiredtiger_cache_bytes", "cacheBytes", "bytes currently in the cache"),
        ("wiredtiger_cache_max", "cacheMaxBytes", "maximum bytes configured"),
        ("wiredtiger_cache_dirty", "cacheDirtyBytes", "tracked dirty bytes in the cache"),
        ("wiredtiger_cache_reads", "cacheReads", "pages read into cache"),
        ("wiredtiger_cache_writes", "cacheWrites", "pages written from cache"),
        ("wiredtiger_cache_evictions", "cacheEvictions", "pages evicted by application threads"),
    ] {
        if let Some(value) = json_long(cache, &[projected, raw]) {
            notes.push(format!("{key}={value}"));
        }
    }
    let members = array(object(root, &["replication", "replSetGetStatus"]), &["members"]);
    for member in members.into_iter().flatten().take(20) {
        let member = Some(member);
        let or_unknown = |value: Option<String>, unknown: &str| value.unwrap_or_else(|| unknown.to_owned());
        notes.push(format!(
            "replica_member={}:health={}:state={}:lag={}",
            or_unknown(some(json_text(member, 120, &["name"])), "unknown"),
            or_unknown(json_int(member, &["health"]).map(|v| v.to_string()), "?"),
            json_text(member, 40, &["state", "stateStr"]),
            or_unknown(json_double(member, &["lagSeconds"]).map(|v| decimal(v, 3)), "?"),
        ));
    }
    if let Some(error) = last_error {
        notes.push(format!("replication_error={}", field(error)));
    }
    limit(&notes.join(";"), 4096)
}

fn mongo_permission(text: &str) -> bool {
    contains_any(
        text,
        &[
            "not authorized",
            "unauthorized",
            "authorization failed",
            "authentication failed",
            "authentication required",
            "requires authentication",
            "failed to authenticate",
            "invalid credential",
            "permission denied",
            "not permitted",
            "noauth",
            "noperm",
        ],
    )
}

fn mongo_unreachable(text: &str) -> bool {
    contains_any(
        text,
        &[
            "mongonetworkerror",
            "econnrefused",
            "enotfound",
            "etimedout",
            "timed out",
            "server selection timeout",
            "no route to host",
            "connection refused",
            "failed to connect",
        ],
    )
}

fn parse_mongo(output: &str) -> Value {
    let text = limit(output, 1024 * 1024);
    let lower = text.to_lowercase();
    let tags = mongo_tags(&text);
    let tagged = tags.get("status").map(status_or_denied);
    let incomplete = text.contains("@@OPSDESK_MONGO_BEGIN") && !text.contains("@@OPSDESK_MONGO_END");
    let unsupported = text.contains("@@OPSDESK_MONGO_STATUS|unsupported|")
        || (lower.contains("mongo") && contains_any(&lower, &["command not found", "not installed"]))
        || tagged == Some("unsupported");
    let document = mongo_json(&text);
    let root = document.as_ref();
    let server = object(root, &["serverStatus", "status"]).or(root);
    let stats = object(root, &["dbStats", "databaseStats"]);
    let connections = object(server, &["connections"]).or_else(|| object(root, &["connections"]));
    let cache = object(object(server, &["wiredTiger"]), &["cache"]).or_else(|| object(root, &["wiredTiger"]));

    let tag_long = |keys: &[&str]| keys.iter().find_map(|k| tags.tag(k)).and_then(long);
    let tag_int = |keys: &[&str]| tag_long(keys).and_then(|v| i32::try_from(v).ok());
    let tag_text = |key| tags.tag(key).map(str::to_owned);
    let version = some(json_text(server, 80, &["version"]))
        .or_else(|| tag_text("version"))
        .unwrap_or_default();
    let uptime = json_double(server, &["uptime"])
        .or_else(|| json_long(server, &["uptimeMillis"]).map(|ms| ms as f64 / 1000.0))
        .or_else(|| tags.double("uptime"));
    let current = json_int(connections, &["current"]).or_else(|| tag_int(&["connected", "current"]));
    let active = json_int(connections, &["active"]).or_else(|| tag_int(&["active"]));
    let available = json_int(connections, &["available"]).or_else(|| tag_int(&["available"]));
    let data = json_long(stats, &["dataSize"]).or_else(|| tag_long(&["database_bytes", "data_size"]));
    let storage = json_long(stats, &["storageSize"]).or_else(|| tag_long(&["storage_bytes"]));
    let index = json_long(stats, &["indexSize"]).or_else(|| tag_long(&["index_bytes"]));
    let free = json_long(stats, &["fsTotalSize"])
        .zip(json_long(stats, &["fsUsedSize"]))
        .filter(|(total, used)| used <= total)
        .map(|(total, used)| total - used)
        .or_else(|| tag_long(&["free_bytes"]));

    let errors = mongo_errors(root, &text, &tags);
    let combined = errors.join("\n").to_lowercase();
    let role = some(json_text(root, 80, &["replicationRole"]))
        .or_else(|| tag_text("role"))
        .unwrap_or_default();
    let mut replication = mongo_replication(root, role);
    replication.role = tag_text("role").unwrap_or(replication.role);
    replication.state = tag_text("state").unwrap_or(replication.state);
    update(&mut replication.lag_seconds, tags.double("lag_seconds"));
    update(&mut replication.source, tag_text("source"));
    update(&mut replication.last_error, tag_text("last_error"));

    let or_error = |fallback: &str| Some(first_error(&errors).unwrap_or_else(|| fallback.to_owned()));
    let (status, error) = if unsupported {
        ("unsupported", or_error("mongosh/mongo is not installed."))
    } else if tagged == Some("permission-denied") || mongo_permission(&lower) || mongo_permission(&combined) {
        ("permission-denied", or_error("MongoDB authentication or permission was denied."))
    } else if tagged == Some("unreachable")
        || mongo_unreachable(&lower)
        || mongo_unreachable(&combined)
        || incomplete
    {
        ("unreachable", or_error("MongoDB probe timed out or could not connect."))
    } else if let Some(status) = tagged {
        let error = (status != "healthy")
            .then(|| or_error(&format!("MongoDB probe reported {}.", status_name(status))));
        (status, error.flatten())
    } else if server.is_none() {
        ("unknown", or_error("MongoDB probe returned no server status."))
    } else if replication.state.eq_ignore_ascii_case("degraded") || !errors.is_empty() {
        ("degraded", first_error(&errors).or_else(|| replication.last_error.clone()))
    } else if version.is_empty() || uptime.is_none() || current.is_none() {
        ("degraded", Some("MongoDB server status is incomplete.".to_owned()))
    } else {
        ("healthy", None)
    };
    json!({"status":status,"error":error,"version":version,"uptime":uptime,"connected":current,
        "active":active,"maximum":null,"available":available,"database_bytes":data.or(storage),
        "table_bytes":data,"index_bytes":index,"free_bytes":free,"replication_role":replication.role,
        "replication_state":replication.state,"lag_bytes":tag_long(&["lag_bytes"]),
        "lag_seconds":replication.lag_seconds,"replication_source":replication.source,
        "replication_last_error":replication.last_error,
        "maintenance_notes":mongo_notes(root, cache, replication.last_error.as_deref()),
        "items":[],"queries":mongo_queries(root, &text)})
}

fn probe(input: *const c_char, parse: fn(&str) -> Value) -> *mut c_char {
    return_text(&parse(&input_text(input).unwrap_or_default()).to_string())
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_database_parse_postgres(input: *const c_char) -> *mut c_char {
    probe(input, parse_postgres)
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_database_parse_mariadb(input: *const c_char) -> *mut c_char {
    probe(input, parse_mariadb)
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_database_parse_redis(input: *const c_char) -> *mut c_char {
    probe(input, parse_redis)
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_database_parse_sqlite(input: *const c_char) -> *mut c_char {
    probe(input, parse_sqlite)
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_database_parse_mongo(input: *const c_char) -> *mut c_char {
    probe(input, parse_mongo)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dump(kind: &'static str, format: &'static str) -> Dump<'static> {
        Dump {
            kind,
            container: None,
            runtime: "docker",
            database: "app",
            file: "/var/lib/app/app.db",
            format,
            destination: "/var/backups/opsdesk/databases/app.dump",
        }
    }

    #[test]
    fn every_engine_stages_checks_and_never_overwrites() {
        for (kind, format) in [
            ("postgres", "PostgresCustom"),
            ("mariadb", "MariaSqlGzip"),
            ("sqlite", "SqliteSnapshot"),
            ("redis", "RedisRdb"),
            ("mongo", "MongoArchive"),
        ] {
            let script = dump_script(&dump(kind, format)).expect(kind);
            assert!(!script.contains("{{"), "{kind} has an unfilled placeholder");
            assert!(!script.contains('\r'));
            for part in [
                "umask 077",
                "trap dump_cleanup EXIT",
                "dump_require \"$?\" 'mktemp'",
                "dump_refuse_existing\n",
                "ln -T -- \"$P\" \"$D\"",
                "dump_publish \"$T",
            ] {
                assert!(script.contains(part), "{kind} lacks {part}");
            }
        }
    }

    #[test]
    fn unsafe_dump_requests_are_refused() {
        let base = || dump("sqlite", "SqliteSnapshot");
        let same = Dump { file: "/var/backups/opsdesk/databases/app.dump", ..base() };
        let outside = Dump { destination: "/etc/passwd", ..base() };
        let climbing = Dump { destination: "/var/backups/opsdesk/databases/../../x", ..base() };
        let container = Dump { container: Some("app"), ..base() };
        let wrong_format = Dump { format: "RedisRdb", ..base() };
        let bad_name = Dump { database: "app; rm -rf /", ..dump("postgres", "PostgresCustom") };
        let no_name = Dump { database: "", ..dump("postgres", "PostgresCustom") };
        for refused in [same, outside, climbing, container, wrong_format, bad_name, no_name] {
            assert!(dump_script(&refused).is_none());
        }
    }

    /// Runs the part of a dump that happens in the container, with tools that show how they were called.
    fn in_container(kind: &'static str, format: &'static str, database: &'static str, settings: &str) -> Option<String> {
        let script = dump_script(&Dump { container: Some("db-1"), database, ..dump(kind, format) }).unwrap();
        let tools = "id(){ echo 1000; }; mktemp(){ echo \"$ROOT.cfg\"; }\n\
            pg_dump(){ echo \"pg_dump $* user=$PGUSER password=$PGPASSWORD\"; }\n\
            mariadb-dump(){ echo \"mariadb-dump $* password=${MYSQL_PWD:-none}\"; }\n\
            mongodump(){ echo \"mongodump $*\"; }\nexport -f id mktemp pg_dump mariadb-dump mongodump";
        let start = script.find("sh -c '").unwrap() + 6;
        let end = script[start..].find(" > \"$T\"").unwrap() + start;
        let bash = crate::test_bash::bash()?;
        let root = std::env::temp_dir().join(format!("opsdesk-db-{}", std::process::id())).to_string_lossy().replace('\\', "/");
        let code = format!("export ROOT='{root}'\n{tools}\n{settings}\nbash -c {}", &script[start..end]);
        let mut command = std::process::Command::new(bash);
        command.args(["-c", &code]);
        // Only what the test sets counts: build machines with a database installed have PGUSER and others set.
        for (name, _) in std::env::vars_os() {
            if ["PG", "POSTGRES_", "MYSQL_", "MARIADB_", "MONGO"].iter().any(|start| name.to_string_lossy().starts_with(start)) {
                command.env_remove(name);
            }
        }
        let output = command.output().unwrap();
        Some(String::from_utf8_lossy(&output.stdout).into_owned() + &String::from_utf8_lossy(&output.stderr))
    }

    #[test]
    fn a_container_is_dumped_with_its_own_user_and_database() {
        let Some(text) = in_container("postgres", "PostgresCustom", "", "export POSTGRES_USER=app POSTGRES_DB=shop POSTGRES_PASSWORD=pw") else { return };
        assert_eq!(text.trim(), "pg_dump -Fc shop user=app password=pw");
        assert_eq!(in_container("postgres", "PostgresCustom", "", "").unwrap().trim(), "pg_dump -Fc postgres user=postgres password=");
        assert_eq!(in_container("postgres", "PostgresCustom", "home-assistant", "").unwrap().trim(), "pg_dump -Fc home-assistant user=postgres password=");
        let maria = in_container("mariadb", "MariaSqlGzip", "", "export MYSQL_ROOT_PASSWORD=pw MYSQL_DATABASE=shop").unwrap();
        assert_eq!(maria.trim(), "mariadb-dump --single-transaction shop password=pw");
        assert!(in_container("mariadb", "MariaSqlGzip", "", "").unwrap().contains("this container has no default database"));
        assert_eq!(in_container("mongo", "MongoArchive", "", "").unwrap().trim(), "mongodump --archive --gzip");
        let mongo = in_container("mongo", "MongoArchive", "shop", "export MONGO_INITDB_ROOT_USERNAME=root MONGO_INITDB_ROOT_PASSWORD=pw").unwrap();
        assert!(mongo.contains("--username root --config") && mongo.contains("--db shop --archive") && !mongo.contains("pw"), "{mongo}");
    }

    /// With real databases in Docker. Changes the machine, so only the Backups job on GitHub runs it.
    #[test]
    #[ignore = "changes this machine"]
    fn real_databases_are_dumped() {
        assert_eq!(std::env::var("OPSDESK_REAL_TESTS").as_deref(), Ok("yes"), "Only run this on a machine that is thrown away.");
        let bash = |code: &str| {
            let output = std::process::Command::new("bash").args(["-c", code]).output().unwrap();
            (output.status.success(), String::from_utf8_lossy(&output.stdout).into_owned() + &String::from_utf8_lossy(&output.stderr))
        };
        let root = "/var/backups/opsdesk/databases";
        assert!(bash("mkdir -p /srv/opsdesk-real; rm -f /srv/opsdesk-real/app.db; sqlite3 /srv/opsdesk-real/app.db 'create table orders(id); insert into orders values (7)'").0);
        let mut failed = Vec::new();
        for (kind, format, image, settings, ready, fill, look) in [
            ("postgres", "PostgresCustom", "postgres:17-alpine", "-e POSTGRES_USER=app -e POSTGRES_PASSWORD=secret -e POSTGRES_DB=shop", "pg_isready -h 127.0.0.1 -U app",
                "psql -U app -d shop -c 'create table orders as select 7 as id'", "docker exec -i real-dump pg_restore -f - < FILE | grep -A1 '^COPY.*orders'"),
            ("mariadb", "MariaSqlGzip", "mariadb:11", "-e MARIADB_ROOT_PASSWORD=secret -e MARIADB_DATABASE=shop", "mariadb -h 127.0.0.1 -uroot -psecret -e 'select 1'",
                "mariadb -uroot -psecret shop -e 'create table orders as select 7 as id'", "gzip -dc FILE | grep 'INSERT INTO .orders.'"),
            ("mariadb", "MariaSqlGzip", "mysql:8.4", "-e MYSQL_ROOT_PASSWORD=secret -e MYSQL_DATABASE=shop", "mysql -h 127.0.0.1 -uroot -psecret -e 'select 1'",
                "mysql -uroot -psecret shop -e 'create table orders as select 7 as id'", "gzip -dc FILE | grep 'INSERT INTO .orders.'"),
            ("mongo", "MongoArchive", "mongo:7", "-e MONGO_INITDB_ROOT_USERNAME=root -e MONGO_INITDB_ROOT_PASSWORD=secret", "mongosh -u root -p secret --quiet --eval 1",
                "mongosh -u root -p secret --quiet --eval 'db.getSiblingDB(\"shop\").orders.insertOne({ id: 7 })'", "gzip -dc FILE | grep -a orders"),
            ("redis", "RedisRdb", "redis:7-alpine", "", "redis-cli ping", "redis-cli set orders 7", "grep -a orders FILE"),
            ("sqlite", "SqliteSnapshot", "", "", "", "", "sqlite3 FILE 'select id from orders' | grep 7"),
        ] {
            let quote = shell_quote;
            if !image.is_empty() {
                let (started, log) = bash(&format!(
                    "docker rm -fv real-dump >/dev/null 2>&1; docker run -d --name real-dump {settings} {image} >/dev/null; fine=0; for i in $(seq 1 90); do \
                     if docker exec real-dump sh -c {} >/dev/null 2>&1; then fine=$((fine+1)); [ $fine -lt 3 ] || break; else fine=0; fi; sleep 1; done; docker exec real-dump sh -c {}",
                    quote(ready),
                    quote(fill)
                ));
                assert!(started, "{image}: {log}");
            }
            let destination = format!("{root}/real-{}.dump", if image.is_empty() { "sqlite".to_owned() } else { image.replace(':', "-") });
            let script = dump_script(&Dump { kind, container: (!image.is_empty()).then_some("real-dump"), runtime: "docker", database: "",
                file: "/srv/opsdesk-real/app.db", format, destination: &destination }).unwrap();
            let _ = bash(&format!("rm -f {destination}"));
            let (ok, log) = bash(&script);
            let (found, content) = bash(&look.replace("FILE", &destination));
            println!("{kind} {image}: {}", if ok && found { "ok" } else { "FAILED" });
            if !(ok && found) {
                failed.push(format!("{kind} {image}\n{log}\n{content}"));
            }
        }
        let _ = bash("docker rm -fv real-dump");
        assert!(failed.is_empty(), "{}", failed.join("\n\n"));
    }

    #[test]
    fn values_are_never_expanded_as_placeholders() {
        assert_eq!(fill("{{A}} {{B}}", &[("A", "{{B}}"), ("B", "x")]), "{{B}} x");
    }
}
