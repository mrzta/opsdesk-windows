//! Read-only scripts that look for backup timers, tools and leftovers on a host.

/// Timers whose name mentions a backup tool, the restic version and the plans OpsDesk installed.
pub const TIMERS: &str = r##"ts(){ v=$(systemctl --timestamp=unix show "$1" -p "$2" --value 2>/dev/null); case "$v" in @*) ;; *) v=$(systemctl show "$1" -p "$2" --value 2>/dev/null); e=$(date -d "$v" +%s 2>/dev/null); if [ -n "$e" ] && [ "$e" -gt 0 ] 2>/dev/null; then v="@$e"; else v=''; fi;; esac; printf '%s' "$v"; }
for t in $(systemctl list-unit-files --type=timer --no-legend 2>/dev/null | awk '{print $1}' | grep -Ei 'backup|restic|borg|kopia'); do
  s=${t%.timer}.service
  next=$(ts "$t" NextElapseUSecRealtime)
  act=$(systemctl show "$t" -p ActiveState --value 2>/dev/null)
  res=$(systemctl show "$s" -p Result --value 2>/dev/null)
  last=$(ts "$s" ExecMainExitTimestamp)
  st=$(systemctl show "$s" -p ExecMainStatus --value 2>/dev/null)
  sact=$(systemctl show "$s" -p ActiveState --value 2>/dev/null)
  desc=$(systemctl show "$s" -p Description --value 2>/dev/null | tr '|' '/')
  echo "@@TIMER|$t|$s|$act|$next|$last|$res|$st|$sact|$desc"
  echo "@@CALENDAR|$t|$(systemctl show "$t" -p TimersCalendar --value 2>/dev/null | sed -n 's/.*OnCalendar=\([^;]*\) ;.*/\1/p' | head -1)"
done
echo "@@RESTIC|$(command -v restic >/dev/null 2>&1 && restic version 2>/dev/null | head -1 || echo missing)"
ls -1 /etc/opsdesk-backup 2>/dev/null | sed 's/^/@@PLAN|/'"##;

/// Configuration files are only searched for repository lines; passphrases and keys are never read.
pub const DISCOVERY: &str = r##"tool(){ p=$(command -v "$1" 2>/dev/null || true); if [ -n "$p" ]; then v=$("$1" version 2>/dev/null | head -1 | tr '|' '/'); printf '@@TOOL|%s|%s|%s\n' "$1" "$v" "$p"; else printf '@@TOOL|%s|missing|\n' "$1"; fi; }
tool restic
tool borg
tool kopia
tool rclone
tool borgmatic
tool resticprofile
tool autorestic
tool proxmox-backup-client
for f in /etc/borgmatic/config.yaml /etc/borgmatic/config.yml /etc/borgmatic.d/*.yaml /etc/borgmatic.d/*.yml /root/.config/borgmatic/config.yaml /root/.config/borgmatic.d/*.yaml; do
  [ -f "$f" ] || continue
  repo=$(grep -E '^[[:space:]]*(repository|repo):' "$f" 2>/dev/null | head -1 | sed -E 's/^[^:]+:[[:space:]]*//' | tr -d '"' | cut -c1-300 | tr '|' '/')
  printf '@@CONFIG|borgmatic|%s|%s\n' "$f" "$repo"
done
for f in /etc/resticprofile/profiles.toml /root/.config/resticprofile/profiles.toml /root/.resticprofile/profiles.toml; do
  [ -f "$f" ] || continue
  grep -E '^[[:space:]]*(repository|repo)[[:space:]]*=' "$f" 2>/dev/null | head -5 | while IFS= read -r line; do
    repo=$(printf '%s' "$line" | sed -E 's/^[^=]+=[[:space:]]*//' | tr -d '"' | cut -c1-300 | tr '|' '/')
    printf '@@CONFIG|resticprofile|%s|%s\n' "$f" "$repo"
  done
done
for f in /etc/autorestic/autorestic.yml /root/.autorestic.yml /root/.config/autorestic/autorestic.yml; do
  [ -f "$f" ] || continue
  grep -E '^[[:space:]]*(repository|from|to):' "$f" 2>/dev/null | head -8 | while IFS= read -r line; do
    repo=$(printf '%s' "$line" | sed -E 's/^[^:]+:[[:space:]]*//' | tr -d '"' | cut -c1-300 | tr '|' '/')
    printf '@@CONFIG|autorestic|%s|%s\n' "$f" "$repo"
  done
done
for f in /etc/systemd/system/*.service /etc/systemd/system/*/*.service; do
  [ -f "$f" ] || continue
  grep -qEi '(restic|borg|kopia)' "$f" 2>/dev/null || continue
  script=$(sed -n 's/^ExecStart=\([^ ]*\).*/\1/p' "$f" 2>/dev/null | head -1)
  case "$script" in /*) ;; *) continue;; esac
  [ -r "$script" ] || continue
  grep -hE 'RESTIC_REPOSITORY=|BORG_REPO=|( -r |--repo[= ])' "$script" 2>/dev/null | head -3 | while IFS= read -r line; do
    value=$(printf '%s' "$line" | sed -E 's/^.*(RESTIC_REPOSITORY|BORG_REPO)=//; s/^.*( -r |--repo[= ])//; s/[;[:space:]].*$//' | tr -d '"' | cut -c1-300 | tr '|' '/')
    [ -n "$value" ] || continue
    printf '@@CONFIG|restic-unit|%s|%s\n' "$script" "$value"
  done
done
crontab -l 2>/dev/null | grep -Ei '(^|[^a-z])(restic|borg|kopia)[[:space:]]' | head -20 | sed 's/|/\//g' | while IFS= read -r line; do printf '@@CRON|%s\n' "$line"; done
for f in /etc/cron.d/* /var/spool/cron/crontabs/* /var/spool/cron/*; do
  [ -f "$f" ] || continue
  grep -Ei '(^|[^a-z])(restic|borg|kopia)[[:space:]]' "$f" 2>/dev/null | head -5 | sed 's/|/\//g' | while IFS= read -r line; do printf '@@CRON|%s|%s\n' "$f" "$line"; done
done
find /var/backups/opsdesk/databases -maxdepth 2 -type f -printf '@@LEGACY|%p|%s|%T@\n' 2>/dev/null | head -200
if command -v docker >/dev/null 2>&1; then
  docker volume ls -q 2>/dev/null | head -64 | while IFS= read -r v; do
    [ -n "$v" ] || continue
    mp=$(docker volume inspect -f '{{.Mountpoint}}' "$v" 2>/dev/null || true)
    sz=$(du -sb "$mp" 2>/dev/null | cut -f1 || true)
    printf '@@VOLUME|%s|%s|%s\n' "$v" "${sz:-0}" "$mp"
  done
  docker ps --format '{{.Label "com.docker.compose.project.working_dir"}}' 2>/dev/null | grep '^/' | sort -u | head -32 | while IFS= read -r p; do printf '@@PATH|%s\n' "$p"; done
fi"##;
