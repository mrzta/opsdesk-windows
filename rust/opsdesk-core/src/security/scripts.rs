//! Read-only scripts that collect what the security logic judges. They run as root when the host allows it.

/// `key=value` lines for the scan. `KV` is replaced by the function that writes a line, so other output cannot fake one.
const SCAN: &str = r#"export LC_ALL=C
KV
has(){ command -v "$1" >/dev/null 2>&1 && echo 1 || echo 0; }
kv os "$(. /etc/os-release 2>/dev/null; echo "$PRETTY_NAME")"
kv root "$([ "$(id -u)" -eq 0 ] && echo 1 || echo 0)"
pm="unknown"; for m in apt-get:apt dnf:dnf yum:yum pacman:pacman apk:apk; do command -v "${m%%:*}" >/dev/null 2>&1 && { pm=${m##*:}; break; }; done; kv pkgmgr "$pm"
P=""
if [ "$(id -u)" -eq 0 ]; then kv priv 1; elif sudo -n true >/dev/null 2>&1; then P="sudo -n"; kv priv 1; else kv priv 0; fi
kv f2b_installed "$(has fail2ban-client)"
kv f2b_active "$(systemctl is-active fail2ban 2>/dev/null)"
kv cs_installed "$(has cscli)"
kv cs_active "$(systemctl is-active crowdsec 2>/dev/null)"
if [ "$(has cscli)" = 1 ]; then
  kv cs_bouncers "$($P cscli bouncers list -o raw 2>/dev/null | tail -n +2 | wc -l)"
fi
kv cs_fw_bouncer "$(systemctl is-active crowdsec-firewall-bouncer 2>/dev/null)"
ufw="$($P ufw status 2>/dev/null)"
kv ufw_state "$(printf '%s\n' "$ufw" | head -1)"
printf '%s\n' "$ufw" | awk '{sub(/ *#.*/,"")} /ALLOW|LIMIT/ && /Anywhere( \(v6\))? *$/{print $1}' | sort -u | while read -r a; do kv ufw_allow "$a"; done
kv input_drop "$( { $P nft list ruleset 2>/dev/null | grep -E 'hook input.*policy drop'; $P iptables -S INPUT 2>/dev/null | grep -e '-P INPUT DROP'; systemctl is-active firewalld 2>/dev/null | grep -x active; } | wc -l)"
if [ "$(has sshd)" = 1 ] || [ -x /usr/sbin/sshd ]; then
  $P /usr/sbin/sshd -T 2>/dev/null | grep -E '^(port|permitrootlogin|passwordauthentication|pubkeyauthentication|maxauthtries|permitemptypasswords|x11forwarding|kbdinteractiveauthentication) ' | while read -r k v; do kv "sshd_$k" "$v"; done
fi
au=0
on(){ systemctl is-active --quiet "$1" 2>/dev/null; }
applies(){ cat "$@" 2>/dev/null | grep -qiE '^[[:space:]]*apply_updates[[:space:]]*=[[:space:]]*(yes|true|on|1)'; }
case "$pm" in
  apt)
    command -v unattended-upgrade >/dev/null 2>&1 && apt-config dump APT::Periodic::Unattended-Upgrade 2>/dev/null | grep -qE '"[1-9]' && au=1
    up=$(apt list --upgradable 2>/dev/null | tail -n +2)
    kv pending "$(printf '%s' "$up" | grep -c .)"
    kv sec_updates "$(printf '%s' "$up" | grep -ci security)";;
  dnf|yum)
    if on dnf-automatic-install.timer; then au=1
    elif { on dnf-automatic.timer || on dnf5-automatic.timer; } && applies /etc/dnf/automatic.conf /etc/dnf/dnf5-plugins/automatic.conf /etc/dnf/automatic.conf.d/*.conf; then au=1
    elif on yum-cron && applies /etc/yum/yum-cron.conf; then au=1; fi
    kv pending "$($P "$pm" check-update -q 2>/dev/null | grep -cvE '^(Loaded|Update|Obsoleting|$| )')"
    kv sec_updates "$($P "$pm" updateinfo list updates 2>/dev/null | grep -ciE '/Sec\.|/Secur|[[:space:]]security[[:space:]]')";;
  pacman)
    if command -v checkupdates >/dev/null 2>&1; then up=$(checkupdates 2>/dev/null); else up=$(pacman -Qu 2>/dev/null); fi
    kv pending "$(printf '%s' "$up" | grep -c .)";;
  apk)
    [ -x /etc/periodic/daily/apk ] && au=1
    kv pending "$(apk -u list 2>/dev/null | wc -l)";;
esac
on opsdesk-auto-update.timer && au=1
kv auto_updates "$au"
rb=0; if [ -f /var/run/reboot-required ]; then rb=1; bt=$(awk '/^btime/{print $2}' /proc/stat 2>/dev/null); mt=$(stat -c %Y /var/run/reboot-required 2>/dev/null); [ -n "$bt" ] && [ -n "$mt" ] && [ "$mt" -lt "$bt" ] && rb=0; fi
if [ "$rb" = 0 ] && command -v needs-restarting >/dev/null 2>&1 && ! $P needs-restarting -r >/dev/null 2>&1; then rb=1; fi
kv reboot "$rb"
stale=0
if command -v needrestart >/dev/null 2>&1; then stale=$($P needrestart -b 2>/dev/null | grep -c '^NEEDRESTART-SVC'); fi
kv stale "$stale"
kv failed_logins "$($P journalctl -u ssh -u sshd --since '24 hours ago' --no-pager 2>/dev/null | grep -cE 'Failed password|Invalid user|authentication failure')"
ss -H -lntu 2>/dev/null | awk '{print $1" "$5}' | while read -r p a; do kv listen "$p $a"; done
if [ "$(has docker)" = 1 ]; then
  $P docker ps --format '{{.Names}} {{.Ports}}' 2>/dev/null | grep -E '0\.0\.0\.0|\[::\]' | while read -r n rest; do kv docker_public "$n $rest"; done
fi
"#;

/// Everything the Security page needs beyond the scan, in one round trip.
pub const DEEP: &str = r#"export LC_ALL=C LANG=C
printf '@@NOW|%s\n' "$(date +%s)"
printf '@@ROOT|%s\n' "$([ "$(id -u)" -eq 0 ] && echo 1 || echo 0)"
if command -v cscli >/dev/null 2>&1; then
  printf '@@CS|1\n'
  printf '@@CSVER|%s\n' "$(cscli version 2>&1 | grep -i -m1 'version' | head -c 80)"
  printf '@@CSSVC|%s\n' "$(systemctl is-active crowdsec 2>/dev/null)"
  if systemctl cat crowdsec-firewall-bouncer >/dev/null 2>&1; then printf '@@CSBSVC|%s\n' "$(systemctl is-active crowdsec-firewall-bouncer 2>/dev/null)"; fi
  if [ -f /run/opsdesk-bouncer-resume ]; then printf '@@CSPAUSE|%s\n' "$(head -c 20 /run/opsdesk-bouncer-resume)"; fi
  # The log lines of each alert are large and not needed.
  small(){ awk '/^  "events": \[$/{skip=1;next} skip{if($0 ~ /^  \],?$/)skip=0;next} {print}' | head -c 4000000; }
  printf '@@LOCAL_BEGIN\n'; cscli decisions list -o json --limit 0 2>/dev/null | small; printf '\n@@LOCAL_END\n'
  cscli decisions list -a -o raw --limit 0 2>/dev/null | awk -F, 'NR>1 && ($2=="CAPI" || $2 ~ /^lists/){n++; s[$4]++} END{printf "@@COMM|%d\n", n; for(k in s) printf "@@COMMSC|%d|%s\n", s[k], k}' | sort -t'|' -k2,2nr | head -n 13
  printf '@@ALERTS_BEGIN\n'; cscli alerts list -o json --limit 1000 --since 168h 2>/dev/null | small; printf '\n@@ALERTS_END\n'
  printf '@@BOUNCERS_BEGIN\n'; cscli bouncers list -o json 2>/dev/null; printf '\n@@BOUNCERS_END\n'
  printf '@@HUB_BEGIN\n'; cscli hub list -o json 2>/dev/null | head -c 1000000; printf '\n@@HUB_END\n'
  cred_path=$(cscli config show --key Config.API.Server.OnlineClient.CredentialsFilePath 2>/dev/null | head -n 1)
  case "$cred_path" in /*) ;; *) cred_path=/etc/crowdsec/online_api_credentials.yaml;; esac
  printf '@@CAPI_SHARING|%s\n' "$(cscli config show --key Config.API.Server.OnlineClient.Sharing 2>/dev/null | head -n 1)"
  if [ -s "$cred_path" ]; then printf '@@CAPI_ENROLLED|1\n'; else printf '@@CAPI_ENROLLED|0\n'; fi
else printf '@@CS|0\n'; fi
if command -v fail2ban-client >/dev/null 2>&1; then
  printf '@@F2B|1|%s\n' "$(systemctl is-active fail2ban 2>/dev/null)"
  for j in $(fail2ban-client status 2>/dev/null | sed -n 's/.*Jail list:[[:space:]]*//p' | tr -d ','); do
    st="$(fail2ban-client status "$j" 2>/dev/null)"
    printf '@@F2BJ|%s|%s|%s\n' "$j" "$(printf '%s\n' "$st" | sed -n 's/.*Currently banned:[[:space:]]*//p')" "$(printf '%s\n' "$st" | sed -n 's/.*Total banned:[[:space:]]*//p')"
  done
  printf '@@F2B24|%s\n' "$(cat /var/log/fail2ban.log.1 /var/log/fail2ban.log 2>/dev/null | grep ' Ban ' | awk -v d="$(date -d '24 hours ago' '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" 'd!="" && ($1" "$2)>=d' | wc -l | tr -d ' ')"
fi
printf '@@SSHD_BEGIN\n'; (sshd -T 2>/dev/null || /usr/sbin/sshd -T 2>/dev/null); printf '@@SSHD_END\n'
getent passwd 2>/dev/null | awk -F: '($3==0 || $3>=1000) && $7 !~ /(nologin|false|sync|shutdown|halt)$/ && $6 != "" {print $1":"$6}' | while IFS=: read -r u h; do
  f="$h/.ssh/authorized_keys"
  if [ -f "$f" ]; then
    printf '@@AKFILE|%s|%s\n' "$u" "$(stat -c %Y "$f" 2>/dev/null)"
    grep -vE '^[[:space:]]*(#|$)' "$f" 2>/dev/null | head -n 200 | WHO="$u" awk '{print "@@AK|" ENVIRON["WHO"] "|" $0}'
  fi
done
( cat /var/log/auth.log /var/log/secure 2>/dev/null; journalctl -u ssh -u sshd --since '-30 days' -o short-iso --no-pager 2>/dev/null ) | grep 'Accepted publickey' | awk '{u="";f=""; for(i=1;i<=NF;i++){ if($i=="for")u=$(i+1); if($i ~ /^SHA256:/)f=$i } if(u!=""&&f!=""){ts=($1 ~ /^[0-9][0-9][0-9][0-9]-/)?$1:$1" "$2" "$3; t[u"|"f]=ts}} END{for(k in t)printf "@@LASTUSE|%s|%s\n",k,t[k]}' | head -n 400
printf '@@SUDOGRP|%s\n' "$(getent group sudo wheel admin 2>/dev/null | cut -d: -f1,4 | tr '\n' ';')"
grep -rhE 'NOPASSWD' /etc/sudoers /etc/sudoers.d 2>/dev/null | grep -vE '^[[:space:]]*#' | head -n 30 | sed 's/^/@@NOPASSWD|/'
exit 0
"#;

/// The scan. With a nonce every line starts with it, and lines without it are ignored when the result is read.
pub fn scan(nonce: &str) -> String {
    let write = if nonce.is_empty() {
        r#"kv(){ printf '%s=%s\n' "$1" "$2"; }"#.to_owned()
    } else {
        format!(r#"kv(){{ printf '%s:%s=%s\n' '{nonce}' "$1" "$2"; }}"#)
    };
    format!("{}echo \"{}\"\n", SCAN.replacen("KV\n", &format!("{write}\n"), 1), end_marker(nonce))
}

pub fn end_marker(nonce: &str) -> String {
    if nonce.is_empty() { "##END".to_owned() } else { format!("{nonce}:##END") }
}
