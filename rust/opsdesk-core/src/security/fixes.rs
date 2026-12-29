//! Scripts that repair what the scan found. Every script stops at the first error.

use serde_json::{Value, json};

const HEADER: &str = "set -e\nSUDO=\"\"; [ \"$(id -u)\" -ne 0 ] && SUDO=\"sudo -n\"\n";
/// Never stops to ask about a changed configuration file: the one on the host stays.
const APT: &str =
    "apt(){ $SUDO env DEBIAN_FRONTEND=noninteractive apt-get -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold \"$@\"; }\n";

fn fix(title: &str, description: impl Into<String>, body: &str, risky: bool) -> Value {
    let apt = if body.contains("apt update") || body.contains("apt install") { APT } else { "" };
    json!({ "title": title, "description": description.into(), "script": format!("{HEADER}{apt}{}\n", body.trim_end()), "risky": risky })
}

/// Installs a package with whatever package manager the host has.
fn install(package: &str) -> String {
    format!(
        "if command -v apt-get >/dev/null 2>&1; then apt update -qq; apt install -y {package}\n\
         elif command -v dnf >/dev/null 2>&1; then $SUDO dnf install -y {package}\n\
         elif command -v yum >/dev/null 2>&1; then $SUDO yum install -y {package}\n\
         elif command -v pacman >/dev/null 2>&1; then $SUDO pacman -S --noconfirm --needed {package}\n\
         elif command -v apk >/dev/null 2>&1; then $SUDO apk add {package}\n\
         else echo 'No supported package manager found' >&2; exit 1; fi\n"
    )
}

pub fn start(title: &str, unit: &str) -> Value {
    fix(title, "It is installed but not running.", &format!("$SUDO systemctl enable --now {unit}\nsystemctl is-active {unit}"), false)
}

pub fn install_fail2ban() -> Value {
    let body = install("fail2ban")
        + r#"$SUDO mkdir -p /etc/fail2ban/jail.d
ports=$($SUDO /usr/sbin/sshd -T 2>/dev/null | awk '$1=="port"{print $2}' | paste -sd, -)
printf '[sshd]\nenabled = true\nport = %s\nmaxretry = 5\nfindtime = 10m\nbantime = 1h\nbackend = systemd\n' "${ports:-ssh}" | $SUDO tee /etc/fail2ban/jail.d/opsdesk-sshd.local >/dev/null
$SUDO systemctl enable --now fail2ban
$SUDO systemctl restart fail2ban
sleep 2
$SUDO fail2ban-client status"#;
    fix("Install fail2ban", "Installs fail2ban for SSH: 5 failures in 10 minutes ban an address for 1 hour.", &body, false)
}

const CROWDSEC_KEY_SHA256: &str = "cd5729fe6f95d29efc48f1cfe63e0d4a3088506cf99f3cf74b572c4b70429980";

/// Debian and Ubuntu only: the pinned repository key is for their packages.
pub fn install_crowdsec() -> Value {
    let body = r#". /etc/os-release
case "${ID:-}" in debian|ubuntu) ;; *) echo "Unsupported distribution for the CrowdSec repository: ${ID:-unknown}" >&2; exit 1;; esac
[ -n "${VERSION_CODENAME:-}" ] || { echo "Cannot determine the distribution codename." >&2; exit 1; }
apt update -qq
apt install -y curl gnupg ca-certificates
KEYTMP="$(mktemp)"; trap 'rm -f "$KEYTMP"' EXIT
curl -fsSL https://packagecloud.io/crowdsec/crowdsec/gpgkey -o "$KEYTMP" || { echo "Failed to download the CrowdSec repository key." >&2; exit 1; }
GOT="$(sha256sum "$KEYTMP" | cut -d' ' -f1)"
if [ "$GOT" != "KEY_SHA256" ]; then echo "The CrowdSec repository key is not the expected one (got $GOT). Nothing was installed." >&2; exit 1; fi
$SUDO mkdir -p /etc/apt/keyrings
$SUDO gpg --batch --yes --dearmor -o /etc/apt/keyrings/crowdsec.gpg "$KEYTMP"
$SUDO chmod 644 /etc/apt/keyrings/crowdsec.gpg
printf 'deb [signed-by=/etc/apt/keyrings/crowdsec.gpg] https://packagecloud.io/crowdsec/crowdsec/%s/ %s main\n' "$ID" "$VERSION_CODENAME" | $SUDO tee /etc/apt/sources.list.d/crowdsec.list >/dev/null
apt update -qq
apt install -y crowdsec crowdsec-firewall-bouncer-nftables
$SUDO cscli collections install crowdsecurity/sshd 2>&1 || true
$SUDO systemctl enable --now crowdsec crowdsec-firewall-bouncer
$SUDO systemctl restart crowdsec
sleep 3
$SUDO cscli bouncers list"#;
    let description = "Adds the CrowdSec package repository, but only if its key is the known one. Then installs CrowdSec, its SSH rules and the \
        firewall part that blocks attackers.";
    fix("Install CrowdSec", description, &body.replace("KEY_SHA256", CROWDSEC_KEY_SHA256), true)
}

pub fn install_bouncer() -> Value {
    let body = install("crowdsec-firewall-bouncer-nftables")
        + "$SUDO systemctl enable --now crowdsec-firewall-bouncer\nsleep 2\n$SUDO cscli bouncers list";
    fix("Install the firewall bouncer", "Installs the part of CrowdSec that blocks the addresses it has banned.", &body, false)
}

/// Debian and Ubuntu only. SSH is allowed before the firewall starts: the ports found, the port of this very session and
/// every port sshd reports, in case the scan is out of date.
pub fn enable_ufw(ssh: &[i64], web: &[i64], docker: bool) -> Value {
    let rules = |ports: &[i64], comment: &str| ports.iter().map(|port| format!("$SUDO ufw allow {port}/tcp comment '{comment}'\n")).collect::<String>();
    let body = format!(
        r#"apt install -y ufw
{}SSHP="${{SSH_CONNECTION##* }}"
case "$SSHP" in ''|*[!0-9]*) ;; *) $SUDO ufw allow "$SSHP/tcp" comment 'ssh-session' ;; esac
for p in $($SUDO /usr/sbin/sshd -T 2>/dev/null | awk '$1=="port"{{print $2}}'); do $SUDO ufw allow "$p/tcp" comment 'ssh'; done
{}$SUDO ufw default deny incoming
$SUDO ufw default allow outgoing
$SUDO ufw --force enable
$SUDO ufw status verbose"#,
        rules(ssh, "ssh"),
        rules(web, "web"),
    );
    let ports: Vec<String> = ssh.iter().chain(web).map(i64::to_string).collect();
    let description = format!(
        "Lets in SSH and web traffic (ports {}) and blocks everything else that comes in. A VPN or any other service you rely on needs its own rule.{}",
        ports.join(", "),
        if docker { " Ports that Docker publishes go around ufw and stay open." } else { "" }
    );
    fix("Turn on the ufw firewall", description, &body, true)
}

/// Whose authorized key must exist before a setting may lock password logins out.
#[derive(Clone, Copy, PartialEq)]
pub enum KeyGuard {
    None,
    LoginUser,
    Root,
}

const LOGIN_KEY: &str = r#"u="${SUDO_USER:-${DOAS_USER:-$(id -un)}}"
h="$(getent passwd "$u" | cut -d: -f6)"
if [ -z "$h" ] || ! $SUDO grep -qvE '^[[:space:]]*(#|$)' "$h/.ssh/authorized_keys" 2>/dev/null; then
  echo "Refusing: $u has no key in $h/.ssh/authorized_keys. Install a key first or you may be locked out." >&2
  exit 1
fi
"#;
const ROOT_KEY: &str = r#"if ! $SUDO grep -qvE '^[[:space:]]*(#|$)' /root/.ssh/authorized_keys 2>/dev/null; then
  echo "Refusing: root has no key in /root/.ssh/authorized_keys. Install a key first or root will be locked out." >&2
  exit 1
fi
"#;

/// `key` and `value` are fixed text from this file's callers, never host input.
pub fn sshd(key: &str, value: &str, title: &str, guard: KeyGuard) -> Value {
    // `sshd -T` still prints the old name of this value.
    let alias = if value == "prohibit-password" { "without-password" } else { value };
    let body = r#"GUARDf=/etc/ssh/sshd_config.d/00-opsdesk-hardening.conf
$SUDO mkdir -p /etc/ssh/sshd_config.d
$SUDO touch "$f"
$SUDO cp "$f" "$f.bak"
$SUDO sed -i '/^KEY /d' "$f"
echo "KEY VALUE" | $SUDO tee -a "$f" >/dev/null
if ! $SUDO /usr/sbin/sshd -t; then
  $SUDO cp "$f.bak" "$f"
  echo "sshd does not accept the setting. It was removed again." >&2
  exit 1
fi
$SUDO systemctl reload ssh 2>/dev/null || $SUDO systemctl reload sshd
now="$($SUDO /usr/sbin/sshd -T 2>/dev/null | awk '$1=="LOWER"{print $2; exit}')"
case "$now" in
  VALUE|ALIAS) echo "sshd now uses KEY VALUE" ;;
  *) echo "sshd still uses KEY ${now:-(unknown)}. Another setting comes first: check that /etc/ssh/sshd_config starts with 'Include /etc/ssh/sshd_config.d/*.conf'." >&2; exit 1 ;;
esac"#;
    let guard_script = match guard {
        KeyGuard::None => "",
        KeyGuard::LoginUser => LOGIN_KEY,
        KeyGuard::Root => ROOT_KEY,
    };
    let body = body.replace("LOWER", &key.to_ascii_lowercase()).replace("KEY", key).replace("VALUE", value).replace("ALIAS", alias);
    let mut description = format!("Sets {key} to {value}, checks the configuration and reloads sshd. An invalid setting is removed again.");
    if guard != KeyGuard::None {
        description += " It refuses to run when no SSH key is installed.";
    }
    fix(title, description, &body.replacen("GUARD", guard_script, 1), guard != KeyGuard::None)
}

/// Sets `key = value` in the `[commands]` part of an ini file, also when the file or the line is missing.
const SET_OPTION: &str = r#"set_option(){
  $SUDO touch "$conf"
  if $SUDO grep -qE "^[#[:space:]]*$1[[:space:]]*=" "$conf"; then $SUDO sed -i -E "s|^[#[:space:]]*$1[[:space:]]*=.*|$1 = $2|" "$conf"; return; fi
  $SUDO grep -q '^\[commands\]' "$conf" || printf '[commands]\n' | $SUDO tee -a "$conf" >/dev/null
  $SUDO sed -i "/^\[commands\]/a $1 = $2" "$conf"
}
"#;

const WEEKLY_TIMER: &str = r"$SUDO tee /usr/local/sbin/opsdesk-auto-update >/dev/null <<'EOF'
#!/bin/sh
exec pacman -Syu --noconfirm
EOF
$SUDO chmod 700 /usr/local/sbin/opsdesk-auto-update
$SUDO tee /etc/systemd/system/opsdesk-auto-update.service >/dev/null <<'EOF'
[Unit]
Description=OpsDesk weekly automatic updates
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/opsdesk-auto-update
EOF
$SUDO tee /etc/systemd/system/opsdesk-auto-update.timer >/dev/null <<'EOF'
[Unit]
Description=OpsDesk weekly automatic updates
[Timer]
OnCalendar=weekly
Persistent=true
[Install]
WantedBy=timers.target
EOF
$SUDO systemctl daemon-reload
$SUDO systemctl enable --now opsdesk-auto-update.timer
systemctl is-active opsdesk-auto-update.timer";

pub fn auto_updates(packages: &str) -> Option<Value> {
    let security = "Turn on automatic security updates";
    Some(match packages {
        "apt" => fix(
            security,
            "Installs unattended-upgrades and turns it on. It installs security updates every day.",
            r#"apt update -qq
apt install -y unattended-upgrades
printf 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n' | $SUDO tee /etc/apt/apt.conf.d/20auto-upgrades >/dev/null
$SUDO systemctl enable --now unattended-upgrades
$SUDO systemctl enable --now apt-daily.timer apt-daily-upgrade.timer
systemctl is-active unattended-upgrades"#,
            false,
        ),
        "dnf" => fix(
            security,
            "Installs dnf-automatic and sets it to install security updates every day. Without these settings it only downloads them.",
            &(install("dnf-automatic")
                + SET_OPTION
                + "conf=/etc/dnf/automatic.conf\nset_option upgrade_type security\nset_option apply_updates yes\n\
                   $SUDO systemctl enable --now dnf-automatic.timer 2>/dev/null || $SUDO systemctl enable --now dnf5-automatic.timer\n\
                   systemctl is-active dnf-automatic.timer || systemctl is-active dnf5-automatic.timer"),
            false,
        ),
        "yum" => fix(
            security,
            "Installs yum-cron and sets it to install security updates every day.",
            &(install("yum-cron")
                + SET_OPTION
                + "conf=/etc/yum/yum-cron.conf\nset_option update_cmd security\nset_option apply_updates yes\n\
                   $SUDO systemctl enable --now yum-cron\nsystemctl is-active yum-cron"),
            false,
        ),
        "pacman" => fix(
            "Turn on weekly updates",
            "Adds a weekly timer that installs all updates. This distribution does not say which updates are for security.",
            WEEKLY_TIMER,
            false,
        ),
        "apk" => fix(
            "Turn on daily updates",
            "Installs apk-cron, which installs all updates every day. This distribution does not say which updates are for security.",
            &(install("apk-cron") + "$SUDO rc-update add crond default\n$SUDO rc-service crond start || true\nls -l /etc/periodic/daily/apk"),
            false,
        ),
        _ => return None,
    })
}

/// Security updates only, or everything when nothing is marked as a security update.
pub fn update(packages: &str, security: bool) -> Option<Value> {
    let everything = !security || matches!(packages, "pacman" | "apk");
    let body = match (packages, everything) {
        ("apt", true) => "apt update -qq\napt upgrade -y",
        ("apt", false) => {
            "apt update -qq\npk=$(LC_ALL=C command apt list --upgradable 2>/dev/null | grep -i security | cut -d/ -f1)\n\
             if [ -n \"$pk\" ]; then apt install -y --only-upgrade $pk; else echo 'Nothing to update'; fi"
        }
        ("dnf", true) => "$SUDO dnf upgrade -y",
        ("dnf", false) => "$SUDO dnf upgrade --security -y",
        ("yum", true) => "$SUDO yum update -y",
        ("yum", false) => "$SUDO yum update --security -y",
        ("pacman", _) => "$SUDO pacman -Syu --noconfirm",
        ("apk", _) => "$SUDO apk update\n$SUDO apk upgrade",
        _ => return None,
    };
    let (title, what) = if everything { ("Install all updates", "all updates") } else { ("Install security updates", "security updates only") };
    Some(fix(title, format!("Installs {what}. Services may restart; the server itself does not."), body, false))
}

pub fn list_stale() -> Value {
    fix(
        "List the services",
        "Shows which services still use old libraries. It changes nothing.",
        "command -v needrestart >/dev/null 2>&1 || { echo 'needrestart is not installed.' >&2; exit 1; }\n\
         $SUDO needrestart -b 2>/dev/null | sed -n 's/^NEEDRESTART-SVC: //p' | grep . || echo 'No service uses old libraries.'",
        false,
    )
}

pub fn restart_stale() -> Value {
    fix("Restart the services", "Restarts every service that still uses old libraries. Each is briefly unavailable.", "$SUDO needrestart -r a", true)
}
