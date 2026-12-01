### What's new (v2.2.0)

- OpsDesk has a new home: this repository. In-app update checks now use its release feed, and releases are published only from version tags
- Install with Windows Package Manager: `winget install OpsDesk.OpsDesk` (once the manifest is accepted into winget-pkgs)
- Unused code and tests removed (no user-visible change)

- Security page redesigned: Overview with per-host grades and passed checks, Findings with accept-risk, Intrusion prevention (local attacks in full, community blocklist as count plus IP lookup), Exposure, Access and Credentials tabs. Pausing enforcement needs a typed host name and auto-resumes.

- DNS zones redesign: a full-width zones list plus detail pane with provider icons, record counts and issue badges, a filter box, and a Manage providers panel. The legacy single Cloudflare token section is migrated automatically into the encrypted multi-provider store and removed. Connect only the fields a provider needs, with its token page and minimum read-only scope, test it, and never see the secret again (•••• last 4)
- Zone detail: nameserver match, DNSSEC, CAA, SPF lookup count, DKIM key strength and DMARC policy as status chips; a records table with relative names and full FQDN tooltips, Cloudflare proxy state, human TTLs, host chips for managed IPs, inline expansion for long TXT/DKIM values, semantic labels, filters and row actions (copy, propagation, certificate watch, uptime monitor, provider)
- Read-only DNS health checks: proxied-origin exposure, dangling CNAMEs and takeover-prone targets, decommissioned/unknown host IPs, A/AAAA mismatches, MX targets without addresses, SPF >10 lookups or multiple records, missing/weak DMARC and DKIM, nameserver mismatch, CAA and DNSSEC. Findings feed the attention model and notification pipeline; external IPs stay informational
- Optional Terraform drift per zone: compare live records with a local state file or `terraform show -json` working directory, read-only (never plan/apply); drift rows are highlighted and marked "Differs from Terraform" or "Not in Terraform"
- DNS zones DEBUG states (`OPSDESK_DNS_DEBUG=Empty|AuthFailed|RateLimited|Drift`) and empty/partial/stale/error states. Health now sweeps every zone in the background every 30 minutes (staggered), so zone list badges use live findings; DKIM rows expand/collapse inline; IPv4-only mail can be accepted as intentional (with the PTR explanation); CAA/DMARC findings copy a recommended `cloudflare_record` Terraform snippet keeping the existing DMARC `rua`

- Data & Backups redesign: one page for the whole fleet with Overview, Backup sets, Snapshots, Restore, Repositories and Databases tabs. Every database, volume, path and host-config item gets an A–F Data Safety grade ("F · Not backed up", "C · Local repository only", "A · 2 repos incl. off-site, checked and restore verified") and the header sums up "N volumes · N databases · N protected · N at risk"
- Backup sets support restic (default) and borg, multiple repositories including off-site, systemd timers on the host (or runs from OpsDesk), 7/4/6/1 retention, weekly checks, weekly automated test restores, typed pre/post hooks, and encrypted root-only repository credentials
- Sources are backup sets, not loose files: PostgreSQL/MySQL/MariaDB/MongoDB are streamed from `pg_dump`/`mysqldump`/`mongodump` straight into the repository, SQLite uses `.backup`, Redis is opt-in only when persistence matters, Docker volumes resolve their mountpoints, compose paths are suggested, and host config bundles `/etc`, cron and the package list
- Restore is verified: test restores use a temporary container or directory, sanity-check the result and clean up; real restores default to a new database/directory, and in-place restore is Tier 3 with a typed target and a mandatory fresh safety snapshot
- Repositories tab: local, SFTP/SSH, S3-compatible, Azure, GCS, REST and rclone; size, dedup, snapshot count, last check, stale locks and reachability; check/unlock/key export; existing borgmatic/resticprofile/autorestic repositories are discovered and adopted read-only first
- Snapshots tab: per set/repo list, tree browse, diff two snapshots, restore and a typed Tier 3 forget. Legacy plain-text dumps under `/var/backups/opsdesk/databases` are detected and never deleted automatically
- Databases tab now detects Redis/Valkey and MongoDB containers and native services as well as PostgreSQL/MariaDB; container IDs are shortened outside the detail view; coverage links straight into a backup set
- Backup failures, stale snapshots, failed repository checks and failed test restores now reach the existing notification pipeline and the Data sidebar attention dot, and every install/run/restore/check/unlock is recorded in Activity
- DEBUG states (`OPSDESK_BACKUP_DEBUG=NotBackedUp|LastRunFailed|…`) render every empty, failure, stale, missing-tool, legacy, locked, unreachable and verified state without contacting a host

### What's new (v2.1.30)

- Containers page rebuilt: all hosts by default (or pick one), grouped by compose stack with status, health, restarts, uptime, image and update badge, CPU as a share of the host (core count in the tooltip), memory against its limit, and clickable ports. Row actions (logs, shell, restart, stop, pause, update, remove) always show the exact command and host; a side panel offers Overview, Logs (follow, search, time range), Stats charts, Inspect (secrets masked) and the stack compose file with a diff and backup. Stacks, Images, Volumes and Networks tabs, a Clean up wizard with separate steps (volumes unchecked and need a typed phrase), and a stack update preview with per-stack results, retry and rollback. Image counts now use unique image IDs everywhere. Container problems (restart loop, out of memory, unhealthy, exited, needs elevation) feed Fleet attention and notifications; available updates only show a badge. The old page stays under the Advanced tab
- Removing a host now cancels any deep audit still running for it (audits also time out after 3 minutes) and clears that host's active alerts, snooze and maintenance state, including its Windows notifications in Notification Centre. Previously the audit stayed on the Overview and a "host offline" alert stayed active after removal
- Every push to any branch now publishes a release whose patch number is one higher than the latest release; the short commit is shown in the release title
- Sidebar: pages are grouped under Monitor, Manage services and Access, with descriptions on hover. Containers, Data & Backups, Certs & DNS and Security & Keys open a tabbed hub. Optional pages appear when a host runs the matching service, or when you pin them; Email, Fleet, Alerts, Monitors and Activity are always shown. "Add module" is hidden when every page is already visible
- Fleet: the CPU and memory averages are replaced by running and stopped container counts, read by a light container probe about once a minute (no deep audit needed). Security posture no longer shows an average score
- Fleet: containers are one tile ("31 running · 0 stopped", amber when any are stopped) and a new Security tile shows issues and high findings; click it to show only affected hosts. Hosts online reads "5 / 5". Host cards no longer carry a LIVE badge, show the disk mount with free space, memory in GB (one decimal) and load next to the core count. The health tick now follows the status colour. The security panel lists unscanned hosts with a "Scan now" link
- Fleet: when the container engine refuses this login (permission denied), the host card shows "Needs elevation" with a Configure link instead of silently showing zero
- Fleet attention now follows security findings: a Critical finding (such as root password login) makes the host Critical, a High finding or a scan older than 7 days makes it Warning. "Accept risk" on a Security page finding removes it from attention (logged in Activity, reversible)
- Failed jobs (for example a stack update) are saved, shown on the host card with the failure detail, listed in Alerts and Activity, and stay until acknowledged or the same job succeeds
- Fleet: a host that stops delivering data is flagged "Stale · no data for N s" and a dropped live stream reads "Disconnected · reconnecting" (Warning). Real failures now say why: authentication failed, connection refused, host name not found, timed out, or host key changed. A filter or search that hides every host shows "No hosts match" with a way back
- Status colours (healthy, warning, critical, neutral) are now one palette that meets WCAG AA 4.5:1 contrast in dark and light themes; in high contrast, status is shown by glyph and word instead of hue. New Settings > Appearance > "Reduce effects" switches the translucent Mica backgrounds to solid (also automatic when Windows transparency effects are off or high contrast is on)
- Fleet: the Security tile no longer reads "Not scanned" right after startup
- Email: the mail server's own hostname is labelled "Server hostname" instead of listed as an empty domain
- Run on hosts (formerly Fleet commands): shows the command and a per-host table (user, auth, privilege) before running, and asks you to type the host count when more than one host is targeted
- Email: new Domains tab with per-domain mailbox, alias and DKIM status, add and remove domain, and the DNS records to publish (MX, mail host A, SPF, DKIM, DMARC, autoconfig/autodiscover) with copy buttons and Terraform snippets. docker-mailserver, Mailcow and Stalwart containers are detected
- Docker page: live stats refresh only the stats and keep containers sorted by name

### What's new (v2.1.28)

- Microsoft Store: x64 and ARM64 now ship together in one bundle, as the Store requires. No app changes since v2.1.26

### What's new (v2.1.26)

- Settings sync to OneDrive and Google Drive: save one passphrase-encrypted copy of your profile and restore it on another PC. OneDrive offers an in-app Microsoft sign-in (device code, shown in a dialog) as well as your desktop folder; Google Drive uses the Google Drive desktop-app folder. "Include secrets" is off by default; without it commands, URLs and tokens that could carry credentials are left out
- Restore is all-or-nothing: every file is checked first, kept in rollback copies while it is published, and put back on any failure. Restart OpsDesk after a restore; until then the running app will not overwrite the restored files. Wrong passphrase, damaged backup and local-vault problems now have separate messages
- Cloud actions can be cancelled, cannot overlap, enforce a 4 MB size cap before downloading, hide provider error details, and a clipboard failure no longer stops sign-in
- OneDrive first upload creates the app folder automatically; the profile now includes UI settings and carries notification URLs across PCs
- Fixed Settings freezing on slow or offline drives
- Microsoft Store: clicking a notification opens OpsDesk on the right page (toast activation), x64 and ARM64 packages

### What's new (v2.1)

- Docker page depth: per-container CPU/memory/network/I-O sparklines with a Live toggle, a crash and OOMKilled decoder, network address-clash detection, volume browse and `.tar.zst` export, registry login overview (hostnames only; credentials are redacted on the server), and Podman support with Quadlet unit management and a validated "New Quadlet" wizard
- Kubernetes Week 7: Services/Ingresses/Gateways/cert-manager, PV/PVC/storage classes, Helm history/values/guarded rollback, k3s etcd snapshots, ConfigMap and Secret metadata, RBAC, pod resource usage, control-plane certificate expiry, and read-only Flux/ArgoCD status
- Databases & caches: read-only PostgreSQL/MariaDB/SQLite/Redis/Valkey/MongoDB health, connections, replication, cache, storage and query activity, plus guarded atomic dumps with SFTP download
- Backup DR loop: edit restic plans with secret preservation, DB-dump/container-freeze hooks, snapshot tree browse, safe single-file download and targeted restore, scheduled read-data integrity checks, growth/dedup history, 3-2-1 posture estimate, and failed/stale backup alerts
- Read-only DNS Week 9: Cloudflare, Route 53, Hetzner, Porkbun, deSEC, DigitalOcean and Bunny zone/record inventory with type filters and JSON/BIND export; SPF/DMARC/DKIM/MTA-STS/TLS-RPT/CAA/DNSSEC/PTR/DNSBL/RDAP audit; system/public/authoritative/SSH-host propagation; LAN resolver discovery with guarded reload/cache flush; DDNS drift alerts; certbot/acme.sh/Caddy/Traefik renewal inventory; registration-expiry alerts in AlertCenter
- DNS hardening v2.1.20: validate-before-reload/cache-flush, fail-closed provider credentials, Route 53 temporary credentials and routing/alias metadata, Terraform-oriented HCL export, IANA RDAP bootstrap/cache/Retry-After, container resolver viewpoint, background ACME alerts, cancellable stale-safe DNS panels, lazy tabs and virtualized records, posture history, external-alert reminders/snooze, and loopback integration tests
- Host detail hides RAID, SMART and block-device cards when a host has none; the "reboot required" warning ignores stale flags from before the last boot and lists the packages that need it

- On-disk encryption: local settings and credentials are sealed for your Windows account (AES-256-GCM, DPAPI vault key, silent upgrade); metric history uses OS-level EFS encryption on a best-effort basis. Also a fast indexed metrics store with automatic legacy import and a passphrase-encrypted profile backup in Settings
- Docker Compose lifecycle on DockerPage: per-stack Pull, Up -d, Restart, Down and Logs, container crash decode with masked env inspector, and a validated compose.yaml + .env editor (dry-run on the host, .bak rollback)
- Patch advisor for every distro (apt, dnf/yum, pacman, apk): security vs regular updates, reboot + stale-daemon (needrestart) findings, guarded one-click upgrades
- Host tags and one-click Maintenance Mode (30m/2h) that mutes monitor and alert noise during planned work; per-host SSH agent key preference; terminal font zoom, clickable URLs and session transcripts
- Persisted UI preferences: theme, window size and position, terminal font size
- Mail manager and data vault for self-hosted mail servers; full security audit pass: fixed broken Security, database and pacman probe scripts, injection-safe SQLite dumps, confirmation before mutating actions, safer updater downloads, fail-closed secret stores, atomic writes, race and leak fixes in SSH pooling, tunnels, terminal and S3

### What's new

- Hardening pass: prompts for sudo, KeePass and changed host keys now open in their own window (no more stalls behind other dialogs), steadier SSH sessions, faster failure for unreachable hosts, and stricter handling of redirects, updates and remote commands
- Proxmox actions use cluster-aware commands and respect sudo; Hermes AI errors are reported instead of shown as answers
- Stronger log redaction, atomic settings writes and encrypted notification URLs

- Setup guide that onboards each service, reopenable any time, with configurable local history retention
- Overview security posture with an "Ask AI" handoff
- SFTP studio (permissions, checksums, folder sizes, bookmarks) and a safe config editor with diff preview and backup
- Multi-channel notifications (ntfy, Gotify, Telegram, Pushover, Matrix, Slack/Discord, webhooks)
- Smoother live meters, consistent page alignment and fixes for clipping at small window sizes
- Symlinked folders open as folders in the file manager; clearer errors when a remote file cannot be opened
- Stricter validation of container and unit names in remote commands
- Host history charts rebuilt: time axis, gaps where the host was offline or OpsDesk was closed (no more false lines), a note when recorded history is shorter than the window, averaged buckets for long windows and a new 30-day range
- Email (STARTTLS SMTP) and Apprise notification channels
- SFTP dual-pane (local and remote), resumable `.part` transfers, SHA-256 verify and a visual permissions dialog
- Tunnel manager: auto-reconnect with backoff, status chips, SOCKS5 forwards, non-loopback bind confirmation and port-conflict checks
- Terminal: truecolor and full-screen apps, bracketed paste, Ctrl-key shortcuts, scrollback search and cursor rendering
- Robustness: UI event handlers can no longer crash the app, secret and vulnerability scans run in CI
- Fixed a stray "Ctrl+K" tooltip on hover and clipped rows in the snippet manager
