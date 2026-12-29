# Store listing copy (en-GB)

**Product name:** OpsDesk

**Short description (≤100 chars):**
Manage your Linux servers over SSH: Docker, Kubernetes, backups, certificates, monitoring and alerts.

**Description:**
OpsDesk is a free desktop control room for people who run their own Linux servers. Nothing is installed on your servers: it works over plain SSH.

• Dashboard of all your hosts with live CPU, memory, disk and service status
• Docker and Podman: containers, live CPU/memory, compose projects, volumes, image update detection, crash decoder and guarded clean-up
• Kubernetes over SSH (kubectl, k3s, microk8s): nodes, workloads, pod logs, services, storage, Helm and etcd snapshots
• Databases: read-only health for PostgreSQL, MariaDB/MySQL, SQLite, Redis/Valkey and MongoDB, with guarded dumps
• Backups: view restic/borg schedules and snapshots, create and edit restic backups, browse and restore snapshots, integrity checks
• Certificates & DNS: watch TLS expiry, read-only DNS zones from Cloudflare, DigitalOcean, Hetzner, Porkbun, deSEC and Bunny (OpsDesk never edits DNS), email-DNS and domain-expiry checks
• Monitors and alerts with Windows notifications, tray icon and push/email channels
• Security posture checks with fix recommendations, Proxmox VM/LXC overview, SFTP and S3 transfers
• Optional passphrase-encrypted settings backup to OneDrive (desktop folder or Microsoft sign-in) or the Google Drive desktop folder, so your setup follows you to another PC
• Command palette (Ctrl+K), responsive layout, dark and light themes
• SSH made easy: OpenSSH Agent and key-file auth, ProxyJump bastions, Ed25519 key creation, discovery from ~/.ssh/config, known_hosts and your LAN

No OpsDesk account, no analytics, no telemetry, no ads. Data stays on your PC unless you use a service you configured (your servers, notification channels, DNS providers, an AI endpoint) or turn on encrypted cloud backup. Uninstalling removes local data but not cloud backups you made.

**Keywords:** ssh, linux, docker, kubernetes, devops, sysadmin, server, monitoring, backup, restic, proxmox, homelab

**What's new (2.3.16):**
- Backups are now tested with real restic, borg, Docker and databases. Open Backups and choose Update now for the sets it names
- A database that was down no longer leaves an empty backup, Redis backups work, and a run after a power cut works again
- Replace live data also works when the folder, volume or database is gone
- Monitors: showing the details of another monitor could close the app
- Kubernetes port-forward opens your service, and the page says when the cluster cannot be reached
- When a button fails, a line above the page says why
- Files, Databases and S3 Storage never show the list of another server while a new one is being read
- Databases: one list with the health first, and databases you add are kept
- Files: the server and this PC side by side; simpler pages
- Backups: the clean-up could delete good backups
- Restores, database dumps and interrupted backups are more reliable
- The terminal uses the whole page, scrolls back and finds text
- A command is never sent twice when the connection drops
- Questions before a change are one short sentence; the script is one click away
- Backups and security have clearer pages
- The Email page is gone
- Pages now say when a server could not be read, instead of showing a zero
- Snooze also works for backups, DNS and security, and all notification settings are together on Alerts
- Amazon Route 53 zones can no longer be connected; the other DNS providers are unchanged

**Privacy policy URL:** https://opsdesk.tools/privacy.html

**Support contact / website:** https://opsdesk.tools/support.html (website: https://opsdesk.tools/)

**Category:** Developer tools. **Price:** Free. **Age rating:** re-run the IARC questionnaire for every submission (see `docs/STORE.md` > Decisions); do not assume all "No".

**Screenshots (required, 1366×768 or larger, min 1, ideal 4+):** `packaging/store-listing/screenshots/` (synthetic demo data only: `example.com`, `192.0.2.x`).

**Notes for certification:** paste the `runFullTrust` justification from `docs/STORE.md`. No account or login is needed: reviewers can launch the app and browse every page without adding a server; connecting features need an SSH server of the reviewer's choosing. Optional OneDrive sign-in uses the Microsoft device-code flow and needs a personal Microsoft account; the Google Drive feature only uses the desktop-app folder.

**Package to upload:** the single `.msixupload` (one x64 + ARM64 `.msixbundle`) from `artifacts\store`; delete earlier draft uploads first.
