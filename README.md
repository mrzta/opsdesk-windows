# OpsDesk

**A free Windows console for running your own Linux servers.** Live health, Docker, backups, certificates, security checks, file transfer and more, all over plain SSH. Nothing to install on your servers, no account, no telemetry.

Built on **.NET 11** and **WinUI 3**. MIT licensed.

## Get started in a minute

1. Install OpsDesk (Microsoft Store, the installer, or the single `OpsDesk.exe` from the releases page).
2. Open **Discover & Import**. OpsDesk can read your `~/.ssh/config` and `known_hosts`, or scan your local network for SSH servers. Tick the ones you want.
3. Open a host and set how it signs in (your SSH key, or a password saved encrypted for your Windows user, or a KeePass entry).

You can also add a server by hand, or import a hosts file exported from another PC.

## What it does

| Area | Highlights |
| --- | --- |
| **Fleet** | Live CPU, memory, disk, load, uptime and network for every host, with auto-reconnect |
| **Host detail** | Docker, systemd services and timers, cron jobs, logs, running jobs, hardware and package updates |
| **Docker** | Disk usage, live stats, image update checks (no pulling), Compose projects, volumes, guarded cleanup |
| **Backups** | See existing restic/borg/kopia/rclone jobs, run now, view logs and snapshots, **create a restic backup** (S3, SFTP, REST, local) with a systemd timer; edit plans, DB-dump hooks, restore, integrity checks, 3-2-1 posture |
| **Kubernetes** | Over SSH (kubectl, k3s, microk8s): nodes, workloads, pod logs/exec, services and ingresses, storage, Helm, etcd snapshots, Flux/Argo status |
| **Databases** | Read-only PostgreSQL, MariaDB/MySQL, SQLite, Redis/Valkey and MongoDB health, with guarded dumps |
| **Certificates & DNS** | TLS expiry with alerts; read-only zone/record views for Cloudflare, DigitalOcean, Hetzner, Porkbun, deSEC and Bunny (never edits DNS); email/DNS posture audit, RDAP expiry, resolver propagation |
| **Settings sync** | Optional passphrase-encrypted profile backup to OneDrive or Google Drive (desktop folder); OneDrive can also sign in directly |
| **Security** | SSH hardening, firewall and Fail2Ban posture, with reviewable fix scripts you approve first |
| **Proxmox** | VMs, containers, snapshots and tasks |
| **Monitors & alerts** | HTTP/TCP/TLS monitors, Windows notifications, tray icon, optional push to email (SMTP), Apprise, Telegram, Gotify, Pushover, Matrix, Slack, Discord, ntfy or a webhook |
| **Files** | SFTP, FTP/FTPS and S3-compatible storage (AWS, MinIO, R2, B2, Wasabi) |
| **AI Ops** | Optional assistant using any OpenAI-compatible endpoint (including local Ollama). Commands always need your confirmation |
| **Discovery** | `~/.ssh/config` and LAN scan, service detection, hosts import and export |
| **Everything else** | `Ctrl+K` command palette, KeePass integration, Windows Event Log and file logging |

Every action that changes a server asks first. *Show script* in that window has the exact commands.

## Your data stays yours

- OpsDesk ships with **no servers, keys, passwords or personal settings**. Everything you add is saved as JSON in `%LOCALAPPDATA%\OpsDesk` for your Windows user only (inside the package folder if installed from the Store).
- Saved passwords and API keys are encrypted with Windows DPAPI and cannot be read on another PC or account.
- Host exports never contain secrets.
- **No first-party account, analytics, telemetry or ads.** Data stays on your PC unless you use a service you configured: your servers, a notification channel, an AI endpoint, a DNS provider (read-only), public DNS-over-HTTPS resolvers (Cloudflare, Google, Quad9) and IANA/registry RDAP for domain expiry.
- **Optional cloud backup:** if you press Save/Upload in Settings, a file encrypted on your PC with your passphrase goes to OneDrive (desktop folder, or Microsoft device-code sign-in via Microsoft Graph with locally DPAPI-protected tokens) or the Google Drive desktop folder. Google sign-in inside the app is disabled. "Include secrets" is off by default. Uninstalling removes local app data but not those cloud copies or Windows Event Log entries.
- The Store build checks nothing for updates. The others ask GitHub once a day whether there is a newer release, and send nothing about you. You can switch that off in *Settings > About*. See [PRIVACY.md](PRIVACY.md) (also <https://opsdesk.tools/privacy.html>).

## Install options

- **Microsoft Store**: updates automatically.
- **Installer** (`OpsDesk-<version>-win-x64-setup.exe`) or **portable** `OpsDesk-<version>-win-x64.exe` from the releases page. OpsDesk tells you when there is a new version and installs it with one click, after checking its SHA-256 checksum.
- **Scoop**: `scoop install https://github.com/mrzta/opsdesk-windows/releases/latest/download/opsdesk.json`
- **WinGet** and **Chocolatey** (planned): `scripts/New-PackageManifests.ps1` writes the packages, but they are not in the public WinGet and Chocolatey lists yet ([docs/PACKAGES.md](docs/PACKAGES.md)).

Requires Windows 11 24H2 (build 26100) or later, x64 (the Store package also ships for ARM64).

## Build from source

Needs, on Windows:

- the **.NET 11 SDK**
- **Rust** through [rustup](https://rustup.rs); it picks the version in `rust-toolchain.toml`
- the **Microsoft C++ build tools** (workload "Desktop development with C++"), which Rust needs for linking

```powershell
cargo test --manifest-path rust/opsdesk-core/Cargo.toml
dotnet test --project tests/OpsDesk.Core.Tests/OpsDesk.Core.Tests.csproj
dotnet run --project src/OpsDesk.App/OpsDesk.App.csproj

# Single-file exe
dotnet publish src/OpsDesk.App/OpsDesk.App.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:EnableCompressionInSingleFile=true -o dist
```

Microsoft Store package: see [docs/STORE.md](docs/STORE.md). Every push to any branch builds, tests and publishes a GitHub release with the next version ([`.github/workflows/build.yml`](.github/workflows/build.yml)).

## Contributing

Run `scripts/Install-Hooks.ps1` once. The pre-commit hook blocks secrets, personal configuration (private IPs, user paths, emails) and runs the tests. Architecture notes for contributors live in [AGENTS.md](AGENTS.md).

## License

[MIT](LICENSE) © 2026 OpsDesk contributors
