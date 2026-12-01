# AGENTS.md – OpsDesk handover

OpsDesk is a **.NET 11 / WinUI 3 (unpackaged, self-contained, single-file)** Windows desktop app for operating Linux servers over SSH: dashboard, Docker/systemd/cron management, file transfer, monitors, security posture, Proxmox, backups, discovery, KeePass-backed credentials. The project URL lives in `Core/Updates/UpdateChecker.cs` (`ProjectInfo`). It is a plug-in tool: no owner-specific host, IP, domain or key may be baked into code, defaults or placeholders (use `192.0.2.x` / `example.com`); users' data lives in per-user JSON under `%LOCALAPPDATA%\OpsDesk`.

## Build / test / publish (Windows, PowerShell)
```
$env:PATH = "C:\Program Files\dotnet;$env:PATH"
dotnet build OpsDesk.slnx -c Debug
dotnet test --project tests/OpsDesk.Core.Tests/OpsDesk.Core.Tests.csproj     # ~79 tests, xunit v3
```
Local publish (exe MUST be named `OpsDesk.exe`; stop the running process with `Stop-Process -Id` first):
```
dotnet publish src/OpsDesk.App/OpsDesk.App.csproj -p:PublishSingleFile=true -p:EnableCompressionInSingleFile=true -p:Version=X.Y.Z -o <dir>
```
Always pass `-p:Version` (it also sets the assembly version): instance takeover compares versions, so unversioned local builds (1.0.0.0) will not replace a running one.
After launching, check the process is Responding and `%LOCALAPPDATA%\OpsDesk\logs\opsdesk-<date>.log` has no new ERROR entries (crashes are logged there, redacted, 14-day retention). Test the CI-style publish above (no extra flags): single-file self-extract properties live in the csproj; losing them made the v0.4.0 release exe crash silently (0xC000027B).

## Git / CI
- Commit with a Co-authored-by trailer if an agent wrote it. `git add -A -- src tests`. LF→CRLF warnings are harmless.
- Repository: this repo (`ProjectInfo.RepositoryUrl`), default branch `main`. History before 2.2 lives in the old `hurricane` repo.
- Workflow: never commit straight to `main`. Branch (`feat/…`, `fix/…`, `chore/…`), push, open a PR, merge once CI is green. Rebase onto `origin/main` before pushing.
- `.gitea/workflows/release.yml` builds, tests, scans and packages on every push. A release is published **only** for `v*` tags and manual dispatch (dispatch without a tag increments the latest patch). To release: merge to `main`, update `RELEASE_NOTES.md`, then tag `vX.Y.Z` on `main` and push the tag. Build = restore, build, test, scan, publish, Inno Setup installer, SHA256SUMS, Gitea release.
- Gitea API creds: get them with `git credential fill` for the Gitea host, basic auth. `/api/v1/repos/<owner>/<repo>/actions/runs`, `/releases/tags/<tag>`.

## Layout
`src/OpsDesk.Core` (no UI; all testable logic) and `src/OpsDesk.App` (WinUI). Tests in `tests/OpsDesk.Core.Tests`.

Core folders:
- `Abstractions`, `Models`, `Connectors` – host config (`HostConfig`, `PrivilegeEscalationMode`, `ProxyJump`, `HostAuthMethod.SshAgent`), `SshHostConnector` + `PrivilegeElevation` (`SudoPasswordCache`) + `SshAgentKeySource` + `SshJumpChain` + `SshKeyManager`, `SshSessionPool` (shared SSH sessions + bastion tunnels), connector registry, `RemoteActionCommands` (shell snippets for docker/systemd/cron/journal with optional `PrivilegeEscalationMode`, `ShellQuote`, `ValidateToken`), Linux audit/metrics parsers.
- `Fleet`, `History`, `Activity`, `Storage` – fleet aggregation, metric history, activity log, JSON persistence under `%LOCALAPPDATA%\OpsDesk`.
- `Alerts`, `Monitoring` – alert center (snooze, toast/tray, ntfy webhook), Uptime-Kuma-style monitors (HTTP/keyword/TCP/ping/certificate checks).
- `Security` – `SecurityAdvisor`: probe script, parser, remediation recommendations (fail2ban/CrowdSec/SSH hardening/firewall).
- `Proxmox` – pvesh-over-SSH inventory/tasks parser.
- `Backups` – `ResticBackupBuilder` (repo URL per type: local/SFTP/S3/REST/B2/rclone, validation, install script, systemd units) and `BackupParser` (timers, snapshots).
- `Certificates` – `CertProbe` (TLS probe), `CertSettingsStore` (`certs.json`), read-only `CloudflareClient`.
- `Docker` – `DockerDepthCommands` (overview/update-check scripts, prune commands; scripts must stay LF) and `DockerDepthParser` (`@@`-tagged lines). Used by `DockerPage`. Inside `while read` loops always give docker `</dev/null`.
- `Secrets` – DPAPI `ISecretProtector`, `KeePassService` (keepassxc-cli, master via stdin, DPAPI-saved optional master, 15 min cache).
- `Logging` – `AppLog` (static, never throws): daily file log in `%LOCALAPPDATA%\OpsDesk\logs` (30 days) + Windows Event Log source `OpsDesk` (Application log; registering needs admin once – Settings › Logging has a UAC button). `LogRedactor` masks credentials; `LogEvents` holds event IDs (1000 lifecycle, 1100 activity, 1200 alerts, 1300 monitors, 1900 crashes). Settings in `logging.json`. Hooked in `App.xaml.cs` (lifecycle, unhandled), `ActivityLog.Added`, `AlertCenter.Notify`. Add `AppLog.*` calls for new features; never log secrets/script bodies with credentials.
- `Transfers`, `Ai`, `Tunnels`, `Terminal`, `Snippets` – SFTP/FTP/S3 transfer service, AI ops assistant clients + guided provider catalog (`AiProviderCatalog` for OpenAI, OpenRouter, Gemini, Open WebUI, OpenCode, Groq, Ollama, LM Studio, Custom & Hermes SSH; `Views/AiSetupWizard`), persistent SSH tunnels (`TunnelStore`, `SshTunnelManager` for `-L`/`-R` with auto-reconnect + browser URL handoff), embedded VT100/24-bit PTY engine (`AnsiTerminalBuffer`, `PtySession`) + `wt.exe` launcher (`ExternalTerminalLauncher`), and parameterized saved command snippets (`SnippetStore`, `SnippetTemplate`).
- `Storage/RetentionSettings` (`retention.json`, `App.Retention`): how long metric history (`MetricHistoryStore`), monitor results (`MonitorStore.LoadRetained`) and the activity log are kept; default 30 days, choices 7 d–1 y in Settings › Data retention (`RetentionPanel`). Stores take a `Func<TimeSpan>` and prune every ~6 h; monitor memory window is capped at 30 d. New persisted history must honour it.
- `Onboarding` – `OnboardingCatalog` (topics → steps, inline form ids, `PrimaryPageTag`, `RequiresTopicIds`), `OnboardingEvaluator` (auto-done from facts), `ServiceDependencyGraph` (`ServiceDependencyCatalog`: per-page prerequisite checks and contextual cross-page `Related` links), `OnboardingStore` (`onboarding.json`). UI: `Views/SetupPage` (nav "Setup guide", prerequisite chips + direct open, detection via `ServiceDetector`), `Views/OnboardingWizard` (per-topic ContentDialog with prerequisite switching; also in Ctrl+K as "Set up: …"), `PageKit.PopulateContextNav` / `BuildPrerequisiteBanner` / `BuildRelatedBar` across service pages, and inline KeePass / keygen prerequisite links in `HostEditorDialog` & `KeePassPicker`.
- App `MainWindow` maintains a Back navigation stack (`IsBackButtonVisible="Visible"`, `GoBack()`, `Alt+Left`, `NavigateTo(tag, param)`).

App: `MainWindow` (NavigationView; tag→page switch in `OnNavSelectionChanged`, `Pages` list for the Ctrl+K palette, tray, min size 900×600), `App.xaml.cs` (static services: `App.Ssh`, `KeePass`, `Monitors`, `Alerts`, `Fleet`, `ConnectorRegistry`, `ViewModel`), `ViewModels`, `Views/*Page.xaml(.cs)`.
`Views/PageKit.cs` has shared UI helpers (`Card`, `Text`, `Good/Warn/Bad/Muted`, `FillHostPicker`, `ConfirmScriptAsync`, `Bytes`, `Duration`). `OutputViewerDialog` (one-shot output) and `StreamViewerDialog` (streaming job) are reused everywhere.

## Page template (copy `ProxmoxPage` or `BackupsPage`)
ScrollViewer > StackPanel (`Padding 24,16,24,24`, `Spacing 16`, `MaxWidth 1100`); header Grid = title/subtitle + host `ComboBox` (200 wide) + Refresh; cards built in code-behind. To add a page: NavigationViewItem (Tag+glyph) in `MainWindow.xaml`, a `case` in the switch, an entry in `Pages`. Layout must survive 900 px width (stack headers, `TextTrimming`, horizontal ScrollViewers for action rows).

## Gotchas
- Missing `using` shows as misleading `WMC9999/WMC1509`; fix the CS0246 first.
- Core JSON persistence uses source-generated contexts; a new persisted type needs a `JsonSerializerContext`.
- `CommandExecutionResult`: `StdOut`, `StdErr`, `ExitCode`, `Success`, `DurationMs`, `CombinedOutput`.
- `App.ViewModel.ExecuteHostCommandAsync` logs to Activity (do **not** use it for commands carrying secrets); `App.ConnectorRegistry.ExecuteCommandAsync(config.Clone(), cmd, timeout)` is quiet.
- Create/edit files with proper tools; stop the app before editing `%LOCALAPPDATA%\OpsDesk\hosts.json` / `keepass.json` (runtime data, never commit). Never print the KeePass password file.
- Screenshots for visual checks: window must be foreground; navigating via Ctrl+K (SendKeys `^k`, type page name, Enter) is more reliable than clicking nav items.

## Rules from the owner
- Replies concise. Destructive actions (real stack/server updates, installing things on servers) only on explicit say-so.
- DNS changes belong in the Terraform repo; the app's DNS view must be read-only.
- Open-source cleanup and self-discovery are done; keep new code free of owner data.

## Status (v1.0)
Done: logging (file + Windows Event Log), dashboard, host detail (Docker/systemd/cron/logs/jobs), file/S3 transfer, tray + ntfy webhook, alerts, monitors, Ctrl+K palette, SSH session pool, Security page, Proxmox page, KeePass utility page, Backups page (existing restic/borg timers, run-now, logs, snapshots, **create new restic backup**: repo type/location/credentials/paths/excludes/retention/schedule → installs script + systemd timer under `/etc/opsdesk-backup/<name>/`), **Certificates & DNS page** (TLS probe of watched domains, read-only multi-provider zone/record inventory with DPAPI credentials and JSON/BIND export, one-click hostname import to certificate + HTTP monitors, domain/email/RDAP posture, multi-resolver propagation, LAN resolver/DDNS/ACME health, guarded resolver actions), **Docker page** (disk usage, live CPU/mem via `docker stats`, image update detection via `buildx imagetools` digest compare, compose projects, volumes with inspect, images, guarded prune dialogs).

Not yet verified visually/live: BackupsPage + New backup dialog (script passes `bash -n` and unit tests, but has not been installed on a real server – ask the owner first), CertificatesPage and DockerPage UI, KeePass flows against the real DB, Security scan in UI, SSH drop handling, tray balloon.

## Pre-commit hooks
- Run `scripts\Install-Hooks.ps1` once per clone (sets `core.hooksPath=.githooks`, seeds `.git/info/opsdesk-private-terms`).
- `.githooks/pre-commit` blocks: runtime/personal config files (hosts.json, keepass.json, *.kdbx, keys, .env, logs...), credential patterns, private IPs, user-profile paths, real emails, owner terms from the local-only private-terms file, conflict markers; then runs Core tests (and full build when `src/OpsDesk.App` is staged).
- Only added lines are scanned. Put the word `allowlist` on a line to exempt it. Emergency: `git commit --no-verify`.
- Never put personal terms in committed files, or the hook blocks the commit.

## Microsoft Store (MSIX)
- Free app; the Store signs the package, so no cert is needed. Guide: `docs/STORE.md`; listing copy: `packaging/store-listing/`; privacy policy: `PRIVACY.md`.
- Manifest `src/OpsDesk.App/Package.appxmanifest` has the real Partner Center identity (Identity Name/Publisher/PublisherDisplayName must match Partner Center). Each Store submission needs a higher version: `scripts\Build-StorePackage.ps1 -Version X.Y.Z` builds x64 + ARM64 and produces ONE `.msixupload` holding ONE multi-arch `.msixbundle` (makeappx). Upload only that. The Store requires a bundle (an earlier release had one), and per-arch bundles collide because every bundle is named `_Neutral_`. WACK passes apart from Microsoft framework files (optional tests) and a DPI warning it cannot evaluate.
- Build: `scripts\Build-StorePackage.ps1` -> `artifacts/store` (`.msixupload`). CI (`release.yml`) attaches it to releases.
- `WindowsPackageType` defaults to None so exe/installer builds are unaffected; MSIX only with `-p:WindowsPackageType=MSIX`.
- Packaged apps get %LOCALAPPDATA% redirected; use `PackagedPaths.ForExplorer` when opening folders in Explorer.
- Icons regenerate with `scripts\New-StoreAssets.ps1`.
- Local MSIX test needs a throwaway self-signed cert matching the manifest publisher, trusted in LocalMachine\TrustedPeople (remove afterwards). Verified: installs and runs.
- **Submission checklist (Partner Center upload is manual, no API creds):** every submission needs a version higher than the last certified one; build the single x64 + ARM64 bundle `.msixupload` (command above) and upload only that. Everything else Partner Center asks for is in `packaging/store-listing/listing.md` (description, what's new, keywords, privacy URL, support URL, category, age rating, screenshot requirements, certification notes with the `runFullTrust` justification from `docs/STORE.md`). Update "What's new" in `listing.md` for every submission. Screenshots must come from demo hosts (`192.0.2.x`/`example.com`) at 1366×768+. Run WACK before uploading.
- Store build: `scripts\Build-StorePackage.ps1` (rejects REPLACE identity, non-`.msixupload`, major 0, >4 parts, parts >65535, nonzero revision) runs `scripts\Test-StorePackage.ps1` (identity/version/MinVersion 10.0.26100.0/arch/PE machine + SHA-256). Per-release record: `docs/releases/<version>.md` (WACK, DPI, installed smoke, toast click, cloud-sync checks). Last certified: 2.0.2.0; current build 2.1.26.0. Privacy/support URLs are `https://opsdesk.tools/privacy.html` and `/support.html` (site repo branch `site/opsdesk.tools`). Toast activation CLSID `97DB5F26-B989-4BA3-A61C-1E9C8DB2E9E7` must never change. Device-family and PDB decisions live in `docs/STORE.md`.
- CI release assets carry one `OpsDesk-<tag>-store-x64-arm64.msixupload` (multi-arch bundle).
- Cloud sync (`Core/Sync`, `Views/CloudSyncPanel`): OneDrive (Graph, device code, app folder) and Google Drive desktop-folder only (in-app Google sign-in stays disabled; never invent OAuth credentials). `ProfileBackup.Import` is transactional and stages restored files; `AtomicFile` ignores writes to restored paths until restart, so the UI demands a restart. Downloads are capped at 4 MB. "Without secrets" strips snippet/Fleet commands and URL credentials. Operations hold `client.OperationGate` + `CloudSyncPanel.ProfileGate`.
- UI smoke tests: `tests/OpsDesk.UiTests` (FlaUI, not in the slnx). Set `OPSDESK_EXE`, run `dotnet test --project tests/OpsDesk.UiTests/OpsDesk.UiTests.csproj`. Launching a newer exe makes a running OpsDesk quit (instance takeover).
- CI: every push to any branch restores, builds, tests and scans (secrets + vulnerable NuGet packages; failures of the scan tools fail the build). A public release is published **only** for `v*` tags and manual dispatch; plain branch pushes publish nothing. Runs are serialised. The workflow fetches with `http.extraHeader` via `GIT_CONFIG_*` env vars and uploads assets with a curl config on stdin, so the token never appears in URLs or argv. Downloaded installers are SHA-256 verified (Inno Setup hash pinned; `dotnet-install.ps1` hash in `release.yml` must be filled in by a maintainer, it fails closed while empty). Always commit and push (owner rule).
- Release notes: the Gitea release body is "What's new" from `RELEASE_NOTES.md` (curated; update it with user-visible changes, keep it free of personal data) + an auto list of commit subjects since the previous release + install instructions.

### Performance & posture notes
- `PerfMonitor` (App): UI stall watchdog logs `Perf` entries (>250 ms, only while OpsDesk is the foreground window; background windows get timer-coalesced). `OPSDESK_PERF=1` logs memory/CPU every 10 s plus live page instances after a full GC; `OPSDESK_PERF=tour` also auto-visits every page 3x (leak/slow-page check). Profile a **published Release** build; Debug stalls (~400 ms) do not reproduce in Release.
- Leak rule: a page whose list binds to a long-lived collection (e.g. `App.Monitors.Items`) stays alive via `CollectionChanged`. Fix is `NavigationCacheMode.Required` (done for Monitors) and detach on `Unloaded`; the `live pages [...]` log must show x1 per page after a tour. `NavigateCore` clears `Frame.BackStack` (OpsDesk keeps its own history).
- Host-card meters (CPU/RAM/swap/disk) show an EMA (alpha 0.3) of the 1 s samples; alerts still use raw metrics. `HostCardViewModel.Notify` skips unchanged binding notifications.
- `SecurityPostureStore` (Core, `security-summary.json`) holds the latest scan per host; `SecurityScanner` runs scans, the Overview "SECURITY POSTURE" card (`DashboardPage.Security.cs`) and `SecurityPage` read it. "Ask AI" only prefills the AI Ops prompt (`SecurityScanner.PendingAiPrompt`), never sends.

### Discovery, transfer, updates (done, v1.0)
- `Core/Discovery`: `SshConfigImporter` (~/.ssh/config with multi-`IdentityFile` + known_hosts), `SshKeyScanner` (local `~/.ssh` private-key header + `.pub` metadata scanner, `"auto"` multi-key handshake in `SshHostConnector`), `LanScanner` (TCP 22/2222/8006 sweep of local /24s, SSH banner), `HostsTransfer` (secret-free export/import JSON), `ServiceDetector` (read-only probe script -> pages). UI: `Views/DiscoveryPage` (default + per-row SSH key pickers via `SshKeyPicker`), `HostEditorDialog` (`My Keys ▾` picker); welcome card on the dashboard.
- `Core/Updates/UpdateChecker`, `PackageManifestBuilder` + `ProjectInfo`: manual "Check for updates" + optional HTTPS `SHA256SUMS.txt`-verified self-updater in Settings (adapts to Store/Scoop/WinGet/Chocolatey/Installer/Standalone via `InstallKind`; hidden when Store-packaged). WinGet, Chocolatey (`.nupkg`) & Scoop manifests generated by `scripts/New-PackageManifests.ps1` and CI (`docs/PACKAGES.md`).
- `LICENSE` (MIT), `README.md`, `PRIVACY.md` are public-facing: keep them free of personal data.
- Host switcher on `HostDetailPage` is populated in `OnPageLoaded`; background-stream UI failures are logged (via `AppLog`) and never end the stream.
- SSH/SFTP host keys: TOFU pinning in `Core/Connectors/HostKeyGuard` (pins in `known_hosts.json`, toggle + "forget" in Settings › Security). A changed key prompts the user ("Server identity changed": trust or refuse); declines are cached 10 min. Every new `SshClient`/`SftpClient` must call `HostKeyGuard.Attach(client)`.
- Remote scripts: never interpolate untrusted values into `echo "..."`; use `printf '%s\n' {ShellQuote(..)}`.
- Scripts that embed secrets (restic install) use `PrivilegeElevation.WrapStaged`: the SSH connector uploads the body over stdin to a 0600 temp file and elevates only `bash <file>`, so secrets never reach sudo/doas argv. Sudo password is requested only after the SSH connect/host-key check and only if `id -u` != 0; the cache is scoped to host endpoint. `HostEditorDialog.ShowAsync` is a `new` method that hides the editor while the key wizard runs (one ContentDialog per XamlRoot). `FtpProfile.ProxyJump` + `UnifiedFileTransferService.BuildJumpConnectionInfo` give SFTP bastion support.
- `Program.cs` is the custom entry point (`DISABLE_XAML_GENERATED_MAIN`); it relaunches a renamed exe as `OpsDesk.exe` (staged in `%LOCALAPPDATA%\OpsDesk\bin\<size>-<mtime>\`, older folders pruned) because WinUI finds its `.pri` by exe name. `SingleInstance.Claim` (per-user global mutex + Show/Quit events created in `Main`, version in `instance.txt`) makes a same/older second launch show the running window, while a newer build asks the running one to quit and takes over (legacy builds without the mutex are terminated). The manifest startupTask `Executable` must be the literal `OpsDesk.exe` (`$targetnametoken$` is not expanded there).
- "Start with Windows": Run key when unpackaged, manifest `startupTask` (`OpsDeskStartup`) when packaged (`StartupRegistration`).

### 4-Month Roadmap (Weeks 1–16)

All roadmap work keeps OpsDesk's core guarantees: **100% agentless on target Linux hosts** (SSH/SFTP + read-only provider APIs only), **authoritative DNS strictly read-only** (mutations belong in Terraform), **mutating server actions gated behind `ConfirmScriptAsync`**, and **secrets never written to `ActivityLog` or `AppLog`**.

---

#### Month 1 (Weeks 1–4) — Distribution, SSH Power Primitives & Day-1 Friction

##### Week 1: Store launch, package managers & portable mode
- [ ] **Store submission (`1.0.7.0`)**: Partner Center identity, WACK and x64 + ARM64 `.msixupload` bundles are built; upload both in Partner Center once the current submission clears certification.
- [x] **WinGet, Chocolatey & Scoop manifests**: publish `winget` (`winget install`), Chocolatey (`choco install opsdesk` `.nupkg`) and Scoop manifests wired to release SHA-256 hashes (`PackageManifestBuilder`, `scripts/New-PackageManifests.ps1`, CI release assets, `docs/PACKAGES.md`), plus an optional in-app SHA-256-verified standalone/installer updater (`UpdateChecker.DownloadVerifiedAsync` + `SettingsPage`).
- [ ] **Portable USB/encrypted-drive mode**: detect `OpsDesk.portable` next to `OpsDesk.exe` (when unpackaged) and redirect `%LOCALAPPDATA%\OpsDesk` storage to `./data` with passphrase/Argon2id secret encryption alongside DPAPI so an admin toolkit travels across machines.

##### Week 2: Non-root privilege elevation & modern SSH authentication (`Core/Connectors`)
- [x] **Non-root `sudo` & `doas` everywhere**: `RemoteActionCommands`, `ResticBackupBuilder`, `DockerPage`, `SecurityPage`, `BackupsPage` and `FleetCommands` support per-host `PrivilegeEscalationMode` (`None`, `SudoNoPass`, `SudoPrompt` with 15 min in-memory `SudoPasswordCache`, `Doas`).
- [ ] **Windows OpenSSH Agent, hardware keys & SSH certificates**: connect to `\\.\pipe\openssh-ssh-agent` (and optional Pageant bridge) so 1Password, Bitwarden, KeeAgent and FIDO2/YubiKey (`sk-ssh-ed25519`) keys work without raw private key files on disk; inspect OpenSSH user/host `-cert.pub` principals & validity windows.
- [x] **Bastion chains & key onboarding**: `SshJumpChain` executes multi-hop `ProxyJump` bastion chains with `HostKeyGuard` pinned per logical hop (`SshConfigImporter` preserves `ProxyJump` + multi-`IdentityFile`), plus `SshKeyManager` + `SshKeyDeployDialog` for 1-click Ed25519 keygen + `ssh-copy-id`; still open: SOCKS5 `-D` toggle.

##### Week 3: Port-forwarding manager & embedded PTY terminal (`Views/TerminalPage`, `Views/TunnelsPage`)
- [x] **Persistent SSH tunnel manager (`-L` / `-R`)**: saved & ad-hoc local/remote port forwards per host (`SshTunnelManager`, `TunnelStore`) with live request counters, exponential-backoff auto-reconnect on drop, and one-click **"Tunnel & Open in Browser"** / **Quick Tunnel** for `127.0.0.1`-bound web UIs.
- [x] **Embedded VT/Xterm PTY terminal & `wt.exe` handoff**: interactive `ShellStream` (`PtySession` + `AnsiTerminalBuffer`) terminal supporting tabs, split panes, live resize, 24-bit colour, copy/paste, and buffer search — plus one-click **"Open in Windows Terminal (`wt.exe`)"** (`ExternalTerminalLauncher`) using host SSH parameters.
- [x] **Saved command snippets & `Ctrl+K` macros**: user-defined parameterised shell snippets (`{{host}}`, `{{service}}`, `{{container}}`, custom variables via `SnippetStore`/`SnippetTemplate`), tagged as read-only (instant) or mutating (opens `ConfirmScriptAsync`), searchable from `Ctrl+K` (`CommandPalette`) and `TerminalPage`'s **Snippets ▾** menu.

##### Week 4: Alerting channels, routing & SFTP studio polish (`Core/Alerts`, `Views/TransfersPage`)
- [x] **Self-hosted & multi-channel notifications**: typed `NotificationChannel`s (self-hosted ntfy, Gotify, Telegram, Pushover, Matrix, Apprise, Slack/Discord, generic webhook, SMTP email via `EmailSender`) with DPAPI-protected tokens, per-channel severity, quiet hours and flap cooldown (`NotificationPolicy`).
- [x] **SFTP studio + safe config editor (`TransfersPage`)**: bookmarks, folder size, SHA-256 verify, chmod/chown dialog, dual-pane (`FileTransferPage.DualPane`), resumable transfers (`UnifiedFileTransferService.Resumable`), and safe save for `/etc`, `/opt`, `/root` etc. (`SafeConfigEdit`: private stage, diff review, `install -b -S .bak` via the host's elevation mode, sudoers/sshd syntax check first). Not live-tested on a server.

---

#### Month 2 (Weeks 5–8) — Containers, Kubernetes, Databases & Disaster Recovery

##### Week 5: Docker, Compose & rootless Podman/Quadlet depth (`Core/Docker`, `Views/DockerPage`)
- [ ] **Compose lifecycle & validated inline editor**: stack `up -d`, `down`, `restart`, `pull` and **recreate-after-pull** on `DockerPage`; inline `compose.yaml` + masked `.env` editor with `.bak` rollback and `docker compose config` dry-run validation before apply.
- [ ] **Container forensics & runtime topology**: per-container CPU/RAM/block-I/O/net sparklines, exit-code & `OOMKilled` crash decoder, healthcheck log viewer, masked environment-variable inspector, Docker bridge/macvlan/ipvlan subnet & IPAM clash viewer, volume file browser + `.tar.zst` export, and private registry auth status (`~/.docker/config.json` hostnames only).
- [ ] **Podman & systemd Quadlet parity**: auto-switch between `docker` and rootful/rootless `podman` (`ServiceDetector` already detects `podman`), including `~/.config/containers/systemd` and `/etc/containers/systemd` `.container`/`.volume`/`.network` Quadlet unit authoring and `systemctl --user` control (`loginctl enable-linger` check).

##### Week 6: Kubernetes over SSH — core operations (`Core/Kubernetes`, `Views/KubernetesPage`)
- [x] **Zero-setup SSH transport**: auto-detect `kubectl`, `k3s kubectl` or `microk8s kubectl` on any SSH host (handling `/etc/rancher/k3s/k3s.yaml` via `$SUDO` when needed) and wire `ServiceDetector`'s `k3s` probe to `Page = "k8s"`.
- [ ] **Multi-cluster context importer / tunnel**: optional local `~/.kube/config` context importer and automatic SSH tunnel for `127.0.0.1:6443` kube-apiservers.
- [x] **Cluster & node posture**: control-plane/kubelet versions, node readiness, roles, cordoned/taint badges, pod density vs. capacity, and `kubectl top nodes` CPU/RAM; guarded **Cordon / Uncordon / Drain** (`--ignore-daemonsets --delete-emptydir-data` via `ConfirmScriptAsync`).
- [x] **Workloads, pods & live troubleshooting**: namespace filter (`All` or single namespace); Deployments, StatefulSets, DaemonSets, Jobs and CronJobs; unhealthy pods pinned to top (`CrashLoopBackOff`, `ImagePullBackOff`, `OOMKilled`, `Evicted`, `Pending`, restart count). Actions (all `ShellQuote`d): **Pod logs** (one-shot + live `-f` in `StreamViewerDialog`, container picker + `--previous` crash log), **Pod shell (`kubectl exec -it`)** in the embedded PTY, **Port-forward pod/service** bridged over SSH `-L`, **Describe & `Warning` events**, **Rollout restart / undo**, **Scale replicas**, **Trigger Job from CronJob**, and **Delete stuck pod**.

##### Week 7: Kubernetes — networking, storage, Helm, GitOps & cluster hygiene
- [x] **Services, Ingresses, Gateways & cert-manager**: Services (`ClusterIP`/`NodePort`/`LoadBalancer` external IPs), Ingress & Gateway API route tables (one-click import hostnames to Certificates & Monitors), and `cert-manager` `Certificate` / `CertificateRequest` / `Challenge` readiness & renewal troubleshooting when CRDs are installed. Sensitive cert-manager specs are never fetched as full JSON.
- [x] **Storage, Helm & etcd snapshots**: PV/PVC table (`Bound`/`Pending`/`Lost`, storage class, capacity), `helm list -A -o json` release inventory with revision history, quiet values inspection and guarded `helm rollback`, plus structured `k3s etcd-snapshot ls` / on-demand save & guarded prune.
- [x] **ConfigMaps, Secrets metadata, RBAC & GitOps**: read-only ConfigMap viewer, Secret key-name/type/age listing (payload JSON rejected by the parser; optional quiet inspect bypasses `ActivityLog`), pod CPU/RAM requests & limits vs. live usage, `kubeadm certs check-expiration` / `k3s` TLS cert expiry, and projected read-only Flux/ArgoCD sync/drift status.

Handover: `docs/HANDOVER-WEEK7.md`.

##### Week 8: Databases, caches & end-to-end backup verification (`Core/Databases`, `Views/DatabasesPage`, `BackupsPage`)
- [x] **Agentless database & cache posture (`DatabasesPage`)**: detect host and containerised PostgreSQL, MariaDB/MySQL, SQLite, Redis/Valkey and MongoDB; read-only health cards (version, uptime, active vs. `max_connections`, replication state/lag, cache-hit ratio, table/DB disk usage, dead tuples/bloat, long-running/blocking queries, Redis memory eviction policy); guarded on-demand logical dump (`pg_dump`/`mariadb-dump`/`sqlite3 .backup`/`BGSAVE`) streamed to host backup dir or SFTP download without exposing credentials in `ActivityLog`.
- [x] **Backups & disaster-recovery loop (`BackupsPage`)**: edit existing OpsDesk restic plans, attach pre/post backup hooks (DB dumps, container freeze/unfreeze), browse snapshot file trees (`restic ls`) for single-file SFTP download or targeted restore, schedule periodic `restic check --read-data-subset`, track repo growth/dedup ratio, compute a **3-2-1 posture estimate**, and wire failed or stale (>36h) timers into `AlertCenter`.

Handover: `docs/HANDOVER-WEEK8.md`.

---

#### Month 3 (Weeks 9–12) — Read-Only DNS, Networking, Virtualization, Storage & Hardware

##### Week 9: Read-only DNS inventory, domain posture & LAN resolvers (`Core/Certificates`, `Views/CertificatesPage`)
Authoritative DNS changes belong in Terraform/IaC; OpsDesk never creates, edits or deletes public zone records.
- [x] **Multi-provider read-only zone inventory**: extract `IDnsProviderClient` alongside `CloudflareClient` and add read-only zone/record readers (DPAPI-stored API tokens) for Route 53, Hetzner DNS, Porkbun, deSEC, DigitalOcean and Bunny DNS, with filterable `A`/`AAAA`/`CNAME`/`MX`/`TXT`/`CAA`/`SRV`/`NS` tables, JSON/BIND zone export for Terraform import/diffing, and one-click "Add web hostnames" to Certificates & Monitors.
- [x] **DNS IP-drift, email security & RDAP expiry audit (read-only)**: cross-check `A`/`AAAA` records against live SSH host WAN/VPN/LAN IPs to flag stale or drifted records; validate `CAA` issuers, `DNSSEC` (`DS`/`DNSKEY` chain), reverse DNS (`PTR` forward-confirmed match on mail/VPS hosts) and DNSBL/RBL reputation for outbound mail IPs; score email DNS posture (`MX`, `SPF` syntax + 10-lookup resolver, `DMARC` policy/tags, `DKIM` selector probe, `MTA-STS` and `TLS-RPT`); track domain registration expiry via RDAP alongside TLS cert expiry in `AlertCenter`.
- [x] **Multi-resolver propagation & split-horizon matrix**: query any hostname + record type simultaneously across system DNS, public resolvers (`1.1.1.1`, `9.9.9.9`, `8.8.8.8`), the zone's authoritative nameservers, and any selected SSH host (`resolvectl` / `dig` / `getent` over SSH-catches split-horizon mismatches, hairpin-NAT failures, `/etc/hosts` overrides and broken container `/etc/resolv.conf` from the server's viewpoint).
- [x] **Self-hosted LAN resolvers, DDNS & ACME health**: detect local DNS daemons (`Unbound`, `CoreDNS`, `dnsmasq`, `Technitium`, `AdGuard Home`, `Pi-hole`) in `ServiceDetector` (service & upstream forwarder latency, query/block-rate metrics, read-only local `A`/`CNAME` split-DNS rewrites, guarded reload/cache flush); watch WAN IP vs. DDNS hostnames for ISP-rotation lag; inspect `certbot` / `acme.sh` / Caddy / Traefik renewal timers and dry-run status.

Handover: `docs/HANDOVER-WEEK9.md`.

##### Week 10: Network telemetry, firewalls, reverse proxies & VPN mesh (`Core/Networking`, `Views/NetworkPage`)
- [ ] **Bandwidth, link-speed & socket inspector**: live per-interface throughput (`/proc/net/dev`), physical NIC link speed/duplex/carrier errors via `ethtool` (catches degraded `100Mb/s` cables on `1GbE`/`2.5GbE`/`10GbE` ports), `ss -tunap` listening/established socket table, open-port baseline diffing (alert when a new public port opens), and `vnstat` daily/monthly traffic totals with VPS bandwidth-cap alerts.
- [ ] **Firewall, Docker-bypass & IPS ban manager**: structured inspector for `ufw`, `firewalld` and `nftables`/`iptables`—explicitly flagging container ports published to `0.0.0.0` that bypass `ufw` via `DOCKER-USER` / `nat` chains—plus active `fail2ban` jail / `cscli decisions list` (CrowdSec) ban viewer with guarded one-click IP unban.
- [ ] **Reverse-proxy routes & VPN mesh topology**: read-only vhost/upstream inspector for Nginx, Caddy, Traefik and HAProxy (`nginx -t` / `caddy validate` syntax check, backend reachability, HTTP/2 & HTTP/3 probe, recent 5xx spike count, one-click import to Certificates & Monitors); host-originated `mtr` / `ping` / `curl -Iv` egress matrix; Tailscale (`tailscale status --json`), NetBird, ZeroTier and WireGuard peer handshakes, transfer counters and direct-vs-DERP-relay indicators; Wake-on-LAN (`wol` locally or relayed via an awake LAN SSH host) and guarded Reboot/Shutdown with live reconnect timer.

##### Week 11: Proxmox, KVM/libvirt & Incus/LXC virtualization (`Core/Proxmox`, `Views/ProxmoxPage`)
- [ ] **Proxmox VE & PBS depth**: `vzdump` & Proxmox Backup Server (PBS) datastore usage, verify/prune/GC task health, guest IPs via QEMU guest agent / LXC interfaces, `pvecm status` & `pvesr list` cluster quorum/replication lag, ZFS/LVM-thin storage overcommit warnings, PCIe/IOMMU passthrough group map, and guarded VM/CT snapshot create/rollback/delete, template clone and CPU/RAM resize.
- [ ] **Standalone KVM/libvirt & Incus/LXD hosts**: extend hypervisor support beyond Proxmox by detecting `virsh` (`qemu:///system`) and `incus`/`lxc` over SSH—guest state, vCPU/RAM/disk allocation, snapshots, autostart flags and guarded start/shutdown/reboot.

##### Week 12: ZFS/Btrfs/RAID storage pools, SMART & rack/homelab hardware (`Core/Storage`, `Views/StoragePage`)
- [ ] **Filesystems, RAID & space-hog analyzer**: ZFS (`zpool status`, scrub age alerts, ARC hit ratio, dataset snapshots, `zfs send` replication lag), Btrfs (`btrfs device stats`, scrub, subvolumes), Linux `mdadm` `/proc/mdstat` array health, MergerFS/SnapRAID sync/scrub status, LVM/LUKS layout, NFS/SMB/iSCSI mount health (`/etc/fstab` vs. `findmnt` hung/stale mount check), and an on-demand bounded `du -x` directory treemap/table to pinpoint what filled `/` or `/var`.
- [ ] **NVMe/SATA SMART & disk I/O saturation**: `smartctl -j` support covering NVMe (`Percentage Used`, spare, media errors, composite/controller temp), SATA (`Reallocated_Sector_Ct`, `UDMA_CRC_Error_Count`) and SAS drives, historical wear/temp charting, and `/proc/diskstats` IOPS + `await` latency saturation alerts.
- [ ] **Thermals, GPU, IPMI/BMC & UPS power**: CPU package/core/board temps (`/sys/class/thermal`, `sensors -j`), GPU/VRAM/encoder load (`nvidia-smi`, AMD `/sys/class/drm` & `rocm-smi`, Intel iGPU/QuickSync engine busy), rack server out-of-band sensors (`ipmitool sdr` fan RPM, PSU redundancy, inlet temp, BMC SEL hardware log, EDAC ECC memory error counters), CPU frequency governor (`cpupower` / `energy_performance_preference` for homelab idle watt tuning), and NUT/APC UPS (`upsc` / `apcaccess`) battery %, runtime, load watts and on-battery alerts.

---

#### Month 4 (Weeks 13–16) — Deep Security, Forensics, Fleet Automation, Observability & AI Ops

##### Week 13: Patch management, CIS hardening & config tamper auditing (`Core/Security`, `Views/SecurityPage`)
- [ ] **Patch advisories & `needrestart` hygiene**: distinguish security updates from regular package upgrades (`apt` security pockets / `dnf updateinfo`), audit `unattended-upgrades` / `dnf-automatic` timer health, detect daemons still holding stale pre-upgrade shared libraries (`openssl`, `glibc`) or pending kernel reboots (`needrestart` / `/proc/*/maps` / `/var/run/reboot-required`), and offer a guarded dry-run + interactive upgrade stream.
- [ ] **Linux hardening, MAC & `/etc` change tracking**: weighted CIS-lite Linux posture score, AppArmor (`aa-status`) and SELinux (`sestatus` + recent `ausearch -m AVC` denials) inspector, `sudoers` `NOPASSWD: ALL` & human user/`lastlog` review, `~/.ssh/authorized_keys` manager (key type, comment, last-used correlation, add/revoke), SSH host/user weak-algorithm & key-age audit, SUID/SGID/world-writable/orphaned-process scan, and `/etc` drift tracking (`etckeeper` git log or SHA-256 baseline of critical `/etc` configs).

##### Week 14: Crash forensics, multi-log explorer & systemd/cron studio (`Views/LogsPage`)
- [ ] **Unified log explorer & post-mortem forensics**: filterable `journalctl` viewer by unit, priority (`err`..`emerg`), time range and previous boot (`-b -1` for unexpected power-loss/kernel-panic triage), `dmesg -T` OOM-killer/filesystem/hardware error scanner, correlated timeline across systemd + Docker + reverse-proxy logs, regex search highlights and `LogRedactor`-scrubbed log bundle export.
- [ ] **Systemd & cron studio**: boot-time bottleneck breakdown (`systemd-analyze time`, `blame`, `critical-chain`), per-unit sandboxing score (`systemd-analyze security <unit>`), safe drop-in override editor (`/etc/systemd/system/<unit>.d/override.conf` + `daemon-reload`), guided `.service`/`.timer` wizard with live `systemd-analyze calendar` next-run preview, and `/etc/cron.d` + user `crontab` editor with syntax validation.

##### Week 15: Fleet topology, drift matrix, multi-host batch & guarded runbooks (`Core/Fleet`, `Views/FleetPage`)
- [ ] **Host tags, grouping, notes & dependency graph**: role/environment tags (`prod`, `lab`, `dmz`, `storage`, `vps`), collapsible sidebar/`FleetPage` groups, per-host local Markdown runbook/notes scratchpad, custom rack/service dependency links (Proxmox host → VM → Docker/K8s → reverse proxy → Monitor, showing blast radius before rebooting a node), and scheduled **maintenance windows** that mute monitor/alert noise during planned work.
- [ ] **Cross-host drift matrix & parallel batch runner**: side-by-side fleet comparison (OS/distro, kernel, `timedatectl` NTP sync & clock skew, `sshd_config` posture, `sysctl` network/VM tunables, DNS resolvers, Docker/K8s versions); parallel read-only command execution across tagged hosts via `SshSessionPool` (bounded concurrency + output diff grouping); portable JSON/YAML **Runbooks** combining pre-flight read-only checks with individually confirmed remediation steps.

##### Week 16: Long-term metrics, SLO reporting, redacted AI Ops Co-Pilot & v2.0 polish (`Core/History`, `Core/Ai`)
- [ ] **Lightweight 30/90-day time-series & SLO dashboards**: local SQLite/downsampled ring-buffer storage under `%LOCALAPPDATA%\OpsDesk` for 1h / 24h / 7d / 30d / 90d CPU, RAM, swap, disk, I/O, network and temperature charts (zero Prometheus/Grafana stack required on servers), optional read-only scrape of existing `node_exporter` `/metrics` endpoints when present, Monitor uptime % SLO badges (`99.9%` 7d/30d/90d + latency percentiles), and one-click HTML/Markdown fleet posture & incident post-mortem reports.
- [ ] **Privacy-first AI Ops Co-Pilot (`Core/Ai`)**: support local OpenAI-compatible LLM endpoints alongside optional cloud providers; pass every prompt through `LogRedactor` + optional hostname/IP pseudonymisation with an inspectable **"Preview exact prompt before sending"** toggle; contextual **"Explain this error / journal trace / `OOMKilled` / `compose` diff"** buttons and natural-language → shell/kubectl query builder (read-only by default; never auto-executes).
- [ ] **Operator ergonomics & backup portability**: customisable Dashboard pinned-widget layout, compact Windows tray quick-status flyout, full keyboard navigation + high-contrast theme audit, plugin/custom-check script hooks (user JSON + shell parser definitions), and single-file Argon2id-encrypted OpsDesk profile export/import (hosts, tags, monitors, certs, snippets, runbooks and optional secrets).

