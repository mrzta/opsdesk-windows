# AGENTS.md – OpsDesk handover

OpsDesk is a **.NET 11 / WinUI 3 (unpackaged, self-contained, single-file)** Windows desktop app for operating Linux servers over SSH: dashboard, Docker/systemd/cron management, file transfer, monitors, security posture, Proxmox, backups, discovery, KeePass-backed credentials. The project URL lives in `Core/Updates/UpdateChecker.cs` (`ProjectInfo`). It is a plug-in tool: no owner-specific host, IP, domain or key may be baked into code, defaults or placeholders (use `192.0.2.x` / `example.com`); users' data lives in per-user JSON under `%LOCALAPPDATA%\OpsDesk`.

## Build / test / publish (Windows, PowerShell)
```
$env:PATH = "C:\Program Files\dotnet;$env:PATH"
dotnet build OpsDesk.slnx -c Debug
dotnet test --project tests/OpsDesk.Core.Tests/OpsDesk.Core.Tests.csproj     # xunit v3
cargo test --manifest-path rust/opsdesk-core/Cargo.toml
```
The build compiles the Rust library too, so it needs the toolchain from `rust-toolchain.toml` (`rustup toolchain install`).
Local publish (exe MUST be named `OpsDesk.exe`; stop the running process with `Stop-Process -Id` first):
```
dotnet publish src/OpsDesk.App/OpsDesk.App.csproj -p:PublishSingleFile=true -p:EnableCompressionInSingleFile=true -p:Version=X.Y.Z -o <dir>
```
A local publish adds `Microsoft.NET.ILLink.Tasks` to both `packages.lock.json` files; undo that before committing (`git checkout -- src/*/packages.lock.json`), or the locked restore on GitHub fails.
Always pass `-p:Version` (it also sets the assembly version): instance takeover compares versions, so unversioned local builds (1.0.0.0) will not replace a running one.
After launching, check the process is Responding and `%LOCALAPPDATA%\OpsDesk\logs\opsdesk-<date>.log` has no new ERROR entries (crashes are logged there, redacted, 14-day retention). Test the CI-style publish above (no extra flags): single-file self-extract properties live in the csproj; losing them made the v0.4.0 release exe crash silently (0xC000027B).

## Git / CI
- The owner is the only author: no Co-Authored-By trailer and no "Generated with" line in commits or pull requests. `git add -A -- src tests`. LF→CRLF warnings are harmless.
- Repository: this repo (`ProjectInfo.RepositoryUrl`), default branch `main`. History before 2.2 lives in the old `hurricane` repo.
- Workflow: never commit straight to `main`. Branch (`feat/…`, `fix/…`, `chore/…`), push, open a PR, merge once CI is green. Rebase onto `origin/main` before pushing.
- **GitHub: every push to any branch publishes a release** once its build and tests pass (`.github/workflows/build.yml`, `scripts/Publish-GitHubRelease.ps1`). The patch number comes from the run number (`scripts/Get-BuildVersion.ps1`), major and minor from `Package.appxmanifest`. Do not tag by hand. **Installed copies offer the release marked Latest** (daily check), and only builds of `main` get that mark. A `### What's new (vX.Y.Z)` section in `RELEASE_NOTES.md` is added to the notes when it names that version. A release has the setup program (`scripts/Build-Installer.ps1`, Inno Setup), the single exe, the Store upload, the Scoop file and `SHA256SUMS.txt`. Keep `RELEASE_NOTES.md` free of personal data.

## Layout
- `rust/opsdesk-core`: the logic (a cdylib). New logic goes here, with its tests next to it.
- `src/OpsDesk.Core`: no UI. Calls Rust, and does SSH, storage and what Windows needs.
- `src/OpsDesk.App`: WinUI.
- `tests/OpsDesk.Core.Tests`: C# tests, also of the Rust library through its C# side.

Calls into Rust: one entry point per area with JSON in and out (`opsdesk_backup_call`, `opsdesk_security_call`, `opsdesk_dns_call`, `opsdesk_notices_call`), answering `{"ok":…}` or `{"error":…,"param":…}`; C# side `CoreReply` + `BackupCore`, `SecurityCore`, `DnsCore`, `NotificationCore`. Older areas use single functions declared in `NativeInterop/RustCore.cs`. `RustBridgeTests` fails when a declared function is missing in the library.

Core folders:
- `Abstractions`, `Models`, `Connectors` – host config (`HostConfig`, `PrivilegeEscalationMode`, `ProxyJump`, `HostAuthMethod.SshAgent`), `SshHostConnector` + `PrivilegeElevation` (`SudoPasswordCache`) + `SshAgentKeySource` + `SshJumpChain` + `SshKeyManager`, `SshSessionPool` (shared SSH sessions + bastion tunnels), `RemoteActionCommands` (shell snippets for docker/systemd/cron/journal with optional `PrivilegeEscalationMode`, `ShellQuote`, `ValidateToken`), Linux audit/metrics parsers.
- `Fleet`, `History`, `Activity`, `Storage` – fleet aggregation, metric history, activity log, JSON persistence under `%LOCALAPPDATA%\OpsDesk`.
- `Alerts`, `Monitoring` – alert center (snooze, toast/tray, ntfy webhook), Uptime-Kuma-style monitors (HTTP/keyword/TCP/ping/certificate checks).
- `Security` – probe script, parser, grades and recommendations (fail2ban/CrowdSec/SSH hardening/firewall); logic in Rust (`security`).
- `Proxmox` – pvesh-over-SSH inventory/tasks parser.
- `Backups` – `ResticBackupBuilder` (repo URL per type: local/SFTP/S3/REST/B2/rclone, validation, install script, systemd units) and `BackupParser` (timers, snapshots).
- `Certificates` – `CertProbe` (TLS probe), `CertSettingsStore` (`certs.json`), read-only DNS provider clients; zone checks in Rust (`dns`).
- `Docker` – `DockerDepthCommands` (overview/update-check scripts, prune commands; scripts must stay LF) and `DockerDepthParser` (`@@`-tagged lines). Used by `DockerPage`. Inside `while read` loops always give docker `</dev/null`.
- `Secrets` – DPAPI `ISecretProtector`, `KeePassService` (keepassxc-cli, master via stdin, DPAPI-saved optional master, 15 min cache).
- `Logging` – `AppLog` (static, never throws): daily file log in `%LOCALAPPDATA%\OpsDesk\logs` (30 days) + Windows Event Log source `OpsDesk` (Application log; registering needs admin once – Settings › Logging has a UAC button). `LogRedactor` masks credentials; `LogEvents` holds event IDs (1000 lifecycle, 1100 activity, 1200 alerts, 1300 monitors, 1900 crashes). Settings in `logging.json`. Hooked in `App.xaml.cs` (lifecycle, unhandled), `ActivityLog.Added`, `AlertCenter.Notify`. Add `AppLog.*` calls for new features; never log secrets/script bodies with credentials.
- `Transfers`, `Ai`, `Tunnels`, `Terminal`, `Snippets` – SFTP/FTP/S3 transfer service, AI ops assistant clients + guided provider catalog (`AiProviderCatalog` for OpenAI, OpenRouter, Gemini, Open WebUI, OpenCode, Groq, Ollama, LM Studio, Custom & Hermes SSH; `Views/AiSetupWizard`), persistent SSH tunnels (`TunnelStore`, `SshTunnelManager` for `-L`/`-R` with auto-reconnect + browser URL handoff), embedded VT100/24-bit PTY engine (`AnsiTerminalBuffer`, `PtySession`) + `wt.exe` launcher (`ExternalTerminalLauncher`), and parameterized saved command snippets (`SnippetStore`, `SnippetTemplate`).
- `Storage/RetentionSettings` (`retention.json`, `App.Retention`): how long metric history (`MetricHistoryStore`), monitor results (`MonitorStore.LoadRetained`) and the activity log are kept; default 30 days, choices 7 d–1 y in Settings › Data retention (`RetentionPanel`). Stores take a `Func<TimeSpan>` and prune every ~6 h; monitor memory window is capped at 30 d. New persisted history must honour it.
- `Onboarding` – `OnboardingCatalog` (topics → steps, inline form ids, `PrimaryPageTag`, `RequiresTopicIds`), `OnboardingEvaluator` (auto-done from facts), `ServiceDependencyGraph` (`ServiceDependencyCatalog`: what each page needs first), `OnboardingStore` (`onboarding.json`). UI: `Views/SetupPage` (nav "Setup guide", prerequisite chips + direct open, detection via `ServiceDetector`), `Views/OnboardingWizard` (per-topic ContentDialog with prerequisite switching; also in Ctrl+K as "Set up: …"), `PageKit.PopulateContextNav` / `BuildPrerequisiteBanner` across service pages, and inline KeePass / keygen prerequisite links in `HostEditorDialog` & `KeePassPicker`.
- App `MainWindow` maintains a Back navigation stack (`IsBackButtonVisible="Visible"`, `GoBack()`, `Alt+Left`, `NavigateTo(tag, param)`).

App: `MainWindow` (NavigationView; tag→page switch in `OnNavSelectionChanged`, `Pages` list for the Ctrl+K palette, tray, min size 900×600), `App.xaml.cs` (static services: `App.Ssh`, `KeePass`, `Monitors`, `Alerts`, `Fleet`, `ViewModel`), `ViewModels`, `Views/*Page.xaml(.cs)`.
`Views/PageKit.cs` has shared UI helpers (`Card`, `Text`, `Good/Warn/Bad/Muted`, `FillHostPicker`, `ConfirmScriptAsync`, `Bytes`, `Duration`). `OutputViewerDialog` (one-shot output) and `StreamViewerDialog` (streaming job) are reused everywhere.

## Page template (copy `ProxmoxPage` or `BackupsPage`)
ScrollViewer > StackPanel (`Padding 24,16,24,24`, `Spacing 16`, `MaxWidth 1100`); header Grid = title/subtitle + host `ComboBox` (200 wide) + Refresh; cards built in code-behind. To add a page: NavigationViewItem (Tag+glyph) in `MainWindow.xaml`, a `case` in the switch, an entry in `Pages`. Layout must survive 900 px width (stack headers, `TextTrimming`, horizontal ScrollViewers for action rows).

## Gotchas
- A page that reads per server or per storage counts its readings (`_gen`): only the newest one may change the page, and rows of the previous server are cleared at once. Otherwise an action on an old row runs on the new server.
- `backups/real_tests.rs` runs the installed scripts with the real tools. It changes the machine, so it is `#[ignore]`d and only the `backups` jobs in `build.yml` run it. Change a backup or restore script only together with a test there: the stand-ins in `script_tests.rs` know only what we think the tools do.
- Backup scripts stay on servers after an app update. When a change must reach them, raise `REVISION` in `rust/opsdesk-core/src/backups/sets.rs`; the app then asks the user to update those sets.
- A view that builds itself again makes its elements new. One kept in a field and added to a new container still has its old parent until the garbage collector runs, and the app ends with 0x800F1000.
- Debug builds open no browser when `OPSDESK_NO_BROWSER=1` is set, for tests that press every button.
- Missing `using` shows as misleading `WMC9999/WMC1509`; fix the CS0246 first.
- Core JSON persistence uses source-generated contexts; a new persisted type needs a `JsonSerializerContext`.
- `CommandExecutionResult`: `StdOut`, `StdErr`, `ExitCode`, `Success`, `DurationMs`, `CombinedOutput`.
- `App.ViewModel.ExecuteHostCommandAsync` logs to Activity (do **not** use it for commands carrying secrets); `App.Ssh.ExecuteCommandAsync(config.Clone(), cmd, timeout)` is quiet.
- Create/edit files with proper tools; stop the app before editing `%LOCALAPPDATA%\OpsDesk\hosts.json` / `keepass.json` (runtime data, never commit). Never print the KeePass password file.
- Screenshots for visual checks: window must be foreground; navigating via Ctrl+K (SendKeys `^k`, type page name, Enter) is more reliable than clicking nav items.

## Guarantees
- No agent on target servers: SSH/SFTP and read-only provider APIs only.
- Public DNS stays read-only.
- Every action that changes a server goes through `ConfirmScriptAsync` (one sentence, action + Cancel, script behind `ScriptFold`). Pass `showScript: true` for AI commands and the user's own commands. Actions that only read run without asking.
- Secrets never reach `ActivityLog` or `AppLog`.

## Rules from the owner
- Replies concise. Destructive actions (real stack/server updates, installing things on servers) only on explicit say-so.
- DNS changes belong in the Terraform repo; the app's DNS view must be read-only.
- Open-source cleanup and self-discovery are done; keep new code free of owner data.

## Not verified yet
On a real server (ask the owner first): Kubernetes, security actions and safe config save. Backup scripts, restores and database dumps run with the real tools on GitHub. Also KeePass flows against a real database, SSH drop handling and the tray balloon.

## Pre-commit hooks
- Run `scripts\Install-Hooks.ps1` once per clone (sets `core.hooksPath=.githooks`, seeds `.git/info/opsdesk-private-terms`).
- `.githooks/pre-commit` blocks: runtime/personal config files (hosts.json, keepass.json, *.kdbx, keys, .env, logs...), credential patterns, private IPs, user-profile paths, real emails, owner terms from the local-only private-terms file, conflict markers; then runs the Rust and C# tests (and a full build) when code changed.
- Only added lines are scanned. Put the word `allowlist` on a line to exempt it. Emergency: `git commit --no-verify`.
- Never put personal terms in committed files, or the hook blocks the commit.

## Microsoft Store (MSIX)
- Free app; the Store signs the package, so no cert is needed. Guide: `docs/STORE.md`; listing copy: `packaging/store-listing/`; privacy policy: `PRIVACY.md`.
- Manifest `src/OpsDesk.App/Package.appxmanifest` has the real Partner Center identity (Identity Name/Publisher/PublisherDisplayName must match Partner Center). Each Store submission needs a higher version: `scripts\Build-StorePackage.ps1 -Version X.Y.Z` builds x64 + ARM64 and produces ONE `.msixupload` holding ONE multi-arch `.msixbundle` (makeappx). Upload only that. The Store requires a bundle (an earlier release had one), and per-arch bundles collide because every bundle is named `_Neutral_`. WACK passes apart from Microsoft framework files (optional tests) and a DPI warning it cannot evaluate.
- Build: `scripts\Build-StorePackage.ps1` -> `artifacts/store` (`.msixupload`). The GitHub build attaches it to releases.
- `WindowsPackageType` defaults to None so exe/installer builds are unaffected; MSIX only with `-p:WindowsPackageType=MSIX`.
- Packaged apps get %LOCALAPPDATA% redirected; use `PackagedPaths.ForExplorer` when opening folders in Explorer.
- Icons regenerate with `scripts\New-StoreAssets.ps1`.
- Local MSIX test needs a throwaway self-signed cert matching the manifest publisher, trusted in LocalMachine\TrustedPeople (remove afterwards). Verified: installs and runs.
- **Submission checklist (Partner Center upload is manual, no API creds):** every submission needs a version higher than the last certified one; build the single x64 + ARM64 bundle `.msixupload` (command above) and upload only that. Everything else Partner Center asks for is in `packaging/store-listing/listing.md` (description, what's new, keywords, privacy URL, support URL, category, age rating, screenshot requirements, certification notes with the `runFullTrust` justification from `docs/STORE.md`). Update "What's new" in `listing.md` for every submission. Screenshots must come from demo hosts (`192.0.2.x`/`example.com`) at 1366×768+. Run WACK before uploading.
- Store build: `scripts\Build-StorePackage.ps1` (rejects REPLACE identity, non-`.msixupload`, major 0, >4 parts, parts >65535, nonzero revision) runs `scripts\Test-StorePackage.ps1` (identity/version/MinVersion 10.0.26100.0/arch/PE machine + SHA-256). Before each upload check WACK, DPI, an installed package, a toast click and cloud sync. Last certified: 2.0.2.0. Privacy/support URLs are `https://opsdesk.tools/privacy.html` and `/support.html` (site repo branch `site/opsdesk.tools`). Toast activation CLSID `97DB5F26-B989-4BA3-A61C-1E9C8DB2E9E7` must never change. Device-family and PDB decisions live in `docs/STORE.md`.
- Each release carries one `OpsDesk.App_<version>.0_x64_arm64_bundle.msixupload` (multi-arch bundle).
- Cloud sync (`Core/Sync`, `Views/CloudSyncPanel`): OneDrive (Graph, device code, app folder) and Google Drive desktop-folder only (in-app Google sign-in stays disabled; never invent OAuth credentials). `ProfileBackup.Import` is transactional and stages restored files; `AtomicFile` ignores writes to restored paths until restart, so the UI demands a restart. Downloads are capped at 4 MB. "Without secrets" strips snippet/Fleet commands and URL credentials. Operations hold `client.OperationGate` + `CloudSyncPanel.ProfileGate`.
- Launching a newer exe makes a running OpsDesk quit (instance takeover).

### Performance & posture notes
- `PerfMonitor` (App): UI stall watchdog logs `Perf` entries (>250 ms, only while OpsDesk is the foreground window; background windows get timer-coalesced). `OPSDESK_PERF=1` logs memory/CPU every 10 s plus live page instances after a full GC; `OPSDESK_PERF=tour` also auto-visits every page 3x (leak/slow-page check). Profile a **published Release** build; Debug stalls (~400 ms) do not reproduce in Release.
- Leak rule: a page whose list binds to a long-lived collection (e.g. `App.Monitors.Items`) stays alive via `CollectionChanged`. Fix is `NavigationCacheMode.Required` (done for Monitors) and detach on `Unloaded`; the `live pages [...]` log must show x1 per page after a tour. `NavigateCore` clears `Frame.BackStack` (OpsDesk keeps its own history).
- Host-card meters (CPU/RAM/swap/disk) show an EMA (alpha 0.3) of the 1 s samples; alerts still use raw metrics. `HostCardViewModel.Notify` skips unchanged binding notifications.
- `SecurityPostureStore` (Core, `security-summary.json`) holds the latest scan per host; `SecurityScanner` runs scans, the Overview "SECURITY POSTURE" card (`DashboardPage.Security.cs`) and `SecurityPage` read it. "Ask AI" only prefills the AI Ops prompt (`SecurityScanner.PendingAiPrompt`), never sends.

### Discovery, transfer, updates
- `Core/Discovery`: `SshConfigImporter` (~/.ssh/config with multi-`IdentityFile` + known_hosts), `SshKeyScanner` (local `~/.ssh` private-key header + `.pub` metadata scanner, `"auto"` multi-key handshake in `SshHostConnector`), `LanScanner` (TCP 22/2222/8006 sweep of local /24s, SSH banner), `HostsTransfer` (secret-free export/import JSON), `ServiceDetector` (read-only probe script -> pages). UI: `Views/DiscoveryPage` (default + per-row SSH key pickers via `SshKeyPicker`), `HostEditorDialog` (`My Keys ▾` picker); welcome card on the dashboard.
- Updates: `UpdateService` (App) looks at the newest GitHub release on request and once a day (`updates.json`, off in Settings › About; never in the Store build), shows a line above the page, and installs after checking `SHA256SUMS.txt`. `UpdateChecker.DetectInstallKind` decides how: setup program with `/SILENT`, exe swap, or the command for Scoop/WinGet/Chocolatey (`docs/PACKAGES.md`). Versions up to 2.2.8 look in `mrzta/opsdesk` for `opsdesk-windows-v…`; 2.2.9 was published there once to bring them over.
- `LICENSE` (MIT), `README.md`, `PRIVACY.md` are public-facing: keep them free of personal data.
- Host switcher on `HostDetailPage` is populated in `OnPageLoaded`; background-stream UI failures are logged (via `AppLog`) and never end the stream.
- SSH/SFTP host keys: TOFU pinning in `Core/Connectors/HostKeyGuard` (pins in `known_hosts.json`, toggle + "forget" in Settings › Security). A changed key prompts the user ("Server identity changed": trust or refuse); declines are cached 10 min. Every new `SshClient`/`SftpClient` must call `HostKeyGuard.Attach(client)`.
- Remote scripts: never interpolate untrusted values into `echo "..."`; use `printf '%s\n' {ShellQuote(..)}`.
- Scripts that embed secrets (restic install) use `PrivilegeElevation.WrapStaged`: the SSH connector uploads the body over stdin to a 0600 temp file and elevates only `bash <file>`, so secrets never reach sudo/doas argv. Sudo password is requested only after the SSH connect/host-key check and only if `id -u` != 0; the cache is scoped to host endpoint. `HostEditorDialog.ShowAsync` is a `new` method that hides the editor while the key wizard runs (one ContentDialog per XamlRoot). `FtpProfile.ProxyJump` + `UnifiedFileTransferService.BuildJumpConnectionInfo` give SFTP bastion support.
- `Program.cs` is the custom entry point (`DISABLE_XAML_GENERATED_MAIN`); it relaunches a renamed exe as `OpsDesk.exe` (staged in `%LOCALAPPDATA%\OpsDesk\bin\<size>-<mtime>\`, older folders pruned) because WinUI finds its `.pri` by exe name. `SingleInstance.Claim` (per-user global mutex + Show/Quit events created in `Main`, version in `instance.txt`) makes a same/older second launch show the running window, while a newer build asks the running one to quit and takes over (legacy builds without the mutex are terminated). The manifest startupTask `Executable` must be the literal `OpsDesk.exe` (`$targetnametoken$` is not expanded there).
- "Start with Windows": Run key when unpackaged, manifest `startupTask` (`OpsDeskStartup`) when packaged (`StartupRegistration`).
