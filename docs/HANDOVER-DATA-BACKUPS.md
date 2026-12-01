# Data & Backups handover

## Scope

The Data & Backups page now treats backup as a fleet-wide safety question, not a single-host timer list. It grades every protected item A–F, scores 3-2-1, and puts the exact commands and target host in front of the user before anything runs.

## Core (`src/OpsDesk.Core/Backups`)

- `BackupSets.cs` — engines (restic/borg), sources (PostgreSQL, MariaDB/MySQL, MongoDB, Redis, SQLite, Docker volume, path, host config), repositories, retention, hooks, validation and `BackupSets.Warnings`.
- `BackupSetCommands.cs` — pure command generation: repository URLs, streamed database dumps, per-repo backup scripts, retention/check/prune, systemd service + timer, secret-free preview, staged installer, snapshots/check/unlock/forget/diff/list/dump, and dry runs. Secrets are passed as root-only files and never included in a command or preview.
- `DataSafety.cs` — A–F grading (freshness, repositories, off-site, independence, encryption, check, restore verification, retention), the headline summary and the optional-cache rule.
- `BackupCoverage.cs` — matches detected databases/volumes/paths to sets and produces Overview rows.
- `BackupInventory.cs` — read-only tool/config/repository/timer/volume/path/legacy-dump inventory. Reads only repository lines from borgmatic/resticprofile/autorestic; never reads passphrases.
- `RestorePlanner.cs` — test/new-target/in-place plans. In-place always includes a fresh safety snapshot and requires typing the exact target; test plans check free disk and clean up temporary containers/directories.
- `BackupSetStore.cs` — atomic local JSON (`backup-sets.json`, `backup-runs.json`), source-generated, retention-aware run history.
- `BackupAttention.cs` — maps failed runs, stale snapshots, failed checks and failed test restores to the existing notification pipeline.
- `BackupDebug.cs` — 14 DEBUG states, all using documentation hosts and synthetic data.

## App

- `Views/BackupsPage.xaml(.cs)` — full-width, left-aligned header and six tabs: Overview, Backup sets, Snapshots, Restore, Repositories, Databases. Includes the summary filter strip, legacy-dump banner, keyboard shortcuts (`Ctrl+R`, `Ctrl+N`, `B`, `T`, `R`, `/`, arrows, Enter), tiered confirmations and the DEBUG selector.
- `Views/BackupSetEditorDialog.cs` — side-panel editor for sources, repositories, schedule, retention, checks, automatic test restores and hooks.
- `App.xaml.cs` registers `App.BackupSets`; `BackupMonitorService` folds local sets into the existing per-host backup alert; `NotificationHub` adds `BackupFailed`, `BackupStale` and `BackupRestoreFailed` toasts.
- `DatabaseDiscovery` now detects Redis/Valkey and MongoDB containers and native services, plus ports 6379/27017.

## Safety invariants

1. OpsDesk never deletes, prunes or unlocks a repository it did not create; adopted repositories are read-only until explicitly managed.
2. Host-scheduled jobs use root-only password/env files (0600); ad-hoc runs use the same installed files. No secret appears in argv, Activity, AppLog, JSON or the preview. Streamed snapshot names are flat because restic 0.18 cannot create `--stdin-filename` parent directories.
3. Real restores default to a new target; in-place is Tier 3, typed, and refuses to run without a successful safety snapshot first.
4. Legacy plain-text dumps are reported, never deleted automatically.
5. Snapshot forget is Tier 3 with the snapshot id typed and only offered for repositories managed by OpsDesk.

## Validation

- Core tests: `BackupSetTests` (commands for both engines, secret handling, retention, grades, 3-2-1, discovery, progress/snapshot parsers, restore plans, status, DEBUG, store, coverage, tree formatting).
- Full Core suite: 1787 tests green.
- Live E2E (read-only existing data): on `US Server`, new repo `/var/backups/opsdesk-e2e-test`, `pg_dump` of `umami_db` streamed into restic, `restic check`, restore into a temporary `postgres:17-alpine`, 30 tables / 101 `website_event` rows, then temp container, test repo and password file removed.

## Known limits / follow-ups

- Kopia and Proxmox Backup Server are inventory-only.
- The OpsDesk-run scheduler (PC-off catch-up) and live `--json` progress streaming are not wired into the job UI yet; host systemd timers are the recommended path.
- Repository key export requires the password to be present in the session; reading it back from the root-only host file is not offered.
- Database detail still uses the existing Databases page for full metric charts; this page shows coverage, grade, exact dump command and an on-demand probe summary.
