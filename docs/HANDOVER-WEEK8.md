# Week 8 handover - databases, caches and backup verification

## Status

Week 8 is implemented on `main`:

1. A new host-scoped **Databases** page detects host and container PostgreSQL, MariaDB/MySQL, SQLite, Redis/Valkey and MongoDB, renders read-only posture, and creates guarded logical dumps with SFTP download.
2. **Backups** now supports secret-preserving plan edits, typed DB-dump/container-freeze hooks, snapshot tree browsing, safe single-file download and targeted restore, scheduled read-data subset checks, repository growth/dedup history, a 3-2-1 posture estimate, and background failed/stale timer alerts.

Week 9 (read-only DNS inventory and email/DNS posture) is next.

## Database Core

- `DatabaseModels.cs` - typed targets, connection/replication/cache/storage/maintenance/query/Redis metrics, probe status and dump results.
- `DatabaseCoreHelpers.cs` - target validation, container command wrapping, dump-root validation and safe dump filenames.
- `DatabaseDiscovery.cs` - bounded host service/client and Docker/Podman discovery, stable target ids and tolerant parsing.
- `PostgresProbe.cs` / `MariaDbProbe.cs` - read-only health, replication, cache, storage, maintenance and bounded query metadata; no query text.
- `RedisProbe.cs` - server version, uptime, clients, memory/policy, eviction, cache ratio, replication and persistence; authentication errors are not healthy.
- `SqliteProbe.cs` - read-only safety pragmas, page/free statistics and quick check; corruption and missing-tool states are typed.
- `MongoProbe.cs` - projected serverStatus/hello/dbStats/currentOp with maxTimeMS; no command bodies or full documents.
- `DatabaseDumpCommands.cs` - atomic no-clobber logical dumps for all five engines with private staging, cleanup traps, producer-status propagation, verification and SHA-256 markers. Redis uses BGSAVE plus bounded polling. Dump files are group-readable by the SSH user without being world-readable.

## Backup Core

- `BackupPlanManifest.cs` - versioned, secret-free plan projection with credential-presence flags, Local/Offsite classification, typed hooks and verification settings.
- `BackupPlanReader.cs` - allowlisted remote plan projection plus legacy script/timer fallback and drift detection; never reads `repo.env` or the password.
- `BackupHooks.cs` - dump-before-freeze ordering, guaranteed trap-driven unfreeze on success/failure/signals, partial-freeze rollback and unique dump-directory cleanup.
- `BackupPlanInstaller.cs` - new hook-aware installs and secret-preserving updates that never rewrite `repo.env` or the password file.
- `SnapshotTree.cs` - bounded `restic ls --json` parser with traversal/control-character rejection.
- `BackupStats.cs` - raw/restore-size stats, dedup and growth calculations.
- `BackupVerification.cs` - `opsdesk-verify-` units, read-data subset validation, structured results and failure propagation.
- `BackupRestoreSafe.cs` - private staging, alias/symlink refusal, atomic targeted install, `.bak` and metadata preservation, and cleanup.
- `BackupAlertLogic.cs` - pure 36-hour stale classification, stable rule ids, transitions and posture estimate.
- `BackupMetricsStore.cs` - atomic local JSON history for repository stats/checks, retention-aware pruning, dedup and growth.

## App

- `DatabasesPage.xaml(.cs)` - detection, manual SQLite/host/container targets, health cards, guarded dumps and SFTP download.
- `BackupsPage.xaml(.cs)` - plan edit, posture, verification inventory, repo health, snapshot browse, check/stats recording.
- `BackupPlanDialog.cs` - create/edit form with hooks, target classification and verification settings; edit mode locks repository/credentials.
- `BackupSnapshotDialog.cs` - lazy tree browser plus confirmed download and targeted restore.
- `BackupMonitorService.cs` - background aggregate backup alert per host, started/stopped with the main window.
- `ServiceDetector`, onboarding catalog and service dependency profiles now include Databases.

## Safety guarantees

- All health probes are read-only and bounded; unknown stays unknown, and auth/permission failures are not reported as reachable.
- No database password is placed in argv, manifests, previews, Activity or AppLog.
- Dumps use a private random temp file, no-clobber publication, verification, SHA-256 and cleanup traps. Existing dumps are never overwritten.
- Plan edits preserve `repo.env`, password and repository data. Only managed script/manifest/unit files are rewritten.
- Hooks are typed; arbitrary shell hooks are not supported. Container unfreeze runs from traps on every exit path.
- Snapshot downloads/restores stage privately, reject symlinks/aliases, publish atomically, keep `.bak`, and default new sensitive files to `0600`.
- Verification failures propagate instead of being masked by a stats pipeline.
- Backup alerts are aggregate per host and do not recover on a failed SSH/poll.

## Validation

- Core tests: 1280 passed.
- Release solution build: 0 warnings / 0 errors.
- CI security analyzers (`AnalysisModeSecurity=All`, warnings as errors): 0 warnings / 0 errors.
- Secret scan: clean.
- NuGet vulnerability scan: no vulnerable packages.
- Published-build UI smoke: 25/25 passed on v2.1.18, including Databases navigation and Backups/Databases at 900x600. The separate Ctrl+K physical-keyboard test is excluded because this environment denies `SendInput`.

## Live verification boundary

No logical dump, restore, hook, repository check or plan update was run against a real server. Unit and script tests cover command construction, shell syntax, atomic publication, hook cleanup and restore safety. A read-only database/backup walkthrough is recommended before using dumps, restores, hooks or pruning on production.

## Follow-ups

- Borg and Kopia remain inventory-only for snapshot browsing/restore; restic is the full DR path.
- Backup alerts use one aggregate identity per host to preserve host snooze/maintenance; per-plan alert identity can be added with an AlertCenter external-key extension.
- 3-2-1 posture is explicitly an estimate from declared targets and last success, not proof of media independence or restoreability.
- Longhorn/local-path health uses PV/PVC phase/class/provisioner; Longhorn CRD-specific robustness can be added later.
- Week 9: read-only DNS inventory, DNS drift/email posture/RDAP expiry and resolver/ACME health.
