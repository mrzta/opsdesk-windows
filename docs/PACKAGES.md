# WinGet, Chocolatey, Scoop & Verified Self-Update

Every tagged `v*` release in [`.gitea/workflows/release.yml`](../.gitea/workflows/release.yml) publishes:
- `OpsDesk-v<version>-win-x64.exe` (single-file standalone executable)
- `OpsDesk-v<version>-win-x64-setup.exe` (Inno Setup installer, `ProductCode` `{8F6C8C4E-5B91-4B3C-9B83-2A6D7D4E91A2}_is1`)
- `opsdesk.<version>.nupkg` (ready-to-push Chocolatey package with `VERIFICATION.txt` + SHA-256 check)
- `opsdesk.json` (ready-to-use Scoop manifest with SHA-256 + `autoupdate`)
- `OpsDesk-v<version>-winget-manifests.zip` (`manifests/o/OpsDesk/OpsDesk/<version>/*.yaml` for `microsoft/winget-pkgs`)
- `SHA256SUMS.txt` (SHA-256 digests for all release assets)

## Generate manifests & `.nupkg` locally

From the live latest release feed:
```powershell
pwsh scripts/New-PackageManifests.ps1 -FromLatestRelease -PackChocolatey
```

Or from a local `SHA256SUMS.txt` file:
```powershell
pwsh scripts/New-PackageManifests.ps1 -Version 1.0.9 -ChecksumsFile artifacts/dist/SHA256SUMS.txt -PackChocolatey
```

Output is written under `artifacts/manifests/`:
- `artifacts/manifests/scoop/opsdesk.json`
- `artifacts/manifests/winget/manifests/o/OpsDesk/OpsDesk/<version>/OpsDesk.OpsDesk.{yaml,locale.en-GB.yaml,installer.yaml}`
- `artifacts/manifests/chocolatey/opsdesk.nuspec` + `tools/{chocolateyinstall.ps1,chocolateyuninstall.ps1,VERIFICATION.txt}` + `opsdesk.<version>.nupkg`

## Submit or update WinGet (`microsoft/winget-pkgs`)

1. Validate locally with Windows Package Manager:
   ```powershell
   winget validate --manifest artifacts\manifests\winget\manifests\o\OpsDesk\OpsDesk\<version>
   ```
2. Optional local install test:
   ```powershell
   winget install --manifest artifacts\manifests\winget\manifests\o\OpsDesk\OpsDesk\<version>
   ```
3. Copy `manifests/o/OpsDesk/OpsDesk/<version>/` into a fork of `https://github.com/microsoft/winget-pkgs` and open a pull request (`New version: OpsDesk.OpsDesk version <version>`).

Once merged, users install and update with:
```powershell
winget install opsdesk
# or explicit ID:
winget install OpsDesk.OpsDesk
winget upgrade OpsDesk.OpsDesk
```

## Publish or install via Chocolatey (`chocolatey.org`)

Test locally from the built `.nupkg`:
```powershell
choco install opsdesk --source artifacts\manifests\chocolatey -y
```

Publish to the Chocolatey Community Repository (once you have a CCR API key):
```powershell
choco apikey --key <your-ccr-api-key> --source https://push.chocolatey.org/
choco push artifacts\manifests\chocolatey\opsdesk.<version>.nupkg --source https://push.chocolatey.org/
```

Once approved, users install and update with:
```powershell
choco install opsdesk
choco upgrade opsdesk
```

## Scoop installation & bucket updates

Direct one-liner from any release's attached `opsdesk.json`:
```powershell
scoop install https://<git-host>/<owner>/<repo>/releases/latest/download/opsdesk.json
```

If maintaining a dedicated Scoop bucket repository (`bucket/opsdesk.json`):
- Copy `artifacts/manifests/scoop/opsdesk.json` into `bucket/opsdesk.json` once.
- Future releases are picked up automatically by Scoop's `checkver.ps1 -u`, which queries `releases/latest` and matches `OpsDesk-v$version-win-x64.exe` inside `SHA256SUMS.txt` while renaming the downloaded binary to `OpsDesk.exe` (`#/OpsDesk.exe`).

## In-app SHA-256 self-updater

`Settings > About OpsDesk > Check for updates` adapts automatically to how OpsDesk was installed (`UpdateChecker.DetectInstallKind`):
- **Microsoft Store (`MSIX`)**: hidden; Store updates automatically.
- **Scoop**: prompts `scoop update opsdesk`.
- **WinGet portable**: prompts `winget upgrade OpsDesk.OpsDesk`.
- **Chocolatey lib**: prompts `choco upgrade opsdesk`.
- **Installer (`unins000.exe` present)**: downloads `OpsDesk-v<version>-win-x64-setup.exe` over HTTPS, verifies its SHA-256 digest against `SHA256SUMS.txt` (`CryptographicOperations.FixedTimeEquals`), launches the verified installer, and exits OpsDesk cleanly (`CloseApplications=force` also handles silent `winget upgrade` and `choco upgrade` runs when minimised to tray).
- **Standalone EXE**: downloads `OpsDesk-v<version>-win-x64.exe` over HTTPS, verifies its SHA-256 digest before touching disk targets, swaps `OpsDesk.exe` atomically in-place if running from a writable user directory (cleaning `.old` on next launch) or launches into `%LOCALAPPDATA%\OpsDesk\bin\` where `SingleInstance` takes over cleanly. Unverified or mismatched downloads are deleted immediately and never executed.
