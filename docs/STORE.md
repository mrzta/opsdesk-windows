# Microsoft Store submission

OpsDesk ships to the Store as an **MSIX bundle**. Partner Center signs it with Microsoft's certificate, so **no code-signing certificate is needed** and users never see a signing warning.

## One-time: bind the package to your Partner Center product
1. Partner Center › your product › **Product identity** (shown under the product's General section). Copy:
   - `Package/Identity/Name`
   - `Package/Identity/Publisher` (starts with `CN=`)
   - `Package/Properties/PublisherDisplayName`
2. Apply them:
   ```powershell
   pwsh scripts/Set-StoreIdentity.ps1 -Name "<Identity/Name>" -Publisher "CN=<id>" -PublisherDisplayName "<display name>"
   ```
   This edits `src/OpsDesk.App/Package.appxmanifest`. Commit the result (these identity values are public by design).

## Build the package
```powershell
pwsh scripts/Build-StorePackage.ps1 -Version 2.1.28.0   # -> artifacts/store/OpsDesk.App_<ver>_x64_arm64_bundle.msixupload
```
- One run builds x64 and ARM64 from the same commit (clean tree), bundles both `.msix` with `makeappx` (from the `Microsoft.Windows.SDK.BuildTools` NuGet package) into **one** `.msixbundle`, and wraps it in **one** `.msixupload`. Upload only that file.
- Why one multi-arch bundle: the Store requires a `.msixbundle` because an earlier release shipped one ("Subsequent submissions must continue to contain a … .msixbundle"), and a bundle per architecture fails because every bundle is named `<Name>_<ver>_Neutral_~`, so the second collides ("two packages with the full name …_Neutral_~ which have different contents"). `Test-StorePackage.ps1` requires exactly one bundle holding exactly the expected architectures.
- Versions: A.B.C.0 with major ≥ 1, every part ≤ 65535, and revision `0` (reserved by the Store). `Set-StoreIdentity.ps1` rejects anything else and throws while a `REPLACE` placeholder remains. Every submission needs a higher version than the last certified one (last certified before 2.1.x: **2.0.2.0**).
- `Build-StorePackage.ps1` then runs `scripts/Test-StorePackage.ps1`: bundle and per-package identity, version, MinVersion `10.0.26100.0`, architecture, PE machine type (`0x8664` x64 / `0xAA64` ARM64) and prints a SHA-256 line. Record it in the release validation record (`docs/releases/`).
- CI builds and attaches the upload on `v*` tags (`OpsDesk-<tag>-store-x64-arm64.msixupload`; unsigned, for Store upload, not for double-click install).

### Version history
| Store version | Notes |
| --- | --- |
| 1.0.6.0 | First Store package |
| 1.0.33.0 | |
| 2.0.2.0 | Last certified before the 2.1 line |
| 2.1.26.0 | Cloud sync hardening, toast activation; ARM64 upload rejected (both uploads were `_Neutral_` bundles) |
| 2.1.27.0 | Per-architecture `.msix` uploads; rejected (a bundle is required after one was released) |
| 2.1.28.0 | Same features, one `.msixupload` with one x64 + ARM64 `.msixbundle` |

## Submit
Partner Center › Start submission:
1. **Pricing and availability**: Free, all markets you want.
2. **Properties**: category *Developer tools*; privacy policy URL = `https://opsdesk.tools/privacy.html`; support contact = `https://opsdesk.tools/support.html` (both must return HTTP 200 anonymously before you submit: `curl -I`).
3. **Age ratings (IARC)**: re-run the questionnaire at every submission and read each question; do not assume all "No". See "IARC" below.
4. **Packages**: delete any earlier draft uploads, then upload the **single** `.msixupload` (x64 + ARM64 bundle). Under device families keep **Windows Desktop** only and untick Xbox (and other families): the toast activation extension is not supported on Xbox, which Partner Center reports as a warning. The `runFullTrust` warning is expected; it is approved via the certification note below.
5. **Store listing** (en-GB): copy from `packaging/store-listing/listing.md`. Upload the logo `packaging/store-listing/store-icon-300.png` (and 1080 if asked) and at least one 1366×768 screenshot (take them from the running app).
6. **Notes for certification**: paste the restricted-capability justification below.

### `runFullTrust` justification
> OpsDesk is a desktop administration tool. It must start local helper processes the user configures (for example `keepassxc-cli`, `explorer.exe`, `eventvwr.msc`), use the Windows Data Protection API and the Windows Event Log, and make outbound SSH/SFTP/TCP connections to servers chosen by the user. These are not possible in a sandboxed UWP container, so the app is a full-trust packaged desktop application.

## Behaviour inside the package
- Data lives in the package's private store (writes to `%LOCALAPPDATA%\OpsDesk` are redirected automatically; Settings › "Open log folder" opens the real location). Uninstall removes it.
- Windows Event Log source registration (Settings › Logging) still works: it runs an elevated helper outside the package.
- Min OS: Windows 11 24H2 (26100). Architecture: x64 and ARM64 (one `.msixupload` holding a multi-arch bundle, see `packaging/store-listing/listing.md`).

## Local test install (optional, needs admin once)
The Store build is unsigned, so to try the package locally sign a **copy** with a throwaway certificate whose subject equals the manifest `Publisher`:
```powershell
$cert = New-SelfSignedCertificate -Type Custom -Subject "<Identity/Publisher>" -KeyUsage DigitalSignature -CertStoreLocation Cert:\CurrentUser\My -TextExtension @("2.5.29.37={text}1.3.6.1.5.5.7.3.3","2.5.29.19={text}")
Export-Certificate -Cert $cert -FilePath $env:TEMP\opsdesk-test.cer
Import-Certificate -FilePath $env:TEMP\opsdesk-test.cer -CertStoreLocation Cert:\LocalMachine\TrustedPeople   # admin
signtool sign /fd SHA256 /sha1 $cert.Thumbprint <copy-of>.msix
Add-AppxPackage <copy-of>.msix
```
Afterwards remove the test package (`Get-AppxPackage <Identity/Name> | Remove-AppxPackage`) and delete the certificate from both stores.

## Before the first submission
- Run the **Windows App Certification Kit** against the installed package (record version and result).
- Replace the placeholder identity (the build now fails while `REPLACE` is in the manifest).
- Take screenshots from `packaging/store-listing/screenshots` (synthetic data only).
- Fill in the release validation record (`docs/releases/`).

## Notification activation
The manifest registers a toast activator (`desktop:ToastNotificationActivation` + `com:ExeServer`, CLSID `97DB5F26-B989-4BA3-A61C-1E9C8DB2E9E7`, argument `----AppNotificationActivated:`). Never change that CLSID: installed toasts and the COM registration refer to it. WinUI 3 has no `Application.OnExited`, so `App.OnExited` is hooked to process exit and calls `ToastService.Shutdown()`. Test on an installed MSIX: (1) Settings › Alerts › send test notification and click it while OpsDesk is running; (2) quit OpsDesk, trigger/leave a notification and click it from Notification Centre; the app must start and open the Alerts page.

## Decisions
- **Device family: `Windows.Universal` kept for now.** OpsDesk is full trust (`runFullTrust`) so it can only run on desktop SKUs. `Windows.Desktop` expresses that exactly and stops the Store offering the package to Xbox/HoloLens/Team devices, but changing the family of an app that already has Universal packages in the same product needs a clean Partner Center test (older Universal packages stay offered as fallbacks on non-desktop families regardless). Switch to `Windows.Desktop` in the first submission where the previous packages can be retired; MinVersion stays `10.0.26100.0`. Revisit at the next submission.
- **Crash symbols / PDBs: not uploaded** (`AppxSymbolPackageEnabled=false`). The app is a self-contained single-file .NET build; managed stacks in Partner Center crash reports are of little extra use, OpsDesk writes its own redacted crash log (`%LOCALAPPDATA%\OpsDesk\logs`), and PDBs embed the builder's absolute source paths. Enable the symbol package only if Store crash analytics become necessary, and build it on a path-neutral CI runner.
- **IARC**: answered by the owner in Partner Center, not by the build. Points to answer deliberately, not by habit: no user-generated content shared between users; no in-app purchases; no location sharing; no personal-data collection by the publisher; the app can connect to arbitrary servers the user chooses (SSH terminal, HTTP monitors, an optional AI endpoint). If the questionnaire asks about unrestricted internet access or exposure to third-party content, answer for that capability rather than "No". Record the date and answers in the release validation record.
