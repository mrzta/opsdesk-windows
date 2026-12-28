# Privacy Policy – OpsDesk

_Last updated: 2026-12-28_

OpsDesk is a free Windows application for operating your own Linux servers over SSH. This policy explains what data the app handles.

## Summary
- **OpsDesk has no first-party account, no analytics, no telemetry, no crash reporting and no advertising.** The publisher receives no data from the app.
- Your data stays on your PC, in your Windows user profile, **unless you use a service you configured yourself** (your servers, a notification channel, an AI endpoint, a DNS provider) **or you turn on encrypted OneDrive / Google Drive backup**. Each of those is described below.

## What the app stores locally
- Host definitions you enter (names, addresses, ports, user names and key paths).
- Optional credentials you choose to save. Secrets are encrypted with the Windows Data Protection API (DPAPI) for your Windows user. A KeePass database, if you use that feature, stays a file on your machine and its master password is only kept if you opt in (also DPAPI-protected).
- Settings, alert and monitor definitions, metric history, an activity log and diagnostic logs (written to the OpsDesk data folder and, if enabled, the Windows Event Log). Logs mask credentials.
- API tokens and sign-in tokens for services you connect (see below), stored DPAPI-protected.

## Network connections the app makes
OpsDesk connects **only to destinations you configure and actions you start, plus the update check described below**:
- SSH/SFTP/FTP/S3 servers you add, to run the commands and transfers you request.
- Services you add for monitoring (HTTP/TCP/TLS checks), your Proxmox host, Kubernetes and database hosts reached over your SSH connection.
- **DNS provider APIs, read-only, only for providers you add a token for:** Cloudflare, DigitalOcean, Hetzner Cloud, Porkbun, deSEC and Bunny DNS. OpsDesk lists zones and records; it never changes them.
- **Public DNS-over-HTTPS resolvers** when you use the DNS propagation / audit tools: Cloudflare (`cloudflare-dns.com`), Google (`dns.google`) and Quad9 (`dns.quad9.net`). They receive the host names you query, and your IP address as any web request does.
- **Domain-expiry (RDAP) lookups:** the IANA RDAP bootstrap file (`data.iana.org`), the registry RDAP servers it names, and the `rdap.org` fallback. They receive the domain names you watch.
- An AI assistant endpoint **only if you configure one**; prompts are sent to that endpoint under its own terms.
- **An update check once a day** and when you press "Check for updates": it asks `api.github.com` for the newest public release of the project. GitHub sees your IP address, as with any web request; nothing else about you is sent. You can switch the daily check off in Settings under "About OpsDesk". The Microsoft Store version never does this, because the Store updates it.
- A local network scan **only when you press "Scan local network"**; it opens TCP connections to addresses on your own subnet and stays on your network.
- A notification service **only if you configure one**. Each channel sends alert text (title, message, host name) to the destination you enter and nothing else: email (SMTP server of your choice), Apprise, Telegram, Gotify, Pushover, Matrix, Slack, Discord, ntfy, or a generic webhook.

Apart from the above, OpsDesk sends nothing anywhere. The commands you run, and the output of your servers, are visible only to you and to the systems you connect to.

## Optional encrypted cloud backup (OneDrive and Google Drive)
This is **off until you press Save/Upload** in Settings.
- OpsDesk packs your hosts, monitors, alerts, tunnels, snippets and UI settings into one file and **encrypts it on your PC with a passphrase you choose** (AES-256-GCM, key derived with PBKDF2). The provider only ever stores the encrypted file; the passphrase is never stored or sent anywhere. If you lose it, the backup cannot be opened.
- **Include secrets** is an opt-in checkbox, off by default. Without it, passwords, tokens, saved commands and URLs that could carry credentials are left out. With it, secrets are included inside the encrypted file.
- **OneDrive:** two ways. (1) Save into your OneDrive desktop-sync folder, handled by the OneDrive app. (2) Sign in inside OpsDesk with the Microsoft device-code flow. OpsDesk talks to `login.microsoftonline.com` and Microsoft Graph (`graph.microsoft.com`), and requests only `Files.ReadWrite.AppFolder` (its own app folder, so it cannot see your other files), `User.Read` (your account name) and `offline_access` (stay signed in). The refresh token is stored DPAPI-protected on your PC; "Sign out" removes it.
- **Google Drive:** OpsDesk saves into your Google Drive **desktop-app folder**, handled by the Google Drive app. In-app Google sign-in is disabled in this release and nothing is sent to Google by OpsDesk; if a future version enables it, this policy will be updated first.
- Microsoft and Google handle the file under their own privacy terms.

## Uninstalling
Uninstalling OpsDesk removes its local app data. It does **not** remove backups you stored in OneDrive or Google Drive (delete those yourself), and it does not remove entries OpsDesk wrote to the Windows Event Log.

## Children
OpsDesk is a developer/administrator tool and is not directed at children.

## Changes
Updates to this policy are published in this file in the project repository and at https://opsdesk.tools/privacy.html with a new date.

## Contact
https://opsdesk.tools/support.html, or open an issue in the project repository.
