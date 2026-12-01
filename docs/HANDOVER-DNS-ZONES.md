# DNS zones handover

## What changed

The Certificates & DNS page keeps its Certificates, Posture & audit, Propagation and Resolvers & ACME tabs. **DNS zones** is now a two-pane workspace:

- left: all zones from every connected provider, provider label, record count, issue badge and filter; Manage providers / Connect provider at the bottom.
- right: zone header (sync/open provider/zone menu), read-only checks, issues and a virtualized records table.

The old Cloudflare-only token card is gone. On first open, `ProtectedCloudflareToken` from `certs.json` is moved into `dns-providers.json` using the same DPAPI protector, the legacy field is cleared, and the migration is written to Activity. A provider connection shows `•••• last4` only.

## Core

- `DnsZoneHealth.cs` — issue/check models, host index (current + historical), SPF/DMARC/DKIM parsers and the pure zone analyzer. It evaluates origin exposure, dangling CNAMEs, decommissioned hosts, A/AAAA mismatches, MX resolution, nameservers, CAA, DNSSEC and email records.
- `DnsZoneDisplay.cs` — relative names, FQDNs, human TTLs, TXT semantic labels, DKIM bit labels and the bounded live probe builder (DoH 1.1.1.1 by default).
- `DnsZoneStores.cs` — per-zone settings (`dns-zone-settings.json`), latest health (`dns-zone-health.json`), 90-day host address history (`dns-host-history.json`) and `DnsZoneAttention` (AlertCenter rule ids and notification issues).
- `DnsProviderCatalog.cs` — per-provider field sets, token page and minimum read-only scope.
- `DnsTerraform.cs` — parses `terraform show -json` and compares it with live records. `DnsTerraformRunner` accepts a local state file or a local working directory and runs only `terraform show -json`.
- `DnsLegacyMigration.cs` — one-time legacy Cloudflare token migration.
- `DnsProviderModels.cs` — `IDnsProviderClient` now also implements `IDisposable`.
- `NotificationCatalogue` / `NavAttention` — `DnsZoneIssue` kind and Certs attention mapping.

## App

- `CertificatesPage.Zones.cs` — provider management/connect dialogs, zone list, two-pane detail, records table, health checks, Terraform dialog, row/zone menus and DEBUG states (`OPSDESK_DNS_DEBUG=Empty|AuthFailed|RateLimited|Drift`).
- `CertificatesPage.xaml` — two-pane DNS tab, record `DataTemplate`, smaller tab headers.
- `CertificatesPage.Providers.cs` was removed; the old legacy token handlers were removed from `CertificatesPage.xaml.cs`.

## Read-only guarantees

No provider client exposes a write method. DNS mutations stay in Terraform. Health checks are DNS-over-HTTPS GETs and provider list calls only. Terraform comparison runs `terraform show -json` and never `plan`, `apply`, `import` or state mutations.

## Page Standard

DNS zones uses the existing Page Standard: `Padding 24,16,24,24`, `Spacing 16`, `MaxWidth 1100`. The two-pane table scrolls horizontally at 900 px rather than adopting a page-only 1500 px width. `PageStandardTests` is the lint gate for every `*Page.xaml`.

## Limits

- A background service sweeps all zones every 30 minutes (staggered, two-second delay); the page also live-probes the selected zone on Sync. Zone list badges read the persisted background health, not static record counts.
- Nameserver comparison requires the provider to expose its assigned NS (Cloudflare/Route 53 do). Otherwise the chip is Unknown.
- DKIM selector discovery is bounded to the default selector names plus selectors found in provider TXT records.
- Terraform drift is off until configured, local-only, and currently compares by type/name/content; provider-specific routing metadata (failover/weighted) is not part of the diff.
