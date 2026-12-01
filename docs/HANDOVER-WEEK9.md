# Week 9 handover - read-only DNS, domain posture and LAN resolvers

## Status

Week 9 is implemented on `main` as v2.1.19:

1. **Certificates & DNS** now hosts a read-only multi-provider DNS inventory, domain/email/RDAP posture, multi-resolver propagation and LAN resolver/ACME/DDNS health. The existing TLS certificate workflow is unchanged.
2. Public authoritative DNS remains strictly read-only. There is no provider write method, no record editor and no automatic Terraform apply.

## DNS inventory Core

- `Dns/DnsQueryModels.cs` - shared answer/result types, DNS label/domain validation, PTR naming and private/special-address classification.
- `Dns/DnsProviderModels.cs` - provider-neutral zones/records, DPAPI credential store (`dns-providers.json`), exact read-only `IDnsProviderClient` (`ListZonesAsync` / `ListRecordsAsync` only).
- `Dns/DnsProviderClients.cs` - Cloudflare, Route 53 (manual SigV4), Hetzner Cloud, Porkbun, deSEC, DigitalOcean and Bunny. Shared GET-only transport with fixed HTTPS hosts, 20-page/10k-record ceilings, bounded bodies, same-host pagination and sanitized typed errors. Tokens/secrets never enter errors or logs.
- `Dns/DnsDrift.cs` - parses `ip -brief address` and compares A/AAAA records with host LAN/VPN addresses. Public records not present on the selected host are described as CDN/proxy/another server, not as stale; public records pointing at RFC1918/loopback/link-local are warnings.
- `Dns/DnsPropagation.cs` - Cloudflare/Google/Quad9 DoH, OS resolver for A/AAAA, authoritative NS probes, and host `getent`/`resolvectl` results. TXT chunks are joined; priorities are retained; NXDOMAIN/NODATA/SERVFAIL/timeout stay distinct.

## Domain posture Core

- `Dns/DohDnsClient.cs` - HTTPS JSON DNS for `1.1.1.1`, `8.8.8.8`, `9.9.9.9`; GET only, no redirects, 10 s deadline, one retry, 256 KiB cap, typed unsupported-resolver error, ANY/AXFR rejection.
- `Dns/DnsAudit.cs` + `Dns/DnsPostureModels.cs` - bounded read-only audit for SPF record count/syntax/10-lookup and void limits/all policy, DMARC, DKIM selectors and key strength, MTA-STS TXT plus HTTPS policy, TLS-RPT, CAA, DNSSEC DS/DNSKEY presence and AD, forward-confirmed PTR, DNSBL/RBL and RDAP registration expiry. Unknown/SERVFAIL/refused remains unknown.
- `Certificates/DomainExpiry.cs` - typed registration state, per-domain thresholds, deterministic alert rule ids, RDAP client (HTTPS only, redirects without userinfo, 1 MiB cap, no contact-data parsing) and atomic `domain-expiry.json`.
- `ViewModels/DomainExpiryService.cs` - six-hour background poll, unknown never resolves an alert, publishes only transitions to `AlertCenter`, clears state when a domain is removed or disabled.

## LAN resolvers, DDNS and ACME Core

- `Dns/DnsDiscovery.cs` - bounded read-only host/systemd, listener, config, Docker and Podman discovery for Unbound, dnsmasq, CoreDNS, Technitium, AdGuard Home and Pi-hole. It filters NetworkManager/systemd-resolved dnsmasq decoys and derives stable IDs locally.
- `Dns/UnboundProbe.cs`, `CoreDnsProbe.cs`, `DnsmasqProbe.cs`, `TechnitiumProbe.cs`, `AdGuardHomeProbe.cs`, `PiHoleProbe.cs` - read-only health/version/upstream/rewrite/counter probes. Missing counters stay null.
- `Dns/DnsActions.cs` - fixed validation/reload/cache-flush plans for discovered resolvers and related Caddy/HAProxy/nginx. Every plan is reviewable; mutating plans require confirmation.
- `Certificates/AcmeHealth.cs` - read-only certbot/acme.sh/Caddy/Traefik inventory, safe certbot certificate fields, timer/cron/service parsing, deterministic health and guarded staging dry-run. It never reads `acme.json`, private keys or certificate paths.
- `Certificates/DdnsMonitor.cs` - IPv4/IPv6 normalization, proxied skipping, CGNAT/private detection, mismatch threshold/grace and transition logic. The WAN endpoint is user-configured only.
- `ViewModels/DdnsMonitorService.cs` - one-minute scheduling per watch, state persistence, aggregate transitions to `AlertCenter`; no endpoint means no lookup and no alert change.

## App

- `Views/CertificatesPage.xaml(.cs)` - host picker, Refresh, InfoBar and scoped sections. TLS behaviour is preserved.
- `Views/CertificatesPage.Providers.cs` - provider credential form, zone/record inventory, exact-type and text filters, JSON/BIND export, one-click web-hostname import into certificate targets + certificate monitors + HTTP monitors, zone registration tracking and IP-drift checks.
- `Views/CertificatesPage.Dns.cs` - posture/email audit and resolver-matrix panels with vertical result cards for 900 px.
- `Views/CertificatesPage.Resolvers.cs` - resolver discovery/health, guarded validate/reload/cache flush, ACME inventory and guarded certbot dry-run, DDNS watches, registration-expiry panel.
- `AlertsPage` snooze list now includes tracked domains; domain alerts keep stable external ids.
- `OnboardingCatalog`, `OnboardingWizard`, `ServiceDependencyCatalog` and `ServiceDetector` now describe DNS providers, posture, resolvers, acme.sh/HAProxy and related email/DNS links.
- Profile backup includes `dns-providers.json`, `domain-expiry.json` and `ddns-watches.json`. Secrets remain stripped by the existing profile rules.

## Safety guarantees

- No DNS provider mutation API exists; the public interface only lists zones and records. DNS changes stay in Terraform.
- Provider tokens/secrets are DPAPI-protected and are never rendered after save, exported or logged. API errors are sanitized.
- All DNS lookups are read-only. Resolver reload/cache flush and certbot dry-run are never automatic; they show the exact command and require confirmation. Certbot dry-run is labelled as ACME staging with network access.
- No built-in WAN IP service is used. DDNS stays unknown until the user saves an HTTPS endpoint they trust.
- RDAP parsing ignores contacts; ACME inventory ignores private-key storage.
- Unknown, timeout, SERVFAIL and DNSBL refusal are not treated as clean or expired, and never resolve an existing alert.
- BIND export is a diff aid, not a zone transfer: proxied Cloudflare answers and provider auto-TTL are annotated and cannot be reproduced faithfully.

## Validation

- Core tests: 1486 passed.
- Release solution build: 0 warnings / 0 errors.
- Secret scan: clean.
- NuGet vulnerability scan: no vulnerable packages.
- Published-build UI smoke: 27/27 passed on v2.1.19, including Certificates & DNS at 900x600.

## Live verification boundary

No real provider token, authoritative/public query, DNSBL/RDAP lookup, resolver reload/cache flush, or ACME dry-run was executed in this environment. All provider, audit, resolver, ACME and DDNS tests use fakes and `example.com`/`192.0.2.x`. The background domain-expiry and DDNS services are running but have no watches configured.

Recommended first live walkthrough: add a read-only provider token, load a test zone, run the posture audit on a domain you own, detect a resolver without pressing Reload/Flush, and run a certbot dry-run only on a staging host.

## Hardening follow-up (v2.1.20)

The reviewed Week 9 backlog was implemented as a second slice:

- Resolver Reload/Flush now run the read-only validation command first and stop on failure or missing validation support.
- Provider credentials fail closed: unreadable DPAPI token/secret/session-token blobs are detected, preserved and block loading until re-entered.
- DNSSEC is labelled `presence + AD only`; no cryptographic chain-validation claim is made.
- ACME renewal health now has a 15-minute background service with persisted per-host/agent/unit evidence and unknown-safe AlertCenter transitions.
- DNS posture, propagation, provider, resolver, ACME, DDNS and legacy Cloudflare requests are cancellable and generation-guarded; host changes and page unload invalidate older results.
- Container DNS viewpoint reads only resolv.conf nameserver/search/options and runs getent/resolvectl inside Docker/Podman containers.
- Route 53 supports temporary session tokens and preserves private-zone, alias, weighted/geo/failover/latency/multivalue metadata.
- JSON export retains routing/alias/proxy fields; HCL export emits a provider-neutral Terraform `locals` snapshot. BIND explicitly omits Route 53 aliases and remains lossy.
- RDAP uses the IANA bootstrap registry with 24-hour positive/5-minute negative caching, longest-TLD matching, IDN normalization, explicit rdap.org fallback and `Retry-After`/`RetryAt` backoff.
- Certificates & DNS now uses lazy Pivot sections and a virtualized provider record list; the 900 px smoke test visits every tab.
- `dns-posture.json` stores latest summaries plus bounded secret-free history; the UI shows score deltas.
- Active domain/DDNS/ACME alerts re-announce at the configured reminder interval, while snooze/maintenance suppression remains source-specific. The Alerts snooze picker includes domains, DDNS watches and active ACME units.
- Loopback integration tests exercise the real Cloudflare, DoH and RDAP HTTP client paths. ACME dry-run command/parser coverage uses staging transcripts; production deliberately does not accept arbitrary ACME server URLs. Set `OPSDESK_DNS_TEST_DOMAIN=example.com` to opt into a live read-only DoH test.

Hardening validation: 1548 Core tests passed; Release solution build 0 warnings / 0 errors; secret scan clean; no vulnerable NuGet packages; published v2.1.20 UI smoke 28/28 passed.

## Follow-ups

- DNSSEC is presence/AD-based, not a local cryptographic chain validation. DS-without-DNSKEY and broken chains surface as warnings/unknown, not "secure".
- Route 53 uses explicit access key + secret only; temporary session tokens are not supported yet.
- Hetzner and Bunny currently offer broad account tokens; the UI states this but cannot scope them. Cloudflare should use `Zone:DNS:Read`, DigitalOcean `domain:read`.
- MTA-STS/SRV/BIND export is lossy for provider-specific routing, alias and proxied metadata. JSON retains the core fields; Terraform diffing should use JSON where possible.
- ACME health is inventory/guarded-check only; no background renewal alert was added in Week 9. Domain expiry and DDNS do publish to AlertCenter.
- RDAP uses `rdap.org` directly; an IANA bootstrap cache and per-TLD retry hints remain optional.
- Container `/etc/resolv.conf` is not read directly. Host `getent`/`resolvectl` and authoritative `dig` views cover the host; container-specific resolver drift is a Week 10+ follow-up.
- DNSBL checks require a user-supplied outbound IP and are intentionally user-triggered; no automatic background reputation scan.
