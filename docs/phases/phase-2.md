# Phase 2 — ASM core: delivery report

**Date:** 2026-11-30 · **Version:** 0.2.0 · **Migration head:** `0003_asm_completion`

This report covers Phase 2 including the completion pass (scan controls, custom profile, web exposure,
scoped UDP, asset intelligence, ASM risk scoring, multi-arch engines).

## What was implemented

- **Scope & authorisation** (Attack Surface → Scope): domain / IP / CIDR (≤ /24) targets per tenant;
  ownership proven by DNS TXT (`_emprit-verification.<domain>`), HTTP file
  (`/.well-known/emprit-verification.txt`) or Superadmin attestation with a written justification;
  revoke; exclusions (host, `*.wildcard`, IP, CIDR). Private, loopback, link-local and reserved addresses
  are refused as targets and are never contacted by the scanner.
- **Scanner worker** (`scanner` service, image target `scanner`): bundled ProjectDiscovery engines
  subfinder 2.17.0, dnsx 1.3.1, httpx 1.12.0, naabu 2.7.0 — downloaded from official releases at build time
  and verified against pinned SHA-256 values. Engines are self-tested on start and hourly; health and
  versions appear in platform health. Built-in fallbacks (resolver, TCP connect check) are used and
  logged if an engine is unavailable.
- **Pipeline** (six recorded phases): discovery → security audit → risk analysis → findings →
  remediation → evidence. Every network action re-checks scope; connections are pinned to validated IPs
  (Host/SNI carry the name), so DNS rebinding cannot redirect checks to internal services.
- **Audit checks** (44 rules, `app/scanning/rules.py`): HSTS (missing/weak), CSP, X-Content-Type-Options,
  clickjacking, server version disclosure, cookie Secure/HttpOnly/SameSite, HTTP without HTTPS redirect,
  directory listing; TLS expired/expiring/untrusted/hostname mismatch/legacy TLS 1.0–1.1; SPF
  missing/permissive/multiple, DMARC missing/p=none, CAA, DNSSEC, dangling CNAME (potential takeover);
  exposed databases, exposed RDP/VNC/Telnet, SSH exposure.
- **Web exposure** (spec 7.3): HTTP TRACE, CORS (reflected origin with/without credentials), exposed `.env`
  (variable names only — values are never stored), `.git`, server-status, phpinfo, `.DS_Store`, Spring Actuator /
  pprof debug endpoints, default server pages, public cloud-bucket listings. Matches require content markers and
  are compared with a random-path baseline to avoid soft-404 false positives.
- **Administrative interfaces** (7.2) and **remote-access / SSO portals** (7.10): phpMyAdmin, Jenkins, Grafana,
  Kibana, Portainer, Webmin, cPanel, Tomcat Manager, RabbitMQ, Plesk; FortiGate, Cisco ASA, GlobalProtect, Ivanti,
  Citrix, AD FS, OWA. Detection only — no login attempts.
- **Scoped UDP** (7.2): one protocol-valid request each for DNS (open resolver), NTP (client mode only) and
  SNMPv3 discovery (no community strings). UDP silence is inconclusive; ICMP port-unreachable is positive evidence
  of closure.
- **Asset intelligence** (7.1, 7.7, 7.8, 7.13, 7.14): RDAP for domains (registrar, creation, expiry → expiring-domain
  finding) and IP networks (owner, range); Certificate Transparency (crt.sh) for certificates, new in-scope hosts and
  related domains (recorded, never scanned); cloud/CDN/SaaS provider attribution from CNAME targets and network
  owners; shadow-IT view of recently discovered hosts.
- **ASM risk scoring** (7.15): per-asset risk (highest open finding + 3 per additional, capped) recomputed after
  scans and triage; category exposure scores (network, web, DNS/TLS, email) and overall ASM exposure on the
  Monitoring page. Clearly separated from the Security Rating (Phase 6).
- **Scan profiles:** Quick Scan, Full Security Audit, DNS and TLS Audit, **Custom Scan Profile** (choose stages and
  port set per run or schedule), Continuous Monitoring via schedules. API Security Audit and Vulnerability
  Assessment are Phase 3.
- **Scan controls per organization:** scan windows (days, start/end, IANA time zone, windows may cross midnight),
  port and HTTP rate limits, concurrent-scan limit. Queued scans outside the window or over the limit show why
  they are waiting.
- **Scan management:** launch within verified scope, live phase progress and event log, emergency stop
  (kills running engines), per-tenant concurrency (one running scan per tenant per worker pool), stale-run
  recovery, recurring schedules (continuous monitoring) executed by the housekeeping worker.
- **Asset inventory:** domains, subdomains, IPs, services, web endpoints with attribution
  (confirmed / inferred + confidence), parent relationships, first/last seen, attribute history, and
  removal detection; Attack Surface Changes feed; DNS & TLS view (email authentication, CAA, DNSSEC,
  certificates, legacy protocol support).
- **Universal findings:** normalised, de-duplicated (`sha256(tenant|rule|location)`), risk score from fixed
  rule severity and confidence, full guidance per finding (what, why, attack scenario, impact, remediation,
  quick/permanent fix, configuration example, verification steps, references, validator), evidence with
  SHA-256, history, investigation notes, triage (in progress; accepted risk with justification and review
  date; false positive — administrators only).
- **Evidence-driven resolution:** a finding becomes *Resolved* only when a later scan runs the same check to
  completion and the issue is absent (fresh passing evidence stored). Detection again → *Reopened*
  (regression). Inconclusive checks never resolve anything. Users cannot set Resolved manually.
- **Overview:** real exposure summary, risk distribution, 7-day attack-surface changes, recent findings,
  rating coverage now reflects assessed components (score still withheld until the Phase 6 rating engine).

## Database changes

Migration `0003_asm_completion`: `tenant_scan_settings` (RLS), `scans.options`, `scans.waiting_reason`,
`scan_schedules.options`, `assets.risk_score`.

Migration `0002_asm_core`: `scope_targets`, `scope_exclusions`, `scan_schedules`, `scans`, `scan_events`,
`assets`, `asset_changes`, `evidence`, `findings`, `finding_events` — every table carries `tenant_id`,
has RLS enabled with the standard tenant policy, and explicit grants to `emprit_app`.

## Security implications

- The scanner cannot be pointed at unverified or out-of-scope targets: the API rejects them and the worker
  rebuilds scope from verified database rows before acting.
- SSRF: private/internal ranges are refused at target creation and at connect time; checks connect to the
  already-validated IP. `EMPRIT_SCAN_ALLOW_PRIVATE` exists for development/test only and the process refuses
  to start with it in production.
- Evidence never stores cookie values or response bodies (except directory-listing excerpts, which contain
  file names).
- Engines run as an unprivileged user (TCP connect scans, no raw sockets), read-only root filesystem,
  all capabilities dropped.
- Superadmin attestation is a strong privilege; every use is audited with its justification and visible to
  the tenant.

## Test results

- Backend: **66 passed** (8 completion tests: window logic incl. midnight crossing, queue claim honouring window and
  concurrency, settings API + isolation, custom-profile validation, RDAP/CT parsers and provider attribution, UDP
  closed-port evidence, exposure pipeline that must not store `.env` values, ASM summary + isolation).
- Earlier Phase 2 core run: 58 passed (Phase 1 suite + 12 Phase 2 tests: scope normalisation/matching, SSRF refusal,
  scan authorisation, cross-tenant target rejection, RLS on all new tables, finding lifecycle
  resolve/regress, accepted-risk protection, hostname matching, scheduler, full pipeline against a local
  deliberately-misconfigured target).
- Engine images: checksums verified at build; every CLI flag used by the wrappers verified against the
  pinned versions; real naabu/httpx/dnsx output parsed against the local target.
- Second end-to-end run (completion): 13 findings recognised as still present (no duplicates), 6 new from the new
  checks (.env critical on HTTP and HTTPS, .git, CORS with credentials, FortiGate portal); per-tenant rates applied;
  RDAP for a `.test` domain reported as unavailable rather than guessed.
- End-to-end through nginx with the real scanner: unverified target refused (422) → attestation → Full
  Security Audit completed in 1m 24s with 13 findings, 7 assets, all six phases logged.

Defects found during verification and fixed: hostname mismatch hidden by chain errors (now matched
independently against SAN/CN per RFC 6125); engine health empty after start (self-test timer); overview
coverage counting components without data; rating text not reflecting coverage.

## Remaining limitations

- Rating score still withheld (engine in Phase 6). Nuclei / CVE correlation and API discovery are Phase 3;
  on-demand Resolve & Revalidate is Phase 4.
- Lookalike / typosquatting domain discovery (7.11) is delivered with Brand Monitoring (Phase 5), as the spec groups it.
- Cloud *configuration* assessment needs authorised cloud API credentials (7.7 "where authorized"); Phase 2 covers
  internet-visible cloud exposure only (public buckets, exposed services, provider attribution).
- Registrable-domain detection uses a built-in heuristic, not the full Public Suffix List.
- RDAP and crt.sh are third-party public services; when they are slow or down those enrichments are skipped and logged.
- CIDR targets are limited to /24 (IPv4) and /120 (IPv6).
- Engine images support linux/amd64 and linux/arm64.
- Evidence is stored in PostgreSQL (JSON); object storage for large artefacts (screenshots, reports) comes
  with Phase 7.
- WebAuthn/passkeys (Phase 1.1) still outstanding.

## Next phase

**Phase 3 — Vulnerability & API intelligence:** NVD / CISA KEV / EPSS / GHSA ingestion, CPE and version-range
correlation against fingerprinted assets (with "Potentially affected / Needs verification" states rather
than version-only claims), Nuclei engine with curated non-destructive templates, API discovery
(OpenAPI/Swagger, GraphQL, JS-extracted endpoints) and API security indicators.
