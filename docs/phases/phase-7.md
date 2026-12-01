# Phase 7 — Enterprise operations: delivery report

**Date:** 2026-12-01 · **Version:** 0.7.0 · **Migration head:** `0009_enterprise_ops`

## What was implemented

### Report generation (spec §17)
- **Nine report categories**: Attack Surface, Vulnerability, Ransomware, Brand Monitoring, Phishing, Threat
  Intelligence, Security Rating, Executive Summary, Unified Security Assessment. **Periods** 7 / 30 / 90 days or a
  custom range, with optional **comparison against the previous period**.
- **PDF** rendered server-side (WeasyPrint from HTML/CSS, inline SVG charts, no JavaScript, no remote resources):
  dark branded cover, contents with page numbers, running header/footer, "Page X of Y", dynamic pagination
  (no fixed page count). Sections: executive summary, security rating (trend, module scores, change reasons),
  posture overview, asset inventory, finding distribution with period comparison, critical findings, detailed
  findings with remediation and technical evidence, vulnerability intelligence (CVSS/EPSS/KEV), API and DNS/TLS
  security, ransomware / brand / phishing / relevant news, remediation progress (SLA, MTTR), validation history,
  improvement plan by horizon, evidence appendix, references and methodology. Executive statements are derived
  from the data (no free-text generation).
- **Templates** (saved section selections), **report history**, **scheduled reports** (weekly / monthly) with
  **email delivery** (PDF attached when SMTP is configured; the delivery result is recorded), **custom branding**
  (display name, accent colour, footer, logo re-encoded to PNG).
- **Integrity**: SHA-256 of the PDF and an HMAC signature stored with the report, a data digest printed in the
  report, and **Verify** (upload a PDF → identical / modified). Reports are stored in PostgreSQL under RLS;
  downloads require authorization and are audited (`report.downloaded`).

### Audit log enhancements (spec §18)
- **PDF export** (in addition to CSV / JSON), including the hash-chain verification result for platform admins.
- **Retention policy** (default 730 days, minimum 90, 0 = forever): a daily job prunes old events through the
  `audit_prune()` SECURITY DEFINER function, which records an immutable **chain anchor**; chain verification
  continues from the latest anchor. The application role still cannot delete audit events.
- New audited actions: report requested / generated / downloaded / delivered / verified, template & schedule
  changes, branding, engine install / activate / rollback / checks / policies, intelligence sync requests and
  intervals, platform settings, API keys, webhooks, notifications, retention applied.

### Engine and platform update manager (spec §19, §20)
- **Engine Management**: installed vs. latest version (official GitHub releases), release notes, health, update
  history, **Check updates / Install / Update all / Rollback**, per-engine **auto-update policy** (manual, check
  daily, install verified updates).
- **Secure update process**: trusted source (official release asset URLs only) → SHA-256 from the release's
  checksum file → extraction of the engine binary only (no scripts) into the `engines` volume → version health
  check → compatibility check (every CLI flag EMPRIT uses must still exist) → atomic activation **only while no
  scan is running** (jobs run in the scanner between scans) → post-activation check with automatic rollback.
  The image's built-in binary is never modified and is the rollback target. The validator mounts the volume
  read-only. Failed installs are removed.
- **Update Manager**: three separate categories — platform components (backend, schema head, rules, workers with
  heartbeats, web build) with the operator procedure; engines; **threat-intelligence feeds** with status, records,
  last update, per-feed **Sync now**, configurable **refresh intervals** and update history.
  Platform containers are not self-updated (no Docker socket in the platform, by design).

### Integrations (spec §23)
- **API keys**: per organization, scoped (`read`, `findings:revalidate`, `reports:download`), shown once, stored
  as a keyed hash, optional expiry, revocation, last use and IP, rate limit 600/min, no access to account or
  administration endpoints, no CSRF exposure (cookie-less).
- **Webhooks**: generic JSON, Slack and Microsoft Teams formats; events (new critical/high finding, regression,
  verified fix, rating change, scan completed/failed, brand alert, ransomware claim, SLA overdue, report
  generated); **HMAC-SHA256 signatures** (`X-Emprit-Signature: t=…,v1=…`) with a secret shown once and stored
  encrypted; HTTPS-only, public addresses only, pinned to the validated address (no DNS-rebinding window) with
  TLS verification of the hostname, no redirects; retries with back-off, automatic disable after 20 consecutive
  failures; delivery log and test button.
- **Email notifications** for the same events; **integration health** (SMTP, webhook health, deliveries in 24 h,
  API key usage).
- Event outbox: events are written in the same transaction as the change that caused them.

## Database changes (`0009_enterprise_ops`)
Platform: `platform_settings`, `audit_anchors`, `audit_prune()`, chain verification from anchors, `engine_installs`,
`engine_jobs`, `update_events`. Tenant (RLS): `reports` (PDF bytes + integrity fields), `report_templates`,
`report_schedules`, `tenant_branding`, `api_keys`, `webhooks`, `webhook_deliveries`, `notification_settings`,
`integration_events`.

## Security implications
- New outbound connections: GitHub releases (engine updates), webhook destinations (validated, signed) and SMTP.
- Engine binaries are executed only after checksum, version and compatibility checks; activation is atomic.
- WeasyPrint is given a URL fetcher that refuses every non-embedded resource, so report content cannot trigger
  network requests; logos are re-encoded before use.
- API keys never appear in logs or audit records (hash only); webhook secrets are encrypted at rest.

## Test results
- Backend: **114 passed** (6 new: report generation, download, isolation and integrity verification; templates,
  schedules, delivery state and branding (image re-encoding, RBAC); API keys (scopes, isolation, no admin access,
  revocation, no key in logs); webhooks (URL validation, event → signed delivery verified with HMAC, test
  delivery, health); audit retention guards and PDF export with RBAC; engine manager resolution, pointer
  confinement, activation and rollback, job and policy validation, platform overview).
- Live: Unified report for the test organization — 54 pages in 7.4 s; Executive Summary — 12 pages.
  Engine manager against the real GitHub releases: all engines up to date; **nuclei 3.11.0 installed, verified
  and activated, used by scanner and validator, then rolled back to the built-in 3.11.1**; **dnsx 1.3.0 was
  refused** because the official binary reports version 1.2.3 (health check working as intended).

Defects found and fixed during verification: report layout issues (contents page numbers, SVG text styling and
overflow, cramped tables, findings forced onto separate pages); failed engine installs left the binary on the
volume; the update view failed when workers published heartbeats as strings.

## Remaining limitations
- Platform (container) updates are applied by the operator; the release channel is optional (`EMPRIT_RELEASE_MANIFEST_URL`).
- Nuclei templates are updated with an image rebuild (no upstream checksum to verify a download against).
- Some upstream releases report a stale version string (dnsx 1.3.0) and are therefore refused; install the next release.
- Email delivery requires SMTP; without it reports and notifications are kept in EMPRIT only.
- Optional immutable object storage for audit archives is not included (exports can be archived externally).

## Next phase
**Phase 8 — Production readiness:** security testing, performance testing, tenant-isolation testing, backup and
restore drills, documentation, deployment hardening.
