# REST API (Phase 1)

Base path `/api/v1`. JSON in and out. The OpenAPI document and interactive docs are available at
`/api/openapi.json` and `/api/docs` when `EMPRIT_EXPOSE_API_DOCS=true` (off by default).

## Conventions

- **Auth:** server-side session cookie (`__Host-emprit_session`, HttpOnly, Secure, SameSite=Strict).
  API keys for machine clients arrive in Phase 7.
- **CSRF:** every `POST/PUT/PATCH/DELETE` must send `X-CSRF-Token` equal to the `__Host-emprit_csrf`
  cookie (obtain both from `GET /auth/csrf`).
- **Errors:** `{"detail": {"code": "...", "message": "...", "fields"?: [...], "correlation_id"?: "..."}}`.
  Codes include `unauthenticated`, `mfa_required`, `mfa_enrollment_required`, `forbidden`,
  `reauth_required`, `csrf_failed`, `validation_error`, `not_found`, `last_admin`.
- **Correlation:** every response carries `X-Request-ID`; it is recorded on audit events.
- **Rate limits:** 429 with `Retry-After`. Sign-in: 30/5 min per IP and 10/15 min per account; MFA:
  5 failures end the challenge; token endpoints 30/5 min per IP.

## Endpoints

| Method & path | Permission | Notes |
| --- | --- | --- |
| `GET /api/health`, `GET /api/health/ready` | public | Liveness / readiness (DB + Redis) |
| `GET /auth/csrf` | public | Issues CSRF cookie + token |
| `POST /auth/login` | public | `{email, password}` → `{next: "mfa" \| "mfa_enroll"}` |
| `POST /auth/mfa/verify` | pending session | `{code}` or `{recovery_code}`; rotates session |
| `POST /auth/mfa/enroll/start` | enrolment session | Returns otpauth URI, QR (SVG data URI), manual key |
| `POST /auth/mfa/enroll/confirm` | enrolment session | `{code}` → recovery codes (shown once) |
| `POST /auth/activation/inspect` / `complete` | token | Invitation acceptance; sets password |
| `POST /auth/password/forgot` | public | Always 202; emails a link only if SMTP is configured |
| `POST /auth/password/reset` | token | Revokes all sessions |
| `POST /auth/reauth` | active session | `{password, code}`; opens a 10-minute window for sensitive actions |
| `POST /auth/logout` | session | |
| `GET /me` | active | Profile, permissions, session info |
| `GET /me/sessions`, `DELETE /me/sessions/{id}` | active | Own sessions |
| `GET /me/login-history` | active | Last 50 attempts |
| `POST /me/password` | active | Requires current password; signs out other sessions |
| `GET /me/recovery-codes`, `POST /me/recovery-codes` | active (+reauth for POST) | Remaining count / regenerate |
| `GET /users` | `tenant.users.read` | Filters `q, status, role, tenant_id (superadmin), limit, offset` |
| `POST /users` | `tenant.users.manage` | Creates Pending Activation user; returns invitation delivery |
| `GET/PATCH /users/{id}` | read / manage | PATCH `{full_name?, role?}` |
| `POST /users/{id}/suspend` · `/reactivate` · `/unlock` · `/resend-invitation` | manage | |
| `POST /users/{id}/password-reset` · `/reset-mfa`, `DELETE /users/{id}` | manage + reauth | |
| `GET/POST /tenants`, `GET/PATCH /tenants/{id}` | `platform.tenants.manage` | |
| `POST /tenants/{id}/suspend` (+reauth) · `/reactivate`, `DELETE /tenants/{id}` (+reauth, `{confirm_slug}`) | `platform.tenants.manage` | |
| `GET/PATCH /organization` | `tenant.org.read` / `tenant.org.manage` | Caller's own tenant |
| `GET /audit-events` | `tenant.audit.read` | Keyset pagination via `before_id`; filters `action` (prefix), `actor`, `result`, `since`, `until` |
| `GET /audit-events/export?format=csv\|json` | `tenant.audit.read` | Max 10,000 rows; export is audited; CSV is formula-injection safe |
| `POST /audit-events/verify` | `platform.audit.read` | Recomputes the hash chain |
| `GET /overview` | `tenant.overview.read` | Measured data only; rating is `null` until coverage exists |
| `GET /platform/modules` | active | Module availability (drives navigation) |
| `GET /platform/health` | `platform.health.read` | DB, Redis, worker heartbeat, engines |

## Invitation delivery

`POST /users`, `resend-invitation` and `password-reset` return
`{"delivery": "email" | "manual", "url": string | null, "expires_at": "..."}`. With working SMTP the
link is emailed and `url` is `null`. Without SMTP the one-time link is returned **once** in this
authenticated response for the administrator to pass on; it is never stored or logged. Links carry the
token in the URL fragment (`/activate#token=…`), which browsers do not send to servers.

## Phase 2 endpoints

| Method & path | Permission | Notes |
| --- | --- | --- |
| `GET /scope` | `tenant.assets.read` | Targets (+ verification instructions for managers) and exclusions |
| `POST /scope/targets` | `tenant.scope.manage` | `{kind: domain\|ip\|cidr, value, include_subdomains, notes, tenant_id (superadmin)}` |
| `POST /scope/targets/{id}/verify` | `tenant.scope.manage` | `{method: dns_txt\|http_file}` — runs the ownership check now |
| `POST /scope/targets/{id}/attest` | `platform.tenants.manage` | Superadmin attestation `{note ≥ 20 chars}` |
| `POST /scope/targets/{id}/revoke`, `DELETE /scope/targets/{id}` | `tenant.scope.manage` | |
| `POST /scope/exclusions`, `DELETE /scope/exclusions/{id}` | `tenant.scope.manage` | Host, `*.wildcard`, IP or CIDR |
| `GET /scan-profiles` | `tenant.assets.read` | Available and planned profiles |
| `GET /scans`, `GET /scans/{id}` | `tenant.assets.read` | Detail includes the event log |
| `POST /scans` | `tenant.scans.run` | `{profile, target_ids, tenant_id (superadmin)}`; verified targets only |
| `POST /scans/{id}/cancel` | `tenant.scans.run` | Emergency stop |
| `GET/POST /scan-schedules`, `PATCH/DELETE /scan-schedules/{id}` | read / `tenant.scans.schedule` | Interval 6–720 h |
| `GET /assets` | `tenant.assets.read` | Filters `kind, status, attribution, q`; returns `by_kind` counts |
| `GET /assets/{id}` | `tenant.assets.read` | Parent, children, history, findings |
| `GET /assets/changes` | `tenant.assets.read` | `days, change` |
| `GET /assets/dns-tls` | `tenant.assets.read` | Email/DNS posture and certificates |
| `GET /findings`, `GET /findings/summary` | `tenant.findings.read` | Filters `severity` (comma list), `status` (`active` = unresolved), `category`, `asset_id`, `q`, `sort` |
| `GET /findings/{id}` | `tenant.findings.read` | Rule guidance, evidence (with SHA-256), history |
| `POST /findings/{id}/status` | `tenant.findings.note`; accepted_risk/false_positive need `tenant.findings.manage` | `resolved` cannot be set manually |
| `POST /findings/{id}/notes` | `tenant.findings.note` | |
| `GET /scan-settings`, `PUT /scan-settings` | read / `tenant.scans.schedule` | Scan window (days 0=Mon…6=Sun, start, end, IANA time zone), `port_rate`, `http_rps`, `max_concurrent`; superadmins pass `tenant_id` |
| `POST /scans` with `profile: "custom"` | `tenant.scans.run` | `options: {subdomains, intel, web, exposure, tls, dns, udp, ports: none\|quick\|full\|[ports]}` |
| `GET /assets/attack-surface` | `tenant.assets.read` | Category and overall exposure risk, top-risk assets, portals, recently discovered hosts, third parties, related domains |
| `GET /assets?sort=risk` | `tenant.assets.read` | Assets include `risk_score` |

## Phase 3 endpoints

| Method & path | Permission | Notes |
| --- | --- | --- |
| `GET /intel/feeds` | `tenant.intel.read` | NVD, CISA KEV, EPSS, GHSA status and totals |
| `POST /intel/sync` | `platform.intel.manage` | Requests an immediate synchronisation (worker starts within a minute) |
| `GET /intel/cves` | `tenant.intel.read` | `q, kev, min_cvss, min_epss, days, sort=published\|cvss\|epss\|kev_added` |
| `GET /intel/cves/{id}` | `tenant.intel.read` | CVE detail + KEV + EPSS + affected ranges + advisories + *your* affected assets |
| `GET /vulnerabilities` | `tenant.findings.read` | Correlated CVE findings by priority; `vuln_status`, `kev`, `include_resolved` |
| `GET /software` | `tenant.assets.read` | Software inventory with evidence and back-port hints |
| `GET /apis`, `GET /apis/{id}/endpoints` | `tenant.assets.read` | API inventory and endpoints |
| `PATCH /assets/{id}/criticality` | `tenant.scope.manage` | `low\|medium\|high\|critical`; re-prioritises the asset's findings |
| `PUT /scan-settings` | `tenant.scans.schedule` | adds `active_testing` (required for Vulnerability Assessment / Nuclei) |

## Phase 4 endpoints

| Method & path | Permission | Notes |
| --- | --- | --- |
| `POST /findings/{id}/revalidate` | `tenant.findings.revalidate` | 202; queues the finding's validator. 409 `not_revalidatable` for accepted-risk / false-positive findings or findings without a validator |
| `POST /findings/revalidate` | `tenant.findings.revalidate` | `{finding_ids: [...]}` (≤ 200, one organization) → `{batch_id, queued, skipped, not_found}` |
| `GET /findings/{id}/validations` | `tenant.findings.read` | Validation history with before/after evidence and field-level comparison |
| `GET /validations` | `tenant.findings.read` | `batch_id`, `status`; counts by outcome |
| `GET /validators` | `tenant.findings.read` | Registry: validator key, description, active flag, rules covered |
| `PATCH /findings/{id}/owner` | `tenant.findings.manage` | `owner_user_id` (active user of the organization), `owner_team`, `due_at` |
| `GET /remediation` | `tenant.findings.read` | `view=all\|overdue\|due_soon\|unassigned\|mine\|pending_validation\|unable_to_verify`; stats incl. resolved within SLA and MTTR (30 days) |
| `GET /remediation/assignees` | `tenant.findings.read` | Users and teams that can own findings |
| `GET/PUT /remediation-settings` | read: `tenant.findings.read`; write: `tenant.findings.manage` | SLA days per severity, KEV days, regression window; `recalculate_open` re-dates open findings |

Validation outcomes: `fixed` (only outcome that resolves), `present`, `inconclusive` (finding → `unable_to_verify`).

## Phase 5 endpoints

| Method & path | Permission | Notes |
| --- | --- | --- |
| `GET/PUT /threat/profile` | read `tenant.intel.read`; write `tenant.org.manage` | Sector, countries, brand keywords, brand monitoring on/off |
| `GET /ransomware/overview` | `tenant.intel.read` | `days`; sector/country activity, trend, the organization's ransomware-relevant exposure and claims |
| `GET /ransomware/groups`, `GET /ransomware/groups/{name}` | `tenant.intel.read` | Group list (activity window) and profile with ATT&CK techniques |
| `GET /ransomware/claims` | `tenant.intel.read` | `q, group, sector, country, days` — leak-site claims (not proof of compromise) |
| `GET /brand/domains`, `GET /brand/domains/{id}` | `tenant.intel.read` | Look-alike domains, risk factors, evidence, take-down recommendation, case timeline |
| `POST /brand/domains/{id}/status`, `POST /brand/domains/{id}/notes` | `tenant.findings.note` | Case workflow; benign / false positive need a reason |
| `POST /brand/run` | `tenant.scans.run` | 202; on-demand brand monitoring (4/hour) |
| `POST /phishing/analyze` | `tenant.phishing.analyze` | `{type: url\|domain\|email, value}` → verdict, confidence, score, indicators, evidence (30/hour/user) |
| `GET /phishing/analyses`, `GET /phishing/analyses/{id}` | `tenant.intel.read` | History |
| `GET /news` | `tenant.intel.read` | `q, category, source, relevant, bookmarked, days` |
| `POST/DELETE /news/{id}/bookmark` | `tenant.intel.read` | Personal bookmarks |

## Phase 6 endpoints

| Method & path | Permission | Notes |
| --- | --- | --- |
| `GET /rating` | `tenant.rating.read` | Latest snapshot: score, grade, previous, movement, coverage, confidence, cap, modules with contributions, reasons, breakdown |
| `POST /rating/recalculate` | `tenant.rating.read` | Recalculate now (20/hour per organization) |
| `GET /rating/history` | `tenant.rating.read` | `days` or `start`/`end`; points with module scores and scored reasons |
| `GET /rating/config`, `PUT /rating/config` | read `tenant.rating.read`; write `platform.settings.manage` | Module weights (platform-wide); a change recalculates every organization |
| `GET /improvement-plan` | `tenant.rating.read` | Summary (progress, open, overdue, by horizon, simulated opportunity), critical gaps, recommendations; `include_done` |
| `PATCH /improvement-plan/{id}` | `tenant.findings.manage` | `owner_team` |
| `POST /improvement-plan/{id}/revalidate` | `tenant.findings.revalidate` | Queues Resolve & Revalidate for the recommendation's open findings |
| `GET /findings?module=` | `tenant.findings.read` | `asm, vulnerability-intel, api-security, dns-tls, brand, ransomware` drill-down |

## Phase 7 endpoints

**Authentication for integrations:** `Authorization: Bearer emp_<prefix>_<secret>` (tenant API key; scopes `read`,
`findings:revalidate`, `reports:download`; 600 requests/min). Cookie-less requests with a key are exempt from CSRF.

| Method & path | Permission | Notes |
| --- | --- | --- |
| `GET /reports/catalog` | `tenant.reports.generate` | Categories and sections |
| `POST /reports` | `tenant.reports.generate` | `{category, period_days \| start+end, compare, sections?, template_id?}` → 202 (generated in the background) |
| `GET /reports`, `GET /reports/{id}` | `tenant.reports.generate` | History and status |
| `GET /reports/{id}/download` | `tenant.reports.generate` | PDF; audited; `X-Report-SHA256` header |
| `POST /reports/verify` | `tenant.reports.generate` | multipart `file` → `{valid, report, sha256}` |
| `GET/POST/DELETE /report-templates` | `tenant.reports.generate` | Saved section selections |
| `GET /report-schedules`, `POST/DELETE` | read `tenant.reports.generate`; write `tenant.scans.schedule` | weekly / monthly, recipients |
| `GET/PUT /report-branding`, `POST/GET/DELETE /report-branding/logo` | read `tenant.reports.generate`; write `tenant.org.manage` | PNG/JPEG ≤ 512 KB, re-encoded |
| `GET /audit-events/export-pdf` | `tenant.audit.read` | PDF export (with chain verification for platform admins) |
| `GET /integrations` | `tenant.integrations.manage` | Events, scopes, health |
| `GET/POST /integrations/api-keys`, `POST …/{id}/revoke` | `tenant.integrations.manage` | Key shown once |
| `GET/POST /integrations/webhooks`, `PUT/DELETE …/{id}`, `POST …/{id}/test`, `GET …/{id}/deliveries` | `tenant.integrations.manage` | Secret shown once; signed deliveries |
| `GET/PUT /integrations/notifications` | `tenant.notifications.manage` | Email recipients and events |
| `GET /platform/updates` | `platform.updates.manage` | Platform components, engines, feeds, jobs, history |
| `POST /platform/engines/check`, `POST /platform/engines/update-all` | `platform.updates.manage` / `platform.engines.manage` | Official release check / queue verified updates |
| `POST /platform/engines/{engine}/jobs` | `platform.engines.manage` | `{action: install \| rollback, version?}` |
| `PUT /platform/engines/policy` | `platform.engines.manage` | `manual \| check \| auto` per engine |
| `POST /platform/intel/{feed}/sync`, `PUT /platform/intel/intervals` | `platform.intel.manage` | Per-feed sync and refresh intervals |
| `GET/PUT /platform/settings` | `platform.settings.manage` | Audit retention (≥ 90 days or 0 = forever), environment summary |

Webhook signature: `X-Emprit-Signature: t=<unix>,v1=<hex>` where `v1 = HMAC-SHA256(secret, "<t>." + raw_body)`.
