# Role and permission matrix

Source of truth: `backend/app/permissions.py`. Enforcement is server-side (`require(P.…)` dependency +
PostgreSQL RLS). The UI only hides what the API would refuse. Every denial is audited as `authz.denied`.

| Permission | Superadmin | Company Administrator | Security Analyst | Delivered |
| --- | :-: | :-: | :-: | --- |
| `platform.tenants.manage` — create/update/suspend/delete tenants | ✔ | | | Phase 1 |
| `platform.audit.read` — global audit log, integrity verification | ✔ | | | Phase 1 |
| `platform.health.read` — platform health | ✔ | | | Phase 1 |
| `platform.settings.manage`, `platform.engines.manage`, `platform.updates.manage`, `platform.intel.manage` | ✔ | | | Phase 7 |
| `tenant.users.read` / `tenant.users.manage` | ✔ (all tenants, audited) | | | Phase 1 |
| `tenant.org.read` | ✔ | | | Phase 1 |
| `tenant.org.manage` — organization profile | ✔ | | | Phase 1 |
| `tenant.audit.read` — tenant audit log & export | ✔ | ✔ | | Phase 1 |
| `tenant.overview.read` | ✔ | ✔ | ✔ | Phase 1 |
| `tenant.scope.manage` — authorised domains/IPs | ✔ | ✔ | | Phase 2 |
| `tenant.scans.schedule` | ✔ | ✔ | | Phase 2 |
| `tenant.scans.run` — within approved scope | ✔ | ✔ | ✔ | Phase 2 |
| `tenant.assets.read`, `tenant.findings.read` | ✔ | ✔ | ✔ | Phase 2 |
| `tenant.findings.manage` — accept risk, false positive, ownership | ✔ | ✔ | | Phase 2 |
| `tenant.findings.revalidate` — Resolve & Revalidate | ✔ | ✔ | ✔ | Phase 4 |
| `tenant.findings.note` | ✔ | ✔ | ✔ | Phase 2 |
| `tenant.intel.read` | ✔ | ✔ | ✔ | Phases 3, 5 |
| `tenant.phishing.analyze` | ✔ | ✔ | ✔ | Phase 5 (Phishing Analyzer; contacts third-party hosts, rate-limited) |
| `tenant.rating.read` | ✔ | ✔ | ✔ | Phase 6 (rating, history, recalculation, improvement plan; team assignment needs `tenant.findings.manage`; weights need `platform.settings.manage`) |
| `tenant.reports.generate` | ✔ | ✔ | ✔ | Phase 7 (generate, history, download, verify, templates; schedules need `tenant.scans.schedule`, branding needs `tenant.scope.manage`) |
| `tenant.integrations.manage`, `tenant.notifications.manage` | ✔ | | | Phase 7 (API keys, webhooks, email notifications) — Superadmin only |

## Additional rules enforced in handlers

- Company Administrators can never create Superadmins (handler check **and** RLS `WITH CHECK role <> 'superadmin'`).
- Nobody can suspend, delete, re-role or reset MFA on their own account.
- The last active Company Administrator of a tenant and the last active Superadmin cannot be suspended,
  deleted or demoted.
- Role changes, suspensions, MFA resets and password resets revoke the target's sessions immediately.
- **Re-authentication** (password + TOTP within the last 10 minutes) is required for: MFA reset, issuing a
  password reset, deleting users, suspending or deleting tenants, regenerating one's own recovery codes.
- Superadmin access to any tenant's data is recorded as `platform.cross_tenant_access` (or carries
  `metadata.cross_tenant = true`), and those events are visible to that tenant's administrators.


## Administration is Superadmin-only (product decision, 2026-12-01)

User management, the organization profile, integrations and notifications (and the platform pages Engines, Updates,
Settings) are administered by Superadmins only, in the UI and in the API. This deviates from the original Company
Administrator description in the product specification. Superadmins administer an organization by entering its
**organization context** (see tenant-isolation.md). Company Administrators keep tenant security configuration:
scope and verification, scan schedules and settings, findings and remediation (ownership, SLA, risk acceptance),
threat profile, report branding, reports and the tenant audit log.
