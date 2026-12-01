# Phase 1 — Foundation: delivery report

**Date:** 2026-11-30 · **Version:** 0.1.0 · **Migration head:** `0001_foundation`

## What was implemented

- **Repository & deployment:** Docker Compose stack (`postgres`, `redis`, `migrate`, `api`, `worker`, `web`)
  with health checks, persistent volumes, pinned images, hardened containers, generated secrets (no
  defaults), self-signed TLS on first start, backup/restore scripts (tested).
- **Database:** schema for tenants, users, activation/reset tokens, TOTP, recovery codes, sessions,
  login history, audit events; three-role model (admin / owner / app); Row-Level Security on every table;
  append-only, hash-chained audit log with in-database append and verification functions.
- **Authentication:** invitation-based activation (user sets own password), mandatory TOTP enrolment with
  QR + manual key, 10 single-use recovery codes, password → MFA sign-in with session rotation, replay
  protection, lockout, rate limits, password reset (email or admin-issued link), re-authentication for
  sensitive operations, session list/revocation, sign-in history with new-device/network flag.
- **Multi-tenancy & RBAC:** Superadmin / Company Administrator / Security Analyst with a permission matrix;
  tenant context derived from the session only; audited cross-tenant access; last-admin and self-action
  safeguards.
- **Administration:** tenant lifecycle (create, edit, suspend with session kill, reactivate, delete with typed
  confirmation), user lifecycle (invite, edit, role change, suspend, reactivate, unlock, resend invite,
  issue reset, reset MFA, delete), organization profile.
- **Audit & Activity Logs:** filterable log, event detail with before/after and hashes, CSV/JSON export
  (audited, formula-safe), integrity verification on demand and nightly by the worker.
- **Security Overview:** measured identity posture and recent activity; Security Rating explicitly **N/A**
  with 0% coverage and component weights; empty states for modules not yet deployed.
- **UI & brand:** design system (dark default, light optional), collapsible sidebar with role-filtered
  navigation, breadcrumbs, emblem-based loader, auth screens; every undelivered module routes to an honest
  *Planned · Phase N* page.

## Changed files

All files are new (greenfield repository):

```
docker-compose.yml  .env.example  .gitignore  .gitattributes  README.md
deploy/postgres/init/01-roles.sh
scripts/generate-env.sh  scripts/generate-env.ps1  scripts/backup.sh  scripts/restore.sh
backend/Dockerfile  requirements.txt  alembic.ini  pytest.ini
backend/alembic/env.py  alembic/script.py.mako  alembic/versions/0001_foundation.py
backend/app/{__init__,config,db,models,audit,permissions,ratelimit,netutil,emailer,validation,
             modules_registry,cli,worker,main}.py
backend/app/security/{passwords,tokens,totp}.py
backend/app/auth/{sessions,deps,accounts}.py
backend/app/api/{auth,me,users,tenants,organization,audit_api,overview,platform,health}.py
backend/tests/{conftest,test_auth,test_activation,test_tenant_isolation,test_rbac_and_audit}.py
frontend/{Dockerfile,package.json,package-lock.json,tsconfig.json,vite.config.ts,index.html}
frontend/nginx/{emprit.conf.template,15-emprit-tls.sh}  frontend/public/favicon.svg
frontend/src/{main.tsx,App.tsx}  src/api/{client,types}.ts  src/auth/{AuthProvider,ReauthProvider}.tsx
frontend/src/components/{Brand,Shell,ui}.tsx  src/styles/app.css
frontend/src/pages/{auth,Overview,Users,Organization,Audit,Account,Planned}.tsx
docs/*.md  docs/phases/phase-1.md  brand/README.md
```

## Database changes

Migration `0001_foundation`: tables `tenants`, `users`, `user_tokens`, `mfa_totp`, `mfa_recovery_codes`,
`sessions`, `login_events`, `audit_events`; functions `app_scope`, `app_tenant_id`, `app_is_privileged`,
`audit_payload_hash`, `audit_append` (SECURITY DEFINER), `audit_verify_chain` (SECURITY DEFINER),
`audit_events_immutable`; RLS policies on all tables; grants to `emprit_app`. See [database.md](../database.md).

## Security implications

- Compromise of the API process yields only `emprit_app` rights: RLS still applies, and the audit log cannot
  be modified or forged.
- A database superuser can still alter data, but audit tampering is detected by chain verification (tested).
- `EMPRIT_DATA_KEY` is a critical secret: losing it forces MFA re-enrolment; leaking it together with a DB
  dump exposes TOTP secrets.
- Without SMTP, administrators handle one-time activation/reset links; they must deliver them over a trusted
  channel. Links are never stored or logged.
- Globally unique emails let a tenant admin learn that an address exists elsewhere on the installation.

## Test results

- Backend: **46 passed** (`docker compose --profile test run --rm api-test`) — auth, MFA, activation,
  RBAC, 12 tenant-isolation tests (API and direct-DB), audit immutability, tamper detection, regressions.
- Frontend: strict TypeScript typecheck and production build pass.
- End-to-end through nginx/TLS in headless Chrome: full activation → MFA → all Phase 1 pages, dark and light.
- Backup → restore round-trip: row counts identical, audit chain verified, RLS and grants preserved.

Two defects were found and fixed during verification: INET values failed JSON serialisation in audit and
session APIs (regression test added); toolbar selects and the coverage list overflowed (CSS).

## Remaining limitations

- **Logo is provisional** — the official EMPRIT artwork was not available; see [brand/README.md](../../brand/README.md).
- **WebAuthn/FIDO2 and passkeys are not implemented yet** (TOTP + recovery codes only). Planned as Phase 1.1,
  before Phase 2 work starts. Email OTP fallback is also not implemented.
- No API keys/webhooks yet (Phase 7). No notification centre.
- Suspicious-login detection is a new device/network heuristic only (no geo-velocity).
- Audit retention/checkpointing and immutable object-storage export are designed but not implemented.
- No CI pipeline, dependency/image scanning or DAST yet (Phase 8).
- English UI only.

## Next phase

**Phase 1.1** (small): WebAuthn/passkeys as second factor and for re-authentication, email-OTP fallback,
CI with pip-audit / npm audit / Trivy.

**Phase 2 — ASM core:** scope management with ownership verification (DNS TXT / HTTP file), asset inventory
with attribution confidence, discovery worker image (subfinder, dnsx, httpx, naabu — license review first),
scan orchestration with profiles/limits/windows/emergency stop, normalised findings with evidence storage,
and the first built-in validators (HSTS, CSP, cookies, TLS, DMARC) wired for Phase 4.
