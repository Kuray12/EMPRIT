# Phase 8 — Production readiness: delivery report

**Date:** 2026-12-01 · **Version:** 1.0.0 · **Migration head:** `0009_enterprise_ops`

## Security testing
- **Route-derived security matrix** (`tests/test_security_matrix.py`): the test enumerates all 159 API routes and
  reads the permission each one requires from its `require(...)` dependency, then verifies for analyst and
  company-administrator sessions that every route without the permission answers 403, that every non-public route
  refuses unauthenticated calls, that every state-changing route enforces CSRF, and that no route returns a server
  error to garbage input (all roles, including Superadmin). A guard test fails if the inventory shrinks, so a
  framework change cannot silently empty the matrix (this caught exactly that after the FastAPI upgrade).
- **Static analysis** (bandit): no medium/high findings. Security-relevant `assert` statements replaced with explicit
  checks (they disappear under `python -O`); the remaining low findings are reviewed and documented
  (subprocess calls use argument lists to verified engine binaries; deliberate `verify=False` in the scanner).
- **Dependency advisories**: pip-audit reported **85 known vulnerabilities in 8 packages** (starlette,
  cryptography, Pillow, python-multipart, WeasyPrint, Jinja2, dnspython, pytest); npm audit 5 (react-router
  open redirect, vite). All dependencies were upgraded (FastAPI 0.165 / Starlette 1.10, SQLAlchemy 2.1, cryptography
  50, WeasyPrint 70, Pillow 13, react-router 7.18, vite 6.4, …); both audits now report **0**. Base images moved to
  current patch releases (Python 3.12.16, Node 22.23.5, nginx 1.30.8, PostgreSQL 16.16, Redis 7.4.12).
- **Information disclosure**: the public health endpoint and login page no longer reveal the version; readiness
  (dependency state) is blocked at nginx.
- **Report renderer**: refuses every non-embedded resource (tested with `file://` and cloud-metadata URLs).
- **Release gate**: `scripts/security-check.sh` runs the security tests, bandit, pip-audit and npm audit.

## Tenant isolation testing
- Database catalogue test: **all 34 tables holding tenant data have row-level security and a policy**; the runtime
  role is not superuser, has no BYPASSRLS and owns no table.
- Database-level test: a query without a tenant filter sees only the current tenant; cross-tenant UPDATE affects
  no row; cross-tenant INSERT is rejected by the policy.
- Superadmin organization context runs tenant-scoped (RLS) and is covered by its own test.

## Performance testing (`scripts/perf/`)
Dataset: one organization with 600 assets, 5,000 findings, 20,000 evidence records, 2,000 validations, 5,000 events.
20 concurrent clients per endpoint for 10 s, directly against the API (2 Uvicorn workers, default limits):

| Endpoint | req/s | p50 ms | p95 ms |
| --- | ---: | ---: | ---: |
| Findings list (active, 50) | 62 | 242 | 667 |
| Findings filtered + sorted by risk | 43 | 424 | 770 |
| Findings search | 59 | 342 | 560 |
| Findings summary | 80 | 316 | 562 |
| Assets | 68 | 238 | 642 |
| Vulnerabilities | 51 | 381 | 606 |
| Rating / history | 59 / 113 | 311 / 253 | 527 / 393 |
| Improvement plan (after optimisation) | 19 | 613 | 2,372 |
| Remediation | 25 | 758 | 1,236 |
| Overview | 21 | 911 | 1,570 |
| News / ransomware overview | 65 / 50 | 74 / 169 | 781 / 931 |

Single requests: findings list ≈ 50 ms, overview ≈ 120 ms; rating recalculation for 5,000 findings 0.4 s; Unified
report (54 pages) 7.4 s. Fixed during testing: the improvement plan issued one query per recommendation and
built its list twice (p50 1,857 → 613 ms). API workers are configurable (`EMPRIT_API_WORKERS`).

## Backup and restore
- `scripts/restore-drill.sh` restores the newest backup into a throw-away PostgreSQL on an internal network and
  verifies checksum, schema version, **audit hash chain (301 events, intact)**, RLS on 34/34 tenant tables, that the
  runtime role sees no rows without tenant context, and row counts against the live database — **passed**
  (10.8 MB dump restored in 4 s). A backup was taken before the PostgreSQL patch upgrade.

## Deployment hardening
- nginx: per-address rate limits on credential endpoints (10/min) and the API (30/s), readiness not public,
  upload size raised only for report verification, version hidden; runs with all capabilities dropped except the
  five nginx needs.
- Compose: memory limits for every service (configurable), PID limits, log rotation (10 MB × 5), health checks for
  worker / scanner / validator from Redis heartbeats (published by a background thread so long engine runs are not
  mistaken for hangs), restart policies, `no-new-privileges`, read-only root filesystems for application containers.
- `scripts/preflight.sh`: go-live checks for configuration (production mode, MFA, private scanning, secret strength,
  data key, public URL, SMTP) and the running installation (health, test containers, security headers, version
  disclosure, readiness exposure, TLS 1.0/1.1 refused, self-signed certificate, audit chain, Superadmin MFA,
  recent backup).

## Documentation
New: `docs/operations.md` (go-live checklist, sizing, backup/restore, upgrades, monitoring, incident procedures).
Updated: security testing, installation, RBAC matrix, tenant isolation, third-party licences, API reference.

## Test results
**125 backend tests pass**, including the 8 route-matrix tests across all 159 routes.

## Status of this installation
`scripts/preflight.sh` on this development installation reports what must change before production:
**FAIL** `EMPRIT_ENV=development`, **FAIL** MFA bypass enabled (both intentional during development); **WARN**
self-signed certificate, SMTP not configured, public URL `localhost`, no Superadmin with MFA enrolled, `.env`
permissions. All technical checks pass.

## Remaining limitations
- No external penetration test has been performed; the automated tests cover authorization, CSRF, isolation and
  input robustness, not business-logic abuse by an expert tester.
- Performance was measured on a single Docker Desktop host; production capacity depends on the hardware.
- High availability (multiple API hosts, database replication) is not provided by the Compose deployment.
