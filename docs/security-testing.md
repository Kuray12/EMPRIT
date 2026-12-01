# Security controls and verification (Phase 1)

| Control | Implementation | Verified by |
| --- | --- | --- |
| Password storage | Argon2id (t=3, m=64 MiB, p=2), rehash on login when parameters change | `test_auth.py` |
| Password policy | ≥ 12 chars, deny list, no email/name fragments (NIST 800-63B style) | `test_activation.py` (weak password rejected) |
| Account enumeration | Identical response for unknown user / wrong password; dummy hash on unknown accounts; forgot-password always 202 | `test_wrong_password_is_generic_and_audited` |
| Brute force | Per-IP and per-account rate limits (Redis, fail-closed) + account lockout after 5 failures | `test_lockout_after_repeated_failures` |
| Mandatory MFA | Password alone yields a restricted session that can only complete MFA | `test_password_alone_does_not_grant_access` |
| TOTP replay | Last used time step stored; same or earlier step rejected | `test_totp_code_cannot_be_replayed` |
| MFA brute force | 5 failed codes revoke the pending session | `test_mfa_failures_terminate_challenge` |
| Recovery codes | 10 × 50-bit codes, HMAC-hashed, single use | `test_recovery_code_is_single_use` |
| MFA secrets at rest | AES-256-GCM, user id as associated data | code review (`security/tokens.py`) |
| Session fixation | Token rotated on every state change (password → MFA → active) | `test_session_token_rotates_after_mfa` |
| Session revocation | Server-side sessions; suspend / role change / reset / logout revoke instantly | `test_suspended_user_session_is_terminated`, `test_logout_revokes_session` |
| Re-authentication | Password + TOTP within 10 min for sensitive actions | `test_reauth_required_for_sensitive_operation` |
| CSRF | SameSite=Strict cookies + double-submit token on all unsafe methods | `test_csrf_required_for_state_changes`; E2E through nginx |
| Cookies | `__Host-` prefix, HttpOnly (session), Secure, SameSite=Strict | E2E |
| Activation tokens | 256-bit, HMAC-hashed at rest, single use, expiring, in URL fragment, removed from history | `test_activation.py` |
| Tenant isolation | Session-derived context + PostgreSQL RLS | `test_tenant_isolation.py` (12 tests) |
| RBAC | Permission dependency on every endpoint; denials audited | `test_rbac_and_audit.py` |
| Audit immutability | No DML grants for app role; triggers block UPDATE/DELETE/TRUNCATE for all roles | `test_audit_log_is_append_only_even_for_owner`, `test_app_role_cannot_write_audit_table_directly` |
| Audit tamper evidence | SHA-256 hash chain computed in DB; verification detects edits made by a superuser who disabled triggers | `test_tamper_is_detected` |
| Secrets not logged | Audit metadata redaction; validation errors never echo values; no credentials in app logs | `test_secrets_never_reach_audit_log` |
| Security headers | HSTS, CSP (`default-src 'self'`, no inline script/style), frame-ancestors none, nosniff, no-referrer, COOP, Permissions-Policy | E2E header check |
| CSV injection | Export cells beginning with `= + - @` are prefixed | code review |
| Container hardening | Non-root user, read-only root FS, `cap_drop: ALL`, `no-new-privileges`; DB/Redis not published | `docker-compose.yml` |
| Secrets | No defaults; Compose refuses to start without generated secrets; app validates key strength | config validation |

## Test results

```
docker compose --profile test run --rm api-test
46 passed
```

End-to-end through nginx (self-signed TLS) with a headless browser: CLI bootstrap → activation →
password → TOTP enrolment → recovery codes → dashboard, organizations, users, audit, planned module,
account, light theme — no application errors.

## Not yet covered (tracked for Phase 8)

- External penetration test and DAST scan (e.g. OWASP ZAP baseline in CI).
- Dependency and image vulnerability scanning in CI (pip-audit, npm audit, Trivy).
- Load/performance tests for thousands of tenants.
- Restore drill automation.
- WebAuthn/passkey ceremony tests (feature lands in Phase 1.1).

## Phase 8 — automated security verification

| Check | Tool | Command |
| --- | --- | --- |
| Every route: authentication required, permission enforced per role, CSRF on unsafe methods, no 5xx on garbage input | `tests/test_security_matrix.py` (route inventory from the application) | `scripts/security-check.sh` |
| RLS present on every tenant table; runtime role cannot bypass; cross-tenant read/update/insert blocked in SQL | `tests/test_security_matrix.py` | same |
| Static analysis | bandit (medium/high must be zero) | same |
| Python dependency advisories | pip-audit | same |
| JavaScript dependency advisories | npm audit (moderate and above) | same |
| Deployment configuration and exposure | `scripts/preflight.sh` | before go-live and after upgrades |
| Backup restorability and integrity | `scripts/restore-drill.sh` | after every upgrade |

Results and the vulnerabilities fixed are recorded in `docs/phases/phase-8.md`.

## Security audit run-1 (2026-12-01)

Findings, fixes and the accepted risk are listed in `docs/security-audit-run-1.md`; every fix has a regression
test in `backend/tests/test_pentest_fixes.py` (part of `scripts/security-check.sh`).
