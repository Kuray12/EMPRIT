# Tenant isolation

## Principle

Tenant identity comes **only** from the authenticated server-side session. It is never read from a
request body, query string, header or path for authorisation purposes. Isolation is enforced twice:
in application code and, independently, by PostgreSQL Row-Level Security — so a bug in one layer is
caught by the other.

## How a request is scoped

1. `session_context` resolves the `__Host-emprit_session` cookie to a server-side session, re-checking
   expiry, idle timeout, user status and tenant status on every request.
2. `tx(ctx)` opens a transaction and sets `app.scope` / `app.tenant_id` with `set_config(…, true)`
   (transaction-local, so pooled connections never leak context):
   - tenant users → `scope=tenant`, `tenant_id=<session user's tenant>`
   - superadmins → `scope=platform` (all tenants; access is audited)
   - authentication internals and workers → `scope=system` (never reachable from a request parameter)
3. RLS policies on every tenant-bearing table permit rows only where `tenant_id = app_tenant_id()` or the
   scope is privileged. **A transaction with no scope sees zero rows.**
4. A non-superadmin who supplies a `tenant_id` parameter different from their own receives 403 and an
   `authz.cross_tenant_denied` audit event.

## Coverage by layer

| Layer | Phase 1 mechanism | Later phases |
| --- | --- | --- |
| Database queries | RLS on all tables; app role is not table owner | Every new tenant table must ship with `ENABLE ROW LEVEL SECURITY` + policy in the same migration (review checklist) |
| API requests | Context from session; `resolve_tenant_filter` | same |
| Background jobs | Scanner claims scans in system scope, then performs **all** tenant data access in `scoped_tx("tenant", scan.tenant_id)`; scope is rebuilt from verified rows of that tenant before any network action | — |
| Redis keys | Phase 1 keys are non-tenant (`emprit:rl:*`, heartbeat) | Tenant keys must use `emprit:t:{tenant_id}:*`; helper will reject unprefixed tenant keys |
| File storage / evidence / reports | n/a in Phase 1 | Object keys prefixed `tenants/{tenant_id}/…`; downloads streamed through the API after an RLS-checked lookup, never via guessable public URLs |
| Integrations, notifications | n/a in Phase 1 | Rows tenant-scoped under RLS; secrets encrypted with AES-GCM bound to the row id |

## Automated tests (`backend/tests/test_tenant_isolation.py`)

API layer:
- Admin of tenant A lists users → no tenant B users.
- Admin A GET/PATCH/suspend on a tenant B user id → 404, and the row is unchanged in the database.
- Admin A supplying `tenant_id=B` to create users, list users or list audit events → 403 + audit event, no row created.
- Admin A cannot create a Superadmin.
- Tenant A audit log contains only tenant A events.
- Superadmin cross-tenant reads are audited with `cross_tenant=true`.
- Suspending a tenant terminates live sessions and blocks sign-in.

Database layer (connecting directly as `emprit_app`):
- No scope → 0 rows from `users`, `tenants`, `audit_events`.
- Tenant A scope sees only tenant A rows.
- INSERT into tenant B, or of a Superadmin, from tenant A scope → rejected by policy.
- UPDATE of a tenant B row from tenant A scope → 0 rows affected.

Known trade-off: emails are globally unique, so inviting an address that already exists in another
tenant returns "already exists". This reveals that the address is registered somewhere on the
installation, not which tenant holds it.

## Superadmin organization context

A Superadmin can work *inside* one organization (header selector "Organization context", or by opening an
organization's rating card). The browser then sends `X-Emprit-Tenant: <organization id>` with every API request.

* The backend accepts the header only from Superadmin sessions; for any other caller it is ignored.
* The request runs with a **tenant-scoped database transaction** for that organization (the same RLS boundary as
  the organization's own users), so lists and changes cannot spill into another organization.
* Platform endpoints (`/auth`, `/me`, `/tenants`, `/platform/*`, `/rating/config`) stay platform-wide.
* Entering and leaving the context is audited (`platform.tenant_context_entered` / `…_exited`); every change made
  inside it is recorded against the organization with `cross_tenant: true` and the Superadmin as actor.
* Platform administrators cannot be created from inside an organization context.
