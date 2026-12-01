# Developer guide

## Layout

```
backend/          FastAPI application (app/), Alembic migrations (alembic/), pytest suite (tests/)
frontend/         React + TypeScript + Vite SPA (src/), nginx config for the production image (nginx/)
deploy/           PostgreSQL init (roles, databases), deliberately vulnerable test target (test profile)
scripts/          install, env generation, backup/restore/drill, preflight, security gate, perf tools
docs/             architecture, operations, security and per-phase delivery reports
brand/            logo source and asset generator
```

Backend package layout is described in `docs/architecture.md` (section "Module boundaries"). Frontend:
`src/pages/` (one file per screen, PascalCase), `src/components/` (Shell, Brand, Ui primitives, Asm widgets),
`src/api/` (fetch client, types, hooks), `src/auth/` (session, re-auth, organization context).

## Running tests

Tests run inside the shipped backend image against real PostgreSQL and Redis — no mocks of the
security-relevant layers:

```bash
docker compose up -d postgres redis
docker compose build migrate
docker compose --profile test run --rm api-test
```

The suite rebuilds the `emprit_test` schema from migrations, so RLS policies, grants and triggers under
test are exactly the ones shipped. It refuses to run against any database not named `emprit_test*`.

Frontend:

```bash
cd frontend && npm ci && npm run build      # tsc strict typecheck + production build
npm run dev                                  # http://localhost:5173, proxies /api to localhost:8000
```

## Conventions (enforced in review)

1. **Every tenant table** ships in its migration with `tenant_id`, `ENABLE ROW LEVEL SECURITY`, a policy,
   explicit grants to `emprit_app`, and an isolation test (API + direct-DB).
2. **Endpoints** (in `app/api/routes/`) take `ctx = Depends(require(P.X))` and open data access with `with tx(ctx) as db:`.
   Never accept `tenant_id` from a tenant user; use `resolve_tenant_filter` for superadmin-only filters.
3. **Sensitive operations** call `require_recent_reauth(ctx)` and write an audit event in the same transaction.
4. **Audit** via `audit.record(db, actor, "noun.verb", …)`; failures in a rolling-back transaction use
   `record_standalone`. Metadata keys that look like secrets are redacted automatically — still, never
   pass credentials in.
5. **No fabricated data.** If a module has no data source, return an explicit `not_deployed` /
   `not_configured` state; the frontend renders an empty state, never placeholders that look like results.
6. **Module availability** is declared in `app/modules_registry.py`; flipping a module to `available`
   is part of the phase that delivers it.
7. Pin every dependency and image version. New scanners require a license review entry in
   `docs/third-party.md` (created in Phase 2) before bundling.
8. UI components consume design tokens (`frontend/src/styles/app.css`); no raw hex values in components.

## Adding a migration

```bash
docker compose run --rm migrate alembic revision -m "short description"
# edit backend/alembic/versions/<rev>.py (raw SQL preferred for policies/grants)
docker compose build migrate && docker compose --profile test run --rm api-test
```
