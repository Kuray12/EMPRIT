# Contributing

## Development setup

```bash
./scripts/generate-env.sh       # throw-away secrets for local development
docker compose up -d --build
make test                       # backend suite against real PostgreSQL (RLS) and Redis
make frontend-check             # strict TypeScript build of the SPA
```

For local work you may set `EMPRIT_ENV=development` in `.env` (enables `EMPRIT_DEV_SKIP_MFA` and private-address
scanning). These flags are refused in production.

## Pull requests

- Keep changes focused; describe the security impact of anything touching authentication, authorisation,
  tenant isolation, scanning scope or outbound network access.
- Add tests: every tenant table needs an isolation test, every endpoint is covered by the route permission
  matrix (`tests/test_security_matrix.py`), and every security fix gets a regression test.
- `make test` and `make security-check` must pass.
- Follow the conventions in [docs/developer-guide.md](docs/developer-guide.md): routers live in
  `backend/app/api/routes/`, depend on `require(P.…)` and open data access with `tx(ctx)`; sensitive actions
  require recent re-authentication and write an audit event.
- Database changes are forward-only Alembic migrations in `backend/alembic/versions/` (raw SQL for policies
  and grants).
- No fabricated data: modules without a data source render an explicit empty or "Planned" state.

## Commit messages

Use the imperative mood with a short scope prefix, e.g. `scanning: pin large SRI re-fetch to validated IP`.
