# Database

PostgreSQL 16. Schema is owned by Alembic migrations in `backend/alembic/versions/` (raw SQL, so RLS
policies, grants and functions are reviewed as written). Migrations run as `emprit_owner`; the application
connects as `emprit_app`.

## Roles

| Role | Purpose | Privileges |
| --- | --- | --- |
| `emprit_admin` | Created by the postgres image; used only for init, backup and restore | Superuser |
| `emprit_owner` | Owns schema objects; runs migrations | NOSUPERUSER, NOBYPASSRLS |
| `emprit_app` | Runtime role for `api` and `worker` | DML on identity tables, **SELECT only** on `audit_events`, EXECUTE on `audit_append` / `audit_verify_chain`; subject to RLS |

## ERD (Phase 1)

```mermaid
erDiagram
  tenants ||--o{ users : "has"
  users ||--o{ user_tokens : "activation / reset"
  users ||--o| mfa_totp : "TOTP secret (AES-GCM)"
  users ||--o{ mfa_recovery_codes : "keyed hashes"
  users ||--o{ sessions : "server-side sessions"
  users ||--o{ login_events : "sign-in history"
  tenants ||--o{ login_events : ""
  tenants ||..o{ audit_events : "tenant_id (no FK, survives deletion)"

  tenants { uuid id PK; varchar slug UK; varchar name; varchar industry; char country; varchar status }
  users { uuid id PK; uuid tenant_id FK "NULL only for superadmin"; varchar email UK; varchar role; varchar status; text password_hash "argon2id"; bool mfa_enrolled; int failed_login_count; timestamptz locked_until }
  user_tokens { uuid id PK; uuid user_id FK; varchar purpose; char token_hash UK "HMAC-SHA256"; timestamptz expires_at; timestamptz used_at }
  mfa_totp { uuid user_id PK; bytea secret_enc; timestamptz confirmed_at; bigint last_used_step "replay guard" }
  mfa_recovery_codes { uuid id PK; uuid user_id FK; char code_hash; timestamptz used_at }
  sessions { uuid id PK; uuid user_id FK; char token_hash UK; varchar state; timestamptz expires_at; timestamptz reauth_at; timestamptz revoked_at; inet ip_address }
  login_events { bigint id PK; uuid user_id FK; uuid tenant_id FK; varchar result; varchar reason; inet ip_address; bool new_device }
  audit_events { bigint id PK; uuid event_id UK; timestamptz occurred_at; uuid actor_user_id; uuid tenant_id; varchar action; varchar result; inet source_ip; jsonb before_state; jsonb after_state; jsonb metadata; char prev_hash; char hash }
```

## Integrity constraints worth knowing

- `users_role_tenant`: `(role = 'superadmin') = (tenant_id IS NULL)` — no tenant-less tenant users, no tenant-bound superadmins.
- Emails are stored lower-case and are globally unique (one identity per person per installation).
- `audit_events` has triggers that reject `UPDATE`, `DELETE` and `TRUNCATE` for every role including the owner.

## Audit hash chain

`hash = sha256(jsonb_build_array(prev_hash, event_id, occurred_at, actor…, action, target…, result,
source_ip, user_agent, correlation_id, before, after, metadata)::text)`. The JSON array encoding is
unambiguous, `jsonb` normalises key order, and the function serialises appenders with a transaction-level
advisory lock so chain order equals commit order. `audit_verify_chain()` recomputes the whole chain; the
worker runs it nightly and records the result as an audit event.

Retention (planned): purging old events will write a signed checkpoint row carrying the last purged hash
so verification can start from the checkpoint.

## Migrations

```bash
docker compose run --rm migrate                         # apply (also runs automatically on `up`)
docker compose run --rm migrate alembic current         # show revision
```

Migrations are forward-only in production; `0001_foundation` deliberately refuses to downgrade —
restore from backup instead.
