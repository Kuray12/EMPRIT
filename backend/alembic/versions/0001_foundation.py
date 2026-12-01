"""Phase 1 foundation: tenants, identity, MFA, sessions, login history, tamper-evident audit log.

Revision ID: 0001_foundation
Revises:
"""
from alembic import op

revision = "0001_foundation"
down_revision = None
branch_labels = None
depends_on = None

APP_ROLE = "emprit_app"

AUDIT_ARGS = (
    "uuid, uuid, text, text, uuid, text, text, text, text, inet, text, text, jsonb, jsonb, jsonb"
)

SQL = r"""
-- ---------------------------------------------------------------------------
-- Security context helpers (read by every RLS policy)
-- ---------------------------------------------------------------------------
CREATE FUNCTION app_scope() RETURNS text LANGUAGE sql STABLE AS $$
  SELECT coalesce(nullif(current_setting('app.scope', true), ''), 'none')
$$;

CREATE FUNCTION app_tenant_id() RETURNS uuid LANGUAGE sql STABLE AS $$
  SELECT nullif(current_setting('app.tenant_id', true), '')::uuid
$$;

CREATE FUNCTION app_is_privileged() RETURNS boolean LANGUAGE sql STABLE AS $$
  SELECT app_scope() IN ('platform', 'system')
$$;

-- ---------------------------------------------------------------------------
-- Tenants and identity
-- ---------------------------------------------------------------------------
CREATE TABLE tenants (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name        varchar(200) NOT NULL,
  slug        varchar(63)  NOT NULL UNIQUE
              CHECK (slug ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'),
  industry    varchar(100),
  country     char(2),
  timezone    varchar(64)  NOT NULL DEFAULT 'UTC',
  status      varchar(20)  NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
  created_at  timestamptz  NOT NULL DEFAULT now(),
  updated_at  timestamptz  NOT NULL DEFAULT now(),
  created_by  uuid
);

CREATE TABLE users (
  id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id           uuid REFERENCES tenants(id) ON DELETE CASCADE,
  email               varchar(320) NOT NULL CHECK (email = lower(email)),
  full_name           varchar(200) NOT NULL,
  role                varchar(32)  NOT NULL
                      CHECK (role IN ('superadmin', 'company_admin', 'security_analyst')),
  status              varchar(32)  NOT NULL DEFAULT 'pending_activation'
                      CHECK (status IN ('pending_activation', 'active', 'suspended')),
  password_hash       text,
  password_changed_at timestamptz,
  mfa_enrolled        boolean NOT NULL DEFAULT false,
  failed_login_count  integer NOT NULL DEFAULT 0,
  locked_until        timestamptz,
  last_login_at       timestamptz,
  created_at          timestamptz NOT NULL DEFAULT now(),
  updated_at          timestamptz NOT NULL DEFAULT now(),
  created_by          uuid,
  -- a superadmin belongs to no tenant; every other role belongs to exactly one
  CONSTRAINT users_role_tenant CHECK ((role = 'superadmin') = (tenant_id IS NULL))
);
CREATE UNIQUE INDEX users_email_uq ON users (email);
CREATE INDEX users_tenant_idx ON users (tenant_id);

CREATE TABLE user_tokens (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id     uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  purpose     varchar(32) NOT NULL CHECK (purpose IN ('activation', 'password_reset')),
  token_hash  char(64) NOT NULL UNIQUE,
  expires_at  timestamptz NOT NULL,
  used_at     timestamptz,
  created_at  timestamptz NOT NULL DEFAULT now(),
  created_by  uuid
);
CREATE INDEX user_tokens_user_idx ON user_tokens (user_id);

CREATE TABLE mfa_totp (
  user_id         uuid PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  secret_enc      bytea NOT NULL,
  confirmed_at    timestamptz,
  last_used_step  bigint NOT NULL DEFAULT 0,
  created_at      timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE mfa_recovery_codes (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id     uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  code_hash   char(64) NOT NULL,
  used_at     timestamptz,
  created_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE (user_id, code_hash)
);

CREATE TABLE sessions (
  id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id        uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash     char(64) NOT NULL UNIQUE,
  state          varchar(20) NOT NULL CHECK (state IN ('mfa_pending', 'mfa_enroll', 'active')),
  created_at     timestamptz NOT NULL DEFAULT now(),
  last_seen_at   timestamptz NOT NULL DEFAULT now(),
  expires_at     timestamptz NOT NULL,
  reauth_at      timestamptz,
  revoked_at     timestamptz,
  revoke_reason  varchar(64),
  ip_address     inet,
  user_agent     varchar(512),
  mfa_method     varchar(20)
);
CREATE INDEX sessions_user_live_idx ON sessions (user_id) WHERE revoked_at IS NULL;

CREATE TABLE login_events (
  id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  occurred_at  timestamptz NOT NULL DEFAULT now(),
  user_id      uuid REFERENCES users(id) ON DELETE SET NULL,
  tenant_id    uuid REFERENCES tenants(id) ON DELETE CASCADE,
  email        varchar(320),
  result       varchar(32) NOT NULL,
  reason       varchar(64),
  ip_address   inet,
  user_agent   varchar(512),
  new_device   boolean NOT NULL DEFAULT false
);
CREATE INDEX login_events_user_idx ON login_events (user_id, occurred_at DESC);
CREATE INDEX login_events_tenant_idx ON login_events (tenant_id, occurred_at DESC);

-- ---------------------------------------------------------------------------
-- Audit log: append-only, hash-chained. No FK to tenants so history survives deletion.
-- ---------------------------------------------------------------------------
CREATE TABLE audit_events (
  id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  event_id        uuid NOT NULL UNIQUE,
  occurred_at     timestamptz NOT NULL,
  actor_user_id   uuid,
  actor_email     varchar(320),
  actor_role      varchar(32),
  tenant_id       uuid,
  action          varchar(100) NOT NULL,
  target_type     varchar(64),
  target_id       varchar(128),
  result          varchar(16) NOT NULL CHECK (result IN ('success', 'failure', 'denied')),
  source_ip       inet,
  user_agent      varchar(512),
  correlation_id  varchar(64),
  before_state    jsonb,
  after_state     jsonb,
  metadata        jsonb NOT NULL DEFAULT '{}'::jsonb,
  prev_hash       char(64) NOT NULL,
  hash            char(64) NOT NULL
);
CREATE INDEX audit_events_tenant_idx ON audit_events (tenant_id, id DESC);
CREATE INDEX audit_events_action_idx ON audit_events (action, id DESC);
CREATE INDEX audit_events_time_idx ON audit_events (occurred_at DESC);

-- Canonical, unambiguous serialisation: a JSON array of every field.
CREATE FUNCTION audit_payload_hash(
  p_prev text, p_event_id uuid, p_occurred_at timestamptz, p_actor_user_id uuid,
  p_actor_email text, p_actor_role text, p_tenant_id uuid, p_action text, p_target_type text,
  p_target_id text, p_result text, p_source_ip inet, p_user_agent text, p_correlation_id text,
  p_before jsonb, p_after jsonb, p_metadata jsonb
) RETURNS text LANGUAGE sql STABLE AS $$
  SELECT encode(sha256(convert_to(jsonb_build_array(
    p_prev, p_event_id,
    to_char(p_occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
    p_actor_user_id, p_actor_email, p_actor_role, p_tenant_id, p_action, p_target_type,
    p_target_id, p_result, host(p_source_ip), p_user_agent, p_correlation_id,
    p_before, p_after, coalesce(p_metadata, '{}'::jsonb)
  )::text, 'UTF8')), 'hex')
$$;

CREATE FUNCTION audit_append(
  p_event_id uuid, p_actor_user_id uuid, p_actor_email text, p_actor_role text,
  p_tenant_id uuid, p_action text, p_target_type text, p_target_id text, p_result text,
  p_source_ip inet, p_user_agent text, p_correlation_id text,
  p_before jsonb, p_after jsonb, p_metadata jsonb
) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  v_prev text;
  v_ts   timestamptz := clock_timestamp();
  v_meta jsonb := coalesce(p_metadata, '{}'::jsonb);
  v_id   bigint;
BEGIN
  -- Serialise appenders for the life of the calling transaction so the chain order is the
  -- commit order. Held only for short request transactions.
  PERFORM pg_advisory_xact_lock(hashtext('emprit.audit_chain'));
  SELECT hash INTO v_prev FROM audit_events ORDER BY id DESC LIMIT 1;
  v_prev := coalesce(v_prev, repeat('0', 64));
  INSERT INTO audit_events (
    event_id, occurred_at, actor_user_id, actor_email, actor_role, tenant_id, action,
    target_type, target_id, result, source_ip, user_agent, correlation_id,
    before_state, after_state, metadata, prev_hash, hash
  ) VALUES (
    p_event_id, v_ts, p_actor_user_id, p_actor_email, p_actor_role, p_tenant_id, p_action,
    p_target_type, p_target_id, p_result, p_source_ip, p_user_agent, p_correlation_id,
    p_before, p_after, v_meta, v_prev,
    audit_payload_hash(v_prev, p_event_id, v_ts, p_actor_user_id, p_actor_email, p_actor_role,
      p_tenant_id, p_action, p_target_type, p_target_id, p_result, p_source_ip, p_user_agent,
      p_correlation_id, p_before, p_after, v_meta)
  ) RETURNING id INTO v_id;
  RETURN v_id;
END $$;

CREATE FUNCTION audit_verify_chain()
RETURNS TABLE (checked bigint, first_invalid_id bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  r      record;
  v_prev text := repeat('0', 64);
  v_n    bigint := 0;
BEGIN
  FOR r IN SELECT * FROM audit_events ORDER BY id LOOP
    v_n := v_n + 1;
    IF r.prev_hash <> v_prev OR r.hash <> audit_payload_hash(
         r.prev_hash, r.event_id, r.occurred_at, r.actor_user_id, r.actor_email, r.actor_role,
         r.tenant_id, r.action, r.target_type, r.target_id, r.result, r.source_ip, r.user_agent,
         r.correlation_id, r.before_state, r.after_state, r.metadata) THEN
      checked := v_n; first_invalid_id := r.id; RETURN NEXT; RETURN;
    END IF;
    v_prev := r.hash;
  END LOOP;
  checked := v_n; first_invalid_id := NULL; RETURN NEXT;
END $$;

CREATE FUNCTION audit_events_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'audit_events is append-only (% rejected)', TG_OP USING ERRCODE = 'insufficient_privilege';
END $$;
CREATE TRIGGER audit_events_no_update_delete BEFORE UPDATE OR DELETE ON audit_events
  FOR EACH ROW EXECUTE FUNCTION audit_events_immutable();
CREATE TRIGGER audit_events_no_truncate BEFORE TRUNCATE ON audit_events
  FOR EACH STATEMENT EXECUTE FUNCTION audit_events_immutable();

-- ---------------------------------------------------------------------------
-- Row-Level Security
-- ---------------------------------------------------------------------------
ALTER TABLE tenants ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenants_select ON tenants FOR SELECT
  USING (app_is_privileged() OR id = app_tenant_id());
CREATE POLICY tenants_update ON tenants FOR UPDATE
  USING (app_is_privileged() OR id = app_tenant_id())
  WITH CHECK (app_is_privileged() OR id = app_tenant_id());
CREATE POLICY tenants_insert ON tenants FOR INSERT WITH CHECK (app_is_privileged());
CREATE POLICY tenants_delete ON tenants FOR DELETE USING (app_is_privileged());

ALTER TABLE users ENABLE ROW LEVEL SECURITY;
CREATE POLICY users_isolation ON users
  USING (app_is_privileged() OR tenant_id = app_tenant_id())
  WITH CHECK (app_is_privileged() OR (tenant_id = app_tenant_id() AND role <> 'superadmin'));

ALTER TABLE user_tokens ENABLE ROW LEVEL SECURITY;
CREATE POLICY user_tokens_isolation ON user_tokens
  USING (app_is_privileged() OR EXISTS (SELECT 1 FROM users u WHERE u.id = user_id AND u.tenant_id = app_tenant_id()))
  WITH CHECK (app_is_privileged() OR EXISTS (SELECT 1 FROM users u WHERE u.id = user_id AND u.tenant_id = app_tenant_id()));

ALTER TABLE mfa_totp ENABLE ROW LEVEL SECURITY;
CREATE POLICY mfa_totp_isolation ON mfa_totp
  USING (app_is_privileged() OR EXISTS (SELECT 1 FROM users u WHERE u.id = user_id AND u.tenant_id = app_tenant_id()))
  WITH CHECK (app_is_privileged() OR EXISTS (SELECT 1 FROM users u WHERE u.id = user_id AND u.tenant_id = app_tenant_id()));

ALTER TABLE mfa_recovery_codes ENABLE ROW LEVEL SECURITY;
CREATE POLICY mfa_recovery_codes_isolation ON mfa_recovery_codes
  USING (app_is_privileged() OR EXISTS (SELECT 1 FROM users u WHERE u.id = user_id AND u.tenant_id = app_tenant_id()))
  WITH CHECK (app_is_privileged() OR EXISTS (SELECT 1 FROM users u WHERE u.id = user_id AND u.tenant_id = app_tenant_id()));

ALTER TABLE sessions ENABLE ROW LEVEL SECURITY;
CREATE POLICY sessions_isolation ON sessions
  USING (app_is_privileged() OR EXISTS (SELECT 1 FROM users u WHERE u.id = user_id AND u.tenant_id = app_tenant_id()))
  WITH CHECK (app_is_privileged() OR EXISTS (SELECT 1 FROM users u WHERE u.id = user_id AND u.tenant_id = app_tenant_id()));

ALTER TABLE login_events ENABLE ROW LEVEL SECURITY;
CREATE POLICY login_events_isolation ON login_events
  USING (app_is_privileged() OR tenant_id = app_tenant_id())
  WITH CHECK (app_is_privileged() OR tenant_id = app_tenant_id());

ALTER TABLE audit_events ENABLE ROW LEVEL SECURITY;
CREATE POLICY audit_events_select ON audit_events FOR SELECT
  USING (app_is_privileged() OR (app_scope() = 'tenant' AND tenant_id = app_tenant_id()));
"""


def upgrade() -> None:
    op.execute(SQL)
    grants = f"""
    GRANT USAGE ON SCHEMA public TO {APP_ROLE};
    GRANT SELECT, INSERT, UPDATE, DELETE ON tenants, users, user_tokens, mfa_totp,
          mfa_recovery_codes, sessions TO {APP_ROLE};
    GRANT SELECT, INSERT ON login_events TO {APP_ROLE};
    GRANT SELECT ON audit_events TO {APP_ROLE};
    GRANT SELECT ON alembic_version TO {APP_ROLE};
    REVOKE ALL ON FUNCTION audit_append({AUDIT_ARGS}) FROM PUBLIC;
    REVOKE ALL ON FUNCTION audit_verify_chain() FROM PUBLIC;
    GRANT EXECUTE ON FUNCTION audit_append({AUDIT_ARGS}) TO {APP_ROLE};
    GRANT EXECUTE ON FUNCTION audit_verify_chain() TO {APP_ROLE};
    """
    op.execute(grants)


def downgrade() -> None:
    raise RuntimeError("The foundation migration is not reversible; restore from backup instead.")
