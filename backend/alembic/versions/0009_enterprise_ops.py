"""Phase 7: reports, audit retention with chain anchors, engine & update management, integrations.

Revision ID: 0009_enterprise_ops
Revises: 0008_security_posture
"""
from alembic import op

revision = "0009_enterprise_ops"
down_revision = "0008_security_posture"
branch_labels = None
depends_on = None

TENANT_TABLES = ("reports", "report_templates", "report_schedules", "tenant_branding", "api_keys", "webhooks",
                 "webhook_deliveries", "notification_settings", "integration_events")


def upgrade() -> None:
    op.execute(r"""
    -- ---------------------------------------------------------------- platform settings
    CREATE TABLE platform_settings (
      key         varchar(64) PRIMARY KEY,
      value       jsonb NOT NULL,
      updated_by  uuid,
      updated_at  timestamptz NOT NULL DEFAULT now()
    );
    INSERT INTO platform_settings (key, value) VALUES
      ('audit_retention_days', '730'),
      ('engine_policy', '{"subfinder": "check", "dnsx": "check", "httpx": "check", "naabu": "check", "nuclei": "check"}'),
      ('intel_intervals', '{"cisa_kev": 20, "epss": 20, "nvd": 1, "ghsa": 20, "ransomware_live": 1, "mitre_attack": 168, "openphish": 1, "news": 0.5}');
    GRANT SELECT, UPDATE ON platform_settings TO emprit_app;

    -- ---------------------------------------------------------------- audit retention (chain-preserving)
    CREATE TABLE audit_anchors (
      id                 bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
      pruned_through_id  bigint NOT NULL,
      last_hash          char(64) NOT NULL,
      pruned_count       bigint NOT NULL,
      cutoff             timestamptz NOT NULL,
      created_at         timestamptz NOT NULL DEFAULT now()
    );
    CREATE TRIGGER audit_anchors_immutable BEFORE UPDATE OR DELETE ON audit_anchors
      FOR EACH ROW EXECUTE FUNCTION audit_events_immutable();
    GRANT SELECT ON audit_anchors TO emprit_app;

    CREATE OR REPLACE FUNCTION audit_events_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN
      -- The only permitted removal is retention pruning performed inside audit_prune(), which
      -- records an anchor so the remaining chain stays verifiable.
      IF TG_OP = 'DELETE' AND TG_TABLE_NAME = 'audit_events' AND current_setting('emprit.audit_prune', true) = 'on' THEN
        RETURN OLD;
      END IF;
      RAISE EXCEPTION '% is append-only (% rejected)', TG_TABLE_NAME, TG_OP USING ERRCODE = 'insufficient_privilege';
    END $$;

    CREATE FUNCTION audit_prune(p_retention_days int)
    RETURNS TABLE (pruned bigint, anchor_id bigint)
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
    DECLARE
      v_cutoff timestamptz;
      v_last   record;
      v_n      bigint;
      v_anchor bigint;
    BEGIN
      IF p_retention_days IS NULL OR p_retention_days < 90 THEN
        RAISE EXCEPTION 'audit retention must be at least 90 days';
      END IF;
      PERFORM pg_advisory_xact_lock(hashtext('emprit.audit_chain'));
      v_cutoff := now() - make_interval(days => p_retention_days);
      SELECT id, hash INTO v_last FROM audit_events WHERE occurred_at < v_cutoff ORDER BY id DESC LIMIT 1;
      IF v_last.id IS NULL THEN
        pruned := 0; anchor_id := NULL; RETURN NEXT; RETURN;
      END IF;
      PERFORM set_config('emprit.audit_prune', 'on', true);
      DELETE FROM audit_events WHERE id <= v_last.id;
      GET DIAGNOSTICS v_n = ROW_COUNT;
      PERFORM set_config('emprit.audit_prune', 'off', true);
      INSERT INTO audit_anchors (pruned_through_id, last_hash, pruned_count, cutoff)
        VALUES (v_last.id, v_last.hash, v_n, v_cutoff) RETURNING id INTO v_anchor;
      pruned := v_n; anchor_id := v_anchor; RETURN NEXT;
    END $$;
    REVOKE ALL ON FUNCTION audit_prune(int) FROM PUBLIC;
    GRANT EXECUTE ON FUNCTION audit_prune(int) TO emprit_app;

    CREATE OR REPLACE FUNCTION audit_verify_chain()
    RETURNS TABLE (checked bigint, first_invalid_id bigint)
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
    DECLARE
      r      record;
      v_prev text := repeat('0', 64);
      v_n    bigint := 0;
    BEGIN
      -- after retention pruning the chain continues from the most recent anchor
      SELECT last_hash INTO v_prev FROM audit_anchors ORDER BY id DESC LIMIT 1;
      v_prev := coalesce(v_prev, repeat('0', 64));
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

    -- ---------------------------------------------------------------- reports
    CREATE TABLE report_templates (
      id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      tenant_id   uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
      name        varchar(120) NOT NULL,
      category    varchar(32) NOT NULL,
      sections    text[] NOT NULL,
      options     jsonb NOT NULL DEFAULT '{}',
      created_by  uuid,
      created_at  timestamptz NOT NULL DEFAULT now(),
      UNIQUE (tenant_id, name)
    );
    CREATE TABLE report_schedules (
      id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      tenant_id     uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
      name          varchar(120) NOT NULL,
      category      varchar(32) NOT NULL,
      template_id   uuid REFERENCES report_templates(id) ON DELETE SET NULL,
      period_days   smallint NOT NULL CHECK (period_days IN (7, 30, 90)),
      frequency     varchar(10) NOT NULL CHECK (frequency IN ('weekly', 'monthly')),
      compare       boolean NOT NULL DEFAULT true,
      recipients    text[] NOT NULL DEFAULT '{}',
      enabled       boolean NOT NULL DEFAULT true,
      next_run_at   timestamptz NOT NULL,
      last_run_at   timestamptz,
      created_by    uuid,
      created_at    timestamptz NOT NULL DEFAULT now()
    );
    CREATE TABLE reports (
      id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      number        bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
      tenant_id     uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
      category      varchar(32) NOT NULL,
      title         varchar(200) NOT NULL,
      period_start  timestamptz NOT NULL,
      period_end    timestamptz NOT NULL,
      compare       boolean NOT NULL DEFAULT false,
      sections      text[] NOT NULL,
      options       jsonb NOT NULL DEFAULT '{}',
      status        varchar(10) NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'ready', 'failed')),
      error         text,
      content       bytea,
      size_bytes    integer,
      pages         smallint,
      sha256        char(64),
      signature     char(64),
      data_digest   char(64),
      template_id   uuid REFERENCES report_templates(id) ON DELETE SET NULL,
      schedule_id   uuid REFERENCES report_schedules(id) ON DELETE SET NULL,
      delivery      jsonb,
      requested_by  uuid,
      created_at    timestamptz NOT NULL DEFAULT now(),
      started_at    timestamptz,
      finished_at   timestamptz
    );
    CREATE INDEX reports_tenant_idx ON reports (tenant_id, created_at DESC);
    CREATE INDEX reports_queue_idx ON reports (created_at) WHERE status = 'queued';
    CREATE TABLE tenant_branding (
      tenant_id     uuid PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
      display_name  varchar(200),
      accent_color  varchar(7) CHECK (accent_color ~ '^#[0-9a-fA-F]{6}$'),
      footer_text   varchar(300),
      logo          bytea,
      logo_mime     varchar(20),
      updated_by    uuid,
      updated_at    timestamptz NOT NULL DEFAULT now()
    );

    -- ---------------------------------------------------------------- engines & updates (platform)
    CREATE TABLE engine_installs (
      id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
      engine        varchar(32) NOT NULL,
      version       varchar(40) NOT NULL,
      source_url    varchar(500) NOT NULL,
      sha256        char(64) NOT NULL,
      status        varchar(12) NOT NULL CHECK (status IN ('installed', 'active', 'superseded', 'failed')),
      health        jsonb,
      release_notes text,
      installed_at  timestamptz NOT NULL DEFAULT now(),
      activated_at  timestamptz,
      UNIQUE (engine, version)
    );
    CREATE TABLE engine_jobs (
      id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
      engine        varchar(32) NOT NULL,
      action        varchar(12) NOT NULL CHECK (action IN ('install', 'activate', 'rollback')),
      version       varchar(40),
      status        varchar(12) NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'waiting', 'running', 'done', 'failed')),
      detail        text,
      requested_by  uuid,
      created_at    timestamptz NOT NULL DEFAULT now(),
      finished_at   timestamptz
    );
    CREATE TABLE update_events (
      id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
      category      varchar(10) NOT NULL CHECK (category IN ('platform', 'engine', 'intel')),
      component     varchar(40) NOT NULL,
      action        varchar(20) NOT NULL,
      from_version  varchar(60),
      to_version    varchar(60),
      status        varchar(10) NOT NULL,
      detail        text,
      actor         varchar(320),
      at            timestamptz NOT NULL DEFAULT now()
    );
    CREATE INDEX update_events_idx ON update_events (category, component, at DESC);
    GRANT SELECT, INSERT, UPDATE ON engine_installs, engine_jobs, update_events TO emprit_app;

    -- ---------------------------------------------------------------- integrations
    CREATE TABLE api_keys (
      id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      tenant_id     uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
      name          varchar(120) NOT NULL,
      prefix        varchar(16) NOT NULL UNIQUE,
      key_hash      char(64) NOT NULL,
      scopes        text[] NOT NULL,
      created_by    uuid,
      created_at    timestamptz NOT NULL DEFAULT now(),
      expires_at    timestamptz,
      last_used_at  timestamptz,
      last_used_ip  inet,
      revoked_at    timestamptz
    );
    CREATE TABLE webhooks (
      id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      tenant_id       uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
      name            varchar(120) NOT NULL,
      url             varchar(1000) NOT NULL,
      format          varchar(10) NOT NULL CHECK (format IN ('json', 'slack', 'teams')),
      events          text[] NOT NULL,
      secret_enc      text NOT NULL,
      enabled         boolean NOT NULL DEFAULT true,
      consecutive_failures int NOT NULL DEFAULT 0,
      last_status     varchar(10),
      last_delivery_at timestamptz,
      created_by      uuid,
      created_at      timestamptz NOT NULL DEFAULT now()
    );
    CREATE TABLE integration_events (
      id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
      tenant_id     uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
      kind          varchar(40) NOT NULL,
      payload       jsonb NOT NULL,
      created_at    timestamptz NOT NULL DEFAULT now(),
      processed_at  timestamptz
    );
    CREATE INDEX integration_events_pending_idx ON integration_events (id) WHERE processed_at IS NULL;
    CREATE TABLE webhook_deliveries (
      id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
      tenant_id       uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
      webhook_id      uuid NOT NULL REFERENCES webhooks(id) ON DELETE CASCADE,
      event_id        bigint REFERENCES integration_events(id) ON DELETE SET NULL,
      kind            varchar(40) NOT NULL,
      status          varchar(10) NOT NULL CHECK (status IN ('pending', 'delivered', 'failed', 'gave_up')),
      attempts        smallint NOT NULL DEFAULT 0,
      http_status     smallint,
      error           varchar(300),
      next_attempt_at timestamptz NOT NULL DEFAULT now(),
      created_at      timestamptz NOT NULL DEFAULT now(),
      delivered_at    timestamptz
    );
    CREATE INDEX webhook_deliveries_due_idx ON webhook_deliveries (next_attempt_at) WHERE status IN ('pending', 'failed');
    CREATE INDEX webhook_deliveries_hook_idx ON webhook_deliveries (webhook_id, created_at DESC);
    CREATE TABLE notification_settings (
      tenant_id     uuid PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
      recipients    text[] NOT NULL DEFAULT '{}',
      events        text[] NOT NULL DEFAULT '{}',
      updated_by    uuid,
      updated_at    timestamptz NOT NULL DEFAULT now()
    );
    """)
    for t in TENANT_TABLES:
        op.execute(f"""
        ALTER TABLE {t} ENABLE ROW LEVEL SECURITY;
        CREATE POLICY {t}_isolation ON {t}
          USING (app_is_privileged() OR tenant_id = app_tenant_id())
          WITH CHECK (app_is_privileged() OR tenant_id = app_tenant_id());
        GRANT SELECT, INSERT, UPDATE, DELETE ON {t} TO emprit_app;
        """)


def downgrade() -> None:
    raise RuntimeError("Forward-only migration; restore from backup instead.")
