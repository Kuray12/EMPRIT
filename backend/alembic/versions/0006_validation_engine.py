"""Phase 4: universal validation engine, remediation ownership and SLA.

Revision ID: 0006_validation_engine
Revises: 0005_api_spec_auth
"""
from alembic import op

revision = "0006_validation_engine"
down_revision = "0005_api_spec_auth"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(r"""
    CREATE TABLE validations (
      id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      number              bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
      tenant_id           uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
      finding_id          uuid NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
      batch_id            uuid,
      trigger             varchar(12) NOT NULL CHECK (trigger IN ('manual', 'bulk', 'scheduled')),
      validator           varchar(64),
      status              varchar(12) NOT NULL DEFAULT 'queued'
                          CHECK (status IN ('queued', 'running', 'fixed', 'present', 'inconclusive', 'cancelled')),
      previous_status     varchar(20),
      resulting_status    varchar(20),
      detail              text,
      before_evidence_id  uuid REFERENCES evidence(id) ON DELETE SET NULL,
      after_evidence_id   uuid REFERENCES evidence(id) ON DELETE SET NULL,
      comparison          jsonb,
      requested_by        uuid,
      worker_id           varchar(64),
      created_at          timestamptz NOT NULL DEFAULT now(),
      started_at          timestamptz,
      finished_at         timestamptz
    );
    CREATE INDEX validations_finding_idx ON validations (finding_id, created_at DESC);
    CREATE INDEX validations_queue_idx ON validations (created_at) WHERE status = 'queued';
    CREATE INDEX validations_tenant_idx ON validations (tenant_id, created_at DESC);

    CREATE TABLE tenant_remediation_settings (
      tenant_id                 uuid PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
      sla_critical_days         smallint NOT NULL DEFAULT 7   CHECK (sla_critical_days BETWEEN 1 AND 365),
      sla_high_days             smallint NOT NULL DEFAULT 30  CHECK (sla_high_days BETWEEN 1 AND 365),
      sla_medium_days           smallint NOT NULL DEFAULT 90  CHECK (sla_medium_days BETWEEN 1 AND 730),
      sla_low_days              smallint NOT NULL DEFAULT 180 CHECK (sla_low_days BETWEEN 1 AND 730),
      kev_days                  smallint NOT NULL DEFAULT 14  CHECK (kev_days BETWEEN 1 AND 365),
      regression_check_days     smallint NOT NULL DEFAULT 7   CHECK (regression_check_days BETWEEN 0 AND 90),
      updated_by                uuid,
      updated_at                timestamptz NOT NULL DEFAULT now()
    );

    ALTER TABLE findings ADD COLUMN due_at timestamptz;
    ALTER TABLE findings ADD COLUMN owner_user_id uuid REFERENCES users(id) ON DELETE SET NULL;
    ALTER TABLE findings ADD COLUMN owner_team varchar(120);
    ALTER TABLE findings ADD COLUMN last_validated_at timestamptz;
    CREATE INDEX findings_due_idx ON findings (tenant_id, due_at) WHERE due_at IS NOT NULL;
    CREATE INDEX findings_owner_idx ON findings (owner_user_id);
    """)
    for t in ("validations", "tenant_remediation_settings"):
        op.execute(f"""
        ALTER TABLE {t} ENABLE ROW LEVEL SECURITY;
        CREATE POLICY {t}_isolation ON {t}
          USING (app_is_privileged() OR tenant_id = app_tenant_id())
          WITH CHECK (app_is_privileged() OR tenant_id = app_tenant_id());
        GRANT SELECT, INSERT, UPDATE, DELETE ON {t} TO emprit_app;
        """)
    # SLA for existing findings: severity policy from first detection (defaults)
    op.execute("""
    UPDATE findings SET due_at = first_seen + make_interval(days =>
      CASE severity WHEN 'critical' THEN 7 WHEN 'high' THEN 30 WHEN 'medium' THEN 90 WHEN 'low' THEN 180 ELSE NULL END)
    WHERE due_at IS NULL AND severity <> 'info';
    """)


def downgrade() -> None:
    raise RuntimeError("Forward-only migration; restore from backup instead.")
