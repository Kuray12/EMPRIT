"""Phase 2 completion: per-tenant scan controls, custom scan options, asset risk scores.

Revision ID: 0003_asm_completion
Revises: 0002_asm_core
"""
from alembic import op

revision = "0003_asm_completion"
down_revision = "0002_asm_core"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(r"""
    CREATE TABLE tenant_scan_settings (
      tenant_id        uuid PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
      window_enabled   boolean NOT NULL DEFAULT false,
      window_days      smallint[] NOT NULL DEFAULT '{0,1,2,3,4,5,6}',
      window_start     time NOT NULL DEFAULT '00:00',
      window_end       time NOT NULL DEFAULT '23:59',
      timezone         varchar(64) NOT NULL DEFAULT 'UTC',
      port_rate        integer NOT NULL DEFAULT 150 CHECK (port_rate BETWEEN 10 AND 1000),
      http_rps         integer NOT NULL DEFAULT 10 CHECK (http_rps BETWEEN 1 AND 50),
      max_concurrent   smallint NOT NULL DEFAULT 1 CHECK (max_concurrent BETWEEN 1 AND 3),
      updated_by       uuid,
      updated_at       timestamptz NOT NULL DEFAULT now()
    );
    ALTER TABLE tenant_scan_settings ENABLE ROW LEVEL SECURITY;
    CREATE POLICY tenant_scan_settings_isolation ON tenant_scan_settings
      USING (app_is_privileged() OR tenant_id = app_tenant_id())
      WITH CHECK (app_is_privileged() OR tenant_id = app_tenant_id());
    GRANT SELECT, INSERT, UPDATE, DELETE ON tenant_scan_settings TO emprit_app;

    ALTER TABLE scans ADD COLUMN options jsonb NOT NULL DEFAULT '{}'::jsonb;
    ALTER TABLE scans ADD COLUMN waiting_reason text;
    ALTER TABLE scan_schedules ADD COLUMN options jsonb NOT NULL DEFAULT '{}'::jsonb;
    ALTER TABLE assets ADD COLUMN risk_score smallint CHECK (risk_score BETWEEN 0 AND 100);
    CREATE INDEX assets_risk_idx ON assets (tenant_id, risk_score DESC NULLS LAST);
    """)


def downgrade() -> None:
    raise RuntimeError("Forward-only migration; restore from backup instead.")
