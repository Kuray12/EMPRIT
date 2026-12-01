"""Phase 6: security rating engine (configurable weights, snapshots with reasons) and improvement plan.

Revision ID: 0008_security_posture
Revises: 0007_threat_intel
"""
from alembic import op

revision = "0008_security_posture"
down_revision = "0007_threat_intel"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(r"""
    CREATE TABLE rating_config (
      id          smallint PRIMARY KEY DEFAULT 1 CHECK (id = 1),
      weights     jsonb NOT NULL,
      updated_by  uuid,
      updated_at  timestamptz NOT NULL DEFAULT now()
    );
    INSERT INTO rating_config (weights) VALUES
      ('{"asm": 25, "vulnerability-intel": 25, "api-security": 15, "dns-tls": 10, "brand": 10, "ransomware": 10, "hygiene": 5}');
    GRANT SELECT, UPDATE ON rating_config TO emprit_app;

    CREATE TABLE rating_snapshots (
      id             bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
      tenant_id      uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
      calculated_at  timestamptz NOT NULL DEFAULT now(),
      trigger        varchar(40) NOT NULL,
      score          smallint,                      -- NULL = N/A (insufficient coverage)
      grade          varchar(1),
      raw_score      numeric(5,2),
      cap            smallint,
      coverage_pct   smallint NOT NULL,
      confidence     varchar(8) NOT NULL,
      modules        jsonb NOT NULL,
      contributions  jsonb NOT NULL,
      reasons        jsonb NOT NULL DEFAULT '[]',
      breakdown      jsonb NOT NULL DEFAULT '{}',
      weights        jsonb NOT NULL
    );
    CREATE INDEX rating_snapshots_tenant_idx ON rating_snapshots (tenant_id, calculated_at DESC);

    CREATE TABLE improvement_items (
      id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      number          bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
      tenant_id       uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
      key             varchar(200) NOT NULL,
      kind            varchar(10) NOT NULL CHECK (kind IN ('finding', 'coverage')),
      module          varchar(40) NOT NULL,
      title           varchar(300) NOT NULL,
      issue           text NOT NULL,
      horizon         varchar(8) NOT NULL CHECK (horizon IN ('0-7', '8-30', '31-60', '61-90')),
      priority        smallint NOT NULL,
      status          varchar(12) NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'in_progress', 'done', 'accepted')),
      finding_ids     uuid[] NOT NULL DEFAULT '{}',
      details         jsonb NOT NULL DEFAULT '{}',
      owner_team      varchar(120),
      est_impact      numeric(5,2),
      created_at      timestamptz NOT NULL DEFAULT now(),
      due_at          timestamptz NOT NULL,
      completed_at    timestamptz,
      updated_at      timestamptz NOT NULL DEFAULT now(),
      UNIQUE (tenant_id, key)
    );
    CREATE INDEX improvement_items_tenant_idx ON improvement_items (tenant_id, status, priority DESC);
    """)
    for t in ("rating_snapshots", "improvement_items"):
        op.execute(f"""
        ALTER TABLE {t} ENABLE ROW LEVEL SECURITY;
        CREATE POLICY {t}_isolation ON {t}
          USING (app_is_privileged() OR tenant_id = app_tenant_id())
          WITH CHECK (app_is_privileged() OR tenant_id = app_tenant_id());
        GRANT SELECT, INSERT, UPDATE, DELETE ON {t} TO emprit_app;
        """)


def downgrade() -> None:
    raise RuntimeError("Forward-only migration; restore from backup instead.")
