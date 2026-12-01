"""Phase 2 ASM core: scope & authorisation, assets, scans, findings, evidence.

Revision ID: 0002_asm_core
Revises: 0001_foundation
"""
from alembic import op

revision = "0002_asm_core"
down_revision = "0001_foundation"
branch_labels = None
depends_on = None

APP_ROLE = "emprit_app"

TENANT_TABLES = [
    "scope_targets", "scope_exclusions", "scans", "scan_events", "scan_schedules",
    "assets", "asset_changes", "evidence", "findings", "finding_events",
]

SQL = r"""
-- ---------------------------------------------------------------- scope & authorisation
CREATE TABLE scope_targets (
  id                   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id            uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  kind                 varchar(10) NOT NULL CHECK (kind IN ('domain', 'ip', 'cidr')),
  value                varchar(255) NOT NULL,
  include_subdomains   boolean NOT NULL DEFAULT true,
  status               varchar(24) NOT NULL DEFAULT 'pending_verification'
                       CHECK (status IN ('pending_verification', 'verified', 'revoked')),
  verification_method  varchar(16) CHECK (verification_method IN ('dns_txt', 'http_file', 'attestation')),
  verification_token   varchar(64) NOT NULL,
  verified_at          timestamptz,
  verified_by          uuid,
  attestation_note     text,
  notes                text,
  created_by           uuid,
  created_at           timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, kind, value)
);

CREATE TABLE scope_exclusions (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id   uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  value       varchar(255) NOT NULL,
  reason      text,
  created_by  uuid,
  created_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, value)
);

-- ---------------------------------------------------------------- scans
CREATE TABLE scan_schedules (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id       uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name            varchar(120) NOT NULL,
  profile         varchar(32) NOT NULL,
  target_ids      uuid[] NOT NULL,
  interval_hours  integer NOT NULL CHECK (interval_hours BETWEEN 6 AND 720),
  enabled         boolean NOT NULL DEFAULT true,
  next_run_at     timestamptz NOT NULL,
  last_scan_id    uuid,
  created_by      uuid,
  created_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX scan_schedules_due_idx ON scan_schedules (next_run_at) WHERE enabled;

CREATE TABLE scans (
  id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  number            bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
  tenant_id         uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  profile           varchar(32) NOT NULL,
  target_ids        uuid[] NOT NULL,
  status            varchar(16) NOT NULL DEFAULT 'queued'
                    CHECK (status IN ('queued', 'running', 'completed', 'failed', 'cancelled')),
  phase             varchar(32),
  stats             jsonb NOT NULL DEFAULT '{}'::jsonb,
  error             text,
  cancel_requested  boolean NOT NULL DEFAULT false,
  requested_by      uuid,
  schedule_id       uuid REFERENCES scan_schedules(id) ON DELETE SET NULL,
  worker_id         varchar(64),
  heartbeat_at      timestamptz,
  created_at        timestamptz NOT NULL DEFAULT now(),
  started_at        timestamptz,
  finished_at       timestamptz
);
CREATE INDEX scans_tenant_idx ON scans (tenant_id, created_at DESC);
CREATE INDEX scans_queue_idx ON scans (created_at) WHERE status = 'queued';

CREATE TABLE scan_events (
  id        bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  scan_id   uuid NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  at        timestamptz NOT NULL DEFAULT now(),
  level     varchar(8) NOT NULL CHECK (level IN ('info', 'warning', 'error')),
  phase     varchar(32),
  message   text NOT NULL
);
CREATE INDEX scan_events_scan_idx ON scan_events (scan_id, id);

-- ---------------------------------------------------------------- assets
CREATE TABLE assets (
  id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id        uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  kind             varchar(12) NOT NULL CHECK (kind IN ('domain', 'subdomain', 'ip', 'service', 'web')),
  value            varchar(512) NOT NULL,
  parent_id        uuid REFERENCES assets(id) ON DELETE SET NULL,
  scope_target_id  uuid REFERENCES scope_targets(id) ON DELETE SET NULL,
  attribution      varchar(10) NOT NULL CHECK (attribution IN ('confirmed', 'inferred')),
  confidence       smallint NOT NULL CHECK (confidence BETWEEN 0 AND 100),
  status           varchar(10) NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'removed')),
  first_seen       timestamptz NOT NULL DEFAULT now(),
  last_seen        timestamptz NOT NULL DEFAULT now(),
  last_scan_id     uuid,
  attributes       jsonb NOT NULL DEFAULT '{}'::jsonb,
  UNIQUE (tenant_id, kind, value)
);
CREATE INDEX assets_tenant_kind_idx ON assets (tenant_id, kind, status);
CREATE INDEX assets_parent_idx ON assets (parent_id);

CREATE TABLE asset_changes (
  id        bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  asset_id  uuid NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
  scan_id   uuid,
  at        timestamptz NOT NULL DEFAULT now(),
  change    varchar(12) NOT NULL CHECK (change IN ('new', 'removed', 'changed', 'reappeared')),
  field     varchar(64),
  before    jsonb,
  after     jsonb
);
CREATE INDEX asset_changes_tenant_idx ON asset_changes (tenant_id, at DESC);

-- ---------------------------------------------------------------- findings & evidence
CREATE TABLE evidence (
  id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id    uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  scan_id      uuid,
  finding_id   uuid,
  kind         varchar(32) NOT NULL,
  outcome      varchar(8) NOT NULL CHECK (outcome IN ('fail', 'pass')),
  captured_at  timestamptz NOT NULL DEFAULT now(),
  data         jsonb NOT NULL,
  sha256       char(64) NOT NULL
);

CREATE TABLE findings (
  id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  number              bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
  tenant_id           uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  dedupe_key          char(64) NOT NULL,
  rule_id             varchar(64) NOT NULL,
  asset_id            uuid REFERENCES assets(id) ON DELETE SET NULL,
  location            varchar(1024) NOT NULL,
  title               varchar(300) NOT NULL,
  category            varchar(32) NOT NULL,
  severity            varchar(8) NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
  confidence          varchar(10) NOT NULL CHECK (confidence IN ('confirmed', 'firm', 'tentative')),
  risk_score          smallint NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
  status              varchar(20) NOT NULL DEFAULT 'open' CHECK (status IN (
                        'open', 'in_progress', 'pending_validation', 'resolved', 'reopened',
                        'unable_to_verify', 'accepted_risk', 'false_positive')),
  source_engine       varchar(32) NOT NULL,
  first_seen          timestamptz NOT NULL DEFAULT now(),
  last_seen           timestamptz NOT NULL DEFAULT now(),
  last_scan_id        uuid,
  latest_evidence_id  uuid REFERENCES evidence(id) ON DELETE SET NULL,
  resolved_at         timestamptz,
  status_reason       text,
  accepted_until      timestamptz,
  created_at          timestamptz NOT NULL DEFAULT now(),
  updated_at          timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, dedupe_key)
);
CREATE INDEX findings_tenant_status_idx ON findings (tenant_id, status, severity);
CREATE INDEX findings_asset_idx ON findings (asset_id);
ALTER TABLE evidence ADD CONSTRAINT evidence_finding_fk FOREIGN KEY (finding_id) REFERENCES findings(id) ON DELETE SET NULL;
CREATE INDEX evidence_finding_idx ON evidence (finding_id, captured_at DESC);

CREATE TABLE finding_events (
  id             bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  tenant_id      uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  finding_id     uuid NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  at             timestamptz NOT NULL DEFAULT now(),
  actor_user_id  uuid,
  kind           varchar(24) NOT NULL,
  from_status    varchar(20),
  to_status      varchar(20),
  scan_id        uuid,
  evidence_id    uuid,
  note           text
);
CREATE INDEX finding_events_finding_idx ON finding_events (finding_id, id);
"""


def upgrade() -> None:
    op.execute(SQL)
    for t in TENANT_TABLES:
        op.execute(f"""
        ALTER TABLE {t} ENABLE ROW LEVEL SECURITY;
        CREATE POLICY {t}_isolation ON {t}
          USING (app_is_privileged() OR tenant_id = app_tenant_id())
          WITH CHECK (app_is_privileged() OR tenant_id = app_tenant_id());
        GRANT SELECT, INSERT, UPDATE, DELETE ON {t} TO {APP_ROLE};
        """)


def downgrade() -> None:
    raise RuntimeError("Forward-only migration; restore from backup instead.")
