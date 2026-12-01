"""Phase 3: vulnerability intelligence (global feeds), software inventory, CVE correlation, API inventory.

Revision ID: 0004_vuln_api_intel
Revises: 0003_asm_completion
"""
from alembic import op

revision = "0004_vuln_api_intel"
down_revision = "0003_asm_completion"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(r"""
    -- ---------------------------------------------------------------- global intelligence (not tenant data)
    CREATE TABLE intel_feeds (
      name          varchar(32) PRIMARY KEY,
      last_success  timestamptz,
      last_attempt  timestamptz,
      status        varchar(16) NOT NULL DEFAULT 'never' CHECK (status IN ('never', 'ok', 'error', 'running', 'disabled')),
      detail        text,
      records       integer NOT NULL DEFAULT 0,
      cursor        jsonb NOT NULL DEFAULT '{}'::jsonb
    );
    INSERT INTO intel_feeds (name) VALUES ('nvd'), ('cisa_kev'), ('epss'), ('ghsa');

    CREATE TABLE cves (
      id              varchar(32) PRIMARY KEY,
      published       timestamptz,
      last_modified   timestamptz,
      description     text,
      cvss_version    varchar(8),
      cvss_score      numeric(3,1),
      cvss_severity   varchar(10),
      cvss_vector     varchar(200),
      cwe             varchar(32)[] NOT NULL DEFAULT '{}',
      references_     jsonb NOT NULL DEFAULT '[]'::jsonb,
      vuln_status     varchar(32),
      source          varchar(16) NOT NULL DEFAULT 'nvd',
      updated_at      timestamptz NOT NULL DEFAULT now()
    );
    CREATE INDEX cves_modified_idx ON cves (last_modified DESC);
    CREATE INDEX cves_published_idx ON cves (published DESC);

    -- affected configurations flattened from NVD cpeMatch (vulnerable=true only)
    CREATE TABLE cve_products (
      id                      bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
      cve_id                  varchar(32) NOT NULL REFERENCES cves(id) ON DELETE CASCADE,
      part                    char(1) NOT NULL,
      vendor                  varchar(120) NOT NULL,
      product                 varchar(160) NOT NULL,
      version                 varchar(80),
      version_start_including varchar(80),
      version_start_excluding varchar(80),
      version_end_including   varchar(80),
      version_end_excluding   varchar(80),
      criteria                varchar(400) NOT NULL
    );
    CREATE INDEX cve_products_vp_idx ON cve_products (vendor, product);
    CREATE INDEX cve_products_cve_idx ON cve_products (cve_id);

    CREATE TABLE kev (
      cve_id              varchar(32) PRIMARY KEY,
      vendor_project      varchar(200),
      product             varchar(200),
      name                varchar(400),
      date_added          date,
      due_date            date,
      required_action     text,
      ransomware_use      varchar(16),
      notes               text
    );
    CREATE INDEX kev_added_idx ON kev (date_added DESC);

    CREATE TABLE epss (
      cve_id      varchar(32) PRIMARY KEY,
      score       numeric(6,5) NOT NULL,
      percentile  numeric(6,5) NOT NULL,
      as_of       date NOT NULL
    );

    CREATE TABLE ghsa (
      id          varchar(40) PRIMARY KEY,
      cve_id      varchar(32),
      summary     text,
      severity    varchar(16),
      ecosystem   varchar(40),
      package     varchar(200),
      vulnerable_range varchar(200),
      patched     varchar(120),
      published   timestamptz,
      url         varchar(300)
    );
    CREATE INDEX ghsa_cve_idx ON ghsa (cve_id);

    -- products already fetched from NVD by product (virtualMatchString), refreshed periodically
    CREATE TABLE intel_product_sync (
      vendor      varchar(120) NOT NULL,
      product     varchar(160) NOT NULL,
      synced_at   timestamptz NOT NULL,
      cve_count   integer NOT NULL DEFAULT 0,
      PRIMARY KEY (vendor, product)
    );

    GRANT SELECT ON intel_feeds, cves, cve_products, kev, epss, ghsa, intel_product_sync TO emprit_app;
    -- bulk EPSS load stages rows in a transaction-local temp table
    DO $$ BEGIN EXECUTE format('GRANT TEMPORARY ON DATABASE %I TO emprit_app', current_database()); END $$;
    GRANT INSERT, UPDATE, DELETE ON intel_feeds, cves, cve_products, kev, epss, ghsa, intel_product_sync TO emprit_app;

    -- ---------------------------------------------------------------- tenant data
    ALTER TABLE assets DROP CONSTRAINT assets_kind_check;
    ALTER TABLE assets ADD CONSTRAINT assets_kind_check CHECK (kind IN ('domain', 'subdomain', 'ip', 'service', 'web', 'api'));
    ALTER TABLE assets ADD COLUMN criticality varchar(10) NOT NULL DEFAULT 'medium'
      CHECK (criticality IN ('low', 'medium', 'high', 'critical'));

    CREATE TABLE software (
      id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      tenant_id      uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
      asset_id       uuid NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
      vendor         varchar(120) NOT NULL,
      product        varchar(160) NOT NULL,
      display_name   varchar(160) NOT NULL,
      version        varchar(80),
      source         varchar(32) NOT NULL,
      raw            varchar(400),
      backport_hint  boolean NOT NULL DEFAULT false,
      status         varchar(10) NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'removed')),
      first_seen     timestamptz NOT NULL DEFAULT now(),
      last_seen      timestamptz NOT NULL DEFAULT now(),
      last_scan_id   uuid,
      UNIQUE (tenant_id, asset_id, vendor, product)
    );
    CREATE INDEX software_vp_idx ON software (vendor, product);

    CREATE TABLE api_endpoints (
      id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      tenant_id      uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
      asset_id       uuid NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
      method         varchar(10) NOT NULL,
      path           varchar(600) NOT NULL,
      source         varchar(16) NOT NULL CHECK (source IN ('spec', 'javascript', 'graphql', 'wsdl', 'probe')),
      documented     boolean NOT NULL DEFAULT false,
      auth_required  boolean,
      last_status    smallint,
      version        varchar(20),
      first_seen     timestamptz NOT NULL DEFAULT now(),
      last_seen      timestamptz NOT NULL DEFAULT now(),
      UNIQUE (tenant_id, asset_id, method, path)
    );

    ALTER TABLE tenant_scan_settings ADD COLUMN active_testing boolean NOT NULL DEFAULT false;

    ALTER TABLE findings ADD COLUMN cve_id varchar(32);
    ALTER TABLE findings ADD COLUMN vuln_status varchar(24) CHECK (vuln_status IN (
      'confirmed_vulnerable', 'potentially_affected', 'needs_verification', 'not_affected', 'fixed_verified'));
    ALTER TABLE findings ADD COLUMN priority smallint CHECK (priority BETWEEN 0 AND 100);
    ALTER TABLE findings ADD COLUMN priority_factors jsonb;
    ALTER TABLE findings ADD COLUMN details jsonb;
    CREATE INDEX findings_cve_idx ON findings (cve_id) WHERE cve_id IS NOT NULL;
    """)
    for t in ("software", "api_endpoints"):
        op.execute(f"""
        ALTER TABLE {t} ENABLE ROW LEVEL SECURITY;
        CREATE POLICY {t}_isolation ON {t}
          USING (app_is_privileged() OR tenant_id = app_tenant_id())
          WITH CHECK (app_is_privileged() OR tenant_id = app_tenant_id());
        GRANT SELECT, INSERT, UPDATE, DELETE ON {t} TO emprit_app;
        """)


def downgrade() -> None:
    raise RuntimeError("Forward-only migration; restore from backup instead.")
