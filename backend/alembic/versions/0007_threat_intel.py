"""Phase 5: ransomware intelligence, MITRE ATT&CK, brand monitoring, phishing analyzer, cyber news.

Revision ID: 0007_threat_intel
Revises: 0006_validation_engine
"""
from alembic import op

revision = "0007_threat_intel"
down_revision = "0006_validation_engine"
branch_labels = None
depends_on = None

GLOBAL = ("rw_groups", "rw_victims", "attack_groups", "attack_techniques", "news_items", "phish_feed")
TENANT = ("tenant_threat_profile", "brand_domains", "brand_domain_events", "phish_analyses")


def upgrade() -> None:
    op.execute(r"""
    INSERT INTO intel_feeds (name) VALUES ('ransomware_live'), ('mitre_attack'), ('openphish'), ('news')
      ON CONFLICT DO NOTHING;

    -- ---------------------------------------------------------------- global, public intelligence
    CREATE TABLE attack_techniques (
      id          varchar(16) PRIMARY KEY,          -- T1486, T1059.001
      name        varchar(200) NOT NULL,
      tactics     text[] NOT NULL DEFAULT '{}',
      url         varchar(300)
    );
    CREATE TABLE attack_groups (
      id          varchar(16) PRIMARY KEY,          -- G0046 or S0575 (software)
      kind        varchar(10) NOT NULL CHECK (kind IN ('group', 'software')),
      name        varchar(200) NOT NULL,
      aliases     text[] NOT NULL DEFAULT '{}',
      description text,
      techniques  text[] NOT NULL DEFAULT '{}',
      url         varchar(300),
      modified    timestamptz
    );
    CREATE INDEX attack_groups_name_idx ON attack_groups (lower(name));

    CREATE TABLE rw_groups (
      name          varchar(120) PRIMARY KEY,
      altnames      text[] NOT NULL DEFAULT '{}',
      description   text,
      first_seen    date,
      tools         jsonb,
      url           varchar(300),
      attack_ids    text[] NOT NULL DEFAULT '{}',   -- matched ATT&CK group / software ids
      updated_at    timestamptz NOT NULL DEFAULT now()
    );
    CREATE TABLE rw_victims (
      id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
      key           varchar(64) NOT NULL UNIQUE,      -- sha256(group|victim|attack date)
      group_name    varchar(120) NOT NULL,
      victim        varchar(400) NOT NULL,
      domain        varchar(253),
      country       varchar(2),
      sector        varchar(80),
      attack_date   timestamptz,
      discovered    timestamptz,
      description   text,
      source_url    varchar(400)
    );
    CREATE INDEX rw_victims_discovered_idx ON rw_victims (discovered DESC);
    CREATE INDEX rw_victims_group_idx ON rw_victims (group_name, discovered DESC);
    CREATE INDEX rw_victims_sector_idx ON rw_victims (sector, country, discovered DESC);
    CREATE INDEX rw_victims_domain_idx ON rw_victims (lower(domain)) WHERE domain IS NOT NULL AND domain <> '';

    CREATE TABLE news_items (
      id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
      url           varchar(1000) NOT NULL UNIQUE,
      title_key     varchar(64) NOT NULL,             -- normalised-title hash for de-duplication
      source        varchar(60) NOT NULL,
      also_reported jsonb NOT NULL DEFAULT '[]',      -- [{source, url}] duplicates merged into this item
      title         varchar(500) NOT NULL,
      summary       text,
      published     timestamptz NOT NULL,
      categories    text[] NOT NULL DEFAULT '{}',
      cve_ids       text[] NOT NULL DEFAULT '{}',
      actors        text[] NOT NULL DEFAULT '{}',
      technologies  text[] NOT NULL DEFAULT '{}',
      severity      smallint NOT NULL DEFAULT 0,
      fetched_at    timestamptz NOT NULL DEFAULT now()
    );
    CREATE INDEX news_published_idx ON news_items (published DESC);
    CREATE INDEX news_title_key_idx ON news_items (title_key);
    CREATE INDEX news_cves_idx ON news_items USING gin (cve_ids);
    CREATE INDEX news_tech_idx ON news_items USING gin (technologies);

    CREATE TABLE phish_feed (
      url_hash      varchar(64) PRIMARY KEY,
      url           varchar(2000) NOT NULL,
      host          varchar(253) NOT NULL,
      source        varchar(32) NOT NULL,
      first_seen    timestamptz NOT NULL DEFAULT now(),
      last_seen     timestamptz NOT NULL DEFAULT now()
    );
    CREATE INDEX phish_feed_host_idx ON phish_feed (host);

    GRANT SELECT, INSERT, UPDATE, DELETE ON attack_techniques, attack_groups, rw_groups, rw_victims, news_items, phish_feed TO emprit_app;

    -- ---------------------------------------------------------------- tenant data
    CREATE TABLE tenant_threat_profile (
      tenant_id         uuid PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
      sector            varchar(80),
      countries         text[] NOT NULL DEFAULT '{}',
      brand_keywords    text[] NOT NULL DEFAULT '{}',
      brand_monitoring  boolean NOT NULL DEFAULT true,
      last_brand_run    timestamptz,
      brand_run_detail  text,
      updated_by        uuid,
      updated_at        timestamptz NOT NULL DEFAULT now()
    );

    CREATE TABLE brand_domains (
      id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      tenant_id       uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
      domain          varchar(253) NOT NULL,
      keyword         varchar(120) NOT NULL,
      technique       varchar(40) NOT NULL,
      sources         text[] NOT NULL DEFAULT '{}',
      similarity      smallint NOT NULL,
      risk            varchar(8) NOT NULL CHECK (risk IN ('high', 'medium', 'low', 'info')),
      risk_factors    jsonb NOT NULL DEFAULT '[]',
      status          varchar(20) NOT NULL DEFAULT 'new' CHECK (status IN
                        ('new', 'investigating', 'takedown_requested', 'taken_down', 'benign', 'false_positive')),
      evidence        jsonb NOT NULL DEFAULT '{}',
      first_seen      timestamptz NOT NULL DEFAULT now(),
      last_seen       timestamptz NOT NULL DEFAULT now(),
      last_checked    timestamptz,
      active          boolean NOT NULL DEFAULT true,
      finding_id      uuid REFERENCES findings(id) ON DELETE SET NULL,
      UNIQUE (tenant_id, domain)
    );
    CREATE INDEX brand_domains_tenant_idx ON brand_domains (tenant_id, risk, last_seen DESC);

    CREATE TABLE brand_domain_events (
      id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
      tenant_id       uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
      brand_domain_id uuid NOT NULL REFERENCES brand_domains(id) ON DELETE CASCADE,
      at              timestamptz NOT NULL DEFAULT now(),
      actor_user_id   uuid,
      kind            varchar(24) NOT NULL,
      from_status     varchar(20),
      to_status       varchar(20),
      note            text
    );
    CREATE INDEX brand_domain_events_idx ON brand_domain_events (brand_domain_id, id);

    CREATE TABLE phish_analyses (
      id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      number          bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
      tenant_id       uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
      input_type      varchar(10) NOT NULL CHECK (input_type IN ('url', 'domain', 'email')),
      subject         varchar(2000) NOT NULL,         -- URL / domain / sender address (headers are not stored verbatim)
      verdict         varchar(24) NOT NULL CHECK (verdict IN ('malicious', 'suspicious', 'potentially_malicious', 'benign', 'inconclusive')),
      confidence      varchar(8) NOT NULL CHECK (confidence IN ('high', 'medium', 'low')),
      score           smallint NOT NULL,
      indicators      jsonb NOT NULL DEFAULT '[]',
      evidence        jsonb NOT NULL DEFAULT '{}',
      created_by      uuid,
      created_at      timestamptz NOT NULL DEFAULT now()
    );
    CREATE INDEX phish_analyses_tenant_idx ON phish_analyses (tenant_id, created_at DESC);

    CREATE TABLE news_bookmarks (
      user_id         uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      news_id         bigint NOT NULL REFERENCES news_items(id) ON DELETE CASCADE,
      tenant_id       uuid REFERENCES tenants(id) ON DELETE CASCADE,
      created_at      timestamptz NOT NULL DEFAULT now(),
      PRIMARY KEY (user_id, news_id)
    );
    GRANT SELECT, INSERT, DELETE ON news_bookmarks TO emprit_app;
    """)
    for t in TENANT:
        op.execute(f"""
        ALTER TABLE {t} ENABLE ROW LEVEL SECURITY;
        CREATE POLICY {t}_isolation ON {t}
          USING (app_is_privileged() OR tenant_id = app_tenant_id())
          WITH CHECK (app_is_privileged() OR tenant_id = app_tenant_id());
        GRANT SELECT, INSERT, UPDATE, DELETE ON {t} TO emprit_app;
        """)
    # bookmarks are personal: the owner (or superadmin) only; tenant column limits cross-tenant reads
    op.execute("""
    ALTER TABLE news_bookmarks ENABLE ROW LEVEL SECURITY;
    CREATE POLICY news_bookmarks_isolation ON news_bookmarks
      USING (app_is_privileged() OR tenant_id IS NOT DISTINCT FROM app_tenant_id())
      WITH CHECK (app_is_privileged() OR tenant_id IS NOT DISTINCT FROM app_tenant_id());
    """)


def downgrade() -> None:
    raise RuntimeError("Forward-only migration; restore from backup instead.")
