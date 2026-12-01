"""Platform white-label branding for MSSP deployments (product name and logo, Superadmin-managed).

Revision ID: 0010_platform_branding
Revises: 0009_enterprise_ops
"""
from alembic import op

revision = "0010_platform_branding"
down_revision = "0009_enterprise_ops"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(r"""
    -- Binary platform assets (white-label logo). Global, not tenant data: no RLS; only Superadmin
    -- handlers write it, and the public branding endpoint reads the logo for the sign-in page.
    CREATE TABLE platform_assets (
      key         varchar(64) PRIMARY KEY,
      content     bytea NOT NULL CHECK (octet_length(content) <= 1048576),
      mime        varchar(64) NOT NULL,
      sha256      char(64) NOT NULL,
      updated_by  uuid,
      updated_at  timestamptz NOT NULL DEFAULT now()
    );
    GRANT SELECT, INSERT, UPDATE, DELETE ON platform_assets TO emprit_app;
    -- platform_settings rows are created on first use (branding), not only seeded
    GRANT INSERT ON platform_settings TO emprit_app;
    """)


def downgrade() -> None:
    op.execute("DROP TABLE platform_assets; REVOKE INSERT ON platform_settings FROM emprit_app;")
