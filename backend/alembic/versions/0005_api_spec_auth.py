"""API endpoints: remember whether the specification requires authentication.

Revision ID: 0005_api_spec_auth
Revises: 0004_vuln_api_intel
"""
from alembic import op

revision = "0005_api_spec_auth"
down_revision = "0004_vuln_api_intel"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("ALTER TABLE api_endpoints ADD COLUMN spec_requires_auth boolean")


def downgrade() -> None:
    raise RuntimeError("Forward-only migration; restore from backup instead.")
