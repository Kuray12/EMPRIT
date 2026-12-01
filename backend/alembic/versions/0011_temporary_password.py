"""Temporary passwords for the installer-created first Superadmin: must be changed at first sign-in
and expire if unused.

Revision ID: 0011_temporary_password
Revises: 0010_platform_branding
"""
from alembic import op

revision = "0011_temporary_password"
down_revision = "0010_platform_branding"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
    ALTER TABLE users
      ADD COLUMN password_change_required boolean NOT NULL DEFAULT false,
      ADD COLUMN password_expires_at timestamptz;
    """)


def downgrade() -> None:
    op.execute("ALTER TABLE users DROP COLUMN password_change_required, DROP COLUMN password_expires_at;")
