"""Migrations run as the schema owner role (emprit_owner), never as the application role."""
import os

from alembic import context
from sqlalchemy import create_engine, pool

url = os.environ.get("EMPRIT_MIGRATION_DATABASE_URL")
if not url:
    raise SystemExit("EMPRIT_MIGRATION_DATABASE_URL is required to run migrations")


def run_migrations_online() -> None:
    connectable = create_engine(url, poolclass=pool.NullPool)
    with connectable.connect() as connection:
        context.configure(connection=connection, target_metadata=None, transaction_per_migration=True)
        with context.begin_transaction():
            context.run_migrations()


run_migrations_online()
