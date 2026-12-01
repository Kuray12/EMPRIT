"""Database access with mandatory tenant context.

Every transaction opened by the application sets two transaction-local PostgreSQL settings that
Row-Level Security policies read:

* ``app.scope``     - ``tenant`` | ``platform`` | ``system``
* ``app.tenant_id`` - the tenant UUID, required when scope is ``tenant``

The values are derived exclusively from the authenticated server-side session (see
``app.auth.deps``) and never from client input. The application connects as the non-owner role
``emprit_app``, so RLS policies always apply; a transaction with no scope set sees no tenant rows.
"""
from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from uuid import UUID

from sqlalchemy import Engine, create_engine, event, inspect, text
from sqlalchemy.orm import Session, sessionmaker

from .config import get_settings

VALID_SCOPES = frozenset({"tenant", "platform", "system"})
_NUL = "\x00"


def strip_nul(value):
    """PostgreSQL rejects U+0000 in TEXT and JSONB. Strings that originate from scanned targets or
    feeds can contain it, and a single one must not abort a whole transaction (scan, validation,
    feed sync), so it is removed before any value is written."""
    if isinstance(value, str):
        return value.replace(_NUL, "") if _NUL in value else value
    if isinstance(value, dict):
        return {strip_nul(k): strip_nul(v) for k, v in value.items()}
    if isinstance(value, list):
        return [strip_nul(v) for v in value]
    if isinstance(value, tuple):
        return tuple(strip_nul(v) for v in value)
    return value


@event.listens_for(Session, "before_flush")
def _strip_nul_before_flush(session, _ctx, _instances) -> None:
    for obj in list(session.new) + list(session.dirty):
        state = inspect(obj)
        for attr in state.mapper.column_attrs:
            v = getattr(obj, attr.key, None)
            if isinstance(v, (str, dict, list)):
                cleaned = strip_nul(v)
                if cleaned != v:
                    setattr(obj, attr.key, cleaned)

_engine: Engine | None = None
_factory: sessionmaker[Session] | None = None


def get_engine() -> Engine:
    global _engine, _factory
    if _engine is None:
        _engine = create_engine(
            get_settings().database_url, pool_pre_ping=True, pool_size=10, max_overflow=20
        )
        _factory = sessionmaker(_engine, expire_on_commit=False)
    return _engine


@contextmanager
def scoped_tx(scope: str, tenant_id: UUID | None = None) -> Iterator[Session]:
    """Open a transaction bound to a security scope. Commits on success, rolls back on error."""
    if scope not in VALID_SCOPES:
        raise ValueError(f"invalid scope {scope!r}")
    if scope == "tenant" and tenant_id is None:
        raise ValueError("tenant scope requires a tenant id")
    get_engine()
    if not (_factory is not None):
        raise RuntimeError("invariant violated: _factory is not None")
    session = _factory()
    try:
        with session.begin():
            session.execute(
                text(
                    "SELECT set_config('app.scope', :scope, true), "
                    "set_config('app.tenant_id', :tid, true)"
                ),
                {"scope": scope, "tid": str(tenant_id) if tenant_id else ""},
            )
            yield session
    finally:
        session.close()


@contextmanager
def system_tx() -> Iterator[Session]:
    """Privileged scope for authentication internals and workers. Never derived from a request."""
    with scoped_tx("system") as session:
        yield session
