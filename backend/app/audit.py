"""Audit logging. Events are appended through the ``audit_append`` SECURITY DEFINER function,
which computes the hash chain inside PostgreSQL; the application role has no INSERT, UPDATE or
DELETE privilege on ``audit_events``.

``record`` writes inside the caller's transaction (atomic with the change being audited).
``record_standalone`` commits independently and is used for failures/denials that occur in a
transaction which is about to roll back."""
from __future__ import annotations

import json
import re
import uuid
from dataclasses import dataclass
from typing import Any

from fastapi import Request
from sqlalchemy import text
from sqlalchemy.orm import Session

from .db import system_tx
from .netutil import client_ip, user_agent

_SENSITIVE_KEY = re.compile(
    r"pass(word|phrase)?|secret|token|otp|totp|recovery|api[_-]?key|credential|authorization|cookie|private",
    re.IGNORECASE,
)
REDACTED = "[REDACTED]"


def redact(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: (REDACTED if _SENSITIVE_KEY.search(str(k)) else redact(v)) for k, v in value.items()}
    if isinstance(value, list):
        return [redact(v) for v in value]
    return value


@dataclass(frozen=True)
class Actor:
    user_id: uuid.UUID | None
    email: str | None
    role: str | None
    ip: str | None
    user_agent: str | None
    correlation_id: str | None

    @classmethod
    def anonymous(cls, request: Request, email: str | None = None) -> "Actor":
        return cls(None, email, None, client_ip(request), user_agent(request), correlation_id(request))

    @classmethod
    def system(cls, label: str = "system") -> "Actor":
        return cls(None, label, "system", None, None, uuid.uuid4().hex)


def correlation_id(request: Request) -> str | None:
    return getattr(request.state, "correlation_id", None)


_APPEND = text(
    "SELECT audit_append(CAST(:event_id AS uuid), CAST(:actor_user_id AS uuid), :actor_email, "
    ":actor_role, CAST(:tenant_id AS uuid), :action, :target_type, :target_id, :result, "
    "CAST(:source_ip AS inet), :user_agent, :correlation_id, CAST(:before AS jsonb), "
    "CAST(:after AS jsonb), CAST(:metadata AS jsonb))"
)


def _dump(value: Any) -> str | None:
    return None if value is None else json.dumps(redact(value), default=str, sort_keys=True)


def record(
    db: Session,
    actor: Actor,
    action: str,
    *,
    tenant_id: uuid.UUID | None = None,
    target_type: str | None = None,
    target_id: Any = None,
    result: str = "success",
    before: dict | None = None,
    after: dict | None = None,
    metadata: dict | None = None,
) -> None:
    meta = dict(metadata or {})
    if actor.role == "superadmin" and tenant_id is not None:
        meta.setdefault("cross_tenant", True)
    db.execute(
        _APPEND,
        {
            "event_id": str(uuid.uuid4()),
            "actor_user_id": str(actor.user_id) if actor.user_id else None,
            "actor_email": actor.email,
            "actor_role": actor.role,
            "tenant_id": str(tenant_id) if tenant_id else None,
            "action": action,
            "target_type": target_type,
            "target_id": None if target_id is None else str(target_id)[:128],
            "result": result,
            "source_ip": actor.ip,
            "user_agent": actor.user_agent,
            "correlation_id": actor.correlation_id,
            "before": _dump(before),
            "after": _dump(after),
            "metadata": _dump(meta) or "{}",
        },
    )


def record_standalone(actor: Actor, action: str, **kwargs: Any) -> None:
    with system_tx() as db:
        record(db, actor, action, **kwargs)


SYSTEM = Actor(None, "system@emprit", "system", None, "emprit-worker", None)


def record_system(db: Session, action: str, **kwargs: Any) -> None:
    """Events produced by background workers (report generation, engine updates, retention)."""
    record(db, SYSTEM, action, **kwargs)
