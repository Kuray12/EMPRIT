"""Audit & Activity Logs: browse, export, verify integrity. Read-only by construction."""
from __future__ import annotations

import csv
import io
import json
import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import Response
from sqlalchemy import select, text

from ... import audit
from ...auth.deps import actor_of, current_user, require, resolve_tenant_filter, tx
from ...auth.sessions import AuthContext, utcnow
from ...models import AuditEvent
from ...permissions import P, has_permission

router = APIRouter(prefix="/api/v1/audit-events", tags=["audit"])

EXPORT_LIMIT = 10_000


def _row(e: AuditEvent) -> dict:
    return {
        "id": e.id, "event_id": str(e.event_id), "occurred_at": e.occurred_at.isoformat(),
        "actor_user_id": str(e.actor_user_id) if e.actor_user_id else None, "actor_email": e.actor_email,
        "actor_role": e.actor_role, "tenant_id": str(e.tenant_id) if e.tenant_id else None, "action": e.action,
        "target_type": e.target_type, "target_id": e.target_id, "result": e.result, "source_ip": str(e.source_ip) if e.source_ip else None,
        "user_agent": e.user_agent, "correlation_id": e.correlation_id, "before": e.before_state,
        "after": e.after_state, "metadata": e.metadata_, "hash": e.hash, "prev_hash": e.prev_hash,
    }


def _audit_reader(request: Request, ctx: AuthContext = Depends(current_user)) -> AuthContext:
    if has_permission(ctx.role, P.PLATFORM_AUDIT) or has_permission(ctx.role, P.AUDIT_READ):
        return ctx
    return require(P.AUDIT_READ)(request, ctx)  # records the denial and raises 403


def _query(ctx, request, tenant_id, action, actor, result, since, until):
    tenant_filter = resolve_tenant_filter(ctx, tenant_id, request)
    stmt = select(AuditEvent)
    if tenant_filter is not None:
        stmt = stmt.where(AuditEvent.tenant_id == tenant_filter)
    if action:
        stmt = stmt.where(AuditEvent.action.like(f"{action}%"))
    if actor:
        stmt = stmt.where(AuditEvent.actor_email.like(f"%{actor.lower()}%"))
    if result:
        stmt = stmt.where(AuditEvent.result == result)
    if since:
        stmt = stmt.where(AuditEvent.occurred_at >= since)
    if until:
        stmt = stmt.where(AuditEvent.occurred_at <= until)
    return stmt, tenant_filter


@router.get("")
def list_events(
    request: Request,
    tenant_id: uuid.UUID | None = None,
    action: str | None = Query(default=None, max_length=100, pattern=r"^[a-z_.]+$"),
    actor: str | None = Query(default=None, max_length=320),
    result: str | None = Query(default=None, pattern="^(success|failure|denied)$"),
    since: datetime | None = None,
    until: datetime | None = None,
    before_id: int | None = Query(default=None, ge=1),
    limit: int = Query(default=50, ge=1, le=200),
    ctx: AuthContext = Depends(_audit_reader),
) -> dict:
    with tx(ctx) as db:
        stmt, tenant_filter = _query(ctx, request, tenant_id, action, actor, result, since, until)
        if before_id:
            stmt = stmt.where(AuditEvent.id < before_id)
        rows = db.scalars(stmt.order_by(AuditEvent.id.desc()).limit(limit + 1)).all()
        has_more = len(rows) > limit
        rows = rows[:limit]
        if before_id is None:  # access to audit records is itself audited (once per browse)
            audit.record(db, actor_of(ctx, request), "audit.viewed", tenant_id=tenant_filter or ctx.tenant_id,
                         target_type="audit_log", metadata={"filters": {"action": action, "actor": actor, "result": result}})
        return {"items": [_row(e) for e in rows], "next_before_id": rows[-1].id if has_more and rows else None}


@router.get("/export")
def export_events(
    request: Request,
    format: str = Query(default="csv", pattern="^(csv|json)$"),
    tenant_id: uuid.UUID | None = None,
    action: str | None = Query(default=None, max_length=100, pattern=r"^[a-z_.]+$"),
    actor: str | None = Query(default=None, max_length=320),
    result: str | None = Query(default=None, pattern="^(success|failure|denied)$"),
    since: datetime | None = None,
    until: datetime | None = None,
    ctx: AuthContext = Depends(_audit_reader),
) -> Response:
    with tx(ctx) as db:
        stmt, tenant_filter = _query(ctx, request, tenant_id, action, actor, result, since, until)
        rows = [_row(e) for e in db.scalars(stmt.order_by(AuditEvent.id.desc()).limit(EXPORT_LIMIT)).all()]
        audit.record(db, actor_of(ctx, request), "audit.exported", tenant_id=tenant_filter or ctx.tenant_id,
                     target_type="audit_log", metadata={"format": format, "rows": len(rows), "truncated": len(rows) == EXPORT_LIMIT})
    stamp = utcnow().strftime("%Y%m%dT%H%M%SZ")
    if format == "json":
        body = json.dumps({"exported_at": utcnow().isoformat(), "count": len(rows), "events": rows}, default=str, indent=2)
        media, ext = "application/json", "json"
    else:
        buf = io.StringIO()
        cols = ["id", "event_id", "occurred_at", "actor_email", "actor_role", "tenant_id", "action", "target_type",
                "target_id", "result", "source_ip", "user_agent", "correlation_id", "before", "after", "metadata", "prev_hash", "hash"]
        w = csv.writer(buf)
        w.writerow(cols)
        for r in rows:
            vals = []
            for c in cols:
                v = r.get(c)
                v = json.dumps(v, default=str) if isinstance(v, (dict, list)) else ("" if v is None else str(v))
                if v[:1] in ("=", "+", "-", "@"):  # neutralise spreadsheet formula injection
                    v = "'" + v
                vals.append(v)
            w.writerow(vals)
        body, media, ext = buf.getvalue(), "text/csv", "csv"
    return Response(body, media_type=media, headers={"Content-Disposition": f'attachment; filename="emprit-audit-{stamp}.{ext}"'})


@router.post("/verify")
def verify_chain(request: Request, ctx: AuthContext = Depends(require(P.PLATFORM_AUDIT))) -> dict:
    with tx(ctx) as db:
        checked, first_invalid = db.execute(text("SELECT checked, first_invalid_id FROM audit_verify_chain()")).one()
        ok = first_invalid is None
        audit.record(db, actor_of(ctx, request), "audit.integrity_verified", result="success" if ok else "failure",
                     target_type="audit_log", metadata={"checked": checked, "first_invalid_id": first_invalid})
    if not ok:
        return {"valid": False, "checked": checked, "first_invalid_id": first_invalid}
    return {"valid": True, "checked": checked, "first_invalid_id": None}
