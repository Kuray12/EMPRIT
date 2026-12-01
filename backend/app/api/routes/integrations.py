"""Phase 7 API: API keys, webhooks (signed, SSRF-protected), email notifications, integration health."""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import func, select

from ... import audit, emailer
from ...auth.deps import actor_of, require, tenant_for_write, tx
from ...auth.sessions import AuthContext
from ...models.ops import ApiKey, NotificationSettings, Webhook, WebhookDelivery
from ...permissions import P
from ...integrations import apikeys, webhooks
from ...integrations.events import EVENTS

def url_ref(url: str) -> dict:
    """Non-secret reference to a webhook destination for the audit log. Slack/Teams incoming-webhook
    URLs are bearer credentials, and the tenant audit log is readable by organization administrators
    who may not manage integrations: never record the full URL."""
    import hashlib
    from urllib.parse import urlparse

    u = urlparse(url or "")
    return {"host": u.hostname, "url_sha256": hashlib.sha256((url or "").encode()).hexdigest()[:16]}


router = APIRouter(prefix="/api/v1/integrations", tags=["integrations"])


def _nf(what: str) -> HTTPException:
    return HTTPException(404, detail={"code": "not_found", "message": what})


# ------------------------------------------------------------------ catalogue + health
@router.get("")
def overview(request: Request, tenant_id: uuid.UUID | None = None, ctx: AuthContext = Depends(require(P.INTEGRATIONS_MANAGE))) -> dict:
    tid = tenant_for_write(ctx, tenant_id, request)
    with tx(ctx) as db:
        hooks = db.scalars(select(Webhook).where(Webhook.tenant_id == tid)).all()
        keys = db.scalars(select(ApiKey).where(ApiKey.tenant_id == tid, ApiKey.revoked_at.is_(None))).all()
        since = datetime.now(timezone.utc) - timedelta(hours=24)
        deliveries = dict(db.execute(select(WebhookDelivery.status, func.count()).where(WebhookDelivery.tenant_id == tid,
                                                                                         WebhookDelivery.created_at >= since)
                                     .group_by(WebhookDelivery.status)).all())
        ns = db.get(NotificationSettings, tid)
        return {
            "events": [{"key": k, "description": v} for k, v in EVENTS.items() if k != "test"],
            "scopes": [{"key": k, "description": v} for k, v in apikeys.SCOPES.items()],
            "health": {
                "smtp": "configured" if emailer.configured() else "not configured",
                "webhooks": {"total": len(hooks), "enabled": sum(1 for w in hooks if w.enabled),
                             "failing": sum(1 for w in hooks if w.enabled and w.consecutive_failures > 0),
                             "disabled_by_failures": sum(1 for w in hooks if not w.enabled and w.consecutive_failures >= webhooks.MAX_FAILURES)},
                "deliveries_24h": deliveries,
                "api_keys": {"active": sum(1 for k in keys if apikeys.usable(k)),
                             "used_24h": sum(1 for k in keys if k.last_used_at and k.last_used_at >= since)},
                "email_notifications": bool(ns and ns.recipients and ns.events),
            },
            "api_docs": "/api/docs" ,
        }


# ------------------------------------------------------------------ API keys
class KeyIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    scopes: list[str] = Field(min_length=1, max_length=5)
    expires_in_days: int | None = Field(default=365, ge=1, le=730)


def key_public(k: ApiKey) -> dict:
    return {"id": str(k.id), "name": k.name, "prefix": f"emp_{k.prefix}_…", "scopes": k.scopes, "created_at": k.created_at.isoformat(),
            "expires_at": k.expires_at.isoformat() if k.expires_at else None, "last_used_at": k.last_used_at.isoformat() if k.last_used_at else None,
            "last_used_ip": str(k.last_used_ip) if k.last_used_ip else None, "revoked_at": k.revoked_at.isoformat() if k.revoked_at else None,
            "status": "revoked" if k.revoked_at else ("expired" if not apikeys.usable(k) else "active")}


@router.get("/api-keys")
def list_keys(request: Request, tenant_id: uuid.UUID | None = None, ctx: AuthContext = Depends(require(P.INTEGRATIONS_MANAGE))) -> dict:
    tid = tenant_for_write(ctx, tenant_id, request)
    with tx(ctx) as db:
        return {"items": [key_public(k) for k in db.scalars(select(ApiKey).where(ApiKey.tenant_id == tid).order_by(ApiKey.created_at.desc())).all()]}


@router.post("/api-keys", status_code=201)
def create_key(body: KeyIn, request: Request, tenant_id: uuid.UUID | None = None, ctx: AuthContext = Depends(require(P.INTEGRATIONS_MANAGE))) -> dict:
    if any(s not in apikeys.SCOPES for s in body.scopes):
        raise HTTPException(422, detail={"code": "invalid_scope", "message": "Unknown scope."})
    if ctx.role == "api_key":
        raise HTTPException(403, detail={"code": "forbidden", "message": "API keys cannot create API keys."})
    tid = tenant_for_write(ctx, tenant_id, request)
    full, prefix, h = apikeys.generate()
    with tx(ctx) as db:
        k = ApiKey(tenant_id=tid, name=body.name.strip(), prefix=prefix, key_hash=h, scopes=sorted(set(body.scopes)), created_by=ctx.user_id,
                   expires_at=datetime.now(timezone.utc) + timedelta(days=body.expires_in_days) if body.expires_in_days else None)
        db.add(k)
        db.flush()
        audit.record(db, actor_of(ctx, request), "integration.api_key_created", tenant_id=tid, target_type="api_key", target_id=k.id,
                     after={"name": k.name, "scopes": k.scopes, "prefix": prefix, "expires_at": k.expires_at})
        return {**key_public(k), "key": full, "notice": "Copy the key now. It is shown only once and cannot be recovered."}


@router.post("/api-keys/{key_id}/revoke")
def revoke_key(key_id: uuid.UUID, request: Request, ctx: AuthContext = Depends(require(P.INTEGRATIONS_MANAGE))) -> dict:
    with tx(ctx) as db:
        k = db.get(ApiKey, key_id)
        if k is None:
            raise _nf("API key not found.")
        if k.revoked_at is None:
            k.revoked_at = datetime.now(timezone.utc)
            audit.record(db, actor_of(ctx, request), "integration.api_key_revoked", tenant_id=k.tenant_id, target_type="api_key", target_id=k.id,
                         metadata={"name": k.name})
        return key_public(k)


# ------------------------------------------------------------------ webhooks
class HookIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    url: str = Field(min_length=10, max_length=1000)
    format: str = Field(default="json", pattern="^(json|slack|teams)$")
    events: list[str] = Field(min_length=1, max_length=20)
    enabled: bool = True


def hook_public(w: Webhook) -> dict:
    return {"id": str(w.id), "name": w.name, "url": w.url, "format": w.format, "events": w.events, "enabled": w.enabled,
            "consecutive_failures": w.consecutive_failures, "last_status": w.last_status,
            "last_delivery_at": w.last_delivery_at.isoformat() if w.last_delivery_at else None, "created_at": w.created_at.isoformat(),
            "health": "disabled" if not w.enabled else "failing" if w.consecutive_failures else ("healthy" if w.last_status == "ok" else "untested")}


def _validate_hook(body: HookIn) -> None:
    if any(e not in EVENTS for e in body.events):
        raise HTTPException(422, detail={"code": "invalid_event", "message": "Unknown event."})
    try:
        webhooks.check_url(body.url)
    except webhooks.UnsafeUrl as exc:
        raise HTTPException(422, detail={"code": "unsafe_url", "message": str(exc)}) from exc


@router.get("/webhooks")
def list_hooks(request: Request, tenant_id: uuid.UUID | None = None, ctx: AuthContext = Depends(require(P.INTEGRATIONS_MANAGE))) -> dict:
    tid = tenant_for_write(ctx, tenant_id, request)
    with tx(ctx) as db:
        return {"items": [hook_public(w) for w in db.scalars(select(Webhook).where(Webhook.tenant_id == tid).order_by(Webhook.created_at)).all()]}


@router.post("/webhooks", status_code=201)
def create_hook(body: HookIn, request: Request, tenant_id: uuid.UUID | None = None, ctx: AuthContext = Depends(require(P.INTEGRATIONS_MANAGE))) -> dict:
    _validate_hook(body)
    tid = tenant_for_write(ctx, tenant_id, request)
    secret = webhooks.new_secret()
    with tx(ctx) as db:
        w = Webhook(id=uuid.uuid4(), tenant_id=tid, name=body.name.strip(), url=body.url, format=body.format, events=sorted(set(body.events)),
                    enabled=body.enabled, created_by=ctx.user_id, secret_enc="")
        w.secret_enc = webhooks.seal(secret, w.id)
        db.add(w)
        db.flush()
        audit.record(db, actor_of(ctx, request), "integration.webhook_created", tenant_id=tid, target_type="webhook", target_id=w.id,
                     after={"name": w.name, **url_ref(w.url), "format": w.format, "events": w.events})
        return {**hook_public(w), "secret": secret, "notice": "Store the signing secret now; it is shown only once."}


@router.put("/webhooks/{hook_id}")
def update_hook(hook_id: uuid.UUID, body: HookIn, request: Request, ctx: AuthContext = Depends(require(P.INTEGRATIONS_MANAGE))) -> dict:
    _validate_hook(body)
    with tx(ctx) as db:
        w = db.get(Webhook, hook_id)
        if w is None:
            raise _nf("Webhook not found.")
        before = hook_public(w)
        w.name, w.url, w.format, w.events, w.enabled = body.name.strip(), body.url, body.format, sorted(set(body.events)), body.enabled
        if body.enabled:
            w.consecutive_failures = 0
        audit.record(db, actor_of(ctx, request), "integration.webhook_updated", tenant_id=w.tenant_id, target_type="webhook", target_id=w.id,
                     before={**{k: before[k] for k in ("name", "format", "events", "enabled")}, **url_ref(before["url"])},
                     after={"name": w.name, **url_ref(w.url), "format": w.format, "events": w.events, "enabled": w.enabled})
        return hook_public(w)


@router.delete("/webhooks/{hook_id}")
def delete_hook(hook_id: uuid.UUID, request: Request, ctx: AuthContext = Depends(require(P.INTEGRATIONS_MANAGE))) -> dict:
    with tx(ctx) as db:
        w = db.get(Webhook, hook_id)
        if w is None:
            raise _nf("Webhook not found.")
        audit.record(db, actor_of(ctx, request), "integration.webhook_deleted", tenant_id=w.tenant_id, target_type="webhook", target_id=w.id,
                     before={"name": w.name, **url_ref(w.url)})
        db.delete(w)
    return {"status": "deleted"}


@router.post("/webhooks/{hook_id}/test")
def test_hook(hook_id: uuid.UUID, request: Request, ctx: AuthContext = Depends(require(P.INTEGRATIONS_MANAGE))) -> dict:
    with tx(ctx) as db:
        w = db.get(Webhook, hook_id)
        if w is None:
            raise _nf("Webhook not found.")
        tid = w.tenant_id
        audit.record(db, actor_of(ctx, request), "integration.webhook_tested", tenant_id=tid, target_type="webhook", target_id=w.id)
    return webhooks.send_test(tid, hook_id)


@router.get("/webhooks/{hook_id}/deliveries")
def deliveries(hook_id: uuid.UUID, ctx: AuthContext = Depends(require(P.INTEGRATIONS_MANAGE))) -> dict:
    with tx(ctx) as db:
        if db.get(Webhook, hook_id) is None:
            raise _nf("Webhook not found.")
        rows = db.scalars(select(WebhookDelivery).where(WebhookDelivery.webhook_id == hook_id).order_by(WebhookDelivery.created_at.desc()).limit(50)).all()
        return {"items": [{"id": d.id, "kind": d.kind, "status": d.status, "attempts": d.attempts, "http_status": d.http_status, "error": d.error,
                           "created_at": d.created_at.isoformat(), "delivered_at": d.delivered_at.isoformat() if d.delivered_at else None,
                           "next_attempt_at": d.next_attempt_at.isoformat() if d.status in ("pending", "failed") else None} for d in rows]}


# ------------------------------------------------------------------ email notifications
class NotifyIn(BaseModel):
    recipients: list[EmailStr] = Field(default_factory=list, max_length=20)
    events: list[str] = Field(default_factory=list, max_length=20)


@router.get("/notifications")
def get_notifications(request: Request, tenant_id: uuid.UUID | None = None, ctx: AuthContext = Depends(require(P.NOTIFICATIONS_MANAGE))) -> dict:
    tid = tenant_for_write(ctx, tenant_id, request)
    with tx(ctx) as db:
        ns = db.get(NotificationSettings, tid)
        return {"recipients": ns.recipients if ns else [], "events": ns.events if ns else [], "smtp": emailer.configured()}


@router.put("/notifications")
def put_notifications(body: NotifyIn, request: Request, tenant_id: uuid.UUID | None = None, ctx: AuthContext = Depends(require(P.NOTIFICATIONS_MANAGE))) -> dict:
    if any(e not in EVENTS for e in body.events):
        raise HTTPException(422, detail={"code": "invalid_event", "message": "Unknown event."})
    tid = tenant_for_write(ctx, tenant_id, request)
    with tx(ctx) as db:
        ns = db.get(NotificationSettings, tid)
        before = {"recipients": ns.recipients, "events": ns.events} if ns else None
        if ns is None:
            ns = NotificationSettings(tenant_id=tid)
            db.add(ns)
        ns.recipients, ns.events, ns.updated_by = sorted({str(e).lower() for e in body.recipients}), sorted(set(body.events)), ctx.user_id
        audit.record(db, actor_of(ctx, request), "integration.notifications_updated", tenant_id=tid, target_type="notification_settings",
                     target_id=tid, before=before, after={"recipients": ns.recipients, "events": ns.events})
        return {"recipients": ns.recipients, "events": ns.events, "smtp": emailer.configured()}
