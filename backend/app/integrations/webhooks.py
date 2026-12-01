"""Webhook delivery.

* Destinations must be HTTPS (HTTP is accepted only in development/test), resolve to public addresses
  (re-checked at every delivery against DNS rebinding) and are requested without following redirects.
* Every request is signed: ``X-Emprit-Signature: t=<unix>,v1=<hex HMAC-SHA256(secret, "<t>.<body>")>``;
  the per-webhook secret is stored encrypted and shown once at creation.
* Failed deliveries are retried with back-off (1 m, 5 m, 30 m, 2 h, 6 h) and then given up; a webhook is
  disabled after 20 consecutive failures.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import logging
import secrets
import socket
import time
import uuid
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

import httpx
from sqlalchemy import select

from .. import branding, emailer
from ..config import get_settings
from ..db import scoped_tx, system_tx
from ..models.ops import IntegrationEvent, NotificationSettings, Webhook, WebhookDelivery
from ..scanning.scope import is_public
from ..security.tokens import decrypt_secret, encrypt_secret
from .events import EVENTS

log = logging.getLogger("emprit.webhooks")
BACKOFF = [60, 300, 1800, 7200, 21600]
TOTAL_DEADLINE = 15.0  # seconds for one complete delivery (connect, send, response)
MAX_FAILURES = 20


class UnsafeUrl(ValueError):
    pass


def check_url(url: str) -> str:
    """Validate a webhook destination and return the public IP to connect to."""
    u = urlparse(url)
    dev = get_settings().env in ("development", "test")
    if u.scheme != "https" and not (dev and u.scheme == "http"):
        raise UnsafeUrl("Webhook URLs must use HTTPS.")
    if not u.hostname or u.username or u.password:
        raise UnsafeUrl("Invalid webhook URL.")
    if u.port and u.port not in (443, 8443, 80, 8080) and not dev:
        raise UnsafeUrl("Webhook URLs must use port 443 or 8443.")
    try:
        infos = socket.getaddrinfo(u.hostname, u.port or (443 if u.scheme == "https" else 80), proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError) as exc:
        raise UnsafeUrl("The webhook host does not resolve.") from exc
    ips = [i[4][0] for i in infos]
    bad = [ip for ip in ips if not is_public(ipaddress.ip_address(ip))]
    if bad or not ips:
        raise UnsafeUrl("The webhook host resolves to a private or reserved address.")
    return ips[0]


def new_secret() -> str:
    return "whsec_" + secrets.token_urlsafe(32)


def seal(secret: str, webhook_id: uuid.UUID) -> str:
    return base64.b64encode(encrypt_secret(secret, bound_to=webhook_id)).decode()


def unseal(w: Webhook) -> str:
    return decrypt_secret(base64.b64decode(w.secret_enc), bound_to=w.id)


def signature(secret: str, ts: int, body: bytes) -> str:
    return hmac.new(secret.encode(), f"{ts}.".encode() + body, hashlib.sha256).hexdigest()


def format_payload(fmt: str, kind: str, payload: dict, tenant_name: str | None) -> dict:
    title = EVENTS.get(kind, kind)
    summary = payload.get("summary") or payload.get("title") or ""
    if fmt == "slack":
        return {"text": f"*{branding.product_name()}* · {title}" + (f" — {tenant_name}" if tenant_name else "") + (f"\n{summary}" if summary else ""),
                "blocks": [{"type": "section", "text": {"type": "mrkdwn", "text": f"*{title}*\n{summary}"}},
                           {"type": "context", "elements": [{"type": "mrkdwn", "text": f"{tenant_name or ''} · {kind}"}]}]}
    if fmt == "teams":
        return {"@type": "MessageCard", "@context": "https://schema.org/extensions", "summary": title, "themeColor": "35C8E8",
                "title": f"{branding.product_name()} · {title}", "text": summary or kind,
                "sections": [{"facts": [{"name": k, "value": str(v)[:200]} for k, v in payload.items() if k != "summary"][:10]}]}
    return {"event": kind, "organization": tenant_name, "data": payload, "sent_at": datetime.now(timezone.utc).isoformat()}


def send(w: Webhook, kind: str, payload: dict, tenant_name: str | None) -> tuple[bool, int | None, str | None]:
    try:
        ip = check_url(w.url)
    except UnsafeUrl as exc:
        return False, None, str(exc)
    body = json.dumps(format_payload(w.format, kind, payload, tenant_name), default=str).encode()
    ts = int(time.time())
    headers = {"Content-Type": "application/json", "User-Agent": "EMPRIT-Webhooks/1.0", "X-Emprit-Event": kind,
               "X-Emprit-Signature": f"t={ts},v1={signature(unseal(w), ts, body)}"}
    u = urlparse(w.url)
    port = u.port or (443 if u.scheme == "https" else 80)
    # Connect to the address validated above (no second DNS lookup, so no rebinding window) while
    # presenting the original host: TLS SNI and certificate verification use the hostname.
    from ..scanning.checks import _ip_url

    headers["Host"] = u.hostname if port in (80, 443) else f"{u.hostname}:{port}"
    path = (u.path or "/") + (f"?{u.query}" if u.query else "")
    deadline = time.monotonic() + TOTAL_DEADLINE
    try:
        with httpx.Client(verify=True, timeout=10, follow_redirects=False, trust_env=False) as c:
            with c.stream("POST", _ip_url(u.scheme, ip, port, path), content=body, headers=headers,
                          extensions={"sni_hostname": u.hostname} if u.scheme == "https" else {}) as r:
                # a slow receiver must not hold the shared delivery loop: bound the whole exchange
                read = 0
                for chunk in r.iter_bytes():
                    read += len(chunk)
                    if read > 64 * 1024 or time.monotonic() > deadline:
                        break
                if time.monotonic() > deadline:
                    return False, None, "Timeout (receiver too slow)"
                status = r.status_code
        ok = 200 <= status < 300
        return ok, status, None if ok else f"HTTP {status}"
    except httpx.HTTPError as exc:
        return False, None, type(exc).__name__


def fan_out() -> int:
    """Turn new outbox events into webhook deliveries and email notifications."""
    n = 0
    with system_tx() as db:
        events = db.scalars(select(IntegrationEvent).where(IntegrationEvent.processed_at.is_(None)).order_by(IntegrationEvent.id)
                            .with_for_update(skip_locked=True).limit(200)).all()
        from ..models import Tenant

        for e in events:
            tenant = db.get(Tenant, e.tenant_id)
            if tenant is None or tenant.status != "active":
                e.processed_at = datetime.now(timezone.utc)   # suspended organization: nothing leaves the platform
                continue
            for w in db.scalars(select(Webhook).where(Webhook.tenant_id == e.tenant_id, Webhook.enabled.is_(True))).all():
                if e.kind in w.events or e.kind == "test":
                    db.add(WebhookDelivery(tenant_id=e.tenant_id, webhook_id=w.id, event_id=e.id, kind=e.kind, status="pending"))
            ns = db.get(NotificationSettings, e.tenant_id)
            if ns and e.kind in ns.events and ns.recipients and emailer.configured():
                title = EVENTS.get(e.kind, e.kind)
                body = f"{title}\n\n" + "\n".join(f"{k}: {v}" for k, v in e.payload.items()) + f"\n\nOpen {branding.product_name()} for details."
                for to in ns.recipients[:20]:
                    emailer.send(to, f"[{branding.product_name()}] {title}", body)
            e.processed_at = datetime.now(timezone.utc)
            n += 1
    return n


def deliver_due(limit: int = 10) -> int:
    """Send due deliveries. Each send is bounded (TOTAL_DEADLINE) and happens outside any database
    transaction; the batch is small enough to finish well inside the 5-minute lease."""
    from ..models import Tenant

    now = datetime.now(timezone.utc)
    with system_tx() as db:
        rows = db.scalars(select(WebhookDelivery).where(WebhookDelivery.status.in_(("pending", "failed")), WebhookDelivery.next_attempt_at <= now)
                          .order_by(WebhookDelivery.next_attempt_at).with_for_update(skip_locked=True).limit(limit)).all()
        jobs = [(d.id, d.webhook_id, d.event_id, d.kind) for d in rows]
        for d in rows:
            d.next_attempt_at = now + timedelta(minutes=5)   # lease while sending
    done = 0
    for did, wid, eid, kind in jobs:
        with system_tx() as db:
            w = db.get(Webhook, wid)
            e = db.get(IntegrationEvent, eid) if eid else None
            t = db.get(Tenant, w.tenant_id) if w else None
            payload = dict(e.payload) if e else {"summary": f"Test event from {branding.product_name()}."}
            active = bool(w and w.enabled and t is not None and t.status == "active")
            tname = t.name if t else None
        try:
            ok, code, err = send(w, kind, payload, tname) if active else (False, None, "webhook disabled or organization suspended")
        except Exception as exc:  # noqa: BLE001 - e.g. a secret that cannot be decrypted: fail this delivery only
            ok, code, err = False, None, type(exc).__name__
        with system_tx() as db:
            w = db.get(Webhook, wid)
            d = db.get(WebhookDelivery, did)
            if d is None:
                continue  # webhook/organization deleted meanwhile
            d.attempts += 1
            d.http_status, d.error = code, (err or None) and err[:300]
            if w:
                w.last_status, w.last_delivery_at = ("ok" if ok else "error"), datetime.now(timezone.utc)
                w.consecutive_failures = 0 if ok else w.consecutive_failures + 1
                if w.consecutive_failures >= MAX_FAILURES:
                    w.enabled = False
            if ok:
                d.status, d.delivered_at = "delivered", datetime.now(timezone.utc)
            elif d.attempts > len(BACKOFF):
                d.status = "gave_up"
            else:
                d.status, d.next_attempt_at = "failed", datetime.now(timezone.utc) + timedelta(seconds=BACKOFF[d.attempts - 1])
        done += 1
    return done


def send_test(tenant_id: uuid.UUID, webhook_id: uuid.UUID) -> dict:
    with scoped_tx("tenant", tenant_id) as db:
        w = db.get(Webhook, webhook_id)
        from ..models import Tenant

        t = db.get(Tenant, tenant_id)
        ok, code, err = send(w, "test", {"summary": f"Test event from {branding.product_name()}. If you see this, the webhook works.", "webhook": w.name}, t.name)
        w.last_status, w.last_delivery_at = ("ok" if ok else "error"), datetime.now(timezone.utc)
        db.add(WebhookDelivery(tenant_id=tenant_id, webhook_id=w.id, kind="test", status="delivered" if ok else "gave_up", attempts=1,
                               http_status=code, error=err, delivered_at=datetime.now(timezone.utc) if ok else None))
        return {"ok": ok, "http_status": code, "error": err}
