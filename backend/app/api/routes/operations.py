"""Phase 7 platform operations (Superadmin): update manager (platform, engines, intelligence feeds),
engine jobs, platform settings and audit retention, audit PDF export."""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone

import httpx
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import select, text

from ... import __version__, audit, ratelimit
from ...auth.deps import actor_of, require, tx
from ...auth.sessions import AuthContext
from ...config import get_settings
from ...models.ops import EngineInstall, EngineJob, PlatformSetting, UpdateEvent
from ...permissions import P
from ...scanning import engine_manager, engines

router = APIRouter(prefix="/api/v1/platform", tags=["operations"])
LATEST_KEY = "emprit:engines:latest"
INTEL_FEEDS = ["nvd", "cisa_kev", "epss", "ghsa", "ransomware_live", "mitre_attack", "openphish", "news"]
INTEL_LABEL = {"nvd": "NVD CVE API", "cisa_kev": "CISA KEV", "epss": "FIRST EPSS", "ghsa": "GitHub Advisories", "ransomware_live": "ransomware.live",
               "mitre_attack": "MITRE ATT&CK", "openphish": "OpenPhish", "news": "Cyber news (RSS)"}


def _setting(db, key: str, default=None):
    row = db.get(PlatformSetting, key)
    return row.value if row else default


def _set(db, key: str, value, user) -> None:
    row = db.get(PlatformSetting, key)
    if row is None:
        db.add(PlatformSetting(key=key, value=value, updated_by=user))
    else:
        row.value, row.updated_by, row.updated_at = value, user, datetime.now(timezone.utc)


# ------------------------------------------------------------------ organization context
class ContextIn(BaseModel):
    tenant_id: str | None = None


@router.post("/context")
def set_context(body: ContextIn, request: Request, ctx: AuthContext = Depends(require(P.TENANTS_MANAGE))) -> dict:
    """Record a superadmin entering or leaving an organization. The context itself travels with each
    request (X-Emprit-Tenant); this endpoint validates the organization and audits the switch."""
    import uuid as _uuid

    from ...models import Tenant

    if body.tenant_id is None:
        audit.record_standalone(actor_of(ctx, request), "platform.tenant_context_exited", target_type="tenant")
        return {"tenant": None}
    try:
        tid = _uuid.UUID(body.tenant_id)
    except ValueError:
        raise HTTPException(422, detail={"code": "invalid_tenant", "message": "Invalid organization."}) from None
    with tx(ctx) as db:
        t = db.get(Tenant, tid)
        if t is None:
            raise HTTPException(404, detail={"code": "not_found", "message": "Organization not found."})
        audit.record(db, actor_of(ctx, request), "platform.tenant_context_entered", tenant_id=t.id, target_type="tenant", target_id=t.id,
                     metadata={"organization": t.name})
        return {"tenant": {"id": str(t.id), "name": t.name, "status": t.status}}


# ------------------------------------------------------------------ overview
@router.get("/updates")
def updates(ctx: AuthContext = Depends(require(P.PLATFORM_UPDATES))) -> dict:
    r = ratelimit.client()
    health = engines.read(r) or {}
    latest = json.loads(r.get(LATEST_KEY) or "{}")
    def _s(v):
        return (v.decode() if isinstance(v, bytes) else v) or None
    beats = {k: _s(r.get(f"emprit:{k}:heartbeat")) for k in ("scanner", "validator")}
    with tx(ctx) as db:
        head = db.scalar(text("SELECT version_num FROM alembic_version"))
        policy = _setting(db, "engine_policy", {})
        intervals = _setting(db, "intel_intervals", {})
        installs = db.scalars(select(EngineInstall).order_by(EngineInstall.installed_at.desc())).all()
        jobs = db.scalars(select(EngineJob).order_by(EngineJob.created_at.desc()).limit(20)).all()
        history = db.scalars(select(UpdateEvent).order_by(UpdateEvent.at.desc()).limit(80)).all()
        feeds = {row.name: row for row in db.execute(text("SELECT name, status, last_success, last_attempt, detail, records FROM intel_feeds")).all()}
        from ...intel.feeds import feeds_status

        totals = {f["name"]: f["records_total"] for f in feeds_status()}
        templates_version = None
        h = health.get("nuclei") or {}
    engine_rows = []
    for name in engine_manager.REPOS:
        e = health.get(name, {})
        lat = latest.get(name, {})
        cur = e.get("version")
        engine_rows.append({
            "name": name, "installed_version": cur, "status": e.get("status", "unknown"), "managed": bool(e.get("managed")),
            "checked_at": e.get("checked_at"), "latest_version": lat.get("version"), "latest_published": lat.get("published"),
            "release_url": lat.get("url"), "release_notes": lat.get("notes"), "latest_checked_at": lat.get("checked_at"),
            "update_available": bool(lat.get("version") and cur and _newer(lat["version"], cur)),
            "policy": policy.get(name, "check"),
            "installs": [{"version": i.version, "status": i.status, "installed_at": i.installed_at.isoformat(),
                          "activated_at": i.activated_at.isoformat() if i.activated_at else None, "sha256": i.sha256}
                         for i in installs if i.engine == name][:6],
            "package": None,
        })
    for name, e in health.items():
        if e.get("package"):   # OS-package engines (nmap): updated with the scanner image, not by the engine manager
            engine_rows.append({"name": name, "installed_version": e.get("version"), "status": e.get("status", "unknown"),
                                "managed": False, "checked_at": e.get("checked_at"), "latest_version": None, "latest_published": None,
                                "release_url": None, "release_notes": None, "latest_checked_at": None, "update_available": False,
                                "policy": "image", "installs": [], "package": e["package"]})
    return {
        "platform": {
            "components": [
                {"name": "Backend API", "version": __version__}, {"name": "Database schema", "version": head},
                {"name": "Validation engine & rules", "version": f"{__version__} · {_rule_count()} rules"},
                {"name": "Scanner worker", "version": __version__, "heartbeat": beats["scanner"]},
                {"name": "Validator worker", "version": __version__, "heartbeat": beats["validator"]},
            ],
            "release_channel": get_settings().release_manifest_url or None,
            "procedure": ["Back up the database (scripts/backup.sh).", "Pull or build the new images for every service.",
                          "docker compose up -d — the migrate service applies database migrations before the API starts.",
                          "Check Platform health and the audit chain; roll back by redeploying the previous image tags and restoring the backup if a migration must be reverted."],
        },
        "engines": engine_rows,
        "builtin": [{"name": k, **v} for k, v in health.items() if k not in engine_manager.REPOS],
        "templates": {"name": "nuclei-templates", "version": _templates_version(),
                      "note": "Templates are pinned by SHA-256 in the scanner image (no upstream checksum is published); update them with an image rebuild."},
        "not_bundled": [{"name": "amass", "reason": "Not bundled: subfinder + Certificate Transparency cover passive discovery."},
                        {"name": "testssl.sh", "reason": "Not bundled (GPL-2.0); TLS checks are implemented natively."}],
        "intel": [{"name": n, "label": INTEL_LABEL[n], "status": feeds[n].status if n in feeds else "never",
                   "last_success": feeds[n].last_success.isoformat() if n in feeds and feeds[n].last_success else None,
                   "detail": feeds[n].detail if n in feeds else None, "records_total": totals.get(n), "interval_hours": intervals.get(n)}
                  for n in INTEL_FEEDS],
        "jobs": [{"id": j.id, "engine": j.engine, "action": j.action, "version": j.version, "status": j.status, "detail": j.detail,
                  "created_at": j.created_at.isoformat(), "finished_at": j.finished_at.isoformat() if j.finished_at else None} for j in jobs],
        "history": [{"at": h_.at.isoformat(), "category": h_.category, "component": h_.component, "action": h_.action, "from": h_.from_version,
                     "to": h_.to_version, "status": h_.status, "detail": h_.detail, "actor": h_.actor} for h_ in history],
    }


def _newer(a: str, b: str) -> bool:
    def t(v):
        return tuple(int(x) for x in re.findall(r"\d+", v)[:3])
    try:
        return t(a) > t(b)
    except ValueError:
        return False


def _rule_count() -> int:
    from ...scanning.rules import RULES

    return len(RULES)


def _templates_version() -> str | None:
    try:
        return open("/opt/nuclei-templates/VERSION").read().strip()
    except OSError:
        return "10.5.3 (scanner image)"


# ------------------------------------------------------------------ engines
@router.post("/engines/check")
def check_updates(request: Request, ctx: AuthContext = Depends(require(P.PLATFORM_UPDATES))) -> dict:
    ratelimit.enforce("engine-check", 10, 3600)
    out, errors = {}, {}
    for name in engine_manager.REPOS:
        try:
            out[name] = {**engine_manager.latest_release(name), "checked_at": datetime.now(timezone.utc).isoformat()}
        except httpx.HTTPError as exc:
            errors[name] = type(exc).__name__
    ratelimit.client().set(LATEST_KEY, json.dumps(out), ex=7 * 86400)
    with tx(ctx) as db:
        db.add(UpdateEvent(category="engine", component="all", action="check", status="ok" if not errors else "partial",
                           detail=", ".join(f"{k} {v['version']}" for k, v in out.items()) + (f"; errors: {errors}" if errors else ""), actor=ctx.email))
        audit.record(db, actor_of(ctx, request), "engine.update_check", target_type="engine", metadata={"latest": {k: v["version"] for k, v in out.items()}, "errors": errors})
    return {"latest": {k: v["version"] for k, v in out.items()}, "errors": errors}


class EngineJobIn(BaseModel):
    action: str = Field(pattern="^(install|rollback)$")
    version: str | None = Field(default=None, pattern=r"^\d+\.\d+\.\d+$")


@router.post("/engines/{engine}/jobs", status_code=202)
def engine_job(engine: str, body: EngineJobIn, request: Request, ctx: AuthContext = Depends(require(P.PLATFORM_ENGINES))) -> dict:
    if engine not in engine_manager.REPOS:
        raise HTTPException(404, detail={"code": "not_found", "message": "Unknown engine."})
    version = body.version
    if body.action == "install" and not version:
        latest = json.loads(ratelimit.client().get(LATEST_KEY) or "{}").get(engine, {})
        version = latest.get("version")
        if not version:
            raise HTTPException(409, detail={"code": "check_first", "message": "Check for updates first, or give a version."})
    with tx(ctx) as db:
        if db.scalar(select(EngineJob.id).where(EngineJob.engine == engine, EngineJob.status.in_(("queued", "waiting", "running")))):
            raise HTTPException(409, detail={"code": "busy", "message": "A job for this engine is already pending."})
        j = EngineJob(engine=engine, action=body.action, version=version, requested_by=ctx.user_id)
        db.add(j)
        db.flush()
        audit.record(db, actor_of(ctx, request), f"engine.{body.action}_requested", target_type="engine", target_id=engine,
                     metadata={"version": version, "job": j.id})
        return {"id": j.id, "engine": engine, "action": body.action, "version": version, "status": j.status,
                "message": "Runs in the scanner between scans; activation waits while any scan is running."}


@router.post("/engines/update-all", status_code=202)
def update_all(request: Request, ctx: AuthContext = Depends(require(P.PLATFORM_ENGINES))) -> dict:
    latest = json.loads(ratelimit.client().get(LATEST_KEY) or "{}")
    health = engines.read(ratelimit.client()) or {}
    queued = []
    with tx(ctx) as db:
        for name in engine_manager.REPOS:
            lat, cur = latest.get(name, {}).get("version"), (health.get(name) or {}).get("version")
            if lat and cur and _newer(lat, cur) and not db.scalar(select(EngineJob.id).where(EngineJob.engine == name, EngineJob.status.in_(("queued", "waiting", "running")))):
                db.add(EngineJob(engine=name, action="install", version=lat, requested_by=ctx.user_id))
                queued.append(f"{name} {lat}")
        audit.record(db, actor_of(ctx, request), "engine.update_all_requested", target_type="engine", metadata={"queued": queued})
    return {"queued": queued}


class PolicyIn(BaseModel):
    policy: dict[str, str]


@router.put("/engines/policy")
def engine_policy(body: PolicyIn, request: Request, ctx: AuthContext = Depends(require(P.PLATFORM_ENGINES))) -> dict:
    if any(k not in engine_manager.REPOS or v not in ("manual", "check", "auto") for k, v in body.policy.items()):
        raise HTTPException(422, detail={"code": "invalid_policy", "message": "Policies are manual, check or auto per engine."})
    with tx(ctx) as db:
        before = _setting(db, "engine_policy", {})
        new = {**before, **body.policy}
        _set(db, "engine_policy", new, ctx.user_id)
        audit.record(db, actor_of(ctx, request), "engine.policy_updated", target_type="platform_settings", target_id="engine_policy", before=before, after=new)
    return {"policy": new}


def auto_update() -> dict:
    """Daily: refresh latest versions; queue verified installs for engines whose policy is 'auto'."""
    from ...db import system_tx

    out = {}
    for name in engine_manager.REPOS:
        try:
            out[name] = {**engine_manager.latest_release(name), "checked_at": datetime.now(timezone.utc).isoformat()}
        except httpx.HTTPError:
            continue
    ratelimit.client().set(LATEST_KEY, json.dumps(out), ex=7 * 86400)
    health = engines.read(ratelimit.client()) or {}
    queued = []
    with system_tx() as db:
        policy = _setting(db, "engine_policy", {})
        for name, lat in out.items():
            cur = (health.get(name) or {}).get("version")
            if policy.get(name) == "auto" and cur and _newer(lat["version"], cur) and not db.scalar(
                    select(EngineJob.id).where(EngineJob.engine == name, EngineJob.status.in_(("queued", "waiting", "running")))):
                db.add(EngineJob(engine=name, action="install", version=lat["version"]))
                queued.append(name)
        db.add(UpdateEvent(category="engine", component="all", action="auto-check", status="ok",
                           detail=", ".join(f"{k} {v['version']}" for k, v in out.items()) + (f"; auto-install queued: {queued}" if queued else "")))
    return {"checked": list(out), "queued": queued}


# ------------------------------------------------------------------ intelligence feeds
@router.post("/intel/{feed}/sync", status_code=202)
def intel_sync_one(feed: str, request: Request, ctx: AuthContext = Depends(require(P.INTEL_MANAGE))) -> dict:
    if feed not in INTEL_FEEDS:
        raise HTTPException(404, detail={"code": "not_found", "message": "Unknown feed."})
    ratelimit.client().sadd("emprit:intel:feed_requested", feed)
    audit.record_standalone(actor_of(ctx, request), "intel.sync_requested", target_type="intel_feed", target_id=feed)
    return {"status": "queued", "message": "The worker starts the synchronisation within a minute."}


class IntervalsIn(BaseModel):
    intervals: dict[str, float]


@router.put("/intel/intervals")
def intel_intervals(body: IntervalsIn, request: Request, ctx: AuthContext = Depends(require(P.INTEL_MANAGE))) -> dict:
    if any(k not in INTEL_FEEDS or not 0.25 <= v <= 720 for k, v in body.intervals.items()):
        raise HTTPException(422, detail={"code": "invalid_interval", "message": "Intervals are 0.25–720 hours for known feeds."})
    with tx(ctx) as db:
        before = _setting(db, "intel_intervals", {})
        new = {**before, **body.intervals}
        _set(db, "intel_intervals", new, ctx.user_id)
        audit.record(db, actor_of(ctx, request), "intel.intervals_updated", target_type="platform_settings", target_id="intel_intervals", before=before, after=new)
    return {"intervals": new}


# ------------------------------------------------------------------ platform settings & audit retention
class SettingsIn(BaseModel):
    audit_retention_days: int = Field(ge=0, le=3650)


@router.get("/settings")
def get_settings_(ctx: AuthContext = Depends(require(P.PLATFORM_SETTINGS))) -> dict:
    s = get_settings()
    with tx(ctx) as db:
        anchors = db.execute(text("SELECT pruned_through_id, pruned_count, cutoff, created_at FROM audit_anchors ORDER BY id DESC LIMIT 5")).all()
        oldest = db.scalar(text("SELECT min(occurred_at) FROM audit_events"))
        return {
            "audit_retention_days": int(_setting(db, "audit_retention_days", 730)),
            "audit": {"oldest_event": oldest.isoformat() if oldest else None,
                      "anchors": [{"pruned_through_id": a[0], "pruned": a[1], "cutoff": a[2].isoformat(), "at": a[3].isoformat()} for a in anchors]},
            "environment": {"env": s.env, "public_url": s.public_url, "smtp_configured": s.smtp_configured, "api_docs": s.expose_api_docs,
                            "dev_skip_mfa": s.dev_skip_mfa, "release_channel": s.release_manifest_url or None,
                            "nvd_api_key": bool(s.nvd_api_key), "github_token": bool(s.github_token)},
        }


@router.put("/settings")
def put_settings(body: SettingsIn, request: Request, ctx: AuthContext = Depends(require(P.PLATFORM_SETTINGS))) -> dict:
    if 0 < body.audit_retention_days < 90:
        raise HTTPException(422, detail={"code": "invalid_retention", "message": "Keep audit events for at least 90 days (0 = keep forever)."})
    with tx(ctx) as db:
        before = _setting(db, "audit_retention_days", 730)
        _set(db, "audit_retention_days", body.audit_retention_days, ctx.user_id)
        audit.record(db, actor_of(ctx, request), "platform.settings_updated", target_type="platform_settings", target_id="audit_retention_days",
                     before={"audit_retention_days": before}, after={"audit_retention_days": body.audit_retention_days})
    return {"audit_retention_days": body.audit_retention_days}


def apply_retention() -> dict:
    """Daily: prune audit events older than the retention period; the chain continues from an anchor."""
    from ...db import system_tx

    with system_tx() as db:
        days = int(_setting(db, "audit_retention_days", 730) or 0)
        if days <= 0:
            return {"pruned": 0, "retention": "forever"}
        row = db.execute(text("SELECT pruned, anchor_id FROM audit_prune(:d)"), {"d": days}).one()
        if row.pruned:
            audit.record_system(db, "audit.retention_applied", target_type="audit_log",
                                metadata={"retention_days": days, "pruned": row.pruned, "anchor": row.anchor_id})
        return {"pruned": row.pruned, "anchor": row.anchor_id}


# ------------------------------------------------------------------ audit PDF export
audit_router = APIRouter(prefix="/api/v1/audit-events", tags=["audit"])


@audit_router.get("/export-pdf")
def export_pdf(request: Request, since: datetime | None = None, until: datetime | None = None,
               action: str | None = Query(default=None, max_length=100, pattern=r"^[a-z_.]+$"),
               ctx: AuthContext = Depends(require(P.AUDIT_READ))) -> Response:
    from ...api.routes.audit import EXPORT_LIMIT, _query, _row
    from ...models import AuditEvent
    from ...reports.audit_pdf import render_audit

    with tx(ctx) as db:
        stmt, tenant_filter = _query(ctx, request, None, action, None, None, since, until)
        rows = [_row(e) for e in db.scalars(stmt.order_by(AuditEvent.id.desc()).limit(min(EXPORT_LIMIT, 5000))).all()]
        verify = db.execute(text("SELECT checked, first_invalid_id FROM audit_verify_chain()")).one() if ctx.is_superadmin else None
        audit.record(db, actor_of(ctx, request), "audit.exported", tenant_id=tenant_filter or ctx.tenant_id, target_type="audit_log",
                     metadata={"format": "pdf", "rows": len(rows)})
    pdf = render_audit(rows, scope=("Platform" if ctx.is_superadmin and not tenant_filter else (ctx.tenant_name or "Organization")),
                       requested_by=ctx.email, since=since, until=until, chain=verify)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return Response(pdf, media_type="application/pdf", headers={"Content-Disposition": f'attachment; filename="emprit-audit-{stamp}.pdf"'})
