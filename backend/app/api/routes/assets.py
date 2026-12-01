"""Asset inventory, attack-surface changes and DNS/TLS posture views."""
from __future__ import annotations

import uuid
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import func, or_, select

from ...auth.deps import require, resolve_tenant_filter, tx
from ...auth.sessions import AuthContext, utcnow
from ...models import Tenant
from ...models.asm import Asset, AssetChange, Finding
from ...permissions import P

router = APIRouter(prefix="/api/v1/assets", tags=["assets"])

OPEN = ("open", "in_progress", "reopened", "pending_validation", "unable_to_verify")


def asset_public(a: Asset, tenant_name: str | None = None, open_findings: int | None = None) -> dict:
    return {
        "id": str(a.id), "tenant_id": str(a.tenant_id), "tenant_name": tenant_name, "kind": a.kind, "value": a.value,
        "parent_id": str(a.parent_id) if a.parent_id else None, "attribution": a.attribution, "confidence": a.confidence,
        "status": a.status, "first_seen": a.first_seen.isoformat(), "last_seen": a.last_seen.isoformat(),
        "attributes": a.attributes or {}, "open_findings": open_findings, "risk_score": a.risk_score, "criticality": a.criticality,
    }


@router.get("")
def list_assets(
    request: Request, tenant_id: uuid.UUID | None = None,
    kind: str | None = Query(default=None, pattern="^(domain|subdomain|ip|service|web|api)$"),
    status: str | None = Query(default="active", pattern="^(active|removed|all)$"),
    attribution: str | None = Query(default=None, pattern="^(confirmed|inferred)$"),
    q: str | None = Query(default=None, max_length=200),
    sort: str = Query(default="kind", pattern="^(kind|risk|last_seen)$"),
    limit: int = Query(default=100, ge=1, le=500), offset: int = Query(default=0, ge=0),
    ctx: AuthContext = Depends(require(P.ASSETS_READ)),
) -> dict:
    tf = resolve_tenant_filter(ctx, tenant_id, request)
    with tx(ctx) as db:
        counts = (select(Finding.asset_id, func.count().label("n")).where(Finding.status.in_(OPEN)).group_by(Finding.asset_id).subquery())
        stmt = (select(Asset, Tenant.name, func.coalesce(counts.c.n, 0)).join(Tenant, Tenant.id == Asset.tenant_id)
                .outerjoin(counts, counts.c.asset_id == Asset.id))
        if tf:
            stmt = stmt.where(Asset.tenant_id == tf)
        if kind:
            stmt = stmt.where(Asset.kind == kind)
        if status and status != "all":
            stmt = stmt.where(Asset.status == status)
        if attribution:
            stmt = stmt.where(Asset.attribution == attribution)
        if q:
            stmt = stmt.where(Asset.value.ilike(f"%{q}%"))
        total = db.scalar(select(func.count()).select_from(stmt.subquery()))
        order = {"kind": (Asset.kind, Asset.value), "risk": (Asset.risk_score.desc().nulls_last(), Asset.value),
                 "last_seen": (Asset.last_seen.desc(),)}[sort]
        rows = db.execute(stmt.order_by(*order).limit(limit).offset(offset)).all()
        by_kind = dict(db.execute(select(Asset.kind, func.count()).where(Asset.status == "active", *( [Asset.tenant_id == tf] if tf else [])).group_by(Asset.kind)).all())
        return {"items": [asset_public(a, n, c) for a, n, c in rows], "total": total, "by_kind": by_kind}


@router.get("/changes")
def changes(request: Request, tenant_id: uuid.UUID | None = None, days: int = Query(default=30, ge=1, le=365),
            change: str | None = Query(default=None, pattern="^(new|removed|changed|reappeared)$"),
            limit: int = Query(default=200, ge=1, le=500), ctx: AuthContext = Depends(require(P.ASSETS_READ))) -> dict:
    tf = resolve_tenant_filter(ctx, tenant_id, request)
    since = utcnow() - timedelta(days=days)
    with tx(ctx) as db:
        stmt = select(AssetChange, Asset).join(Asset, Asset.id == AssetChange.asset_id).where(AssetChange.at >= since)
        if tf:
            stmt = stmt.where(AssetChange.tenant_id == tf)
        if change:
            stmt = stmt.where(AssetChange.change == change)
        rows = db.execute(stmt.order_by(AssetChange.id.desc()).limit(limit)).all()
        summary = dict(db.execute(select(AssetChange.change, func.count()).where(AssetChange.at >= since, *([AssetChange.tenant_id == tf] if tf else [])).group_by(AssetChange.change)).all())
        return {"items": [{"id": c.id, "at": c.at.isoformat(), "change": c.change, "field": c.field, "before": c.before,
                           "after": c.after, "scan_id": str(c.scan_id) if c.scan_id else None,
                           "asset": {"id": str(a.id), "kind": a.kind, "value": a.value}} for c, a in rows],
                "summary": summary, "days": days}


@router.get("/dns-tls")
def dns_tls(request: Request, tenant_id: uuid.UUID | None = None, ctx: AuthContext = Depends(require(P.ASSETS_READ))) -> dict:
    tf = resolve_tenant_filter(ctx, tenant_id, request)
    with tx(ctx) as db:
        base = [Asset.status == "active"] + ([Asset.tenant_id == tf] if tf else [])
        domains = db.scalars(select(Asset).where(Asset.kind == "domain", *base).order_by(Asset.value)).all()
        webs = db.scalars(select(Asset).where(Asset.kind == "web", Asset.value.like("https://%"), *base).order_by(Asset.value)).all()
        now = utcnow()
        certs = []
        for w in webs:
            tls = (w.attributes or {}).get("tls") or {}
            if not tls:
                continue
            from datetime import datetime

            days_left = (datetime.fromisoformat(tls["not_after"]) - now).days if tls.get("not_after") else None
            certs.append({"asset_id": str(w.id), "endpoint": w.value, "subject_cn": tls.get("subject_cn"), "issuer_cn": tls.get("issuer_cn"),
                          "not_after": tls.get("not_after"), "days_left": days_left, "protocol": tls.get("protocol"),
                          "self_signed": tls.get("self_signed"), "san": tls.get("san", [])[:10],
                          "legacy_protocols": tls.get("legacy_protocols")})
        return {
            "domains": [{"asset_id": str(d.id), "domain": d.value, "last_seen": d.last_seen.isoformat(),
                         **{k: (d.attributes or {}).get("email_security", {}).get(k) for k in ("spf", "dmarc", "caa", "dnssec", "mx", "ns")},
                         "assessed": "email_security" in (d.attributes or {}),
                         "registration": (d.attributes or {}).get("registration"),
                         "ct": (d.attributes or {}).get("ct")} for d in domains],
            "certificates": certs,
        }


CATEGORY_GROUPS = {"network": ("network",), "web": ("web",), "dns_tls": ("dns", "tls"), "email": ("email",)}
SEV_WEIGHT = {"critical": 40, "high": 20, "medium": 8, "low": 3, "info": 0}


@router.get("/attack-surface")
def attack_surface(request: Request, tenant_id: uuid.UUID | None = None, ctx: AuthContext = Depends(require(P.ASSETS_READ))) -> dict:
    """ASM risk scoring (spec 7.15) plus shadow-IT, third-party and related-infrastructure views.
    Exposure risk is 0 (no known open issues) to 100 (severe) and is NOT the Security Rating."""
    tf = resolve_tenant_filter(ctx, tenant_id, request)
    with tx(ctx) as db:
        fw = [Finding.status.in_(OPEN)] + ([Finding.tenant_id == tf] if tf else [])
        rows = db.execute(select(Finding.category, Finding.severity, func.count()).where(*fw).group_by(Finding.category, Finding.severity)).all()
        cat_scores = {}
        for group, cats in CATEGORY_GROUPS.items():
            pts = sum(SEV_WEIGHT[sev] * n for cat, sev, n in rows if cat in cats)
            counts = {sev: sum(n for cat, s2, n in rows if cat in cats and s2 == sev) for sev in SEV_WEIGHT}
            cat_scores[group] = {"score": min(100, pts), "open": counts}
        overall = max((v["score"] for v in cat_scores.values()), default=0)
        aw = [Asset.status == "active"] + ([Asset.tenant_id == tf] if tf else [])
        top = db.scalars(select(Asset).where(*aw, Asset.risk_score > 0).order_by(Asset.risk_score.desc()).limit(10)).all()
        since = utcnow() - timedelta(days=30)
        recent = db.scalars(select(Asset).where(*aw, Asset.kind == "subdomain", Asset.first_seen >= since).order_by(Asset.first_seen.desc()).limit(100)).all()
        hosted = db.scalars(select(Asset).where(*aw, Asset.attributes.has_key("provider")).order_by(Asset.value).limit(500)).all()
        domains = db.scalars(select(Asset).where(*aw, Asset.kind == "domain")).all()
        webs = db.scalars(select(Asset).where(*aw, Asset.kind == "web")).all()
        providers: dict[str, dict] = {}
        for a in hosted:
            p = a.attributes["provider"]
            e = providers.setdefault(p["provider"], {"provider": p["provider"], "type": p.get("type"), "assets": []})
            e["assets"].append({"id": str(a.id), "kind": a.kind, "value": a.value, "evidence": p.get("evidence")})
        return {
            "overall": {"score": overall, "basis": "Highest category exposure score"},
            "categories": cat_scores,
            "weights": SEV_WEIGHT,
            "top_assets": [{"id": str(a.id), "kind": a.kind, "value": a.value, "risk_score": a.risk_score} for a in top],
            "shadow_it": [{"id": str(a.id), "value": a.value, "first_seen": a.first_seen.isoformat(),
                           "discovered_via": (a.attributes or {}).get("discovered_via"),
                           "provider": (a.attributes or {}).get("provider_name"),
                           "resolves": (a.attributes or {}).get("resolves")} for a in recent],
            "third_parties": sorted(providers.values(), key=lambda x: -len(x["assets"])),
            "related_domains": [{"domain": d.value, "related": (d.attributes or {}).get("related_domains", [])} for d in domains
                                if (d.attributes or {}).get("related_domains")],
            "portals": [{"id": str(w.id), "endpoint": w.value, "remote_access": (w.attributes or {}).get("remote_access"),
                         "admin_interface": (w.attributes or {}).get("admin_interface")} for w in webs
                        if (w.attributes or {}).get("remote_access") or (w.attributes or {}).get("admin_interface")],
        }


@router.get("/{asset_id}")
def get_asset(asset_id: uuid.UUID, ctx: AuthContext = Depends(require(P.ASSETS_READ))) -> dict:
    with tx(ctx) as db:
        a = db.get(Asset, asset_id)
        if a is None:
            raise HTTPException(404, detail={"code": "not_found", "message": "Asset not found."})
        children = db.scalars(select(Asset).where(Asset.parent_id == a.id).order_by(Asset.kind, Asset.value).limit(200)).all()
        parent = db.get(Asset, a.parent_id) if a.parent_id else None
        hist = db.scalars(select(AssetChange).where(AssetChange.asset_id == a.id).order_by(AssetChange.id.desc()).limit(50)).all()
        findings = db.scalars(select(Finding).where(or_(Finding.asset_id == a.id, Finding.asset_id.in_([c.id for c in children])))
                              .order_by(Finding.risk_score.desc()).limit(100)).all()
        return {
            **asset_public(a),
            "parent": asset_public(parent) if parent else None,
            "children": [asset_public(c) for c in children],
            "history": [{"at": h.at.isoformat(), "change": h.change, "field": h.field, "before": h.before, "after": h.after} for h in hist],
            "findings": [{"id": str(f.id), "number": f.number, "title": f.title, "severity": f.severity, "status": f.status,
                          "location": f.location} for f in findings],
        }
