"""Vulnerability intelligence, software inventory and API inventory endpoints (Phase 3)."""
from __future__ import annotations

import uuid
from datetime import timedelta
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel
from sqlalchemy import and_, func, or_, select

from ... import audit
from ... import ratelimit as rl
from ...auth.deps import actor_of, require, resolve_tenant_filter, tx
from ...auth.sessions import AuthContext, utcnow
from ...db import system_tx
from ...intel import feeds, versions
from ...models import Tenant
from ...models.asm import Asset, Finding
from ...models.intel import ApiEndpoint, Cve, CveProduct, Epss, Ghsa, Kev, Software
from ...permissions import P
from ...scanning.findings_engine import ACTIVE, recompute_asset_risk

router = APIRouter(prefix="/api/v1", tags=["intelligence"])
SYNC_FLAG = "emprit:intel:sync_requested"


def _f(x):
    return float(x) if x is not None else None


def cve_row(c: Cve, kev: Kev | None, epss: Epss | None) -> dict:
    return {"id": c.id, "published": c.published.isoformat() if c.published else None,
            "last_modified": c.last_modified.isoformat() if c.last_modified else None,
            "description": c.description, "cvss_score": _f(c.cvss_score), "cvss_severity": c.cvss_severity,
            "cvss_version": c.cvss_version, "cvss_vector": c.cvss_vector, "cwe": c.cwe, "kev": kev is not None,
            "kev_added": kev.date_added.isoformat() if kev and kev.date_added else None,
            "ransomware_use": kev.ransomware_use if kev else None,
            "epss": _f(epss.score) if epss else None, "epss_percentile": _f(epss.percentile) if epss else None}


# ------------------------------------------------------------------ feeds
@router.get("/intel/feeds")
def intel_feeds(ctx: AuthContext = Depends(require(P.INTEL_READ))) -> dict:
    return {"items": feeds.feeds_status()}


@router.post("/intel/sync", status_code=202)
def intel_sync(request: Request, ctx: AuthContext = Depends(require(P.INTEL_MANAGE))) -> dict:
    rl.client().set(SYNC_FLAG, "1", ex=3600)
    audit.record_standalone(actor_of(ctx, request), "intel.sync_requested", target_type="intel_feeds")
    return {"status": "requested", "detail": "The worker starts the synchronisation within a minute."}


# ------------------------------------------------------------------ CVE catalogue (global, read-only)
@router.get("/intel/cves")
def list_cves(
    q: str | None = Query(default=None, max_length=100), kev: bool | None = None,
    min_cvss: float | None = Query(default=None, ge=0, le=10), min_epss: float | None = Query(default=None, ge=0, le=1),
    days: int | None = Query(default=None, ge=1, le=3650), sort: Literal["published", "cvss", "epss", "kev_added"] = "published",
    limit: int = Query(default=50, ge=1, le=200), offset: int = Query(default=0, ge=0),
    ctx: AuthContext = Depends(require(P.INTEL_READ)),
) -> dict:
    with system_tx() as db:  # global public data; no tenant information involved
        stmt = select(Cve, Kev, Epss).outerjoin(Kev, Kev.cve_id == Cve.id).outerjoin(Epss, Epss.cve_id == Cve.id)
        if q:
            stmt = stmt.where(or_(Cve.id.ilike(f"%{q}%"), Cve.description.ilike(f"%{q}%")))
        if kev is not None:
            stmt = stmt.where(Kev.cve_id.isnot(None) if kev else Kev.cve_id.is_(None))
        if min_cvss is not None:
            stmt = stmt.where(Cve.cvss_score >= min_cvss)
        if min_epss is not None:
            stmt = stmt.where(Epss.score >= min_epss)
        if days:
            stmt = stmt.where(Cve.published >= utcnow() - timedelta(days=days))
        total = db.scalar(select(func.count()).select_from(stmt.subquery()))
        order = {"published": Cve.published.desc().nulls_last(), "cvss": Cve.cvss_score.desc().nulls_last(),
                 "epss": Epss.score.desc().nulls_last(), "kev_added": Kev.date_added.desc().nulls_last()}[sort]
        rows = db.execute(stmt.order_by(order).limit(limit).offset(offset)).all()
        return {"items": [cve_row(c, k, e) for c, k, e in rows], "total": total}


@router.get("/intel/cves/{cve_id}")
def get_cve(cve_id: str, request: Request, ctx: AuthContext = Depends(require(P.INTEL_READ))) -> dict:
    cve_id = cve_id.upper()
    with system_tx() as db:
        c = db.get(Cve, cve_id)
        if c is None:
            raise HTTPException(404, detail={"code": "not_found", "message": "CVE not in the local intelligence database."})
        k, e = db.get(Kev, cve_id), db.get(Epss, cve_id)
        products = db.scalars(select(CveProduct).where(CveProduct.cve_id == cve_id).limit(200)).all()
        advisories = db.scalars(select(Ghsa).where(Ghsa.cve_id == cve_id)).all()
        out = cve_row(c, k, e) | {
            "references": c.references, "vuln_status": c.vuln_status,
            "kev_detail": {"name": k.name, "required_action": k.required_action, "due_date": k.due_date.isoformat() if k.due_date else None,
                           "notes": k.notes, "vendor_project": k.vendor_project, "product": k.product} if k else None,
            "affected": [{"vendor": p.vendor, "product": p.product, "range": versions.describe_range(
                exact=p.version, start_incl=p.version_start_including, start_excl=p.version_start_excluding,
                end_incl=p.version_end_including, end_excl=p.version_end_excluding), "criteria": p.criteria} for p in products],
            "advisories": [{"id": a.id, "package": a.package, "ecosystem": a.ecosystem, "patched": a.patched, "url": a.url} for a in advisories],
            "exploit_references": [r["url"] for r in (c.references or []) if "Exploit" in (r.get("tags") or [])],
        }
    with tx(ctx) as db:  # which of the caller's assets are affected (tenant scoped)
        rows = db.execute(select(Finding, Asset).outerjoin(Asset, Asset.id == Finding.asset_id).where(Finding.cve_id == cve_id)).all()
        out["your_assets"] = [{"finding_id": str(f.id), "asset": a.value if a else f.location, "vuln_status": f.vuln_status,
                               "status": f.status, "priority": f.priority} for f, a in rows]
    return out


# ------------------------------------------------------------------ tenant vulnerability exposure
@router.get("/vulnerabilities")
def tenant_vulnerabilities(
    request: Request, tenant_id: uuid.UUID | None = None,
    vuln_status: str | None = Query(default=None, max_length=120), kev: bool | None = None,
    include_resolved: bool = False, limit: int = Query(default=100, ge=1, le=500),
    ctx: AuthContext = Depends(require(P.FINDINGS_READ)),
) -> dict:
    tf = resolve_tenant_filter(ctx, tenant_id, request)
    with tx(ctx) as db:
        w = [Finding.cve_id.isnot(None)] + ([Finding.tenant_id == tf] if tf else [])
        if not include_resolved:
            w.append(Finding.status.in_(ACTIVE))
        if vuln_status:
            w.append(Finding.vuln_status.in_(vuln_status.split(",")))
        stmt = (select(Finding, Asset, Kev, Epss, Cve, Tenant.name).outerjoin(Asset, Asset.id == Finding.asset_id)
                .outerjoin(Kev, Kev.cve_id == Finding.cve_id).outerjoin(Epss, Epss.cve_id == Finding.cve_id)
                .outerjoin(Cve, Cve.id == Finding.cve_id).join(Tenant, Tenant.id == Finding.tenant_id).where(*w))
        if kev is not None:
            stmt = stmt.where(Kev.cve_id.isnot(None) if kev else Kev.cve_id.is_(None))
        rows = db.execute(stmt.order_by(Finding.priority.desc().nulls_last(), Finding.risk_score.desc()).limit(limit)).all()
        summary = dict(db.execute(select(Finding.vuln_status, func.count()).where(Finding.cve_id.isnot(None), Finding.status.in_(ACTIVE),
                                                                                  *([Finding.tenant_id == tf] if tf else [])).group_by(Finding.vuln_status)).all())
        kev_count = db.scalar(select(func.count()).select_from(Finding).join(Kev, Kev.cve_id == Finding.cve_id)
                              .where(Finding.status.in_(ACTIVE), *([Finding.tenant_id == tf] if tf else []))) or 0
        return {
            "summary": {"by_status": summary, "kev": kev_count},
            "items": [{"finding_id": str(f.id), "ref": f"F-{f.number:06d}", "cve_id": f.cve_id, "title": f.title, "severity": f.severity,
                       "vuln_status": f.vuln_status, "status": f.status, "priority": f.priority, "priority_factors": f.priority_factors,
                       "asset": {"id": str(a.id), "value": a.value, "kind": a.kind, "criticality": a.criticality} if a else None,
                       "product": (f.details or {}).get("product"), "version": (f.details or {}).get("version"),
                       "affected_range": (f.details or {}).get("affected_range"), "kev": k is not None,
                       "epss": _f(e.score) if e else None, "epss_percentile": _f(e.percentile) if e else None,
                       "cvss": _f(c.cvss_score) if c else None, "tenant_name": tn, "first_seen": f.first_seen.isoformat()}
                      for f, a, k, e, c, tn in rows],
        }


@router.get("/software")
def software_inventory(request: Request, tenant_id: uuid.UUID | None = None, ctx: AuthContext = Depends(require(P.ASSETS_READ))) -> dict:
    tf = resolve_tenant_filter(ctx, tenant_id, request)
    with tx(ctx) as db:
        w = [Software.status == "active"] + ([Software.tenant_id == tf] if tf else [])
        rows = db.execute(select(Software, Asset).join(Asset, Asset.id == Software.asset_id).where(*w)
                          .order_by(Software.display_name, Software.version)).all()
        vuln_counts = dict(db.execute(select(Finding.asset_id, func.count()).where(Finding.cve_id.isnot(None), Finding.status.in_(ACTIVE),
                                                                                 *([Finding.tenant_id == tf] if tf else [])).group_by(Finding.asset_id)).all())
        return {"items": [{"id": str(s.id), "product": s.display_name, "vendor": s.vendor, "cpe_product": s.product, "version": s.version,
                           "source": s.source, "fingerprint": s.raw, "backport_hint": s.backport_hint,
                           "asset": {"id": str(a.id), "value": a.value, "kind": a.kind}, "asset_open_cves": vuln_counts.get(a.id, 0),
                           "last_seen": s.last_seen.isoformat()} for s, a in rows]}


# ------------------------------------------------------------------ API inventory
@router.get("/apis")
def api_inventory(request: Request, tenant_id: uuid.UUID | None = None, ctx: AuthContext = Depends(require(P.ASSETS_READ))) -> dict:
    tf = resolve_tenant_filter(ctx, tenant_id, request)
    with tx(ctx) as db:
        aw = [Asset.kind == "api", Asset.status == "active"] + ([Asset.tenant_id == tf] if tf else [])
        apis = db.scalars(select(Asset).where(*aw).order_by(Asset.value)).all()
        ids = [a.id for a in apis]
        ep = dict(db.execute(select(ApiEndpoint.asset_id, func.count()).where(ApiEndpoint.asset_id.in_(ids)).group_by(ApiEndpoint.asset_id)).all()) if ids else {}
        unauth = dict(db.execute(select(ApiEndpoint.asset_id, func.count()).where(
            ApiEndpoint.asset_id.in_(ids), ApiEndpoint.auth_required.is_(False), ApiEndpoint.spec_requires_auth.isnot(False))
                                 .group_by(ApiEndpoint.asset_id)).all()) if ids else {}
        fcount = dict(db.execute(select(Finding.asset_id, func.count()).where(Finding.asset_id.in_(ids), Finding.status.in_(ACTIVE))
                                 .group_by(Finding.asset_id)).all()) if ids else {}
        return {"items": [{"id": str(a.id), "base": a.value, **{k: (a.attributes or {}).get(k) for k in (
            "api_type", "spec_url", "title", "api_version", "security_schemes", "introspection", "documented", "undocumented")},
            "endpoints": ep.get(a.id, 0), "unauthenticated_endpoints": unauth.get(a.id, 0), "open_findings": fcount.get(a.id, 0),
            "risk_score": a.risk_score, "last_seen": a.last_seen.isoformat()} for a in apis]}


@router.get("/apis/{api_id}/endpoints")
def api_endpoints(api_id: uuid.UUID, ctx: AuthContext = Depends(require(P.ASSETS_READ))) -> dict:
    with tx(ctx) as db:
        a = db.get(Asset, api_id)
        if a is None or a.kind != "api":
            raise HTTPException(404, detail={"code": "not_found", "message": "API not found."})
        rows = db.scalars(select(ApiEndpoint).where(ApiEndpoint.asset_id == api_id).order_by(ApiEndpoint.path, ApiEndpoint.method)).all()
        return {"api": a.value, "items": [{"method": r.method, "path": r.path, "source": r.source, "documented": r.documented,
                                           "auth_required": r.auth_required, "spec_requires_auth": r.spec_requires_auth,
                                           "last_status": r.last_status, "version": r.version,
                                           "last_seen": r.last_seen.isoformat()} for r in rows]}


# ------------------------------------------------------------------ asset criticality (business impact)
class CriticalityIn(BaseModel):
    criticality: Literal["low", "medium", "high", "critical"]


@router.patch("/assets/{asset_id}/criticality")
def set_criticality(asset_id: uuid.UUID, body: CriticalityIn, request: Request, ctx: AuthContext = Depends(require(P.SCOPE_MANAGE))) -> dict:
    from ...intel.priority import CRITICALITY_ADJ

    with tx(ctx) as db:
        a = db.get(Asset, asset_id, with_for_update=True)
        if a is None:
            raise HTTPException(404, detail={"code": "not_found", "message": "Asset not found."})
        before = a.criticality
        a.criticality = body.criticality
        changed = 0
        for f in db.scalars(select(Finding).where(Finding.asset_id == a.id, Finding.priority_factors.isnot(None))).all():
            factors = dict(f.priority_factors)
            factors["asset_criticality"] = CRITICALITY_ADJ[body.criticality]
            factors.setdefault("inputs", {})["criticality"] = body.criticality
            f.priority_factors = factors
            f.priority = max(0, min(100, round(sum(v for k, v in factors.items() if isinstance(v, (int, float))))))
            changed += 1
        recompute_asset_risk(db, a.tenant_id)
        audit.record(db, actor_of(ctx, request), "asset.criticality_changed", tenant_id=a.tenant_id, target_type="asset", target_id=a.id,
                     before={"criticality": before}, after={"criticality": body.criticality}, metadata={"findings_reprioritised": changed})
        return {"id": str(a.id), "criticality": a.criticality, "findings_reprioritised": changed}


__all__ = ["router", "and_"]
