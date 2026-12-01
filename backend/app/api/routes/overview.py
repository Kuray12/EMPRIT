"""Security Overview. Returns only measured data. Assessment modules that are not deployed are
reported as such, and the Security Rating is withheld (N/A) until there is assessment coverage -
the platform never awards a score it has not measured."""
from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import text, case, func, select

from ... import audit
from ...auth.deps import actor_of, require, resolve_tenant_filter, tx
from ...auth.sessions import AuthContext
from ...models import AuditEvent, Tenant, User
from ...models.asm import Asset, AssetChange, Finding, Scan
from ...auth.sessions import utcnow
from datetime import timedelta
from ...modules_registry import RATING_COMPONENTS, public
from ...permissions import P, has_permission

router = APIRouter(prefix="/api/v1/overview", tags=["overview"])


def _identity_posture(db, tenant_id: uuid.UUID | None) -> dict:
    stmt = select(
        func.count().label("total"),
        func.count().filter(User.status == "active").label("active"),
        func.count().filter(User.status == "pending_activation").label("pending"),
        func.count().filter(User.status == "suspended").label("suspended"),
        func.count().filter(User.mfa_enrolled.is_(True), User.status == "active").label("mfa"),
        func.count().filter(User.role == "company_admin").label("admins"),
        func.count().filter(User.role == "security_analyst").label("analysts"),
    ).select_from(User)
    if tenant_id is not None:
        stmt = stmt.where(User.tenant_id == tenant_id)
    r = db.execute(stmt).one()
    return {
        "users_total": r.total, "users_active": r.active, "users_pending": r.pending, "users_suspended": r.suspended,
        "active_with_mfa": r.mfa, "company_admins": r.admins, "security_analysts": r.analysts,
        # MFA is mandatory at sign-in, so every active user is enrolled by construction; the
        # figure is still measured rather than assumed.
        "mfa_coverage_pct": round(100 * r.mfa / r.active, 1) if r.active else None,
    }


def _recent_activity(db, tenant_id: uuid.UUID | None) -> list[dict]:
    stmt = select(AuditEvent).order_by(AuditEvent.id.desc()).limit(8)
    if tenant_id is not None:
        stmt = stmt.where(AuditEvent.tenant_id == tenant_id)
    return [
        {"id": e.id, "occurred_at": e.occurred_at.isoformat(), "actor_email": e.actor_email, "action": e.action,
         "result": e.result, "target_type": e.target_type}
        for e in db.scalars(stmt).all()
    ]


OPEN = ("open", "in_progress", "reopened", "pending_validation", "unable_to_verify")


def _exposure(db, tenant_id: uuid.UUID | None) -> dict:
    """Measured attack-surface figures. Values for engines not yet delivered are None, never 0."""
    a_w = [Asset.status == "active"] + ([Asset.tenant_id == tenant_id] if tenant_id else [])
    f_w = [Finding.tenant_id == tenant_id] if tenant_id else []
    kinds = dict(db.execute(select(Asset.kind, func.count()).where(*a_w).group_by(Asset.kind)).all())
    sev = dict(db.execute(select(Finding.severity, func.count()).where(Finding.status.in_(OPEN), *f_w).group_by(Finding.severity)).all())
    week = utcnow() - timedelta(days=7)
    new_findings = db.scalar(select(func.count()).select_from(Finding).where(Finding.first_seen >= week, *f_w)) or 0
    reopened = db.scalar(select(func.count()).select_from(Finding).where(Finding.status == "reopened", *f_w)) or 0
    c_w = [AssetChange.at >= week] + ([AssetChange.tenant_id == tenant_id] if tenant_id else [])
    changes = dict(db.execute(select(AssetChange.change, func.count()).where(*c_w).group_by(AssetChange.change)).all())
    s_w = [Scan.tenant_id == tenant_id] if tenant_id else []
    last_scan = db.scalar(select(func.max(Scan.finished_at)).where(Scan.status == "completed", *s_w))
    recent = db.execute(select(Finding, Asset).outerjoin(Asset, Asset.id == Finding.asset_id).where(Finding.status.in_(OPEN), *f_w)
                        .order_by(Finding.first_seen.desc(), Finding.risk_score.desc()).limit(8)).all()
    return {
        "last_scan_at": last_scan.isoformat() if last_scan else None,
        "assets_total": sum(kinds.values()), "assets_by_kind": kinds,
        "internet_facing": kinds.get("ip", 0) + kinds.get("web", 0), "exposed_services": kinds.get("service", 0),
        "apis": kinds.get("api", 0),
        "confirmed_vulnerabilities": db.scalar(select(func.count()).select_from(Finding).where(
            Finding.vuln_status == "confirmed_vulnerable", Finding.status.in_(OPEN), *f_w)) or 0,
        "potentially_affected": db.scalar(select(func.count()).select_from(Finding).where(
            Finding.vuln_status.in_(("potentially_affected", "needs_verification")), Finding.status.in_(OPEN), *f_w)) or 0,
        "threat_highlights": _highlights(db, tenant_id),
        "open_by_severity": {k: sev.get(k, 0) for k in ("critical", "high", "medium", "low", "info")},
        "unresolved": sum(sev.values()), "critical_high": sev.get("critical", 0) + sev.get("high", 0),
        "new_findings_7d": new_findings, "reopened": reopened, "changes_7d": changes,
        "recent_findings": [{"id": str(f.id), "ref": f"F-{f.number:06d}", "title": f.title, "severity": f.severity,
                             "asset": a.value if a else f.location, "source": f.source_engine, "first_seen": f.first_seen.isoformat(),
                             "status": f.status, "validation": "verified" if f.status == "resolved" else "not_validated"} for f, a in recent],
    }


def _highlights(db, tenant_id: uuid.UUID | None) -> dict:
    """Threat intelligence that is relevant to *this* organization's assets (spec 6.G)."""
    from ...models.intel import Cve, Kev

    f_w = [Finding.tenant_id == tenant_id] if tenant_id else []
    kev_rows = db.execute(select(Finding, Kev).join(Kev, Kev.cve_id == Finding.cve_id)
                          .where(Finding.status.in_(OPEN), *f_w).order_by(Kev.date_added.desc()).limit(6)).all()
    month = utcnow() - timedelta(days=30)
    new_crit = db.execute(select(Finding, Cve).join(Cve, Cve.id == Finding.cve_id)
                          .where(Finding.status.in_(OPEN), Cve.published >= month, Cve.cvss_severity.in_(("CRITICAL", "HIGH")), *f_w)
                          .order_by(Cve.published.desc()).limit(6)).all()
    kev_total = db.scalar(select(func.count()).select_from(Kev)) or 0
    return {
        "kev_affecting_you": [{"finding_id": str(f.id), "cve_id": k.cve_id, "name": k.name, "added": k.date_added.isoformat() if k.date_added else None,
                               "ransomware_use": k.ransomware_use, "vuln_status": f.vuln_status} for f, k in kev_rows],
        "new_critical_cves": [{"finding_id": str(f.id), "cve_id": c.id, "published": c.published.isoformat() if c.published else None,
                               "cvss": float(c.cvss_score) if c.cvss_score is not None else None, "vuln_status": f.vuln_status}
                              for f, c in new_crit],
        "intel_loaded": kev_total > 0,
        **_threat(db, tenant_id),
    }


def _threat(db, tenant_id):
    from .threat import threat_highlights

    return threat_highlights(db, tenant_id)


def _coverage(db, tenant_id: uuid.UUID | None) -> dict[str, str]:
    s_w = [Scan.tenant_id == tenant_id] if tenant_id else []
    done = db.scalar(select(func.count()).select_from(Scan).where(Scan.status == "completed", *s_w)) or 0
    d_w = [Asset.kind == "domain", Asset.attributes.has_key("email_security")] + ([Asset.tenant_id == tenant_id] if tenant_id else [])
    dns = db.scalar(select(func.count()).select_from(Asset).where(*d_w)) or 0
    sw_w = [Asset.kind == "api", Asset.status == "active"] + ([Asset.tenant_id == tenant_id] if tenant_id else [])
    apis = db.scalar(select(func.count()).select_from(Asset).where(*sw_w)) or 0
    from ...models.intel import Software

    sw = db.scalar(select(func.count()).select_from(Software).where(*([Software.tenant_id == tenant_id] if tenant_id else []))) or 0
    return {"asm": "assessed" if done else "no_data", "dns-tls": "assessed" if dns else "no_data",
            "api-security": "assessed" if apis else "no_data", "vulnerability-intel": "assessed" if sw else "no_data"}


def _rating_block(coverage: dict[str, str] | None = None) -> dict:
    coverage = coverage or {}
    comps = [public(m) | {"coverage": coverage.get(m["key"], "not_deployed" if m["status"] == "planned" else "no_data")}
             for m in RATING_COMPONENTS]
    assessed = sum(1 for c in comps if c["coverage"] == "assessed")
    return {
        "score": None, "previous_score": None, "grade": None,
        "coverage_pct": round(100 * sum(c.get("rating_weight", 0) for c in comps if c["coverage"] == "assessed") / 100),
        "confidence": None, "calculated_at": None, "status": "insufficient_coverage",
        "explanation": ("The rating engine is delivered in Phase 6. Until then no score is calculated; "
                        f"{assessed} of {len(comps)} components already have assessment data."),
        "components": comps,
    }


def _rating(db, tenant_id: uuid.UUID) -> dict:
    """Latest rating snapshot for the dashboard (spec 6.A), calculated on first view."""
    from ...models.posture import RatingSnapshot
    from ...posture import engine, rating
    from .posture import latest

    cur, prev = latest(db, tenant_id)
    if cur is None:
        engine.recalculate(tenant_id, "first view")
        cur, prev = latest(db, tenant_id)
    if cur is None:
        return {"status": "insufficient_coverage", "score": None, "modules": [], "reasons": []}
    g, label = rating.grade(cur.score)
    return {
        "status": "ok" if cur.score is not None else "insufficient_coverage",
        "score": cur.score, "grade": g, "grade_label": label, "previous_score": prev.score if prev else None,
        "movement": (cur.score - prev.score) if prev and cur.score is not None and prev.score is not None else None,
        "coverage_pct": cur.coverage_pct, "confidence": cur.confidence, "calculated_at": cur.calculated_at.isoformat(), "cap": cur.cap,
        "raw_score": float(cur.raw_score) if cur.raw_score is not None else None,
        "modules": [{"key": k, "name": v["name"], "weight": v["weight"], "score": v["score"], "coverage_status": v["coverage_status"],
                     "coverage": v["coverage"], "note": v["note"]} for k, v in sorted((cur.modules or {}).items(),
                                                                                  key=lambda kv: [m for m, _ in rating.MODULES].index(kv[0])
                                                                                  if kv[0] in rating.MODULE_NAME else 99)],
        "reasons": [r for r in (cur.reasons or []) if r.get("impact") or r.get("kind") in ("coverage", "baseline", "cap", "weights")][:6],
        "explanation": (f"Score capped at {cur.cap}: only {cur.coverage_pct}% of the rating weight has current assessment data." if cur.cap else
                        "Insufficient assessment coverage to publish a rating (at least 40% of the rating weight must be assessed)."
                        if cur.score is None else "Measured from current findings and validated outcomes across assessed modules."),
    }


def _improvement(db, tenant_id: uuid.UUID) -> dict:
    """Dashboard section H: progress, highest-priority actions, overdue, estimated opportunity, gaps."""
    from datetime import datetime, timezone

    from ...models.posture import ImprovementItem

    items = db.scalars(select(ImprovementItem).where(ImprovementItem.tenant_id == tenant_id)).all()
    now = datetime.now(timezone.utc)
    open_ = [i for i in items if i.status in ("open", "in_progress")]
    recent = [i for i in items if i.status != "done" or (i.completed_at and (now - i.completed_at).days <= 90)]
    done = [i for i in recent if i.status == "done"]
    top = sorted(open_, key=lambda i: -i.priority)[:5]
    return {
        "open": len(open_), "overdue": sum(1 for i in open_ if i.due_at < now), "completed_90d": len(done),
        "progress_pct": round(100 * len(done) / len(recent)) if recent else None,
        "estimated_opportunity": round(sum(float(i.est_impact or 0) for i in open_ if i.kind == "finding"), 1),
        "top": [{"id": str(i.id), "ref": f"REC-{i.number:05d}", "title": i.title, "horizon": i.horizon, "kind": i.kind,
                 "est_impact": float(i.est_impact) if i.est_impact is not None else None, "overdue": i.due_at < now} for i in top],
    }


@router.get("")
def overview(request: Request, tenant_id: uuid.UUID | None = None, ctx: AuthContext = Depends(require(P.OVERVIEW_READ))) -> dict:
    target = resolve_tenant_filter(ctx, tenant_id, request)
    with tx(ctx) as db:
        if target is None:  # superadmin, platform-wide view
            t = db.execute(select(
                func.count(), func.sum(case((Tenant.status == "active", 1), else_=0)),
                func.sum(case((Tenant.status == "suspended", 1), else_=0)),
            ).select_from(Tenant)).one()
            return {
                "scope": "platform",
                "tenants": {"total": t[0], "active": int(t[1] or 0), "suspended": int(t[2] or 0)},
                "identity_posture": _identity_posture(db, None),
                "recent_activity": _recent_activity(db, None),
                "security_rating": _platform_ratings(db),
                "exposure": _exposure(db, None),
            }
        tenant = db.get(Tenant, target)
        if tenant is None:
            raise HTTPException(404, detail={"code": "not_found", "message": "Organization not found."})
        if ctx.is_superadmin:
            audit.record(db, actor_of(ctx, request), "platform.cross_tenant_access", tenant_id=tenant.id,
                         target_type="overview", target_id=tenant.id)
        can_audit = has_permission(ctx.role, P.AUDIT_READ)
        return {
            "scope": "tenant",
            "tenant": {"id": str(tenant.id), "name": tenant.name, "industry": tenant.industry, "country": tenant.country},
            "security_rating": _rating(db, tenant.id),
            "improvement": _improvement(db, tenant.id),
            "exposure": _exposure(db, tenant.id),
            "identity_posture": _identity_posture(db, tenant.id) if has_permission(ctx.role, P.USERS_READ) else None,
            "recent_activity": _recent_activity(db, tenant.id) if can_audit else None,
        }


def _platform_ratings(db) -> dict:
    """Superadmin view: ratings are per organization; show each organization's latest rating."""
    from ...models.posture import RatingSnapshot

    rows = db.execute(text("""
        SELECT DISTINCT ON (s.tenant_id) t.id, t.name, s.score, s.grade, s.coverage_pct, s.calculated_at
        FROM rating_snapshots s JOIN tenants t ON t.id = s.tenant_id
        ORDER BY s.tenant_id, s.calculated_at DESC""")).all()
    return {"status": "platform", "score": None, "modules": [], "reasons": [],
            "explanation": "Security ratings are calculated per organization.",
            "organizations": [{"id": str(i), "name": n, "score": sc, "grade": g, "coverage_pct": c, "calculated_at": at.isoformat()}
                              for i, n, sc, g, c, at in rows]}
