"""Universal finding management (Phase 2 scope: ASM findings, triage workflow, notes).

Resolution is evidence-driven: a finding becomes Resolved only when a check re-runs to completion
and the issue is absent (a scan, or a targeted Resolve & Revalidate — see routes.validation). Users cannot set
'resolved' directly."""
from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import case, func, select

from ... import audit
from ...auth.deps import actor_of, require, resolve_tenant_filter, tx
from ...auth.sessions import AuthContext, utcnow
from ...models import Tenant, User
from ...models.asm import Asset, Evidence, Finding, FindingEvent
from ...permissions import P, has_permission
from ...scanning.findings_engine import recompute_asset_risk
from ...revalidation.registry import validator_key_for
from ...scanning.rules import RULES, public as rule_public

router = APIRouter(prefix="/api/v1/findings", tags=["findings"])

SEV_ORDER = case({"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}, value=Finding.severity)
OPEN = ("open", "in_progress", "reopened", "pending_validation", "unable_to_verify")


class StatusIn(BaseModel):
    status: Literal["open", "in_progress", "accepted_risk", "false_positive"]
    reason: str | None = Field(default=None, max_length=2000)
    accepted_until: datetime | None = None


class NoteIn(BaseModel):
    note: str = Field(min_length=1, max_length=4000)


def finding_public(f: Finding, asset: Asset | None = None, tenant_name: str | None = None) -> dict:
    return {
        "id": str(f.id), "number": f.number, "ref": f"F-{f.number:06d}", "tenant_id": str(f.tenant_id), "tenant_name": tenant_name,
        "rule_id": f.rule_id, "title": f.title, "category": f.category, "severity": f.severity, "confidence": f.confidence,
        "risk_score": f.risk_score, "status": f.status, "location": f.location, "source_engine": f.source_engine,
        "asset": {"id": str(asset.id), "kind": asset.kind, "value": asset.value} if asset else None,
        "first_seen": f.first_seen.isoformat(), "last_seen": f.last_seen.isoformat(),
        "resolved_at": f.resolved_at.isoformat() if f.resolved_at else None, "status_reason": f.status_reason,
        "accepted_until": f.accepted_until.isoformat() if f.accepted_until else None,
        "validator": validator_key_for(f.rule_id, cve_id=f.cve_id, source_engine=f.source_engine),
        "cve_id": f.cve_id, "vuln_status": f.vuln_status, "priority": f.priority,
        "due_at": f.due_at.isoformat() if f.due_at else None, "owner_user_id": str(f.owner_user_id) if f.owner_user_id else None,
        "owner_team": f.owner_team, "last_validated_at": f.last_validated_at.isoformat() if f.last_validated_at else None,
        "sla_state": _sla_state(f),
    }


def _sla_state(f: Finding) -> str | None:
    from ...api.routes.validation import sla_state

    return sla_state(f, utcnow())


STATUS_TEXT = {
    "potentially_affected": "The identified version falls inside an affected range published by NVD. Version evidence alone does not prove exploitability: configuration, enabled modules and vendor patches matter.",
    "needs_verification": "The product was identified but the evidence is weak: either no version is exposed, or the version string comes from a distribution package that may include back-ported fixes.",
    "confirmed_vulnerable": "A non-destructive active check (Nuclei template) reproduced the vulnerable behaviour on this asset.",
    "fixed_verified": "A later check showed a version outside every affected range.",
}


def dynamic_guidance(db, f: Finding) -> dict | None:
    """Guidance for findings whose content comes from intelligence data rather than the static catalogue."""
    from ...models.intel import Cve, Kev

    d = f.details or {}
    if f.cve_id:
        cve = db.get(Cve, f.cve_id)
        kev = db.get(Kev, f.cve_id)
        product = d.get("product") or "the affected product"
        refs = [r["url"] for r in (cve.references if cve else []) if r.get("url")][:12]
        remediation = (f"Upgrade {product} to a release outside the affected range ({d.get('affected_range')}), following the vendor advisory."
                       if d.get("affected_range") not in (None, "version unknown", "verified by active check")
                       else f"Apply the vendor fix for {f.cve_id} to {product}.")
        if kev and kev.required_action:
            remediation += f" CISA KEV required action: {kev.required_action}"
        verification = ["Re-scan the asset and confirm the exposed version is outside the affected range, or that the active check no longer matches."]
        if f.vuln_status == "needs_verification":
            verification.insert(0, "Confirm the exact installed package version and whether the distribution has back-ported the fix (check the vendor/distro security tracker).")
        return {
            "description": (cve.description if cve else None) or f.title,
            "why": STATUS_TEXT.get(f.vuln_status or "", ""),
            "attack_scenario": ("This CVE is in the CISA Known Exploited Vulnerabilities catalogue: it is actively exploited in the wild." if kev
                                else "Attackers scan for exposed versions of this software and use public exploits where available."),
            "impact": f"CVSS {cve.cvss_score} ({cve.cvss_severity}) {cve.cvss_vector or ''}".strip() if cve and cve.cvss_score is not None else "See the CVE description.",
            "remediation": remediation,
            "quick_fix": "Restrict exposure of the service (firewall / allow-list) until it is patched." ,
            "permanent_fix": "Patch to a fixed version and keep the product under a patch-management SLA.",
            "config_example": None, "verification": verification, "references": refs or [f"https://nvd.nist.gov/vuln/detail/{f.cve_id}"],
            "validator": "cve.version" if f.source_engine != "nuclei" else "nuclei.template",
        }
    if f.source_engine == "nuclei":
        return {"description": d.get("description") or f.title, "why": "Detected by a curated, non-destructive Nuclei template.",
                "attack_scenario": "See the template description and references.", "impact": f"Template severity: {f.severity}.",
                "remediation": d.get("remediation") or "Apply the remediation in the referenced advisories.",
                "quick_fix": "Restrict access to the affected path or service.", "permanent_fix": "Fix the underlying misconfiguration or vulnerability.",
                "config_example": None, "verification": ["Re-run a Vulnerability Assessment and confirm the template no longer matches."],
                "references": d.get("references") or [], "validator": "nuclei.template"}
    if f.rule_id == "brand.lookalike_domain":
        from ...models.threat import BrandDomain
        from ...threat.brand import takedown_recommendation

        row = db.get(BrandDomain, uuid.UUID(d["brand_domain_id"])) if d.get("brand_domain_id") else None
        steps = takedown_recommendation(row) if row else []
        factors = "; ".join(x["factor"] for x in d.get("risk_factors") or [] if x.get("points", 0) > 0)
        return {"description": f"{d.get('domain')} is a look-alike of your brand '{d.get('keyword')}' ({d.get('technique')}, "
                               f"{d.get('similarity')}% similar). Risk factors: {factors or 'similarity only'}.",
                "why": "Look-alike domains are used for phishing, credential theft, invoice fraud and malware delivery against your staff and customers.",
                "attack_scenario": "An attacker sends email from the look-alike domain or links to a cloned login page, and victims hand over credentials or payments.",
                "impact": "Credential theft, fraud, reputational damage.",
                "remediation": "Investigate the domain in Brand Monitoring, then request a take-down when it is abusive.",
                "quick_fix": "Block the domain at the mail gateway, web proxy and DNS resolver; warn users.",
                "permanent_fix": " ".join(steps[1:3]) if steps else "Request a take-down from the registrar and hosting provider.",
                "config_example": None,
                "verification": ["The finding is resolved automatically when the domain no longer exists in DNS (NXDOMAIN).",
                                 "Resolve & Revalidate re-checks DNS and the web page on demand."],
                "references": ["https://www.icann.org/resources/pages/abuse-2014-01-29-en", "https://safebrowsing.google.com/safebrowsing/report_phish/"],
                "validator": "brand.lookalike"}
    if f.rule_id == "ransomware.leak_site_claim":
        return {"description": f"The ransomware group {d.get('group')} published a claim naming '{d.get('victim')}' "
                               f"(matched by {str(d.get('match_basis', '')).replace('_', ' ')}) on {str(d.get('claimed_at') or '')[:10]}.",
                "why": "Leak-site posts are extortion claims. They are sometimes false, recycled or about a similarly named organization, "
                       "but a genuine claim means data may already have been stolen.",
                "attack_scenario": "Ransomware groups publish victims who do not pay, then release stolen data.",
                "impact": "Possible data theft and extortion; regulatory notification duties may apply if confirmed.",
                "remediation": "Engage incident response to verify the claim: review logs for intrusion indicators, check for "
                               "exfiltration, and contact your legal / data-protection team.",
                "quick_fix": "Do not contact the group. Preserve evidence and start your incident-response procedure.",
                "permanent_fix": "If confirmed, follow the incident-response plan (containment, eradication, notification). If not, "
                                 "record the outcome as a false positive with the reasoning.",
                "config_example": None,
                "verification": ["A leak-site claim cannot be validated technically. Record the investigation outcome: false positive "
                                 "(not your organization / no compromise) or accepted risk with incident reference."],
                "references": [u for u in [d.get("source_url"), "https://www.cisa.gov/stopransomware"] if u],
                "validator": "ransomware.listing"}
    return None


@router.get("")
def list_findings(
    request: Request, tenant_id: uuid.UUID | None = None,
    severity: str | None = Query(default=None, max_length=60), status: str | None = Query(default=None, max_length=200),
    category: str | None = Query(default=None, max_length=32), asset_id: uuid.UUID | None = None,
    module: str | None = Query(default=None, max_length=40),
    q: str | None = Query(default=None, max_length=200),
    sort: str = Query(default="risk", pattern="^(risk|newest|last_seen)$"),
    limit: int = Query(default=50, ge=1, le=200), offset: int = Query(default=0, ge=0),
    ctx: AuthContext = Depends(require(P.FINDINGS_READ)),
) -> dict:
    tf = resolve_tenant_filter(ctx, tenant_id, request)
    with tx(ctx) as db:
        stmt = select(Finding, Asset, Tenant.name).outerjoin(Asset, Asset.id == Finding.asset_id).join(Tenant, Tenant.id == Finding.tenant_id)
        if tf:
            stmt = stmt.where(Finding.tenant_id == tf)
        if severity:
            stmt = stmt.where(Finding.severity.in_(severity.split(",")))
        if status == "active":
            stmt = stmt.where(Finding.status.in_(OPEN))
        elif status:
            stmt = stmt.where(Finding.status.in_(status.split(",")))
        if category:
            stmt = stmt.where(Finding.category == category)
        if module:
            cats = {"api-security": ["api"], "dns-tls": ["dns", "email", "tls"], "brand": ["brand"], "ransomware": ["ransomware"]}
            if module == "vulnerability-intel":
                stmt = stmt.where((Finding.category == "vulnerability") | (Finding.source_engine == "nuclei") | Finding.cve_id.is_not(None))
            elif module in cats:
                stmt = stmt.where(Finding.category.in_(cats[module]))
            elif module == "asm":
                stmt = stmt.where(Finding.category.not_in(["api", "dns", "email", "tls", "brand", "ransomware", "vulnerability"]),
                                  Finding.source_engine != "nuclei", Finding.cve_id.is_(None))
        if asset_id:
            stmt = stmt.where(Finding.asset_id == asset_id)
        if q:
            stmt = stmt.where(Finding.title.ilike(f"%{q}%") | Finding.location.ilike(f"%{q}%"))
        total = db.scalar(select(func.count()).select_from(stmt.subquery()))
        order = {"risk": (func.coalesce(Finding.priority, Finding.risk_score).desc(), SEV_ORDER.desc(), Finding.number.desc()),
                 "newest": (Finding.first_seen.desc(),), "last_seen": (Finding.last_seen.desc(),)}[sort]
        rows = db.execute(stmt.order_by(*order).limit(limit).offset(offset)).all()
        return {"items": [finding_public(f, a, n) for f, a, n in rows], "total": total}


@router.get("/summary")
def summary(request: Request, tenant_id: uuid.UUID | None = None, ctx: AuthContext = Depends(require(P.FINDINGS_READ))) -> dict:
    tf = resolve_tenant_filter(ctx, tenant_id, request)
    with tx(ctx) as db:
        w = [Finding.tenant_id == tf] if tf else []
        by_sev = dict(db.execute(select(Finding.severity, func.count()).where(Finding.status.in_(OPEN), *w).group_by(Finding.severity)).all())
        by_status = dict(db.execute(select(Finding.status, func.count()).where(*w).group_by(Finding.status)).all())
        by_cat = dict(db.execute(select(Finding.category, func.count()).where(Finding.status.in_(OPEN), *w).group_by(Finding.category)).all())
        return {"open_by_severity": by_sev, "by_status": by_status, "open_by_category": by_cat}


@router.get("/{finding_id}")
def get_finding(finding_id: uuid.UUID, ctx: AuthContext = Depends(require(P.FINDINGS_READ))) -> dict:
    with tx(ctx) as db:
        f = db.get(Finding, finding_id)
        if f is None:
            raise HTTPException(404, detail={"code": "not_found", "message": "Finding not found."})
        asset = db.get(Asset, f.asset_id) if f.asset_id else None
        events = db.execute(select(FindingEvent, User.email).outerjoin(User, User.id == FindingEvent.actor_user_id)
                            .where(FindingEvent.finding_id == f.id).order_by(FindingEvent.id)).all()
        evidence = db.scalars(select(Evidence).where(Evidence.finding_id == f.id).order_by(Evidence.captured_at.desc()).limit(20)).all()
        rule = RULES.get(f.rule_id)
        guidance = rule_public(rule) if rule else dynamic_guidance(db, f)
        return {
            **finding_public(f, asset),
            "rule": guidance,
            "vuln_status": f.vuln_status, "cve_id": f.cve_id, "priority": f.priority, "priority_factors": f.priority_factors,
            "details": f.details,
            "evidence": [{"id": str(e.id), "captured_at": e.captured_at.isoformat(), "kind": e.kind, "outcome": e.outcome,
                          "data": e.data, "sha256": e.sha256, "latest": e.id == f.latest_evidence_id} for e in evidence],
            "history": [{"at": e.at.isoformat(), "kind": e.kind, "from_status": e.from_status, "to_status": e.to_status,
                         "note": e.note, "actor": email, "scan_id": str(e.scan_id) if e.scan_id else None} for e, email in events],
        }


@router.post("/{finding_id}/status")
def set_status(finding_id: uuid.UUID, body: StatusIn, request: Request, ctx: AuthContext = Depends(require(P.FINDINGS_NOTE))) -> dict:
    # Analysts may move a finding between open and in_progress; risk acceptance and false-positive
    # decisions belong to administrators.
    if body.status in ("accepted_risk", "false_positive") and not has_permission(ctx.role, P.FINDINGS_MANAGE):
        raise HTTPException(403, detail={"code": "forbidden", "message": "Only administrators can accept risk or mark false positives."})
    if body.status in ("accepted_risk", "false_positive") and not (body.reason and len(body.reason.strip()) >= 10):
        raise HTTPException(422, detail={"code": "reason_required", "message": "Give a justification of at least 10 characters."})
    if body.status == "accepted_risk" and (body.accepted_until is None or body.accepted_until <= utcnow()):
        raise HTTPException(422, detail={"code": "expiry_required", "message": "Risk acceptance needs a future review date."})
    with tx(ctx) as db:
        f = db.get(Finding, finding_id, with_for_update=True)
        if f is None:
            raise HTTPException(404, detail={"code": "not_found", "message": "Finding not found."})
        if f.status == "resolved":
            raise HTTPException(409, detail={"code": "invalid_state", "message": "Resolved findings reopen automatically if the issue is detected again."})
        before = f.status
        if before == body.status:
            return finding_public(f)
        f.status = body.status
        f.status_reason = body.reason.strip() if body.reason else None
        f.accepted_until = body.accepted_until if body.status == "accepted_risk" else None
        db.add(FindingEvent(tenant_id=f.tenant_id, finding_id=f.id, actor_user_id=ctx.user_id, kind="status_changed",
                            from_status=before, to_status=body.status, note=f.status_reason))
        db.flush()
        recompute_asset_risk(db, f.tenant_id)
        audit.record(db, actor_of(ctx, request), "finding.status_changed", tenant_id=f.tenant_id, target_type="finding",
                     target_id=f.id, before={"status": before}, after={"status": body.status},
                     metadata={"reason": f.status_reason, "accepted_until": body.accepted_until})
        out, tid = finding_public(f), f.tenant_id
    from ...posture.engine import safe_recalculate

    safe_recalculate(tid, "triage")
    return out


@router.post("/{finding_id}/notes", status_code=201)
def add_note(finding_id: uuid.UUID, body: NoteIn, request: Request, ctx: AuthContext = Depends(require(P.FINDINGS_NOTE))) -> dict:
    with tx(ctx) as db:
        f = db.get(Finding, finding_id)
        if f is None:
            raise HTTPException(404, detail={"code": "not_found", "message": "Finding not found."})
        db.add(FindingEvent(tenant_id=f.tenant_id, finding_id=f.id, actor_user_id=ctx.user_id, kind="note", note=body.note.strip()))
        audit.record(db, actor_of(ctx, request), "finding.note_added", tenant_id=f.tenant_id, target_type="finding", target_id=f.id)
    return {"status": "added"}
