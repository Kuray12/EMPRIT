"""Finding normalisation, de-duplication and lifecycle.

De-duplication key: sha256(tenant | rule | location). The same issue reported by several scans or
engines updates one finding and keeps every evidence record.

Lifecycle applied by scans:
  fail  + no finding                  -> create (open)
  fail  + resolved                    -> reopened (regression)
  fail  + accepted_risk past expiry   -> open (acceptance expired)
  pass  + open/in_progress/reopened/pending_validation/unable_to_verify -> resolved,
        with the fresh passing evidence (the check ran to completion and the issue is absent)
  accepted_risk / false_positive are analyst decisions and are not changed by a pass.
"""
from __future__ import annotations

import hashlib
import uuid
from datetime import datetime, timezone

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from ..models.asm import Evidence, Finding, FindingEvent
from .checks import Observation, evidence_hash
from .rules import RULES, risk_score

ACTIVE = {"open", "in_progress", "reopened", "pending_validation", "unable_to_verify"}


def dedupe_key(tenant_id: uuid.UUID, rule_id: str, location: str) -> str:
    return hashlib.sha256(f"{tenant_id}|{rule_id}|{location}".encode()).hexdigest()


def apply_observations(
    db: Session, tenant_id: uuid.UUID, scan_id: uuid.UUID | None, observations: list[Observation],
    asset_ids: dict[tuple[str, str], uuid.UUID], *, source_engine: str = "emprit-asm",
) -> dict[str, int]:
    counts = {"new": 0, "reopened": 0, "resolved": 0, "still_open": 0, "evidence": 0}
    now = datetime.now(timezone.utc)
    from ..revalidation.sla import policy_for

    sla = policy_for(db, tenant_id)
    seen: set[str] = set()
    for ob in observations:
        rule = RULES.get(ob.rule_id)
        meta = ob.meta
        if rule is None and meta is None:
            continue
        rule_key = rule.id if rule else ob.rule_id
        key = dedupe_key(tenant_id, rule_key, ob.location)
        if key in seen:  # same rule+location twice in one scan (e.g. several IPs): first wins
            continue
        seen.add(key)
        finding = db.scalar(select(Finding).where(Finding.tenant_id == tenant_id, Finding.dedupe_key == key).with_for_update())

        if ob.outcome == "pass":
            if finding is None or finding.status not in ACTIVE:
                continue
            if (finding.vuln_status == "confirmed_vulnerable" or finding.source_engine == "nuclei") and ob.evidence_kind != "nuclei":
                # weaker (version-only) evidence never resolves a vulnerability confirmed by an active
                # check; only the same active check (or targeted revalidation) can close it
                continue
            ev = _evidence(db, tenant_id, scan_id, finding.id, ob, "pass")
            counts["evidence"] += 1
            before = finding.status
            finding.status, finding.resolved_at, finding.latest_evidence_id = "resolved", now, ev.id
            if finding.cve_id:
                finding.vuln_status = "fixed_verified"
            finding.status_reason = "Verified fixed: the check ran to completion and the issue was not present."
            db.add(FindingEvent(tenant_id=tenant_id, finding_id=finding.id, kind="verified_fixed", from_status=before,
                                to_status="resolved", scan_id=scan_id, evidence_id=ev.id,
                                note="Issue absent on re-check; resolution backed by fresh evidence."))
            counts["resolved"] += 1
            _emit(db, tenant_id, "finding.resolved", finding, "Verified fixed by a scan re-check.")
            continue

        asset_id = asset_ids.get((ob.asset_kind, ob.asset_value))
        if finding is None:
            if rule is not None:
                content = {"title": rule.title, "category": rule.category, "severity": rule.severity,
                           "confidence": rule.confidence, "risk_score": risk_score(rule)}
            else:
                content = {k: meta[k] for k in ("title", "category", "severity", "confidence", "risk_score")}
            finding = Finding(
                tenant_id=tenant_id, dedupe_key=key, rule_id=rule_key, asset_id=asset_id, location=ob.location[:1024],
                title=content["title"][:300], category=content["category"], severity=content["severity"],
                confidence=content["confidence"], risk_score=content["risk_score"], status="open",
                source_engine=(meta or {}).get("source_engine", source_engine), first_seen=now, last_seen=now,
                last_scan_id=scan_id,
            )
            _apply_meta(finding, meta)
            finding.due_at = sla.due(finding.severity, now, kev=bool(((meta or {}).get("details") or {}).get("kev")))
            db.add(finding)
            db.flush()
            ev = _evidence(db, tenant_id, scan_id, finding.id, ob, "fail")
            finding.latest_evidence_id = ev.id
            db.add(FindingEvent(tenant_id=tenant_id, finding_id=finding.id, kind="detected", to_status="open",
                                scan_id=scan_id, evidence_id=ev.id))
            counts["new"] += 1
            counts["evidence"] += 1
            if finding.severity in ("critical", "high"):
                _emit(db, tenant_id, "brand.alert" if finding.rule_id == "brand.lookalike_domain" and finding.severity == "high"
                      else "ransomware.claim" if finding.rule_id == "ransomware.leak_site_claim" else "finding.created", finding)
            continue

        finding.last_seen, finding.last_scan_id = now, scan_id
        if meta:
            _apply_meta(finding, meta, update_content=True)
        if asset_id and finding.asset_id is None:
            finding.asset_id = asset_id
        latest = db.get(Evidence, finding.latest_evidence_id) if finding.latest_evidence_id else None
        if latest is None or latest.sha256 != evidence_hash(ob.evidence) or latest.outcome != "fail":
            ev = _evidence(db, tenant_id, scan_id, finding.id, ob, "fail")
            finding.latest_evidence_id = ev.id
            counts["evidence"] += 1
        if finding.status == "resolved":
            db.add(FindingEvent(tenant_id=tenant_id, finding_id=finding.id, kind="regressed", from_status="resolved",
                                to_status="reopened", scan_id=scan_id, evidence_id=finding.latest_evidence_id,
                                note="Issue detected again after it was verified fixed."))
            finding.status, finding.resolved_at, finding.status_reason = "reopened", None, "Regression detected by scan."
            counts["reopened"] += 1
            _emit(db, tenant_id, "finding.reopened", finding, "Issue detected again after it was verified fixed.")
        elif finding.status == "accepted_risk" and finding.accepted_until and finding.accepted_until < now:
            db.add(FindingEvent(tenant_id=tenant_id, finding_id=finding.id, kind="acceptance_expired",
                                from_status="accepted_risk", to_status="open", scan_id=scan_id))
            finding.status, finding.status_reason = "open", "Risk acceptance expired."
            counts["reopened"] += 1
        elif finding.status in ACTIVE:
            counts["still_open"] += 1
    return counts


def _emit(db, tenant_id, kind: str, f: Finding, note: str | None = None) -> None:
    from ..integrations.events import emit

    emit(db, tenant_id, kind, {"finding": f"F-{f.number:06d}" if f.number else None, "title": f.title, "severity": f.severity,
                               "location": f.location.split("#")[0], "rule": f.rule_id, "cve": f.cve_id,
                               "summary": f"{f.severity.upper()}: {f.title} — {f.location.split('#')[0]}" + (f". {note}" if note else "")})


STATUS_STRENGTH = {"needs_verification": 1, "potentially_affected": 2, "confirmed_vulnerable": 3}


def _apply_meta(finding: Finding, meta: dict | None, *, update_content: bool = False) -> None:
    """Copy dynamic content onto a finding. Evidence strength never silently decreases: a finding
    confirmed by an active check stays confirmed when later version evidence is weaker."""
    if not meta:
        return
    if update_content:
        for k in ("title", "severity", "confidence", "risk_score"):
            if k in meta and not (k in ("confidence",) and STATUS_STRENGTH.get(finding.vuln_status or "", 0) > STATUS_STRENGTH.get(meta.get("vuln_status", ""), 0)):
                setattr(finding, k, meta[k] if k != "title" else meta[k][:300])
    for k in ("cve_id", "priority", "priority_factors", "details"):
        if k in meta:
            setattr(finding, k, meta[k])
    new_status = meta.get("vuln_status")
    if new_status and STATUS_STRENGTH.get(new_status, 0) >= STATUS_STRENGTH.get(finding.vuln_status or "", 0):
        stronger = STATUS_STRENGTH.get(new_status, 0) > STATUS_STRENGTH.get(finding.vuln_status or "", 0)
        finding.vuln_status = new_status
        if stronger and meta.get("source_engine"):
            # the stronger evidence's engine decides how the finding is revalidated
            finding.source_engine = meta["source_engine"]


def _evidence(db: Session, tenant_id, scan_id, finding_id, ob: Observation, outcome: str) -> Evidence:
    ev = Evidence(tenant_id=tenant_id, scan_id=scan_id, finding_id=finding_id, kind=ob.evidence_kind, outcome=outcome,
                  data=ob.evidence, sha256=evidence_hash(ob.evidence))
    db.add(ev)
    db.flush()
    return ev


def recompute_asset_risk(db: Session, tenant_id: uuid.UUID) -> None:
    """Asset risk (0-100, higher = worse) = highest open finding risk + 3 per additional open finding
    (capped at +20). Assets without open findings get 0. Explainable and recomputed after every scan
    and triage change."""
    db.execute(text("""
        UPDATE assets a SET risk_score = COALESCE(sub.score, 0)
        FROM (SELECT x.id, s.score FROM assets x LEFT JOIN (
                SELECT asset_id, LEAST(100, MAX(risk_score) + LEAST(20, 3 * (COUNT(*) - 1))) AS score
                FROM findings WHERE tenant_id = :t AND asset_id IS NOT NULL AND status = ANY(:open)
                GROUP BY asset_id) s ON s.asset_id = x.id
              WHERE x.tenant_id = :t) sub
        WHERE a.id = sub.id AND a.risk_score IS DISTINCT FROM COALESCE(sub.score, 0)
    """), {"t": tenant_id, "open": list(ACTIVE)})
