"""Recalculation: compute the rating, store a snapshot when something changed (or once a day for the
trend), explain the change against the previous snapshot, and refresh the improvement plan."""
from __future__ import annotations

import logging
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from ..db import scoped_tx, system_tx
from ..models import Tenant
from ..models.asm import Finding
from ..models.posture import RatingSnapshot
from . import plan, rating

log = logging.getLogger("emprit.rating")


def _changed(prev: RatingSnapshot | None, cur: dict) -> bool:
    if prev is None:
        return True
    if prev.score != cur["score"] or prev.coverage_pct != cur["coverage_pct"] or prev.confidence != cur["confidence"]:
        return True
    pm = {k: v.get("score") for k, v in (prev.modules or {}).items()}
    cm = {k: v.get("score") for k, v in cur["modules"].items()}
    if pm != cm:
        return True
    return datetime.now(timezone.utc) - prev.calculated_at > timedelta(hours=20)


def reasons(db, prev: RatingSnapshot | None, cur: dict, weights_changed: bool) -> list[dict]:
    """Explain the change from the previous snapshot: per finding (new, verified fixed, reopened, changed)
    and per module coverage, with the approximate effect on the overall score."""
    if prev is None:
        return [{"kind": "baseline", "text": "First rating calculation for this organization.", "impact": None}]
    out: list[dict] = []
    if weights_changed:
        out.append({"kind": "weights", "text": "Module weights were changed by a platform administrator.", "impact": None})
    pm, cm = prev.modules or {}, cur["modules"]
    for k, m in cm.items():
        a, b = pm.get(k, {}), m
        if a.get("coverage_status") != b.get("coverage_status"):
            out.append({"kind": "coverage", "module": k,
                        "text": f"{b['name']}: coverage {a.get('coverage_status', 'none')} → {b['coverage_status']}. {b['note']}", "impact": None})
    prev_c = {(c["module"], c["finding_id"], c.get("reason")): c for c in prev.contributions or [] if c.get("finding_id")}
    cur_c = {(c["module"], c["finding_id"], c.get("reason")): c for c in cur["contributions"] if c.get("finding_id")}
    gone = [prev_c[k] for k in prev_c.keys() - cur_c.keys()]
    new = [cur_c[k] for k in cur_c.keys() - prev_c.keys()]
    ids = {c["finding_id"] for c in gone + new}
    status = {str(i): s for i, s in db.execute(select(Finding.id, Finding.status).where(Finding.id.in_([uuid.UUID(x) for x in ids]))).all()} if ids else {}
    for c in sorted(gone, key=lambda x: -x["impact"])[:15]:
        s = status.get(c["finding_id"])
        kind, verb = (("verified_fixed", "Verified fixed") if s == "resolved" else ("false_positive", "Marked false positive")
                      if s == "false_positive" else ("removed", "No longer counted"))
        out.append({"kind": kind, "module": c["module"], "finding_id": c["finding_id"],
                    "text": f"{verb}: {c['title']}", "impact": round(c["impact"], 1)})
    for c in sorted(new, key=lambda x: -x["impact"])[:15]:
        kind = "reopened" if c.get("status") == "reopened" else "new_issue"
        out.append({"kind": kind, "module": c["module"], "finding_id": c["finding_id"],
                    "text": f"{'Reopened' if kind == 'reopened' else 'New'}: {c['title']}", "impact": -round(c["impact"], 1)})
    for k in prev_c.keys() & cur_c.keys():
        a, b = prev_c[k], cur_c[k]
        if abs((a.get("penalty") or 0) - (b.get("penalty") or 0)) >= 1 and len(out) < 40:
            out.append({"kind": "changed", "module": b["module"], "finding_id": b["finding_id"],
                        "text": f"Risk changed ({a.get('severity')} → {b.get('severity')}, evidence or triage): {b['title']}",
                        "impact": round(a["impact"] - b["impact"], 1)})
    if cur.get("cap") and not prev.cap:
        out.append({"kind": "cap", "text": f"Score capped at {cur['cap']} because only {cur['coverage_pct']}% of the rating weight is assessed.", "impact": None})
    return out


def recalculate(tenant_id: uuid.UUID, trigger: str = "scheduled") -> RatingSnapshot | None:
    with scoped_tx("tenant", tenant_id) as db:
        weights = rating.weights_of(db)
        inp = rating.load_inputs(db, tenant_id)
        cur = rating.calculate(inp, weights)
        prev = db.scalar(select(RatingSnapshot).where(RatingSnapshot.tenant_id == tenant_id)
                         .order_by(RatingSnapshot.calculated_at.desc()).limit(1))
        plan.refresh(db, tenant_id, inp, weights, cur)
        if not _changed(prev, cur) and (prev is None or prev.weights == weights):
            return prev
        snap = RatingSnapshot(
            tenant_id=tenant_id, trigger=trigger[:40], score=cur["score"], grade=cur["grade"], raw_score=cur["raw_score"],
            cap=cur["cap"], coverage_pct=cur["coverage_pct"], confidence=cur["confidence"], modules=cur["modules"],
            contributions=cur["contributions"][:300], breakdown=cur["breakdown"], weights=weights,
            reasons=reasons(db, prev, cur, bool(prev and prev.weights != weights)),
        )
        db.add(snap)
        db.flush()
        if prev is not None and snap.score is not None and prev.score is not None and (abs(snap.score - prev.score) >= 3 or snap.grade != prev.grade):
            from ..integrations.events import emit

            emit(db, tenant_id, "rating.changed", {"score": snap.score, "previous": prev.score, "grade": snap.grade, "previous_grade": prev.grade,
                                                   "summary": f"Security rating {prev.score} → {snap.score} ({snap.grade})",
                                                   "reasons": [r["text"] for r in snap.reasons if r.get("impact")][:5]})
        db.expunge(snap)
        return snap


def recalculate_all(trigger: str = "scheduled") -> int:
    with system_tx() as db:
        ids = db.scalars(select(Tenant.id).where(Tenant.status == "active")).all()
    n = 0
    for tid in ids:
        try:
            recalculate(tid, trigger)
            n += 1
        except Exception:  # noqa: BLE001 - one tenant must not stop the others
            log.exception("rating recalculation failed for %s", tid)
    return n


def safe_recalculate(tenant_id: uuid.UUID, trigger: str) -> None:
    """Best-effort hook after scans, validations and triage; the scheduled job is the safety net."""
    try:
        recalculate(tenant_id, trigger)
    except Exception:  # noqa: BLE001
        log.exception("rating recalculation after %s failed", trigger)
