"""Phase 6 API: security rating, history, configurable weights, improvement plan."""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import select, text

from ... import audit, ratelimit
from ...auth.deps import actor_of, require, tenant_for_write, tx
from ...auth.sessions import AuthContext
from ...models.asm import Finding
from ...models.posture import ImprovementItem, RatingConfig, RatingSnapshot
from ...permissions import P
from ...posture import engine, plan, rating
from ...revalidation import engine as reval

router = APIRouter(prefix="/api/v1", tags=["posture"])


def snapshot_public(s: RatingSnapshot | None, prev: RatingSnapshot | None = None, *, full: bool = True) -> dict | None:
    if s is None:
        return None
    g, label = rating.grade(s.score)
    out = {"id": s.id, "calculated_at": s.calculated_at.isoformat(), "trigger": s.trigger, "score": s.score, "grade": g, "grade_label": label,
           "raw_score": float(s.raw_score) if s.raw_score is not None else None, "cap": s.cap, "coverage_pct": s.coverage_pct,
           "confidence": s.confidence}
    if full:
        out |= {"modules": s.modules, "reasons": s.reasons, "breakdown": s.breakdown, "weights": s.weights,
                "top_contributions": (s.contributions or [])[:15]}
        if prev is not None:
            out["previous"] = {"score": prev.score, "grade": rating.grade(prev.score)[0], "calculated_at": prev.calculated_at.isoformat()}
            out["movement"] = (s.score - prev.score) if s.score is not None and prev.score is not None else None
    return out


def latest(db, tid: uuid.UUID) -> tuple[RatingSnapshot | None, RatingSnapshot | None]:
    rows = db.scalars(select(RatingSnapshot).where(RatingSnapshot.tenant_id == tid).order_by(RatingSnapshot.calculated_at.desc()).limit(12)).all()
    if not rows:
        return None, None
    cur = rows[0]
    prev = next((r for r in rows[1:] if r.score != cur.score), rows[1] if len(rows) > 1 else None)
    return cur, prev


@router.get("/rating")
def get_rating(request: Request, tenant_id: uuid.UUID | None = None, ctx: AuthContext = Depends(require(P.RATING_READ))) -> dict:
    tid = tenant_for_write(ctx, tenant_id, request)
    with tx(ctx) as db:
        cur, prev = latest(db, tid)
    if cur is None:
        engine.recalculate(tid, "first view")
        with tx(ctx) as db:
            cur, prev = latest(db, tid)
    with tx(ctx) as db:
        return {"tenant_id": str(tid), **snapshot_public(cur, prev)}


@router.post("/rating/recalculate")
def recalc(request: Request, tenant_id: uuid.UUID | None = None, ctx: AuthContext = Depends(require(P.RATING_READ))) -> dict:
    tid = tenant_for_write(ctx, tenant_id, request)
    ratelimit.enforce(f"rating-recalc:{tid}", 20, 3600)
    engine.recalculate(tid, "manual")
    with tx(ctx) as db:
        cur, prev = latest(db, tid)
        return {"tenant_id": str(tid), **snapshot_public(cur, prev)}


@router.get("/rating/history")
def history(request: Request, tenant_id: uuid.UUID | None = None, days: int = Query(default=30, ge=1, le=730),
            start: datetime | None = None, end: datetime | None = None, ctx: AuthContext = Depends(require(P.RATING_READ))) -> dict:
    tid = tenant_for_write(ctx, tenant_id, request)
    end = end or datetime.now(timezone.utc)
    start = start or end - timedelta(days=days)
    if start >= end:
        raise HTTPException(422, detail={"code": "invalid_range", "message": "Start must be before end."})
    with tx(ctx) as db:
        rows = db.scalars(select(RatingSnapshot).where(RatingSnapshot.tenant_id == tid, RatingSnapshot.calculated_at >= start,
                                                       RatingSnapshot.calculated_at <= end).order_by(RatingSnapshot.calculated_at)).all()
        before = db.scalar(select(RatingSnapshot).where(RatingSnapshot.tenant_id == tid, RatingSnapshot.calculated_at < start)
                           .order_by(RatingSnapshot.calculated_at.desc()).limit(1))
        points = [{"at": r.calculated_at.isoformat(), "score": r.score, "coverage_pct": r.coverage_pct, "grade": r.grade,
                   "modules": {k: v.get("score") for k, v in (r.modules or {}).items()}, "trigger": r.trigger,
                   "reasons": [x for x in (r.reasons or []) if x.get("impact")][:5]} for r in rows]
        return {"start": start.isoformat(), "end": end.isoformat(), "points": points,
                "baseline": snapshot_public(before, full=False)}


class WeightsIn(BaseModel):
    weights: dict[str, float] = Field(min_length=1)


@router.get("/rating/config")
def get_config(ctx: AuthContext = Depends(require(P.RATING_READ))) -> dict:
    with tx(ctx) as db:
        return {"weights": rating.weights_of(db), "modules": [{"key": k, "name": n} for k, n in rating.MODULES],
                "defaults": rating.DEFAULT_WEIGHTS, "grades": [{"min": m, "grade": g, "label": l} for m, g, l in rating.GRADES]}


@router.put("/rating/config")
def put_config(body: WeightsIn, request: Request, ctx: AuthContext = Depends(require(P.PLATFORM_SETTINGS))) -> dict:
    unknown = set(body.weights) - set(rating.DEFAULT_WEIGHTS)
    if unknown or any(v < 0 or v > 100 for v in body.weights.values()):
        raise HTTPException(422, detail={"code": "invalid_weights", "message": "Weights must be 0–100 for known modules."})
    w = {k: float(body.weights.get(k, 0)) for k in rating.DEFAULT_WEIGHTS}
    if sum(w.values()) <= 0:
        raise HTTPException(422, detail={"code": "invalid_weights", "message": "At least one module needs a weight."})
    with tx(ctx) as db:
        row = db.get(RatingConfig, 1, with_for_update=True)
        before = dict(row.weights)
        row.weights, row.updated_by, row.updated_at = w, ctx.user_id, datetime.now(timezone.utc)
        audit.record(db, actor_of(ctx, request), "rating.weights_updated", target_type="rating_config", target_id=None, before=before, after=w)
    engine.recalculate_all("weights changed")
    return {"weights": w}


# ------------------------------------------------------------------ improvement plan
def _progress(i: ImprovementItem, statuses: dict | None, db=None) -> dict:
    if statuses is None:
        return plan.progress(db, i)
    if i.kind == "coverage":
        return {"total": None, "resolved": None, "pct": 100 if i.status == "done" else 0}
    st = [statuses.get(f) for f in (i.finding_ids or []) if f in statuses]
    total, resolved = len(st), sum(1 for x in st if x == "resolved")
    return {"total": total, "resolved": resolved, "pct": round(100 * resolved / total) if total else (100 if i.status == "done" else 0)}


def finding_statuses(db, items) -> dict:
    """One query for the status of every finding linked to the given recommendations."""
    ids = {f for i in items for f in (i.finding_ids or [])}
    if not ids:
        return {}
    return dict(db.execute(select(Finding.id, Finding.status).where(Finding.id.in_(ids))).all())


def item_public(db, i: ImprovementItem, statuses: dict | None = None) -> dict:
    now = datetime.now(timezone.utc)
    return {"id": str(i.id), "ref": f"REC-{i.number:05d}", "kind": i.kind, "module": i.module, "module_name": rating.MODULE_NAME.get(i.module, i.module),
            "title": i.title, "issue": i.issue, "horizon": i.horizon, "horizon_label": plan.HORIZON_LABEL[i.horizon], "priority": i.priority,
            "status": i.status, "owner_team": i.owner_team or i.details.get("team"), "owner_team_set": bool(i.owner_team),
            "details": i.details, "est_impact": float(i.est_impact) if i.est_impact is not None else None,
            "created_at": i.created_at.isoformat(), "due_at": i.due_at.isoformat(), "completed_at": i.completed_at.isoformat() if i.completed_at else None,
            "overdue": i.status in ("open", "in_progress") and i.due_at < now, "progress": _progress(i, statuses, db),
            "finding_count": len(i.finding_ids or [])}


@router.get("/improvement-plan")
def improvement_plan(request: Request, tenant_id: uuid.UUID | None = None, include_done: bool = False,
                     ctx: AuthContext = Depends(require(P.RATING_READ))) -> dict:
    tid = tenant_for_write(ctx, tenant_id, request)
    with tx(ctx) as db:
        if db.scalar(select(ImprovementItem.id).where(ImprovementItem.tenant_id == tid).limit(1)) is None:
            pass
    if not include_done:
        with tx(ctx) as db:
            has = db.scalar(select(RatingSnapshot.id).where(RatingSnapshot.tenant_id == tid).limit(1))
        if has is None:
            engine.recalculate(tid, "first view")
    with tx(ctx) as db:
        rows = db.scalars(select(ImprovementItem).where(ImprovementItem.tenant_id == tid).order_by(ImprovementItem.priority.desc())).all()
        statuses = finding_statuses(db, rows)
        all_items = [item_public(db, i, statuses) for i in rows]
        items = [x for x in all_items if include_done or x["status"] != "done"]
        cur, _ = latest(db, tid)
        since = datetime.now(timezone.utc) - timedelta(days=90)
        recent = [i for i in all_items if datetime.fromisoformat(i["created_at"]) >= since or i["status"] != "done"]
        done = [i for i in recent if i["status"] == "done"]
        open_items = [i for i in all_items if i["status"] in ("open", "in_progress")]
        gaps = []
        if cur:
            for k, m in (cur.modules or {}).items():
                if m.get("score") is None:
                    gaps.append({"module": k, "name": m["name"], "kind": "coverage", "text": m["note"]})
                elif m["score"] < 60:
                    gaps.append({"module": k, "name": m["name"], "kind": "score", "text": f"Module score {round(m['score'])} (below 60)."})
        sim_total = round(sum(i["est_impact"] or 0 for i in open_items if i["kind"] == "finding"), 1)
        return {
            "summary": {
                "open": len(open_items), "overdue": sum(1 for i in open_items if i["overdue"]),
                "completed_90d": len(done), "progress_pct": round(100 * len(done) / len(recent)) if recent else None,
                "by_horizon": {h: sum(1 for i in open_items if i["horizon"] == h) for h in plan.HORIZON_DAYS},
                "estimated_opportunity": sim_total, "current_score": cur.score if cur else None,
                "note": "Rating impacts are simulations: the rating recalculated as if the action were completed and validated. They are not guaranteed.",
            },
            "critical_gaps": gaps, "items": items,
        }


class ItemIn(BaseModel):
    owner_team: str | None = Field(default=None, max_length=120)


@router.patch("/improvement-plan/{item_id}")
def update_item(item_id: uuid.UUID, body: ItemIn, request: Request, ctx: AuthContext = Depends(require(P.FINDINGS_MANAGE))) -> dict:
    with tx(ctx) as db:
        i = db.get(ImprovementItem, item_id, with_for_update=True)
        if i is None:
            raise HTTPException(404, detail={"code": "not_found", "message": "Recommendation not found."})
        before = i.owner_team
        i.owner_team = (body.owner_team or "").strip() or None
        audit.record(db, actor_of(ctx, request), "improvement.owner_changed", tenant_id=i.tenant_id, target_type="improvement_item",
                     target_id=i.id, before={"owner_team": before}, after={"owner_team": i.owner_team})
        return item_public(db, i)


@router.post("/improvement-plan/{item_id}/revalidate", status_code=202)
def revalidate_item(item_id: uuid.UUID, request: Request, ctx: AuthContext = Depends(require(P.FINDINGS_REVALIDATE))) -> dict:
    batch = uuid.uuid4()
    with tx(ctx) as db:
        i = db.get(ImprovementItem, item_id)
        if i is None:
            raise HTTPException(404, detail={"code": "not_found", "message": "Recommendation not found."})
        queued, skipped = 0, 0
        for f in db.scalars(select(Finding).where(Finding.id.in_(i.finding_ids or []), Finding.status.in_(tuple(reval.ACTIVE))).with_for_update()).all():
            try:
                reval.enqueue(db, f, trigger="bulk", requested_by=ctx.user_id, batch_id=batch)
                queued += 1
            except reval.NotRevalidatable:
                skipped += 1
        audit.record(db, actor_of(ctx, request), "improvement.revalidation_requested", tenant_id=i.tenant_id, target_type="improvement_item",
                     target_id=i.id, metadata={"queued": queued, "skipped": skipped})
    return {"batch_id": str(batch), "queued": queued, "skipped": skipped}
