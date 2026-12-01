from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends
from sqlalchemy import text

from ... import __version__
from ... import ratelimit as rl
from ...auth.deps import current_user, require, tx
from ...auth.sessions import AuthContext
from ...modules_registry import MODULES, public
from ...scanning import engines as scan_engines
from ...permissions import P, has_permission

router = APIRouter(prefix="/api/v1/platform", tags=["platform"])

WORKER_HEARTBEAT_KEY = "emprit:worker:heartbeat"


@router.get("/modules")
def modules(ctx: AuthContext = Depends(current_user)) -> dict:
    return {"items": [public(m) | {"allowed": has_permission(ctx.role, m["permission"])} for m in MODULES]}


@router.get("/health")
def platform_health(ctx: AuthContext = Depends(require(P.PLATFORM_HEALTH))) -> dict:
    components: list[dict] = []
    with tx(ctx) as db:
        version = db.execute(text("SELECT version_num FROM alembic_version")).scalar()
        components.append({"name": "PostgreSQL", "status": "healthy", "detail": f"schema {version}"})
    try:
        rl.client().ping()
        components.append({"name": "Redis", "status": "healthy", "detail": None})
        beat = rl.client().get(WORKER_HEARTBEAT_KEY)
    except Exception:  # noqa: BLE001 - surfaced as an unhealthy component
        components.append({"name": "Redis", "status": "unhealthy", "detail": "unreachable"})
        beat = None
    if beat:
        age = (datetime.now(timezone.utc) - datetime.fromisoformat(beat)).total_seconds()
        components.append({"name": "Background worker", "status": "healthy" if age < 120 else "degraded",
                           "detail": f"last heartbeat {int(age)}s ago"})
    else:
        components.append({"name": "Background worker", "status": "unhealthy", "detail": "no heartbeat"})
    try:
        sbeat = rl.client().get("emprit:scanner:heartbeat")
        engines = scan_engines.read(rl.client()) or {}
    except Exception:  # noqa: BLE001
        sbeat, engines = None, {}
    components.append({"name": "Scanner worker", "status": "healthy" if sbeat else "unhealthy",
                       "detail": f"last heartbeat {sbeat}" if sbeat else "no heartbeat"})
    return {
        "version": __version__,
        "components": components,
        "engines": [{"name": k, **v} for k, v in sorted(engines.items())],
    }
