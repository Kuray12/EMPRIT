from __future__ import annotations

from fastapi import APIRouter
from fastapi.responses import JSONResponse
from sqlalchemy import text

from ... import ratelimit as rl
from ...db import get_engine

router = APIRouter(prefix="/api/health", tags=["health"])


@router.get("")
def live() -> dict:
    # Public liveness: no version string (version disclosure helps attackers; it is shown after sign-in).
    return {"status": "ok"}


@router.get("/ready")
def ready() -> JSONResponse:
    checks = {}
    try:
        with get_engine().connect() as c:
            c.execute(text("SELECT 1"))
        checks["database"] = "ok"
    except Exception:  # noqa: BLE001
        checks["database"] = "unavailable"
    try:
        rl.client().ping()
        checks["redis"] = "ok"
    except Exception:  # noqa: BLE001
        checks["redis"] = "unavailable"
    ok = all(v == "ok" for v in checks.values())
    return JSONResponse({"status": "ready" if ok else "not_ready", "checks": checks}, status_code=200 if ok else 503)
