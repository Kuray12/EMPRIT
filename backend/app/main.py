from __future__ import annotations

import hmac
import logging
import re
import uuid

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from . import __version__
from .api.routes import (assets, audit, auth, findings, health, intel, me, organization, overview, platform, scans, scope, tenants, users, validation, threat, posture, reports, integrations, operations, branding)
from .config import get_settings

log = logging.getLogger("emprit")
settings = get_settings()

app = FastAPI(
    title="EMPRIT API",
    version=__version__,
    description="EMPRIT Cybersecurity Intelligence Platform - REST API",
    docs_url="/api/docs" if settings.expose_api_docs else None,
    redoc_url=None,
    openapi_url="/api/openapi.json" if settings.expose_api_docs else None,
)

_UNSAFE = {"POST", "PUT", "PATCH", "DELETE"}
_REQUEST_ID = re.compile(r"^[A-Za-z0-9-]{8,64}$")


@app.middleware("http")
async def security_middleware(request: Request, call_next):
    incoming = request.headers.get("x-request-id", "")
    request.state.correlation_id = incoming if _REQUEST_ID.match(incoming) else uuid.uuid4().hex
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in request.scope.get("path", "")):
        # Route regexes anchored with '$' also match before a trailing newline; a decoded control
        # character in the path is never legitimate and could bypass exact-path edge rules.
        return JSONResponse({"detail": {"code": "not_found", "message": "Not found."}}, status_code=404)

    # CSRF: double-submit token (cookie + header) on every state-changing API call, on top of
    # SameSite=Strict session cookies.
    # API-key requests carry no cookies, so they are not exposed to CSRF; a request that has a session
    # cookie is always checked even if it also sends a key.
    api_key_only = request.headers.get("authorization", "").startswith("Bearer emp_") and settings.session_cookie_name not in request.cookies
    if request.method in _UNSAFE and request.url.path.startswith("/api/v1/") and not api_key_only:
        cookie = request.cookies.get(settings.csrf_cookie_name, "")
        header = request.headers.get("x-csrf-token", "")
        if not cookie or not header or not hmac.compare_digest(cookie, header):
            response = JSONResponse({"detail": {"code": "csrf_failed", "message": "Security token missing or invalid. Reload the page."}}, status_code=403)
        else:
            response = await call_next(request)
    else:
        response = await call_next(request)

    response.headers["X-Request-ID"] = request.state.correlation_id
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    if request.url.path.startswith("/api/") and not request.url.path.startswith("/api/docs"):
        response.headers["Cache-Control"] = "no-store"
        response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
    return response


@app.exception_handler(RequestValidationError)
async def validation_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
    # Echo field locations and messages only - never the submitted values (may contain secrets).
    fields = [{"field": ".".join(str(p) for p in e.get("loc", [])[1:]), "message": e.get("msg")} for e in exc.errors()]
    return JSONResponse({"detail": {"code": "validation_error", "message": "Some fields are invalid.", "fields": fields}}, status_code=422)


@app.exception_handler(HTTPException)
async def http_handler(request: Request, exc: HTTPException) -> JSONResponse:
    detail = exc.detail if isinstance(exc.detail, dict) else {"code": "error", "message": str(exc.detail)}
    return JSONResponse({"detail": detail}, status_code=exc.status_code, headers=exc.headers)


@app.exception_handler(Exception)
async def unhandled(request: Request, exc: Exception) -> JSONResponse:
    log.exception("unhandled error correlation_id=%s", getattr(request.state, "correlation_id", "-"))
    return JSONResponse(
        {"detail": {"code": "internal_error", "message": "An unexpected error occurred.",
                    "correlation_id": getattr(request.state, "correlation_id", None)}},
        status_code=500,
    )


for module in (health, auth, me, users, tenants, organization, audit, overview, platform, scope, assets, scans, findings, intel, validation, threat, posture, reports, integrations, operations, branding):
    app.include_router(module.router)
app.include_router(operations.audit_router)
