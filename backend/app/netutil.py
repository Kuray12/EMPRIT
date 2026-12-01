from __future__ import annotations

import ipaddress

from fastapi import Request

from .config import get_settings


def _valid_ip(value: str | None) -> str | None:
    if not value:
        return None
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None


def client_ip(request: Request) -> str | None:
    """Resolve the client address, trusting exactly ``EMPRIT_TRUSTED_PROXY_HOPS`` proxies.
    The bundled nginx *replaces* X-Forwarded-For with the peer address, so one hop is correct
    for the default deployment; spoofed left-hand entries are ignored."""
    hops = get_settings().trusted_proxy_hops
    if hops > 0:
        forwarded = request.headers.get("x-forwarded-for", "")
        parts = [p for p in (x.strip() for x in forwarded.split(",")) if p]
        if len(parts) >= hops:
            return _valid_ip(parts[-hops])
    return _valid_ip(request.client.host if request.client else None)


def user_agent(request: Request) -> str | None:
    ua = request.headers.get("user-agent")
    return ua[:512] if ua else None
