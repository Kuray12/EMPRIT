"""RFC 6238 TOTP with one-step clock tolerance and replay protection."""
from __future__ import annotations

import hmac
import time

import pyotp
import segno

STEP_SECONDS = 30
ISSUER = "EMPRIT"


def new_secret() -> str:
    return pyotp.random_base32(32)


def issuer() -> str:
    """Authenticator-app label: the platform's (white-label) product name."""
    try:
        from ..branding import product_name

        return product_name()
    except Exception:  # noqa: BLE001
        return ISSUER


def provisioning_uri(secret: str, email: str) -> str:
    return pyotp.TOTP(secret, interval=STEP_SECONDS).provisioning_uri(name=email, issuer_name=issuer())


def qr_data_uri(uri: str) -> str:
    return segno.make(uri, error="m").svg_data_uri(scale=5, border=2, dark="#0B1118", light="#FFFFFF")


def verify(secret: str, code: str, last_used_step: int, *, now: float | None = None) -> int | None:
    """Return the matched time step, or None. Steps at or before ``last_used_step`` are rejected
    so an observed code cannot be replayed."""
    code = "".join(code.split())
    if len(code) != 6 or not code.isdigit():
        return None
    totp = pyotp.TOTP(secret, interval=STEP_SECONDS)
    current = int((now if now is not None else time.time()) // STEP_SECONDS)
    for step in (current - 1, current, current + 1):
        if step <= last_used_step:
            continue
        if hmac.compare_digest(totp.generate_otp(step), code):
            return step
    return None
