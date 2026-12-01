"""Tenant API keys for the REST API.

Format ``emp_<prefix>_<secret>``: the prefix identifies the key, only an HMAC of the full key is stored,
and the key is shown once. Keys are bound to one organization, carry scopes, may expire and are
rate-limited. Requests authenticated by a key act as a read-only (or revalidate-capable) service actor
of that organization; they cannot reach administration endpoints.
"""
from __future__ import annotations

import secrets
from datetime import datetime, timezone

from ..security.tokens import keyed_hash

SCOPES = {
    "read": "Read assets, findings, vulnerabilities, rating, improvement plan, reports list and threat intelligence",
    "findings:revalidate": "Queue Resolve & Revalidate for findings",
    "reports:download": "Download generated reports",
}
# permission strings granted per scope (subset of the analyst role; never administration)
SCOPE_PERMISSIONS = {
    "read": {"tenant.overview.read", "tenant.assets.read", "tenant.findings.read", "tenant.intel.read", "tenant.rating.read"},
    "findings:revalidate": {"tenant.findings.revalidate"},
    "reports:download": {"tenant.reports.download"},
}


def generate() -> tuple[str, str, str]:
    """(full key, prefix, hash)."""
    prefix = secrets.token_hex(5)
    full = f"emp_{prefix}_{secrets.token_urlsafe(32)}"
    return full, prefix, keyed_hash(full, purpose="api-key")


def parse(raw: str) -> str | None:
    if not raw.startswith("emp_") or raw.count("_") < 2:
        return None
    return raw.split("_", 2)[1]


def matches(raw: str, stored_hash: str) -> bool:
    return secrets.compare_digest(keyed_hash(raw, purpose="api-key"), stored_hash)


def usable(key, now: datetime | None = None) -> bool:
    now = now or datetime.now(timezone.utc)
    return key.revoked_at is None and (key.expires_at is None or key.expires_at > now)
