"""Engine health: each bundled engine is self-tested (binary present, reports its version) on
worker start and hourly. Results are published to Redis for the platform health view."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from datetime import datetime, timezone

from .. import __version__
from .tools import ENGINES, VERSION_FLAGS

REDIS_KEY = "emprit:engines"
_VERSION = re.compile(r"v?(\d+\.\d+(?:\.\d+)?)")   # nmap reports major.minor

BUILT_IN = [
    ("http-audit", "Built-in HTTP security header & cookie audit"),
    ("tls-audit", "Built-in TLS certificate & protocol audit"),
    ("dns-audit", "Built-in DNS / email authentication audit"),
]


def self_test() -> dict[str, dict]:
    now = datetime.now(timezone.utc).isoformat()
    out: dict[str, dict] = {}
    from .engine_manager import REPOS, resolve

    for name in ENGINES:
        path = resolve(name)
        if not path:
            out[name] = {"status": "unavailable", "version": None, "checked_at": now, "detail": "binary not found"}
            continue
        try:
            p = subprocess.run([path, VERSION_FLAGS.get(name, "-version")], capture_output=True, text=True, timeout=20, env=_engine_env())
            m = _VERSION.search((p.stdout or "") + (p.stderr or ""))
            out[name] = {"status": "healthy" if m else "degraded", "version": m.group(1) if m else None,
                         "checked_at": now, "detail": None if m else "version not reported",
                         "managed": path != shutil.which(name),
                         **({"package": "debian"} if name not in REPOS else {})}
        except (OSError, subprocess.TimeoutExpired) as exc:
            out[name] = {"status": "unhealthy", "version": None, "checked_at": now, "detail": type(exc).__name__}
    for name, desc in BUILT_IN:
        out[name] = {"status": "healthy", "version": __version__, "checked_at": now, "detail": desc}
    return out


def publish(redis_client, results: dict[str, dict]) -> None:
    redis_client.set(REDIS_KEY, json.dumps(results), ex=3 * 3600)


def read(redis_client) -> dict[str, dict] | None:
    raw = redis_client.get(REDIS_KEY)
    return json.loads(raw) if raw else None


def _engine_env() -> dict[str, str]:
    from .tools import engine_env

    return engine_env()
