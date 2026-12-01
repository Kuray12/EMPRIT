"""Container health check for background services:  python -m app.healthcheck worker|scanner|validator

Healthy when the service published its heartbeat to Redis within the last 3 minutes. Scanner and
validator publish from a background thread (so long engine runs do not look like hangs); the arq
worker publishes from its 30-second heartbeat job."""
from __future__ import annotations

import sys
from datetime import datetime, timezone

KEYS = {"worker": "emprit:worker:heartbeat", "scanner": "emprit:scanner:heartbeat", "validator": "emprit:validator:heartbeat"}


def main(service: str) -> int:
    from . import ratelimit

    try:
        raw = ratelimit.client().get(KEYS[service])
    except Exception:  # noqa: BLE001
        return 1
    if not raw:
        return 1
    raw = raw.decode() if isinstance(raw, bytes) else raw
    try:
        at = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return 1
    return 0 if (datetime.now(timezone.utc) - at).total_seconds() < 180 else 1


def beat_forever(service: str, interval: float = 30.0) -> None:
    """Start a daemon thread that publishes the heartbeat while the process is alive."""
    import threading
    import time

    from . import ratelimit

    def run() -> None:
        while True:
            try:
                ratelimit.client().set(KEYS[service], time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), ex=300)
            except Exception:  # noqa: BLE001
                pass
            time.sleep(interval)
    threading.Thread(target=run, name=f"{service}-heartbeat", daemon=True).start()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "worker"))
