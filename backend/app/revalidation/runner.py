"""Validator worker process:  python -m app.revalidation.runner

Runs targeted revalidations from the queue (FOR UPDATE SKIP LOCKED) independently of the scanner, so
a Resolve & Revalidate request is answered in seconds even while long scans are running."""
from __future__ import annotations

import logging
import os
import signal
import socket
import time

from .. import ratelimit
from .engine import claim_next, execute

log = logging.getLogger("emprit.validator")
_stop = False


def _handle(signum, frame):  # noqa: ARG001
    global _stop
    _stop = True


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    signal.signal(signal.SIGTERM, _handle)
    signal.signal(signal.SIGINT, _handle)
    worker_id = f"{socket.gethostname()}:{os.getpid()}"
    log.info("validator %s starting", worker_id)
    from ..healthcheck import beat_forever

    beat_forever("validator")
    while not _stop:
        try:
            ratelimit.client().set("emprit:validator:heartbeat", time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), ex=300)
            vid = claim_next(worker_id)
        except Exception:  # noqa: BLE001
            log.exception("queue poll failed")
            time.sleep(5)
            continue
        if vid is None:
            time.sleep(2)
            continue
        try:
            outcome = execute(vid)
            log.info("validation %s: %s", vid, outcome)
        except Exception:  # noqa: BLE001
            log.exception("validation %s crashed", vid)
    log.info("validator %s stopped", worker_id)


if __name__ == "__main__":
    main()
