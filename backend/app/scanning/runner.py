"""Scanner worker process:  python -m app.scanning.runner

Claims queued scans from PostgreSQL (FOR UPDATE SKIP LOCKED, at most one running scan per tenant),
runs the pipeline, self-tests engines hourly and publishes engine health to Redis. Scale by running
more replicas of the scanner service."""
from __future__ import annotations

import logging
import os
import signal
import socket
import time

from .. import ratelimit
from . import engines
from .pipeline import ScanRun, claim_next, fail_stale

log = logging.getLogger("emprit.scanner")
_stop = False


def _handle(signum, frame):  # noqa: ARG001
    global _stop
    _stop = True


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    signal.signal(signal.SIGTERM, _handle)
    signal.signal(signal.SIGINT, _handle)
    worker_id = f"{socket.gethostname()}:{os.getpid()}"
    last_test = float("-inf")  # run the self-test immediately on start
    log.info("scanner %s starting", worker_id)
    from ..healthcheck import beat_forever

    beat_forever("scanner")
    while not _stop:
        if time.monotonic() - last_test > 3600:
            try:
                results = engines.self_test()
                engines.publish(ratelimit.client(), results)
                ratelimit.client().set("emprit:scanner:heartbeat", time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), ex=300)
                log.info("engine self-test: %s", {k: v["status"] for k, v in results.items()})
            except Exception:  # noqa: BLE001
                log.exception("engine self-test failed")
            last_test = time.monotonic()
        try:
            ratelimit.client().set("emprit:scanner:heartbeat", time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), ex=300)
            fail_stale()
            scan_id = claim_next(worker_id)
        except Exception:  # noqa: BLE001
            log.exception("queue poll failed")
            time.sleep(5)
            continue
        if scan_id is None:
            # engine update jobs run only here, between scans, so binaries never change under a running job
            try:
                from .engine_manager import claim_job, run_job

                job = claim_job()
                if job is not None:
                    run_job(job)
                    continue
            except Exception:  # noqa: BLE001
                log.exception("engine job failed")
            time.sleep(3)
            continue
        log.info("scan %s started", scan_id)
        try:
            ScanRun(scan_id).execute()
        except Exception:  # noqa: BLE001 - one scan (e.g. its organization deleted mid-run) must not stop the scanner
            log.exception("scan %s aborted", scan_id)
        log.info("scan %s finished", scan_id)
    log.info("scanner %s stopped", worker_id)


if __name__ == "__main__":
    main()
