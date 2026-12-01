"""Background worker (arq). Phase 1 jobs are platform housekeeping; Phase 2 adds the scan
orchestration queue. Each job runs in an explicit DB scope - never tenant-less by accident.

Run: arq app.worker.WorkerSettings
"""
from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timedelta, timezone

from arq import cron
from arq.connections import RedisSettings
from sqlalchemy import delete, func, or_, select, text

from . import audit
from .api.routes.platform import WORKER_HEARTBEAT_KEY
from .config import get_settings
from .db import system_tx
from .models import AuthSession, Tenant, UserToken
from .models.asm import Scan, ScanSchedule, ScopeTarget

log = logging.getLogger("emprit.worker")


async def heartbeat(ctx: dict) -> None:
    await ctx["redis"].set(WORKER_HEARTBEAT_KEY, datetime.now(timezone.utc).isoformat(), ex=300)


def _purge() -> dict:
    now = datetime.now(timezone.utc)
    with system_tx() as db:
        sessions = db.execute(delete(AuthSession).where(or_(
            AuthSession.expires_at < now - timedelta(days=1),
            AuthSession.revoked_at < now - timedelta(days=30),
        ))).rowcount
        tokens = db.execute(delete(UserToken).where(or_(
            UserToken.expires_at < now - timedelta(days=7),
            UserToken.used_at < now - timedelta(days=7),
        ))).rowcount
    return {"sessions": sessions, "tokens": tokens}


async def purge_expired(ctx: dict) -> dict:
    result = await asyncio.to_thread(_purge)
    log.info("purged expired credentials: %s", result)
    return result


def _verify() -> dict:
    with system_tx() as db:
        checked, bad = db.execute(text("SELECT checked, first_invalid_id FROM audit_verify_chain()")).one()
        audit.record(db, audit.Actor.system("worker"), "audit.integrity_verified",
                     result="success" if bad is None else "failure", target_type="audit_log",
                     metadata={"checked": checked, "first_invalid_id": bad, "scheduled": True})
    if bad is not None:
        log.error("AUDIT CHAIN BROKEN at id=%s", bad)
    return {"checked": checked, "first_invalid_id": bad}


async def verify_audit_chain(ctx: dict) -> dict:
    return await asyncio.to_thread(_verify)


def _run_due_schedules() -> int:
    """Queue scans for due schedules. Targets that are no longer verified are skipped."""
    from sqlalchemy import select

    now = datetime.now(timezone.utc)
    created = 0
    with system_tx() as db:
        due = db.scalars(select(ScanSchedule).where(ScanSchedule.enabled.is_(True), ScanSchedule.next_run_at <= now)
                         .with_for_update(skip_locked=True).limit(50)).all()
        for sch in due:
            tenant = db.get(Tenant, sch.tenant_id)
            if tenant is None or tenant.status != "active":
                sch.next_run_at = now + timedelta(hours=sch.interval_hours)   # suspended: no scanning
                continue
            backlog = db.scalar(select(func.count()).select_from(Scan).where(Scan.schedule_id == sch.id, Scan.status == "queued")) or 0
            if backlog:
                sch.next_run_at = now + timedelta(hours=sch.interval_hours)   # previous run still waiting: do not pile up
                continue
            verified = db.scalars(select(ScopeTarget.id).where(ScopeTarget.id.in_(sch.target_ids),
                                                               ScopeTarget.tenant_id == sch.tenant_id,
                                                               ScopeTarget.status == "verified")).all()
            sch.next_run_at = now + timedelta(hours=sch.interval_hours)
            if not verified:
                audit.record(db, audit.Actor.system("scheduler"), "scan.schedule_skipped", tenant_id=sch.tenant_id,
                             target_type="scan_schedule", target_id=sch.id, result="failure",
                             metadata={"reason": "no verified targets"})
                continue
            scan = Scan(tenant_id=sch.tenant_id, profile=sch.profile, target_ids=list(verified), status="queued",
                        schedule_id=sch.id, stats={}, options=sch.options or {})
            db.add(scan)
            db.flush()
            sch.last_scan_id = scan.id
            audit.record(db, audit.Actor.system("scheduler"), "scan.created", tenant_id=sch.tenant_id, target_type="scan",
                         target_id=scan.id, metadata={"schedule_id": str(sch.id), "profile": sch.profile})
            created += 1
    return created


async def run_schedules(ctx: dict) -> int:
    return await asyncio.to_thread(_run_due_schedules)


def _intel_sync(force: bool = False) -> dict:
    """Refresh public intelligence feeds, then re-correlate every tenant's software inventory so newly
    published CVEs and KEV additions appear as findings without waiting for the next scan."""
    from sqlalchemy import select as _select

    from .db import scoped_tx
    from .intel import feeds
    from .intel.correlate import correlate
    from .models import Tenant

    results = feeds.sync_all(force=force)
    with system_tx() as db:
        tenants = db.scalars(_select(Tenant.id).where(Tenant.status == "active")).all()
    totals = {"new": 0, "resolved": 0}
    for tid in tenants:
        with scoped_tx("tenant", tid) as db:
            c = correlate(db, tid)
            from .scanning.findings_engine import recompute_asset_risk

            recompute_asset_risk(db, tid)
        totals["new"] += c["new"]
        totals["resolved"] += c["resolved"]
    if results or totals["new"] or totals["resolved"]:
        with system_tx() as db:
            audit.record(db, audit.Actor.system("intel"), "intel.synced", target_type="intel_feeds",
                         result="success" if all(r["status"] in ("ok", "disabled") for r in results) else "failure",
                         metadata={"feeds": results, "correlation": totals, "tenants": len(tenants)})
    return {"feeds": results, "correlation": totals}


async def intel_sync(ctx: dict) -> dict:
    return await asyncio.to_thread(_intel_sync)


async def intel_sync_requested(ctx: dict) -> dict | None:
    if await ctx["redis"].getdel("emprit:intel:sync_requested"):
        result = await asyncio.to_thread(_intel_sync, True)
        await asyncio.to_thread(_threat_sync)
        return result
    return None


def _threat_sync(force: bool = False) -> list:
    from .threat.feeds import sync_threat

    return sync_threat(force)


async def threat_sync(ctx: dict) -> list:
    """Ransomware, ATT&CK, phishing feed and news (each source has its own refresh interval)."""
    return await asyncio.to_thread(_threat_sync)


def _brand(tenant_ids: list | None = None) -> dict:
    from sqlalchemy import select

    from .db import system_tx
    from .models import Tenant
    from .threat.brand import run_for_tenant

    with system_tx() as db:
        ids = tenant_ids or db.scalars(select(Tenant.id).where(Tenant.status == "active")).all()
    out = {}
    for tid in ids:
        try:
            out[str(tid)] = run_for_tenant(tid)
        except Exception:  # noqa: BLE001 - one tenant must not stop the others
            log.exception("brand monitoring failed for %s", tid)
            out[str(tid)] = "error"
    return out


async def brand_daily(ctx: dict) -> dict:
    return await asyncio.to_thread(_brand)


async def brand_requested(ctx: dict) -> dict | None:
    import uuid as _uuid

    ids = []
    while (raw := await ctx["redis"].spop("emprit:brand:requested")):
        ids.append(_uuid.UUID(raw.decode() if isinstance(raw, bytes) else raw))
    return await asyncio.to_thread(_brand, ids) if ids else None


def _ratings() -> int:
    from .posture.engine import recalculate_all

    return recalculate_all("scheduled")


async def rating_refresh(ctx: dict) -> int:
    """Recalculate every organization's rating (changes in intelligence, SLA clocks, coverage ageing)."""
    return await asyncio.to_thread(_ratings)


def _reports() -> int:
    from .reports.service import claim_next, generate

    n = 0
    while (rid := claim_next()) is not None and n < 5:
        generate(rid)
        n += 1
    return n


async def report_jobs(ctx: dict) -> int:
    return await asyncio.to_thread(_reports)


async def report_schedules(ctx: dict) -> int:
    from .reports.service import run_due_schedules

    return await asyncio.to_thread(run_due_schedules)


def _dispatch() -> dict:
    from .integrations.webhooks import deliver_due, fan_out

    return {"events": fan_out(), "deliveries": deliver_due()}


async def integrations_dispatch(ctx: dict) -> dict:
    return await asyncio.to_thread(_dispatch)


def _sla_overdue() -> int:
    """Daily: one sla.overdue event per organization that has findings past their deadline."""
    from sqlalchemy import text

    from .db import system_tx
    from .integrations.events import emit

    n = 0
    with system_tx() as db:
        rows = db.execute(text("""SELECT tenant_id, count(*) FROM findings WHERE due_at < now()
                                  AND status IN ('open','in_progress','reopened','pending_validation','unable_to_verify') GROUP BY 1""")).all()
        for tid, cnt in rows:
            emit(db, tid, "sla.overdue", {"overdue": cnt, "summary": f"{cnt} finding(s) are past their remediation deadline."})
            n += 1
    return n


async def sla_overdue(ctx: dict) -> int:
    return await asyncio.to_thread(_sla_overdue)


async def audit_retention(ctx: dict) -> dict:
    from .api.routes.operations import apply_retention

    return await asyncio.to_thread(apply_retention)


async def engine_auto_update(ctx: dict) -> dict:
    from .api.routes.operations import auto_update

    return await asyncio.to_thread(auto_update)


async def intel_feed_requested(ctx: dict) -> list | None:
    """Single-feed 'Sync now' requests from the update manager."""
    names = []
    while (raw := await ctx["redis"].spop("emprit:intel:feed_requested")):
        names.append(raw.decode() if isinstance(raw, bytes) else raw)
    if not names:
        return None

    def run():
        from .intel import feeds as vf
        from .threat import feeds as tf

        fns = {"cisa_kev": vf.sync_kev, "epss": vf.sync_epss, "nvd": vf.sync_nvd, "ghsa": vf.sync_ghsa, "ransomware_live": tf.sync_ransomware,
               "mitre_attack": tf.sync_attack, "openphish": tf.sync_openphish, "news": tf.sync_news}
        return [vf.run_feed(n, fns[n]) for n in names if n in fns]
    return await asyncio.to_thread(run)


async def regression_checks(ctx: dict) -> int:
    """Queue daily regression checks for recently resolved and unverifiable findings."""
    from .revalidation.engine import schedule_regression_checks

    n = await asyncio.to_thread(schedule_regression_checks)
    log.info("regression checks queued: %s", n)
    return n


async def startup(ctx: dict) -> None:
    await heartbeat(ctx)


class WorkerSettings:
    redis_settings = RedisSettings.from_dsn(get_settings().redis_url)
    functions: list = []
    on_startup = startup
    cron_jobs = [
        cron(heartbeat, second={0, 30}),
        cron(run_schedules, second={5}),
        cron(intel_sync, minute={20}, second=0, timeout=3 * 3600, run_at_startup=True),
        cron(intel_sync_requested, second={40}, timeout=3 * 3600),
        cron(purge_expired, minute={15}, second=0),
        cron(verify_audit_chain, hour={2}, minute={30}, second=0),
        cron(regression_checks, hour={3}, minute={10}, second=0, timeout=600),
        cron(threat_sync, minute={5, 35}, second=0, timeout=3600, run_at_startup=True),
        cron(brand_daily, hour={2}, minute={40}, second=0, timeout=4 * 3600),
        cron(brand_requested, second={50}, timeout=3600),
        cron(rating_refresh, minute={0, 15, 30, 45}, second=20, timeout=900, run_at_startup=True),
        cron(report_jobs, second={0, 10, 20, 30, 40, 50}, timeout=900, max_tries=1),
        cron(report_schedules, minute=set(range(0, 60, 5)), second=35, timeout=300),
        cron(integrations_dispatch, second={5, 15, 25, 35, 45, 55}, timeout=300, max_tries=1),
        cron(sla_overdue, hour={1}, minute={5}, second=0, timeout=300),
        cron(audit_retention, hour={2}, minute={50}, second=0, timeout=900),
        cron(engine_auto_update, hour={4}, minute={20}, second=0, timeout=600),
        cron(intel_feed_requested, second={45}, timeout=3 * 3600),
    ]
