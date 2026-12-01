"""Resolve & Revalidate: queue, targeted execution, evidence comparison and lifecycle.

Lifecycle applied by a validation (spec §14):
  fixed        + active finding    -> resolved (verified fixed, fresh passing evidence)
  fixed        + resolved finding  -> stays resolved (regression check passed)
  present      + active finding    -> back to its previous working status (still vulnerable)
  present      + resolved finding  -> reopened (regression)
  inconclusive + active finding    -> unable_to_verify (never resolved without evidence)
  inconclusive + resolved finding  -> stays resolved; the inconclusive attempt is recorded
accepted_risk and false_positive findings are analyst decisions and are not revalidated.
"""
from __future__ import annotations

import logging
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import select, update

from ..db import scoped_tx, system_tx
from ..models.asm import (Asset, Evidence, Finding, FindingEvent, ScopeExclusion, ScopeTarget, TenantScanSettings,
                          Validation)
from ..scanning.checks import evidence_hash
from ..scanning.control import Controls
from ..scanning.findings_engine import ACTIVE, recompute_asset_risk
from ..scanning.scope import Scope, TargetSpec
from . import registry

log = logging.getLogger("emprit.validation")

REVALIDATABLE = ACTIVE | {"resolved"}
STALE_AFTER = timedelta(minutes=30)


class NotRevalidatable(ValueError):
    pass


def enqueue(db, finding: Finding, *, trigger: str, requested_by: uuid.UUID | None, batch_id: uuid.UUID | None = None) -> Validation:
    """Queue a targeted revalidation. Active findings move to pending_validation until it completes."""
    if finding.status not in REVALIDATABLE:
        raise NotRevalidatable(f"Findings with status '{finding.status}' are analyst decisions and are not revalidated.")
    key = registry.validator_key_for(finding.rule_id, cve_id=finding.cve_id, source_engine=finding.source_engine)
    if key is None or key not in registry.VALIDATORS:
        raise NotRevalidatable("No validator is registered for this finding type.")
    pending = db.scalar(select(Validation).where(Validation.finding_id == finding.id, Validation.status.in_(("queued", "running"))))
    if pending is not None:
        return pending
    v = Validation(tenant_id=finding.tenant_id, finding_id=finding.id, batch_id=batch_id, trigger=trigger, validator=key,
                   previous_status=finding.status, before_evidence_id=finding.latest_evidence_id, requested_by=requested_by)
    db.add(v)
    if finding.status in ACTIVE and finding.status != "pending_validation":
        db.add(FindingEvent(tenant_id=finding.tenant_id, finding_id=finding.id, actor_user_id=requested_by,
                            kind="validation_requested", from_status=finding.status, to_status="pending_validation",
                            note=f"{trigger.capitalize()} revalidation queued ({key})."))
        finding.status = "pending_validation"
    db.flush()
    return v


REQUEUED = "[requeued after a stalled run]"


def claim_next(worker_id: str) -> uuid.UUID | None:
    give_up: list[tuple[uuid.UUID, uuid.UUID]] = []
    with system_tx() as db:
        stale = db.scalars(select(Validation).where(Validation.status == "running",
                                                    Validation.started_at < datetime.now(timezone.utc) - STALE_AFTER)
                           .with_for_update(skip_locked=True)).all()
        for s in stale:
            if (s.detail or "").startswith(REQUEUED):
                give_up.append((s.id, s.tenant_id))   # second stall: stop retrying (bounded, never an endless loop)
            else:
                s.status, s.worker_id, s.started_at, s.detail = "queued", None, None, REQUEUED
        claimed = None
        v = db.scalar(select(Validation).where(Validation.status == "queued").order_by(Validation.created_at)
                      .with_for_update(skip_locked=True).limit(1))
        if v is not None:
            v.status, v.worker_id, v.started_at = "running", worker_id, datetime.now(timezone.utc)
            claimed = v.id
    for vid, tid in give_up:
        _finish_inconclusive(vid, tid, "The validation stalled twice and was stopped; the finding is not resolved. Request it again if needed.")
    return claimed


def _finish_inconclusive(validation_id: uuid.UUID, tenant_id: uuid.UUID, detail: str) -> None:
    """Record an inconclusive outcome in a fresh transaction (used when a run crashed or stalled)."""
    try:
        with scoped_tx("tenant", tenant_id) as db:
            _apply(db, validation_id, registry.Result("inconclusive", detail), None)
    except Exception:  # noqa: BLE001 - last resort: never leave the row 'running' forever
        log.exception("could not record inconclusive validation %s", validation_id)
        with system_tx() as db:
            db.execute(update(Validation).where(Validation.id == validation_id, Validation.status.in_(("queued", "running")))
                       .values(status="inconclusive", detail=detail[:2000], finished_at=datetime.now(timezone.utc)))


def build_target(db, finding: Finding, controls: Controls) -> registry.Target:
    asset = db.get(Asset, finding.asset_id) if finding.asset_id else None
    targets = db.scalars(select(ScopeTarget).where(ScopeTarget.status == "verified")).all()
    excl = db.scalars(select(ScopeExclusion.value)).all()
    scope = Scope([TargetSpec(str(t.id), t.kind, t.value, t.include_subdomains) for t in targets], list(excl))
    scheme, host, port, path = registry.parse_location(finding.location, asset.kind if asset else None, asset.value if asset else None)
    ip = registry.resolve_ip(host, scope)
    if ip is None and host:
        # addresses discovered from in-scope hosts are tenant assets even when no IP scope target covers
        # them (same accepted risk as the scanner, audit run-1 F05)
        known = db.scalar(select(Asset.id).where(Asset.kind == "ip", Asset.value == host, Asset.status == "active"))
        if known is not None and not any(host == e for e in excl):
            from ..scanning.scope import is_public
            import ipaddress
            ip = host if is_public(ipaddress.ip_address(host)) else None
    open_ports: list[int] = []
    if ip:
        for v in db.scalars(select(Asset.value).where(Asset.kind == "service", Asset.status == "active",
                                                      Asset.value.like(f"{ip}:%/tcp"))).all():
            try:
                open_ports.append(int(v.split(":")[-1].split("/")[0]))
            except ValueError:
                pass
    return registry.Target(
        tenant_id=finding.tenant_id, rule_id=finding.rule_id, location=finding.location,
        asset_kind=asset.kind if asset else None, asset_value=asset.value if asset else None,
        scheme=scheme, host=host, port=port, path=path, ip=ip, scope=scope, details=dict(finding.details or {}),
        cve_id=finding.cve_id, source_engine=finding.source_engine, http_rps=controls.http_rps,
        active_testing=controls.active_testing, known_open_ports=open_ports,
    )


def compare(before: dict | None, after: dict | None) -> dict:
    """Field-level comparison of the evidence that produced the finding with the fresh evidence."""
    internal = {"note", "validator", "validation"}
    before = {k: v for k, v in (before or {}).items() if k not in internal}
    after = {k: v for k, v in (after or {}).items() if k not in internal}
    changed = []
    for k in sorted(set(before) | set(after)):
        b, a = before.get(k), after.get(k)
        if b != a:
            changed.append({"field": k, "before": _short(b), "after": _short(a)})
    unchanged = sum(1 for k in set(before) & set(after) if before[k] == after[k])
    return {"changed": changed[:40], "unchanged_fields": unchanged}


def _short(v):
    s = v if isinstance(v, (int, float, bool)) or v is None else str(v)
    return s[:300] if isinstance(s, str) else s


def execute(validation_id: uuid.UUID) -> str:
    """Run one queued validation; returns the outcome. Any failure after the claim ends the
    validation as inconclusive (never left 'running', never 'fixed')."""
    with system_tx() as db:
        v = db.get(Validation, validation_id)
        if v is None:
            return "gone"
        tenant_id = v.tenant_id
    try:
        return _execute(validation_id, tenant_id)
    except Exception as exc:  # noqa: BLE001
        log.exception("validation %s crashed", validation_id)
        _finish_inconclusive(validation_id, tenant_id,
                             f"The validation could not be completed ({type(exc).__name__}); the finding is not resolved.")
        return "inconclusive"


def _execute(validation_id: uuid.UUID, tenant_id: uuid.UUID) -> str:
    with scoped_tx("tenant", tenant_id) as db:
        v = db.get(Validation, validation_id)
        finding = db.get(Finding, v.finding_id)
        controls = Controls.of(db.get(TenantScanSettings, tenant_id))
        target = build_target(db, finding, controls)
        before = db.get(Evidence, v.before_evidence_id) if v.before_evidence_id else None
        before_data = dict(before.data) if before else None
        validator = registry.VALIDATORS[v.validator]
    try:
        result = validator.run(target)
    except Exception as exc:  # noqa: BLE001 - a crashing validator is inconclusive, never "fixed"
        log.exception("validator %s failed", v.validator)
        result = registry.Result("inconclusive", f"The validator failed to run ({type(exc).__name__}); the finding is not resolved.")
    if result.outcome not in ("fixed", "present", "inconclusive"):
        result = registry.Result("inconclusive", "The validator returned no usable result.")
    with scoped_tx("tenant", tenant_id) as db:
        _apply(db, validation_id, result, before_data)
    if result.outcome in ("fixed", "present"):
        from ..posture.engine import safe_recalculate

        safe_recalculate(tenant_id, f"validation {result.outcome}")
    return result.outcome


def _apply(db, validation_id: uuid.UUID, result: registry.Result, before_data: dict | None) -> None:
    now = datetime.now(timezone.utc)
    v = db.get(Validation, validation_id)
    f = db.scalar(select(Finding).where(Finding.id == v.finding_id).with_for_update())
    ev = None
    if result.outcome in ("fixed", "present") and result.evidence:
        data = {**result.evidence, "validator": v.validator, "validation": v.number}
        ev = Evidence(tenant_id=f.tenant_id, scan_id=None, finding_id=f.id, kind="validation",
                      outcome="pass" if result.outcome == "fixed" else "fail", data=data, sha256=evidence_hash(data))
        db.add(ev)
        db.flush()
    v.status, v.detail, v.finished_at = result.outcome, result.detail[:2000], now
    v.after_evidence_id = ev.id if ev else None
    v.comparison = compare(before_data, result.evidence) if result.evidence else None
    f.last_validated_at = now
    current = f.status
    working_status = v.previous_status if v.previous_status in ACTIVE and v.previous_status != "pending_validation" else "open"
    note = f"Validation #{v.number} ({v.validator}): {result.detail}"
    if current in ("accepted_risk", "false_positive"):
        # triaged while the validation was running; keep the analyst decision
        v.resulting_status = current
    elif result.outcome == "fixed":
        if current != "resolved":
            f.status, f.resolved_at, f.status_reason = "resolved", now, "Verified fixed by targeted revalidation."
            if f.cve_id:
                f.vuln_status = "fixed_verified"
            db.add(FindingEvent(tenant_id=f.tenant_id, finding_id=f.id, actor_user_id=v.requested_by, kind="verified_fixed",
                                from_status=current, to_status="resolved", evidence_id=ev.id if ev else None, note=note))
        else:
            db.add(FindingEvent(tenant_id=f.tenant_id, finding_id=f.id, kind="regression_check", from_status="resolved",
                                to_status="resolved", evidence_id=ev.id if ev else None, note=note))
        if ev:
            f.latest_evidence_id = ev.id
    elif result.outcome == "present":
        if current == "resolved":
            f.status, f.resolved_at, f.status_reason = "reopened", None, "Regression detected by revalidation."
            if f.cve_id and f.vuln_status == "fixed_verified":
                f.vuln_status = "potentially_affected"
            db.add(FindingEvent(tenant_id=f.tenant_id, finding_id=f.id, kind="regressed", from_status="resolved",
                                to_status="reopened", evidence_id=ev.id if ev else None, note=note))
        else:
            f.status, f.status_reason = working_status, "Revalidation: the issue is still present."
            db.add(FindingEvent(tenant_id=f.tenant_id, finding_id=f.id, actor_user_id=v.requested_by, kind="validation_failed",
                                from_status=current, to_status=working_status, evidence_id=ev.id if ev else None, note=note))
        if ev:
            f.latest_evidence_id = ev.id
        f.last_seen = now
    else:  # inconclusive
        if current == "resolved":
            db.add(FindingEvent(tenant_id=f.tenant_id, finding_id=f.id, kind="regression_check", from_status="resolved",
                                to_status="resolved", note=note))
        else:
            f.status, f.status_reason = "unable_to_verify", result.detail[:2000]
            db.add(FindingEvent(tenant_id=f.tenant_id, finding_id=f.id, actor_user_id=v.requested_by, kind="unable_to_verify",
                                from_status=current, to_status="unable_to_verify", note=note))
    v.resulting_status = f.status
    db.flush()
    recompute_asset_risk(db, f.tenant_id)
    if f.status != current and f.status in ("resolved", "reopened"):
        from ..scanning.findings_engine import _emit

        _emit(db, f.tenant_id, "finding.resolved" if f.status == "resolved" else "finding.reopened", f,
              f"Resolve & Revalidate {v.validator}: {result.outcome}.")


def schedule_regression_checks(limit_per_tenant: int = 50) -> int:
    """Daily: re-check recently resolved findings (regression window) and findings that could not be
    verified, so regressions and late fixes surface without a full scan."""
    from ..models import Tenant
    from .sla import policy_for

    queued = 0
    with system_tx() as db:
        tenant_ids = db.scalars(select(Tenant.id).where(Tenant.status == "active")).all()
    for tid in tenant_ids:
        with scoped_tx("tenant", tid) as db:
            days = policy_for(db, tid).regression_check_days
            if days <= 0:
                continue
            since = datetime.now(timezone.utc) - timedelta(days=days)
            day_ago = datetime.now(timezone.utc) - timedelta(hours=20)
            rows = db.scalars(select(Finding).where(
                ((Finding.status == "resolved") & (Finding.resolved_at >= since)) | (Finding.status == "unable_to_verify"),
                (Finding.last_validated_at.is_(None)) | (Finding.last_validated_at < day_ago),
            ).order_by(Finding.priority.desc().nullslast(), Finding.risk_score.desc()).limit(limit_per_tenant)).all()
            batch = uuid.uuid4()
            for f in rows:
                try:
                    enqueue(db, f, trigger="scheduled", requested_by=None, batch_id=batch)
                    queued += 1
                except NotRevalidatable:
                    continue
    return queued
