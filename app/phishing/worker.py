"""Scheduled takedown follow-up (host side).

Community owns the loop, the database and the page checks. *When* to check again
and when to suggest another notice is decided by the planner that the private
Enterprise package registers. Without a license the worker exits. It never sends
a notice: that remains a human action.
"""
from __future__ import annotations

import logging
import os
import time
from datetime import datetime, timedelta

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app import audit, enterprise_adapter, features, saas, tenant_guard
from app.collection import healthcheck
from app.collection.registry import _Registry
from app.models import TakedownRequest, Tenant, utcnow
from app.phishing import service, takedown

LOG = logging.getLogger("threatforge.takedown.worker")
ACTOR = "takedown-worker"
FALLBACK_DELAY = timedelta(hours=6)
planners: _Registry = _Registry("takedown planner")


def _last_suggestion(row: TakedownRequest) -> datetime | None:
    for entry in reversed(row.history or []):
        if entry.get("kind") == "renotify_suggested":
            return datetime.fromisoformat(entry["at"])
    return None


def _state(row: TakedownRequest) -> dict:
    return {"status": row.status, "last_outcome": row.last_outcome, "notify_count": row.notify_count,
            "last_notified_at": takedown.as_utc(row.last_notified_at),
            "last_suggested_at": takedown.as_utc(_last_suggestion(row)),
            "offline_since": takedown.as_utc(row.offline_since),
            "monitor_until": takedown.as_utc(row.monitor_until)}


def run_once(db: Session, planner, *, limit: int = 25) -> int:
    now = utcnow()
    due = db.execute(
        select(TakedownRequest.id, TakedownRequest.tenant_id).join(Tenant, Tenant.id == TakedownRequest.tenant_id).where(
            Tenant.status == "active",
            TakedownRequest.status.in_(("notified", "removed", "reappeared")),
            or_(TakedownRequest.next_check_at.is_(None), TakedownRequest.next_check_at <= now),
        ).order_by(TakedownRequest.next_check_at, TakedownRequest.id).limit(limit)).all()
    done = 0
    for takedown_id, tenant_id in due:
        healthcheck.touch_heartbeat()
        with tenant_guard.only(db, tenant_id):
            done += _check(db, planner, takedown_id)
    return done


def _check(db: Session, planner, takedown_id: int) -> bool:
    try:
        row = db.get(TakedownRequest, takedown_id)
        result = service.recheck(db, row, actor=ACTOR)
        plan = dict(planner.plan(_state(row), utcnow()) or {})
        row.next_check_at = None if row.status in takedown.TERMINAL else (
            plan.get("next_check_at") or utcnow() + FALLBACK_DELAY)
        if plan.get("renotify"):
            service.add_history(row, "renotify_suggested", ACTOR, reason=str(plan.get("reason", ""))[:200])
        db.commit()
        if result["changed"]:
            audit.record(db, actor=ACTOR, actor_role="service", tenant_id=row.tenant_id,
                         action="takedown.status_changed", target_type="takedown",
                         target_id=row.id, detail={"from": result["previous_status"], "to": row.status})
        return True
    except Exception as exc:  # one bad row must not stop the others
        db.rollback()
        LOG.error("takedown check failed id=%s error_type=%s", takedown_id, type(exc).__name__)
        row = db.get(TakedownRequest, takedown_id)
        if row is not None:
            row.next_check_at = utcnow() + FALLBACK_DELAY
            db.commit()
        return False


def main() -> int:
    logging.basicConfig(level=logging.INFO)
    from app.database import SessionLocal

    saas.separate_customers()
    enterprise_adapter.register_takedown_extensions(planners)
    if not features.is_enabled(features.Feature.TAKEDOWN_AUTOMATION):
        LOG.error("takedown.automation is not licensed; worker will not start")
        return 2
    planner = planners.get("default")
    if planner is None:
        LOG.error("no takedown planner registered; worker will not start")
        return 2
    interval = max(30, min(int(os.getenv("THREATFORGE_TAKEDOWN_POLL_INTERVAL", "60")), 600))
    while True:
        healthcheck.touch_heartbeat()
        if not features.is_enabled(features.Feature.TAKEDOWN_AUTOMATION):
            LOG.error("takedown.automation license is no longer active; stopping")
            return 2
        try:
            with SessionLocal() as db:
                LOG.info("takedown cycle checked=%s", run_once(db, planner))
        except Exception as exc:
            LOG.error("takedown cycle failed error_type=%s", type(exc).__name__)
        time.sleep(interval)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
