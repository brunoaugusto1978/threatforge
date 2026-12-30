"""Brand monitoring service. Exits when the feature is not licensed."""
from __future__ import annotations

import logging
import os
import time

from sqlalchemy import select

from app import enterprise_adapter, features, saas, tenant_guard
from app.brand import monitor
from app.collection import healthcheck
from app.collection.registry import _Registry
from app.models import Brand

LOG = logging.getLogger("threatforge.brand.worker")
planners: _Registry = _Registry("brand monitor planner")


def run_once(session_factory, planner) -> dict:
    """Run every brand that is due, one at a time."""
    done: dict[int, str] = {}
    for _ in range(100):
        if not features.is_enabled(features.Feature.FEEDS_REALTIME):
            break
        healthcheck.touch_heartbeat()
        with session_factory() as db:
            brand_id = monitor.claim(db)
        if brand_id is None:
            break
        own = tenant_guard.sessions_of(session_factory, select(Brand.tenant_id).where(Brand.id == brand_id))
        done[brand_id] = monitor.run(own, brand_id, planner, beat=healthcheck.touch_heartbeat)
    return done


def main() -> int:
    logging.basicConfig(level=logging.INFO)
    logging.getLogger("httpx").setLevel(logging.WARNING)
    from app.database import SessionLocal

    saas.separate_customers()
    enterprise_adapter.register_brand_extensions(planners)
    if not features.is_enabled(features.Feature.FEEDS_REALTIME):
        LOG.error("feeds.realtime is not licensed; worker will not start")
        return 2
    planner = planners.get("default")
    if planner is None:
        LOG.error("no brand monitor planner registered; worker will not start")
        return 2
    interval = max(15, min(int(os.getenv("THREATFORGE_BRAND_POLL_INTERVAL", "30")), 300))
    while True:
        healthcheck.touch_heartbeat()
        if not features.is_enabled(features.Feature.FEEDS_REALTIME):
            LOG.error("feeds.realtime license is no longer active; stopping")
            return 2
        try:
            result = run_once(SessionLocal, planner)
            if result:
                LOG.info("brand cycle %s", result)
        except Exception as exc:
            LOG.error("brand cycle failed error_type=%s", type(exc).__name__)
        time.sleep(interval)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
