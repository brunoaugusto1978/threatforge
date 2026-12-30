"""Delivers queued webhook events: ``python -m app.alerting.worker``."""
from __future__ import annotations

import logging
import os
import time

from app import vault
from app.alerting import service
from app.collection import healthcheck
from app.integrations import passwords

LOG = logging.getLogger("threatforge.webhooks.worker")
PURGE_EVERY = 6 * 3600


def run_once(session_factory) -> dict:
    result: dict = {}
    with session_factory() as db:
        ids = service.claim(db)
    for outbox_id in ids:
        healthcheck.touch_heartbeat()
        with session_factory() as db:
            status = service.deliver(db, outbox_id)
        result[status] = result.get(status, 0) + 1
    return result


def main() -> int:
    logging.basicConfig(level=logging.INFO)
    from app.database import SessionLocal

    interval = max(2, min(int(os.getenv("THREATFORGE_WEBHOOK_POLL_INTERVAL", "5")), 60))
    ready, last_purge = None, 0.0
    while True:
        healthcheck.touch_heartbeat()
        now_ready = vault.is_ready()
        if now_ready != ready:
            ready = now_ready
            LOG.info("vault ready, delivering events" if ready else "vault not configured, webhooks are idle")
        try:
            if ready:
                result = run_once(SessionLocal)
                if result:
                    LOG.info("webhook cycle %s", result)
            if time.monotonic() - last_purge > PURGE_EVERY or last_purge == 0.0:
                with SessionLocal() as db:
                    service.purge(db)
                    passwords.purge(db)
                    db.commit()
                last_purge = time.monotonic()
        except Exception as exc:
            LOG.error("webhook cycle failed error_type=%s", type(exc).__name__)
        time.sleep(interval)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
