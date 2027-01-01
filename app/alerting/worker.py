"""Delivers queued webhook events and alert e-mails: ``python -m app.alerting.worker``."""
from __future__ import annotations

import logging
import os
import time

from sqlalchemy import select

from app import contracts, customer_data, saas, tenant_guard, vault
from app.alerting import email_alerts, service
from app.brand import suffix_updates
from app.collection import healthcheck
from app.integrations import passwords
from app.models import AlertOutbox, TenantAlertChannel

LOG = logging.getLogger("threatforge.webhooks.worker")
PURGE_EVERY = 6 * 3600


def run_once(session_factory) -> dict:
    result: dict = {}
    with session_factory() as db:
        ids = service.claim(db) if vault.is_ready() else []  # e-mail does not need the vault
        channels = email_alerts.due(db)
    for outbox_id in ids:
        healthcheck.touch_heartbeat()
        own = tenant_guard.sessions_of(session_factory, select(AlertOutbox.tenant_id).where(AlertOutbox.id == outbox_id))
        with own() as db:
            status = service.deliver(db, outbox_id)
        result[status] = result.get(status, 0) + 1
    for channel_id in channels:
        healthcheck.touch_heartbeat()
        own = tenant_guard.sessions_of(session_factory, select(TenantAlertChannel.tenant_id).where(
            TenantAlertChannel.id == channel_id))
        with own() as db:
            status = email_alerts.deliver(db, channel_id)
        result[f"email_{status}"] = result.get(f"email_{status}", 0) + 1
    return result


def main() -> int:
    logging.basicConfig(level=logging.INFO)
    from app.database import SessionLocal

    saas.separate_customers()
    interval = max(2, min(int(os.getenv("THREATFORGE_WEBHOOK_POLL_INTERVAL", "5")), 60))
    ready, last_purge = None, 0.0
    while True:
        healthcheck.touch_heartbeat()
        now_ready = vault.is_ready()
        if now_ready != ready:
            ready = now_ready
            LOG.info("vault ready, delivering events" if ready else "vault not configured, webhooks are idle")
        try:
            result = run_once(SessionLocal)
            if result:
                LOG.info("delivery cycle %s", result)
            if time.monotonic() - last_purge > PURGE_EVERY or last_purge == 0.0:
                suffix_updates.update(SessionLocal)
                with SessionLocal() as db:
                    service.purge(db)
                    passwords.purge(db)
                    db.commit()
                    contracts.record_month(db)
                    db.commit()
                customer_data.purge_due(SessionLocal)
                last_purge = time.monotonic()
        except Exception as exc:
            LOG.error("webhook cycle failed error_type=%s", type(exc).__name__)
        time.sleep(interval)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
