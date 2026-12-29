"""Runs scheduled imports: ``python -m app.integrations.worker``."""
from __future__ import annotations

import logging
import os
import time

from app import enterprise_adapter, features, integrations, vault
from app.collection import healthcheck
from app.integrations import sync

LOG = logging.getLogger("threatforge.integrations.worker")


def licensed() -> bool:
    return any(integrations.has_connector(d.name) and features.is_enabled(d.feature)
               for d in integrations.list_descriptors())


def run_once(session_factory) -> dict:
    with session_factory() as db:
        ids = sync.claim(db)
    return {connection_id: sync.run(session_factory, connection_id, beat=healthcheck.touch_heartbeat)
            for connection_id in ids}


def main() -> int:
    logging.basicConfig(level=logging.INFO)
    from app.database import SessionLocal

    enterprise_adapter.register_integration_extensions(integrations.register_connector)
    if not licensed():
        LOG.error("no licensed integration; worker will not start")
        return 2
    if not vault.is_ready():
        LOG.error("the secret vault is not configured; worker will not start")
        return 2
    interval = max(5, min(int(os.getenv("THREATFORGE_INTEGRATION_POLL_INTERVAL", "15")), 300))
    while True:
        healthcheck.touch_heartbeat()
        if not licensed():
            LOG.error("the integration license is no longer active; stopping")
            return 2
        try:
            result = run_once(SessionLocal)
            if result:
                LOG.info("integration cycle %s", result)
        except Exception as exc:
            LOG.error("integration cycle failed error_type=%s", type(exc).__name__)
        time.sleep(interval)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
