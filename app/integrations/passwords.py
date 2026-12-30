"""Asks whether imported passwords already circulate in public breaches.

When a tenant turns the check on, each imported password leaves its SHA-1 in
``password_check``, sealed with the vault key. A run opens a batch, the connector asks
the service with the first five characters only, the count goes to the finding and the
sealed value is deleted. What is not answered in ``EXPIRES`` is deleted unanswered.
"""
from __future__ import annotations

import hashlib
import logging
from datetime import timedelta

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app import audit, features, integrations, vault
from app.integrations import transport
from app.integrations.schemas import address_field
from app.models import (ExposureFinding, IntegrationConnection, IntegrationSync, PasswordCheck,
                        utcnow)

LOG = logging.getLogger("threatforge.integrations")
NAME = "pwned"
BATCH = 200
BATCHES_PER_TURN = 20
EXPIRES = timedelta(days=7)
IDLE = timedelta(days=1)
LEASE = timedelta(minutes=10)


def _aad(connection_id: int, finding_id: int) -> bytes:
    return f"tf-password-check-v1|{connection_id}|{finding_id}".encode()


class Queue:
    """Receives the passwords of one import. Does nothing when the check is off."""

    def __init__(self, db: Session, tenant_id: int) -> None:
        self.db, self.row, self.key, self.added = db, None, None, set()
        d = integrations.get_descriptor(NAME)
        if not integrations.has_connector(NAME) or not features.is_enabled(d.feature):
            return
        row = db.scalar(select(IntegrationConnection).where(
            IntegrationConnection.tenant_id == tenant_id, IntegrationConnection.name == NAME,
            IntegrationConnection.enabled.is_(True)))
        if row is None:
            return
        try:
            self.key = vault._keys()[0]
        except vault.VaultError as exc:
            LOG.error("breach check skipped: %s", exc.code)
            return
        self.row = row

    def add(self, finding: ExposureFinding, password: str) -> None:
        if self.row is None or not password or "password_seen" in (finding.detail or {}):
            return
        self.db.flush()  # gives the finding its id
        if finding.id in self.added or self.db.scalar(
                select(PasswordCheck.id).where(PasswordCheck.finding_id == finding.id)) is not None:
            return
        self.added.add(finding.id)
        digest = hashlib.sha1(password.encode("utf-8"), usedforsecurity=False).hexdigest().upper()
        self.db.add(PasswordCheck(connection_id=self.row.id, finding_id=finding.id, key_id=self.key[0],
                                  sealed=vault.seal(self.key[1], digest, _aad(self.row.id, finding.id))))

    def close(self) -> None:
        """Ask the worker to run now. The caller commits."""
        if self.added:
            state = self.db.get(IntegrationSync, self.row.id)
            if state is not None and not state.failures:
                state.next_run_at = utcnow()


def purge(db: Session) -> int:
    """Delete what waited too long, also when the check or the license was turned off."""
    return db.execute(delete(PasswordCheck).where(PasswordCheck.created_at < utcnow() - EXPIRES)
                      .execution_options(synchronize_session=False)).rowcount or 0


def waiting(db: Session, connection_id: int) -> int:
    return db.scalar(select(func.count()).select_from(PasswordCheck)
                     .where(PasswordCheck.connection_id == connection_id)) or 0


def _open(rows: list) -> dict[int, str]:
    """Digest of each check. One sealed with a lost key is left out."""
    keys, found = dict(vault._keys()), {}
    for row in rows:
        try:
            found[row.id] = vault.unseal(keys[row.key_id], bytes(row.sealed), _aad(row.connection_id, row.finding_id))
        except (KeyError, vault.VaultError):
            LOG.warning("a password waiting for the breach check could not be opened and was discarded")
    return found


def run(session_factory, connection_id: int, locked, *, beat=lambda: None) -> str:
    """Same results as ``sync.run``. Failures are recorded by the caller."""
    for _ in range(BATCHES_PER_TURN):
        beat()
        with session_factory() as db:
            state, row = locked(db, connection_id)
            if state is None or row is None or not row.enabled:
                return "changed"
            purge(db)
            rows = list(db.scalars(select(PasswordCheck).where(PasswordCheck.connection_id == connection_id)
                                   .order_by(PasswordCheck.id).limit(BATCH)))
            progress = dict(state.progress or {})
            counts = progress.get("counts") or {"read": 0, "seen": 0}
            if not rows:
                now = utcnow()
                if counts["read"]:
                    state.result = {"checked": counts["read"], "seen": counts["seen"]}
                    audit.record(db, actor="integration-worker", actor_role="service", tenant_id=row.tenant_id,
                                 action="integration.password_check_finished", target_type="integration",
                                 target_id=row.id, detail=dict(state.result), commit=False)
                    state.last_success_at = now
                state.progress, state.lease_until, state.next_run_at = {}, None, now + IDLE
                state.failures, state.error_code = 0, None
                db.commit()
                return "done"
            digests, ids = _open(rows), [r.id for r in rows]
            state.progress, state.lease_until = {"counts": counts}, utcnow() + LEASE
            address = dict(row.config_json or {})[address_field(NAME)]
            db.commit()
        connector = integrations.get_connector(NAME)
        http = transport.client(address, timeout=20.0, text=True)
        answers: dict[str, int] = {}
        for digest in sorted(set(digests.values())):
            if digest not in answers:
                group = [d for d in digests.values() if d[:5] == digest[:5]]
                answers.update(connector.seen(http, group))
                beat()
        with session_factory() as db:
            state, row = locked(db, connection_id)
            if state is None or row is None:
                return "changed"
            now = utcnow().isoformat()
            # A finding that was removed in the meantime took its check with it.
            for check in db.scalars(select(PasswordCheck).where(PasswordCheck.id.in_(ids))):
                if check.id in digests:
                    finding = db.scalar(select(ExposureFinding).where(ExposureFinding.id == check.finding_id)
                                        .with_for_update().execution_options(populate_existing=True))
                    seen = int(answers[digests[check.id]])
                    if finding is not None:
                        finding.detail = {**(finding.detail or {}), "password_seen": seen, "password_checked_at": now}
                        counts = {"read": counts["read"] + 1, "seen": counts["seen"] + (seen > 0)}
                db.delete(check)
            state.progress = {"counts": counts}
            db.commit()
    with session_factory() as db:  # a large import: give the others a turn
        state, _ = locked(db, connection_id)
        if state is not None:
            state.lease_until = None
            db.commit()
    return "continue"
