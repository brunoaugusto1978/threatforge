"""Scheduled import from an external platform into the tenant's indicators.

A run reads pages until one comes back empty, saving after each page, so it can
stop and continue later. An incremental run asks for what was published since the
last one. A complete run happens once a week and finds what is no longer there.
An indicator missing from an event that was read completely is marked as
withdrawn; nothing is deleted.
"""
from __future__ import annotations

import logging
import re
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, or_, select, update
from sqlalchemy.orm import Session

from app import audit, features, integrations, vault
from app.alerting.sender import SendError
from app.integrations import passwords, push, transport
from app.integrations.schemas import address_field
from app.models import (IntegrationConnection, IntegrationSync, Observable, ObservableSource,
                        Tenant, utcnow)
from app.schemas import validate_observable

LOG = logging.getLogger("threatforge.integrations")
ACTOR = "integration-worker"
PAGES_PER_TURN = 20
MAX_PAGES = 5000
MAX_IOCS = 200_000          # per tenant; protects the database from an oversized server
LEASE = timedelta(minutes=10)
FULL_EVERY = timedelta(days=7)
RUN_EXPIRES = timedelta(hours=24)
CLOCK_MARGIN = timedelta(minutes=10)
_CODE = re.compile(r"^[a-z][a-z0-9_]{1,59}$")


class SyncError(Exception):
    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


def _utc(value: datetime | None) -> datetime | None:
    return value.replace(tzinfo=timezone.utc) if value is not None and value.tzinfo is None else value


def error_code(exc: BaseException) -> str:
    code = str(getattr(exc, "code", ""))
    return code if _CODE.match(code) else "internal_error"


# ---------- configuration ----------
def state_of(db: Session, row: IntegrationConnection) -> IntegrationSync | None:
    return db.get(IntegrationSync, row.id)


def has_secrets(state: IntegrationSync | None, names) -> bool:
    return state is not None and all((state.secret_refs or {}).get(name) for name in names)


def save(db: Session, row: IntegrationConnection, *, secrets: dict, restart: bool,
         moved: bool = False) -> IntegrationSync:
    """Store new secret values and schedule a run now. The caller commits.

    ``moved`` means a new address: a stored secret is never sent there."""
    state = state_of(db, row)
    if state is None:
        state = IntegrationSync(connection_id=row.id, tenant_id=row.tenant_id, secret_refs={}, progress={},
                                cursor=0, failures=0, result={})
        db.add(state)
        db.flush()
    refs = dict(state.secret_refs or {})
    if moved:
        for name in [n for n in refs if n not in secrets]:
            vault.delete(db, tenant_id=row.tenant_id, ref=refs.pop(name))
    for name, value in secrets.items():
        old = refs.get(name)
        refs[name] = vault.store(db, tenant_id=row.tenant_id, scope=f"integration:{row.id}", name=name, value=value)
        if old:
            vault.delete(db, tenant_id=row.tenant_id, ref=old)
    state.secret_refs = refs
    state.progress = {}  # a run in progress notices this and stops
    if restart:
        state.cursor, state.last_full_at, state.last_success_at, state.result = 0, None, None, {}
        push.forget(db, row.id)
    state.failures, state.error_code, state.next_run_at, state.lease_until = 0, None, utcnow(), None
    return state


def forget(db: Session, row: IntegrationConnection) -> None:
    """Remove the connection, its secrets and its origin records. Indicators stay."""
    state = state_of(db, row)
    for ref in ((state.secret_refs if state else None) or {}).values():
        vault.delete(db, tenant_id=row.tenant_id, ref=ref)
    db.delete(row)


def load_secrets(db: Session, state: IntegrationSync) -> dict:
    return {name: vault.load(db, tenant_id=state.tenant_id, ref=ref)
            for name, ref in (state.secret_refs or {}).items()}


# ---------- run ----------
def claim(db: Session, *, limit: int = 5) -> list[int]:
    now = utcnow()
    names = [d.name for d in integrations.list_descriptors()
             if integrations.has_connector(d.name) and features.is_enabled(d.feature)]
    if not names:
        return []
    rows = list(db.scalars(
        select(IntegrationSync)
        .join(IntegrationConnection, IntegrationConnection.id == IntegrationSync.connection_id)
        .join(Tenant, Tenant.id == IntegrationSync.tenant_id)
        .where(IntegrationConnection.enabled.is_(True), IntegrationConnection.name.in_(names),
               Tenant.status == "active", IntegrationSync.next_run_at <= now,
               or_(IntegrationSync.lease_until.is_(None), IntegrationSync.lease_until < now))
        .order_by(IntegrationSync.next_run_at).limit(limit)
        .with_for_update(of=IntegrationSync, skip_locked=True)))
    for row in rows:
        row.lease_until = now + LEASE
    ids = [row.connection_id for row in rows]
    db.commit()
    return ids


def _begin(state: IntegrationSync, now: datetime) -> dict:
    progress = dict(state.progress or {})
    if progress.get("run") and now - datetime.fromisoformat(progress["started"]) < RUN_EXPIRES:
        return progress
    last_full = _utc(state.last_full_at)
    full = not state.cursor or last_full is None or now - last_full >= FULL_EVERY
    return {"run": uuid.uuid4().hex, "started": now.isoformat(), "full": full, "since": 0 if full else state.cursor,
            "page": 1, "newest": 0, "first": "",
            "counts": {"read": 0, "new_iocs": 0, "withdrawn": 0, "skipped": {}}}


def _store(db: Session, row: IntegrationConnection, run: str, items: list, counts: dict) -> None:
    wanted: dict[tuple[str, str], None] = {}
    links: dict[tuple[str, tuple[str, str]], dict] = {}
    tenant = db.get(Tenant, row.tenant_id)
    for item in items:
        if push.is_own(tenant, str(item["event_ref"]), str(item["external_id"])):
            counts["skipped"]["sent_by_threatforge"] = counts["skipped"].get("sent_by_threatforge", 0) + 1
            continue
        for kind, raw in item["indicators"]:
            try:
                key = (kind, validate_observable(kind, raw))
                if len(key[1]) > 2048:
                    raise ValueError
            except ValueError:
                counts["skipped"]["invalid_value"] = counts["skipped"].get("invalid_value", 0) + 1
                continue
            wanted[key] = None
            links[(str(item["external_id"])[:80], key)] = item
    if not wanted:
        return
    found = {(o.type, o.value): o for o in _in_chunks(
        db, Observable, Observable.value, [value for _, value in wanted], Observable.tenant_id == row.tenant_id)}
    missing = [key for key in wanted if key not in found]
    if missing:
        total = db.scalar(select(func.count()).select_from(Observable).where(Observable.tenant_id == row.tenant_id))
        if (total or 0) + len(missing) > MAX_IOCS:
            raise SyncError("ioc_limit_reached")
        for key in missing:
            found[key] = Observable(tenant_id=row.tenant_id, type=key[0], value=key[1])
            db.add(found[key])
        db.flush()
        counts["new_iocs"] += len(missing)
    known = {(s.external_id, s.observable_id): s for s in _in_chunks(
        db, ObservableSource, ObservableSource.external_id, [ref for ref, _ in links],
        ObservableSource.connection_id == row.id)}
    for (ref, key), item in links.items():
        observable_id = found[key].id
        source = known.get((ref, observable_id))
        if source is None:
            source = ObservableSource(tenant_id=row.tenant_id, connection_id=row.id, observable_id=observable_id,
                                      source=row.name, external_id=ref)
            db.add(source)
        source.event_ref, source.data = str(item["event_ref"])[:80], dict(item["data"])
        source.seen_run, source.withdrawn_at = run, None


def _in_chunks(db: Session, model, column, values: list, *where):
    values = list(dict.fromkeys(values))
    for start in range(0, len(values), 500):
        yield from db.scalars(select(model).where(column.in_(values[start:start + 500]), *where))


def _withdraw(db: Session, row: IntegrationConnection, progress: dict) -> int:
    """Mark what the completed run should have seen and did not."""
    run, counts = progress["run"], progress["counts"]
    if progress["full"] and not counts["read"]:
        return 0  # an empty server looks the same as a key that lost access
    stale = update(ObservableSource).where(
        ObservableSource.connection_id == row.id, ObservableSource.withdrawn_at.is_(None),
        ObservableSource.seen_run != run)
    if not progress["full"]:
        seen = select(ObservableSource.event_ref).where(
            ObservableSource.connection_id == row.id, ObservableSource.seen_run == run)
        stale = stale.where(ObservableSource.event_ref.in_(seen))
    return db.execute(stale.values(withdrawn_at=utcnow()).execution_options(synchronize_session=False)).rowcount or 0


def _withdraw_now(db: Session, row: IntegrationConnection, references: list) -> int:
    """The server says these are no longer valid."""
    total = 0
    for start in range(0, len(references), 500):
        total += db.execute(update(ObservableSource).where(
            ObservableSource.connection_id == row.id, ObservableSource.withdrawn_at.is_(None),
            ObservableSource.external_id.in_([str(r)[:80] for r in references[start:start + 500]]))
            .values(withdrawn_at=utcnow()).execution_options(synchronize_session=False)).rowcount or 0
    return total


def _locked(db: Session, connection_id: int) -> tuple[IntegrationSync | None, IntegrationConnection | None]:
    state = db.scalar(select(IntegrationSync).where(IntegrationSync.connection_id == connection_id)
                      .with_for_update().execution_options(populate_existing=True))
    return state, db.get(IntegrationConnection, connection_id, populate_existing=True)


def run(session_factory, connection_id: int, *, beat=lambda: None) -> str:
    """Advance one claimed connection. Returns done, continue, failed or changed."""
    try:
        with session_factory() as db:
            row = db.get(IntegrationConnection, connection_id)
            connector = integrations.get_connector(row.name) if row is not None else None
            sends, checks = hasattr(connector, "push"), hasattr(connector, "seen")
        if sends:
            return push.run(session_factory, connection_id, _locked, load_secrets, beat=beat)
        if checks:
            return passwords.run(session_factory, connection_id, _locked, beat=beat)
        for turn in range(PAGES_PER_TURN):
            beat()
            with session_factory() as db:
                state, row = _locked(db, connection_id)
                if state is None or row is None or not row.enabled:
                    return "changed"
                if turn and (state.progress or {}).get("run") != run_id:
                    return "changed"  # reconfigured while the page was being read
                progress = _begin(state, utcnow())
                run_id, page = progress["run"], progress["page"]
                state.progress, state.lease_until = progress, utcnow() + LEASE
                name, config, secrets = row.name, dict(row.config_json or {}), load_secrets(db, state)
                db.commit()
            if page > MAX_PAGES:
                raise SyncError("too_many_pages")
            connector = integrations.get_connector(name)
            extra = {"after": progress.get("after", "")} if getattr(connector, "cursor_paging", False) else {}
            answer = connector.page(transport.client(config[address_field(name)]), config, secrets,
                                    since=progress["since"], page=page, **extra)
            beat()
            with session_factory() as db:
                state, row = _locked(db, connection_id)
                if state is None or row is None or (state.progress or {}).get("run") != run_id:
                    return "changed"
                if answer["rows"] and answer["first"] == progress["first"]:
                    raise SyncError("pagination_ignored")
                counts = progress["counts"]
                if answer["rows"]:
                    counts["read"] += answer["rows"]
                    for reason, amount in answer["skipped"].items():
                        counts["skipped"][reason] = counts["skipped"].get(reason, 0) + amount
                    _store(db, row, run_id, answer["items"], counts)
                    counts["withdrawn"] += _withdraw_now(db, row, answer.get("gone") or [])
                    state.progress = {**progress, "counts": counts, "page": page + 1, "first": answer["first"],
                                      "after": str(answer.get("next") or ""),
                                      "newest": max(progress["newest"], answer["newest"])}
                    db.commit()
                    continue
                now = utcnow()
                counts["withdrawn"] += _withdraw(db, row, progress)
                # An event published again while this run was reading must be read next time.
                started = datetime.fromisoformat(progress["started"]) - CLOCK_MARGIN
                state.cursor = max(state.cursor or 0, min(progress["newest"], int(started.timestamp())))
                if progress["full"]:
                    state.last_full_at = now
                state.result = {**counts, "full": progress["full"]}
                state.progress, state.last_success_at, state.lease_until = {}, now, None
                state.failures, state.error_code = 0, None
                state.next_run_at = now + timedelta(minutes=int(config.get("sync_interval_minutes") or 60))
                audit.record(db, actor=ACTOR, actor_role="service", tenant_id=row.tenant_id,
                             action="integration.sync_finished", target_type="integration", target_id=row.id,
                             detail={"integration": name, **state.result}, commit=False)
                db.commit()
                return "done"
        with session_factory() as db:  # large server: give the others a turn
            state, _ = _locked(db, connection_id)
            if state is not None:
                state.lease_until = None
                db.commit()
        return "continue"
    except Exception as exc:
        code = error_code(exc)
        LOG.error("synchronization failed connection=%s code=%s error_type=%s", connection_id, code, type(exc).__name__)
        with session_factory() as db:
            state, row = _locked(db, connection_id)
            if state is not None and row is not None:
                state.failures, state.error_code, state.lease_until = (state.failures or 0) + 1, code, None
                state.next_run_at = utcnow() + timedelta(minutes=min(360, 5 * 2 ** min(state.failures, 7)))
                if code in ("pagination_ignored", "too_many_pages"):
                    state.progress = {}
                db.commit()
        return "failed"


__all__ = ["SendError", "SyncError", "claim", "error_code", "forget", "has_secrets", "load_secrets", "run", "save",
           "state_of"]
