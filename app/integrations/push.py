"""Scheduled delivery of the tenant's indicators to an address chosen by the customer.

``integration_outbound`` records what the other side received, so a run sends only
what is new or changed. An indicator that stops qualifying (lower verdict, no longer
listed by any origin, deleted) is sent once more as revoked. The record is written
after the other side accepts a batch: an interrupted run repeats the batch, with the
same identifiers.

MISP may be origin and destination at once. What it already lists is not sent there,
and what ThreatForge sent there is not imported back (see ``is_own``).
"""
from __future__ import annotations

import logging
import uuid
from datetime import timedelta, timezone
from urllib.parse import urlsplit

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app import audit, integrations
from app.integrations import transport
from app.integrations.schemas import address_field
from app.models import (IntegrationConnection, IntegrationOutbound, Observable, ObservableSource,
                        Tenant, utcnow)

LOG = logging.getLogger("threatforge.integrations")
BATCH = 500
BATCHES_PER_TURN = 40
LEASE = timedelta(minutes=10)
_NAMESPACE = uuid.UUID("6f0c3a52-0d6e-5b0a-9a57-8a6f7b1f2c11")
_REFUSED = "refused:"  # the other side did not keep it; not repeated until it changes
_ACTIVE = (IntegrationOutbound.state != "revoked", IntegrationOutbound.state.not_like(f"{_REFUSED}%"))
_VERDICTS = {"any": None, "suspicious": ("suspicious", "malicious"), "malicious": ("malicious",)}


def reference(tenant_id: int, kind: str, value: str) -> str:
    """Same indicator, same identifier in every delivery."""
    return f"indicator--{uuid.uuid5(_NAMESPACE, f'{tenant_id}|{kind}|{value}')}"


def _seed(tenant: Tenant) -> str:
    """Unlike ``reference``, differs between installations: a MISP can receive from several."""
    made = tenant.created_at
    made = made.replace(tzinfo=timezone.utc) if made.tzinfo is None else made.astimezone(timezone.utc)
    return f"{tenant.id}|{made.isoformat()}"


def event_uuid(tenant: Tenant) -> str:
    return str(uuid.uuid5(_NAMESPACE, f"event|{_seed(tenant)}"))


def is_own(tenant: Tenant, event_ref: str, external_id: str) -> bool:
    """Sent by this tenant. MISP gives random identifiers (version 4) to what people add there."""
    try:
        return event_ref.lower() == event_uuid(tenant) and uuid.UUID(external_id).version == 5
    except ValueError:
        return False


def _same_host(db: Session, row: IntegrationConnection, config: dict) -> set[int]:
    """Connections of this tenant that import from the destination."""
    host = urlsplit(str(config.get(address_field(row.name)) or "")).hostname
    return {other.id for other in db.scalars(select(IntegrationConnection).where(
        IntegrationConnection.tenant_id == row.tenant_id, IntegrationConnection.id != row.id))
        if host and urlsplit(str((other.config_json or {}).get(address_field(other.name)) or "")).hostname == host}


def forget(db: Session, connection_id: int) -> None:
    """The next run sends everything again."""
    db.execute(delete(IntegrationOutbound).where(IntegrationOutbound.connection_id == connection_id))


def _qualifies(obs: Observable, verdicts, origins: list) -> bool:
    if verdicts is not None:
        return obs.verdict in verdicts
    # Without a verdict of our own, it lasts while at least one origin still lists it.
    return obs.verdict in _VERDICTS["suspicious"] or not origins or any(o.withdrawn_at is None for o in origins)


def _scan(db: Session, row: IntegrationConnection, config: dict, connector, after: int) -> tuple[list, int | None]:
    """(what to send, last id read). The id is None after the last indicator."""
    kinds, limit = connector.types(config), min(BATCH, getattr(connector, "batch", BATCH))
    found = list(db.scalars(select(Observable).where(
        Observable.tenant_id == row.tenant_id, Observable.id > after, Observable.type.in_(kinds))
        .order_by(Observable.id).limit(limit)))
    if not found:
        return [], None
    origins: dict[int, list] = {}
    for source in db.scalars(select(ObservableSource).where(
            ObservableSource.tenant_id == row.tenant_id, ObservableSource.observable_id.in_([o.id for o in found]))):
        origins.setdefault(source.observable_id, []).append(source)
    refs = {o.id: reference(row.tenant_id, o.type, o.value) for o in found}
    sent = {s.reference: s for s in db.scalars(select(IntegrationOutbound).where(
        IntegrationOutbound.connection_id == row.id, IntegrationOutbound.reference.in_(list(refs.values()))))}
    verdicts, items = _VERDICTS[config.get("minimum_verdict") or "suspicious"], []
    there, verdict_only = _same_host(db, row, config), getattr(connector, "verdict_only", False)
    seed = _seed(db.get(Tenant, row.tenant_id))
    for obs in found:
        listed = origins.get(obs.id, [])
        active, before = _qualifies(obs, verdicts, listed), sent.get(refs[obs.id])
        state = "revoked" if not active else obs.verdict if verdict_only else f"{obs.verdict}:{obs.score}"
        if before is None and (not active or any(
                o.connection_id in there and o.withdrawn_at is None for o in listed)):
            continue
        if before is not None and before.state in (state, _REFUSED + state):
            before.observable_id = obs.id  # deleted and created again
            continue
        if before is not None and not active and before.state.startswith(_REFUSED):
            before.state = state  # it never got there
            continue
        items.append({"reference": refs[obs.id], "uuid": _uuid(seed, obs.type, obs.value), "observable_id": obs.id,
                      "type": obs.type, "value": obs.value, "verdict": obs.verdict, "score": int(obs.score or 0), "active": active, "state": state,
                      "created": obs.created_at.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
                      "sources": sorted({o.source for o in listed})})
    return items, found[-1].id


def _uuid(seed: str, kind: str, value: str) -> str:
    return str(uuid.uuid5(_NAMESPACE, f"{seed}|{kind}|{value}"))


def _deleted(db: Session, row: IntegrationConnection, connector) -> list:
    """Sent before and no longer in ThreatForge."""
    seed = _seed(db.get(Tenant, row.tenant_id))
    return [{"reference": s.reference, "uuid": _uuid(seed, s.type, s.value), "observable_id": None, "type": s.type,
             "value": s.value, "verdict": "unknown", "score": 0, "active": False, "state": "revoked", "sources": [],
             "created": s.created_at.strftime("%Y-%m-%dT%H:%M:%S.000Z")}
            for s in db.scalars(select(IntegrationOutbound).where(
                IntegrationOutbound.connection_id == row.id, IntegrationOutbound.observable_id.is_(None),
                *_ACTIVE).order_by(IntegrationOutbound.id).limit(min(BATCH, getattr(connector, "batch", BATCH))))]


def _record(db: Session, row: IntegrationConnection, items: list, refused: set) -> None:
    known = {s.reference: s for s in db.scalars(select(IntegrationOutbound).where(
        IntegrationOutbound.connection_id == row.id,
        IntegrationOutbound.reference.in_([i["reference"] for i in items])))}
    alive = set(db.scalars(select(Observable.id).where(
        Observable.id.in_([i["observable_id"] for i in items if i["observable_id"]]))))
    for item in items:
        line = known.get(item["reference"])
        if line is None:
            line = IntegrationOutbound(tenant_id=row.tenant_id, connection_id=row.id, reference=item["reference"],
                                       type=item["type"], value=item["value"])
            db.add(line)
        line.observable_id = item["observable_id"] if item["observable_id"] in alive else None
        line.state = (_REFUSED if item["reference"] in refused else "") + item["state"]
        line.sent_at = utcnow()


def run(session_factory, connection_id: int, locked, load_secrets, *, beat=lambda: None) -> str:
    """Same results as ``sync.run``. Failures are recorded by the caller."""
    for turn in range(BATCHES_PER_TURN):
        beat()
        with session_factory() as db:
            state, row = locked(db, connection_id)
            if state is None or row is None or not row.enabled:
                return "changed"
            progress = dict(state.progress or {})
            if turn and progress.get("run") != run_id:
                return "changed"
            if not progress.get("run"):
                progress = {"run": uuid.uuid4().hex, "after": 0, "counts": {"read": 0, "sent": 0, "revoked": 0}}
            run_id, counts = progress["run"], progress["counts"]
            config, connector = dict(row.config_json or {}), integrations.get_connector(row.name)
            tenant = db.get(Tenant, row.tenant_id)
            target = {**config, "event_uuid": event_uuid(tenant), "event_title": f"ThreatForge - {tenant.name}"}
            items, last = [], None
            if progress["after"] is not None:
                items, last = _scan(db, row, config, connector, progress["after"])
            if last is None:
                items = _deleted(db, row, connector)
            closing = last is None and not items and hasattr(connector, "finish") and not progress.get("closed")
            if last is None and not items and not closing:
                now = utcnow()
                state.result = {"sent": counts["sent"], "revoked": counts["revoked"], "total": db.scalar(
                    select(func.count()).select_from(IntegrationOutbound).where(
                        IntegrationOutbound.connection_id == row.id, *_ACTIVE))}
                if counts.get("refused"):
                    state.result = {**state.result, "refused": counts["refused"]}
                state.progress, state.last_success_at, state.lease_until = {}, now, None
                state.failures, state.error_code = 0, None
                state.next_run_at = now + timedelta(minutes=int(config.get("sync_interval_minutes") or 60))
                audit.record(db, actor="integration-worker", actor_role="service", tenant_id=row.tenant_id,
                             action="integration.delivery_finished", target_type="integration", target_id=row.id,
                             detail={"integration": row.name, **state.result}, commit=False)
                db.commit()
                return "done"
            state.progress, state.lease_until = progress, utcnow() + LEASE
            name, secrets = row.name, load_secrets(db, state) if items or closing else {}
            db.commit()
        http, answer = transport.client(config[address_field(name)]), {}
        if items:
            answer = connector.push(http, target, secrets, items, now=utcnow()) or {}
            beat()
        elif closing:
            connector.finish(http, target, secrets)
            progress["closed"] = True
            beat()
        with session_factory() as db:
            state, row = locked(db, connection_id)
            if state is None or row is None or (state.progress or {}).get("run") != run_id:
                return "changed"
            if items:
                refused = set(answer.get("refused") or ())
                if answer.get("created") and db.scalar(select(IntegrationOutbound.id).where(
                        IntegrationOutbound.connection_id == row.id).limit(1)) is not None:
                    forget(db, row.id)  # what was there before is gone: send everything again
                    last = 0
                _record(db, row, items, refused)
                kept = [i for i in items if i["reference"] not in refused]
                counts["sent"] += sum(1 for i in kept if i["active"])
                counts["revoked"] += sum(1 for i in kept if not i["active"])
                counts["refused"] = counts.get("refused", 0) + len(items) - len(kept)
                counts["read"] = counts["sent"] + counts["revoked"]
            state.progress = {**progress, "after": last, "counts": counts}
            db.commit()
    with session_factory() as db:  # many indicators: give the others a turn
        state, _ = locked(db, connection_id)
        if state is not None:
            state.lease_until = None
            db.commit()
    return "continue"
