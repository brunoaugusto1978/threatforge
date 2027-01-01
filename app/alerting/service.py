"""Webhook channels, event queue and delivery state. E-mail is in ``email_alerts``.

Events are written in the caller's transaction and delivered later by
``app.alerting.worker``. Delivery is at-least-once: receivers must ignore a
repeated ``X-ThreatForge-Delivery``.
"""
from __future__ import annotations

import hashlib
import logging
import secrets as pysecrets
from datetime import datetime, timedelta

from sqlalchemy import delete, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app import enterprise_adapter, license_limits, vault
from app.alerting import sender
from app.models import AlertOutbox, Tenant, TenantAlertChannel, utcnow

LOG = logging.getLogger("threatforge.webhooks")

EVENTS = {
    "brand_abuse.detected": "A brand scan found an abusive domain",
    "subdomain.abandoned": "A subdomain of yours points to an address that no longer exists",
    "subdomain.discovered": "A new subdomain of yours appeared",
    "phishing.detected": "A page analysis concluded that phishing is likely",
    "takedown.status_changed": "The status of a takedown changed",
    "credential.vip_exposed": "A monitored VIP identity appeared in a leak",
}
TEST_EVENT = "webhook.test"
MAX_CHANNELS = 10
RETRY_MINUTES = (1, 5, 30, 120, 360, 720)  # after attempts 1 to 6; the 7th is final
LEASE = timedelta(minutes=5)
KEEP = timedelta(days=30)


# ---------- channels ----------
def live_channels(db: Session, tenant_id: int, types: tuple = ("webhook",)) -> list[TenantAlertChannel]:
    return list(db.scalars(select(TenantAlertChannel).where(
        TenantAlertChannel.tenant_id == tenant_id, TenantAlertChannel.channel_type.in_(types),
        TenantAlertChannel.deleted_at.is_(None)).order_by(TenantAlertChannel.id)))


def email_package():
    """The private package writes the alert e-mails. None without it or a valid license."""
    return getattr(enterprise_adapter.load_saas(), "alert_email", None) if license_limits.is_licensed() else None


def new_signing_secret() -> str:
    return "tfwh_" + pysecrets.token_urlsafe(32)


def put_secret(db: Session, channel: TenantAlertChannel, name: str, value: str) -> None:
    """Replace one secret of a channel. The caller commits."""
    refs = dict(channel.secret_refs or {})
    old = refs.get(name)
    refs[name] = vault.store(db, tenant_id=channel.tenant_id, scope=f"webhook:{channel.id}",
                             name=name, value=value)
    channel.secret_refs = refs
    channel.secrets_metadata = {key: {"present": True} for key in refs}
    if old:
        vault.delete(db, tenant_id=channel.tenant_id, ref=old)


def create_channel(db: Session, *, tenant_id: int, name: str, url: str, events: list[str],
                   actor: str) -> tuple[TenantAlertChannel, str]:
    """Returns the channel and its signing secret, which is shown only once."""
    dest = sender.resolve(url)
    channel = TenantAlertChannel(tenant_id=tenant_id, name=name, channel_type="webhook", enabled=True,
                                 config_json={"host": dest.netloc, "events": sorted(set(events))},
                                 secret_refs={}, secrets_metadata={}, created_by=actor)
    db.add(channel)
    db.flush()
    secret = new_signing_secret()
    put_secret(db, channel, "webhook_url", url.strip())
    put_secret(db, channel, "signing_secret", secret)
    return channel, secret


def change_url(db: Session, channel: TenantAlertChannel, url: str) -> None:
    dest = sender.resolve(url)
    put_secret(db, channel, "webhook_url", url.strip())
    channel.config_json = {**(channel.config_json or {}), "host": dest.netloc}


def remove_channel(db: Session, channel: TenantAlertChannel, actor: str) -> None:
    """Hide the channel, destroy its secrets and stop what is still queued."""
    now = utcnow()
    for ref in (channel.secret_refs or {}).values():
        vault.delete(db, tenant_id=channel.tenant_id, ref=ref)
    channel.enabled, channel.deleted_at, channel.deleted_by = False, now, actor
    channel.secret_refs, channel.secrets_metadata = {}, {}
    for row in db.scalars(select(AlertOutbox).where(
            AlertOutbox.alert_channel_id == channel.id,
            AlertOutbox.status.in_(("pending", "sending", "failed")))):
        row.status, row.error_code, row.next_attempt_at = "dead_letter", "channel_deleted", None


# ---------- queue ----------
def enqueue(db: Session, channel: TenantAlertChannel, event_type: str, key: str, data: dict) -> bool:
    dedup = hashlib.sha256(
        f"webhook-v1|{channel.tenant_id}|{channel.id}|{event_type}|{key}".encode()).hexdigest()
    if db.scalar(select(AlertOutbox.id).where(AlertOutbox.dedup_key == dedup)) is not None:
        return False
    event = {"id": f"evt_{dedup[:32]}", "type": event_type, "version": 1,
             "created_at": utcnow().isoformat(), "tenant_id": channel.tenant_id, "data": data}
    try:
        with db.begin_nested():  # a concurrent duplicate must not break the caller
            db.add(AlertOutbox(tenant_id=channel.tenant_id, alert_channel_id=channel.id,
                               template=event_type, template_version="1", dedup_key=dedup,
                               status="pending", attempts=0, payload_json=event))
            db.flush()
    except IntegrityError:
        return False
    return True


def emit(db: Session, *, tenant_id: int, event_type: str, key: str, data: dict) -> int:
    """Queue an event for every enabled channel that wants it. Never raises.

    ``key`` identifies the fact: the same fact is queued once per channel.
    The caller commits.
    """
    if event_type not in EVENTS:
        raise ValueError(f"unknown event type: {event_type}")
    try:
        return sum(enqueue(db, channel, event_type, key, data)
                   for channel in live_channels(db, tenant_id, ("webhook", "email"))
                   if channel.enabled and event_type in (channel.config_json or {}).get("events", [])
                   and (channel.channel_type == "webhook" or email_package() is not None))
    except Exception as exc:  # an alert must never undo the detection itself
        LOG.error("event not queued type=%s error_type=%s", event_type, type(exc).__name__)
        return 0


def enqueue_test(db: Session, channel: TenantAlertChannel) -> None:
    enqueue(db, channel, TEST_EVENT, pysecrets.token_hex(8),
             {"message": "This is a test event from ThreatForge."})


def retry(row: AlertOutbox) -> None:
    row.status, row.attempts, row.next_attempt_at, row.error_code = "pending", 0, None, None


# ---------- delivery ----------
def finish(row: AlertOutbox, error: str | None, *, permanent: bool = False) -> None:
    """Record the outcome of one attempt."""
    now = utcnow()
    row.error_code = error
    if error is None:
        row.status, row.delivered_at, row.next_attempt_at = "delivered", now, None
    elif permanent or row.attempts > len(RETRY_MINUTES):
        row.status, row.next_attempt_at = "dead_letter", None
    else:
        row.status = "failed"
        row.next_attempt_at = now + timedelta(minutes=RETRY_MINUTES[row.attempts - 1])


def claim(db: Session, *, limit: int = 20, now: datetime | None = None) -> list[int]:
    """Lease due events. An expired lease (crashed worker) is claimed again."""
    now = now or utcnow()
    rows = list(db.scalars(
        select(AlertOutbox)
        .join(TenantAlertChannel, TenantAlertChannel.id == AlertOutbox.alert_channel_id)
        .join(Tenant, Tenant.id == AlertOutbox.tenant_id)
        .where(TenantAlertChannel.channel_type == "webhook", TenantAlertChannel.enabled.is_(True),
               TenantAlertChannel.deleted_at.is_(None), Tenant.status == "active",
               AlertOutbox.status.in_(("pending", "failed", "sending")),
               or_(AlertOutbox.next_attempt_at.is_(None), AlertOutbox.next_attempt_at <= now))
        .order_by(AlertOutbox.attempts, AlertOutbox.id).limit(limit)  # new events before retries
        .with_for_update(of=AlertOutbox, skip_locked=True)))
    for row in rows:
        row.status, row.attempts, row.next_attempt_at = "sending", (row.attempts or 0) + 1, now + LEASE
    ids = [row.id for row in rows]
    db.commit()
    return ids


def deliver(db: Session, outbox_id: int) -> str:
    """Send one leased event and record the outcome."""
    row = db.get(AlertOutbox, outbox_id)
    channel = db.get(TenantAlertChannel, row.alert_channel_id)
    if row.status != "sending" or channel is None or channel.deleted_at is not None:
        return row.status
    event, refs, tenant_id = row.payload_json, channel.secret_refs or {}, row.tenant_id
    error, permanent = None, False
    try:
        url = vault.load(db, tenant_id=tenant_id, ref=refs.get("webhook_url", ""))
        secret = vault.load(db, tenant_id=tenant_id, ref=refs.get("signing_secret", ""))
        db.commit()  # no transaction stays open during the network call
        sender.send(url, secret, event, delivery_id=str(event.get("id", "")))
    except vault.VaultError as exc:
        error = exc.code
    except sender.SendError as exc:
        error, permanent = exc.code, exc.permanent
    except Exception as exc:
        LOG.error("delivery failed id=%s error_type=%s", outbox_id, type(exc).__name__)
        error = "internal_error"
    db.rollback()
    row = db.scalar(select(AlertOutbox).where(AlertOutbox.id == outbox_id).with_for_update()
                    .execution_options(populate_existing=True))
    if row is None or row.status != "sending":  # deleted or cancelled meanwhile
        db.rollback()
        return "skipped"
    finish(row, error, permanent=permanent)
    status = row.status
    db.commit()
    return status


def purge(db: Session) -> int:
    """Finished deliveries are kept for 30 days."""
    channels = select(TenantAlertChannel.id).where(TenantAlertChannel.channel_type.in_(("webhook", "email")))
    done = db.execute(delete(AlertOutbox).where(
        AlertOutbox.status.in_(("delivered", "dead_letter")), AlertOutbox.updated_at < utcnow() - KEEP,
        AlertOutbox.alert_channel_id.in_(channels)).execution_options(synchronize_session=False))
    db.commit()
    return done.rowcount or 0
