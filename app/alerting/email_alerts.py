"""Alerts by e-mail for the team of each organization, with ThreatForge Enterprise.

Recipients are active users of the organization, never typed addresses: the mail server is
shared by the whole installation and must not be used to write to strangers. Alerts of the
same moment go in one message, and the next one waits ``WAIT``.
"""
from __future__ import annotations

import logging
import secrets as pysecrets
from datetime import timedelta

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app import config, mailer
from app.alerting import service
from app.models import AlertOutbox, Tenant, TenantAlertChannel, User, utcnow

LOG = logging.getLogger("threatforge.email_alerts")
TEST_EVENT = "alert.test"
WAIT = timedelta(minutes=10)
TEST_EVERY = timedelta(minutes=2)
MAX_PEOPLE = 20
MAX_EVENTS = 200
_NAME = " email"  # webhooks are saved without spaces around, so the name is never taken
_OPEN = ("pending", "failed", "sending")


def channel_of(db: Session, tenant_id: int) -> TenantAlertChannel | None:
    return next(iter(service.live_channels(db, tenant_id, ("email",))), None)


def people(db: Session, tenant_id: int) -> list[User]:
    return list(db.scalars(select(User).where(
        User.tenant_id == tenant_id, User.is_active.is_(True), User.is_operator.is_(False)).order_by(User.email)))


def configure(db: Session, *, tenant_id: int, enabled: bool, user_ids: list[int], events: list[str],
              actor: str) -> TenantAlertChannel:
    """The caller validates and commits."""
    channel = channel_of(db, tenant_id)
    if channel is None:
        channel = TenantAlertChannel(tenant_id=tenant_id, name=_NAME, channel_type="email", secret_refs={},
                                     secrets_metadata={}, created_by=actor)
        db.add(channel)
    channel.enabled = enabled
    channel.config_json = {"user_ids": sorted(set(user_ids)), "events": sorted(set(events))}
    db.flush()
    if not enabled:  # otherwise they would arrive when it is turned on again
        for row in db.scalars(select(AlertOutbox).where(
                AlertOutbox.alert_channel_id == channel.id, AlertOutbox.status.in_(_OPEN))):
            row.status, row.error_code, row.next_attempt_at = "dead_letter", "turned_off", None
    return channel


def enqueue_test(db: Session, channel: TenantAlertChannel) -> bool:
    """False when the last test is too recent."""
    recent = db.scalar(select(AlertOutbox.id).where(
        AlertOutbox.alert_channel_id == channel.id, AlertOutbox.template == TEST_EVENT,
        AlertOutbox.created_at > utcnow() - TEST_EVERY).limit(1))
    return recent is None and service.enqueue(db, channel, TEST_EVENT, pysecrets.token_hex(8), {
        "message": "The alerts of ThreatForge reach this address."})


def due(db: Session) -> list[int]:
    """Channels of the whole installation with something to send now."""
    now = utcnow()
    waiting = select(AlertOutbox.id).where(
        AlertOutbox.alert_channel_id == TenantAlertChannel.id, AlertOutbox.status.in_(_OPEN),
        or_(AlertOutbox.next_attempt_at.is_(None), AlertOutbox.next_attempt_at <= now))
    just_sent = select(AlertOutbox.id).where(
        AlertOutbox.alert_channel_id == TenantAlertChannel.id, AlertOutbox.status == "delivered",
        AlertOutbox.template != TEST_EVENT, AlertOutbox.delivered_at > now - WAIT)
    found = list(db.scalars(
        select(TenantAlertChannel.id).join(Tenant, Tenant.id == TenantAlertChannel.tenant_id)
        .where(TenantAlertChannel.channel_type == "email", TenantAlertChannel.enabled.is_(True),
               TenantAlertChannel.deleted_at.is_(None), Tenant.status == "active", waiting.exists(),
               or_(~just_sent.exists(), waiting.where(AlertOutbox.template == TEST_EVENT).exists()))
        .order_by(TenantAlertChannel.id).limit(20)))
    return found if found and service.email_package() is not None else []


def deliver(db: Session, channel_id: int) -> str:
    """Send in one message what is waiting in a channel."""
    now = utcnow()
    channel = db.get(TenantAlertChannel, channel_id)
    package = service.email_package()
    if channel is None or not channel.enabled or package is None:
        return "skipped"
    rows = list(db.scalars(select(AlertOutbox).where(
        AlertOutbox.alert_channel_id == channel_id, AlertOutbox.status.in_(_OPEN),
        or_(AlertOutbox.next_attempt_at.is_(None), AlertOutbox.next_attempt_at <= now))
        .order_by(AlertOutbox.id).limit(MAX_EVENTS).with_for_update(skip_locked=True)))
    if not rows:
        return "skipped"
    for row in rows:
        row.status, row.attempts, row.next_attempt_at = "sending", (row.attempts or 0) + 1, now + service.LEASE
    ids, events = [row.id for row in rows], [row.payload_json for row in rows]
    chosen = set((channel.config_json or {}).get("user_ids") or [])
    to = [user.email for user in people(db, channel.tenant_id) if user.id in chosen]
    organization = db.get(Tenant, channel.tenant_id).name
    db.commit()  # no transaction stays open during the network call
    error = None
    if not to:
        error = "no_recipients"
    elif not mailer.smtp_configured():
        error = "mail_server_not_configured"
    else:
        try:
            subject, body = package.render(events, organization=organization, address=config.APP_BASE_URL)
            error = None if mailer.send_email(", ".join(to), subject, body) else "mail_server_refused"
        except Exception as exc:
            LOG.error("alert e-mail failed channel=%s error_type=%s", channel_id, type(exc).__name__)
            error = "internal_error"
    db.rollback()
    for row in db.scalars(select(AlertOutbox).where(AlertOutbox.id.in_(ids)).with_for_update()
                          .execution_options(populate_existing=True)):
        if row.status == "sending":  # otherwise it was cancelled meanwhile
            service.finish(row, error, permanent=error == "no_recipients")
    db.commit()
    return "delivered" if error is None else "failed"
