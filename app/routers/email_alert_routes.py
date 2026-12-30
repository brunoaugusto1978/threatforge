"""Alerts by e-mail for the team of an organization. Administrators only, with Enterprise."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app import audit, config, mailer
from app.alerting import email_alerts, service
from app.auth import Principal, current_tenant_id, require_admin
from app.database import get_db
from app.models import AlertOutbox

router = APIRouter(prefix="/email-alerts", tags=["email-alerts"], dependencies=[Depends(require_admin)])


class EmailAlertsIn(BaseModel):
    enabled: bool
    user_ids: list[int] = Field(default_factory=list, max_length=email_alerts.MAX_PEOPLE)
    events: list[str] = Field(default_factory=list, max_length=20)


def _ready() -> None:
    if service.email_package() is None:
        raise HTTPException(status_code=402, detail=(
            "Alerts by e-mail need ThreatForge Enterprise: "
            f"{config.THREATFORGE_ENTERPRISE_CONTACT_EMAIL}."))
    if not mailer.smtp_configured():
        raise HTTPException(status_code=409, detail=(
            "The server operator must configure the mail server (SMTP_HOST and SMTP_FROM) first."))


def _view(db: Session, tid: int) -> dict:
    channel = email_alerts.channel_of(db, tid)
    cfg = (channel.config_json or {}) if channel else {}
    chosen = set(cfg.get("user_ids") or [])
    last = db.scalar(select(AlertOutbox).where(AlertOutbox.alert_channel_id == channel.id)
                     .order_by(AlertOutbox.id.desc()).limit(1)) if channel else None
    return {"available": service.email_package() is not None, "mail_ready": mailer.smtp_configured(),
            "enabled": bool(channel and channel.enabled), "events": service.EVENTS,
            "selected_events": cfg.get("events", list(service.EVENTS)),
            "people": [{"id": u.id, "email": u.email, "selected": u.id in chosen}
                       for u in email_alerts.people(db, tid)],
            "last_delivery": {"status": last.status, "error_code": last.error_code,
                              "created_at": last.created_at} if last else None}


def _audit(db, principal, tid, request, action, channel_id, detail):
    audit.record(db, actor=principal.subject, actor_role=principal.role, tenant_id=tid,
                 operator_user_id=principal.user_id, action=action, target_type="email_alerts",
                 target_id=channel_id, request=request, detail=detail)


@router.get("")
def get_email_alerts(db: Session = Depends(get_db), tid: int = Depends(current_tenant_id)):
    return _view(db, tid)


@router.put("")
def set_email_alerts(payload: EmailAlertsIn, request: Request, db: Session = Depends(get_db),
                     principal: Principal = Depends(require_admin), tid: int = Depends(current_tenant_id)):
    if payload.enabled:  # turning off is always possible
        _ready()
        if not payload.user_ids or not payload.events:
            raise HTTPException(status_code=422, detail="Choose at least one person and one event.")
    if set(payload.events) - set(service.EVENTS):
        raise HTTPException(status_code=422, detail="Unknown event.")
    if set(payload.user_ids) - {u.id for u in email_alerts.people(db, tid)}:
        raise HTTPException(status_code=422, detail="Choose active users of this organization.")
    try:
        channel = email_alerts.configure(db, tenant_id=tid, enabled=payload.enabled, user_ids=payload.user_ids,
                                         events=payload.events, actor=principal.subject)
        db.commit()
    except IntegrityError:  # two administrators saved it for the first time together
        db.rollback()
        raise HTTPException(status_code=409, detail="Someone else just changed this. Try again.")
    _audit(db, principal, tid, request, "email_alerts.update", channel.id,
           {"enabled": channel.enabled, **channel.config_json})
    return _view(db, tid)


@router.post("/test", status_code=202)
def test_email_alerts(request: Request, db: Session = Depends(get_db),
                      principal: Principal = Depends(require_admin), tid: int = Depends(current_tenant_id)):
    _ready()
    channel = email_alerts.channel_of(db, tid)
    if channel is None or not channel.enabled:
        raise HTTPException(status_code=409, detail="Turn on the alerts by e-mail before testing them.")
    if not email_alerts.enqueue_test(db, channel):
        raise HTTPException(status_code=409, detail="A test was just sent. Wait two minutes.")
    db.commit()
    _audit(db, principal, tid, request, "email_alerts.test", channel.id, {})
    return _view(db, tid)
