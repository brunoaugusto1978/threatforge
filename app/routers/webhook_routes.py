"""Signed webhooks per tenant. Administrators only.

Neither the full URL (it may carry a token) nor the signing secret is ever
returned after creation; only the destination host is shown.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app import audit, vault
from app.alerting import sender, service
from app.auth import Principal, current_tenant_id, require_admin
from app.database import get_db
from app.models import AlertOutbox, TenantAlertChannel, utcnow

router = APIRouter(prefix="/webhooks", tags=["webhooks"], dependencies=[Depends(require_admin)])


class WebhookIn(BaseModel):
    name: str = Field(min_length=1, max_length=80, pattern=r"\S")
    url: str = Field(min_length=1, max_length=sender.MAX_URL)
    events: list[str] = Field(min_length=1, max_length=20)


class WebhookUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=80, pattern=r"\S")
    url: str | None = Field(default=None, min_length=1, max_length=sender.MAX_URL)
    events: list[str] | None = Field(default=None, min_length=1, max_length=20)
    enabled: bool | None = None


def _audit(db, principal, tid, request, action, channel_id, detail):
    audit.record(db, actor=principal.subject, actor_role=principal.role, tenant_id=tid,
                 operator_user_id=principal.user_id, action=action, target_type="webhook",
                 target_id=channel_id, request=request, detail=detail)


def _owned(db: Session, channel_id: int, tid: int) -> TenantAlertChannel:
    channel = db.get(TenantAlertChannel, channel_id)
    if (channel is None or channel.tenant_id != tid or channel.channel_type != "webhook"
            or channel.deleted_at is not None):
        raise HTTPException(status_code=404, detail="Webhook not found.")
    return channel


def _delivery(row: AlertOutbox) -> dict:
    return {"id": row.id, "event": row.template, "event_id": (row.payload_json or {}).get("id"),
            "status": row.status, "attempts": row.attempts, "error_code": row.error_code,
            "created_at": row.created_at, "delivered_at": row.delivered_at,
            "next_attempt_at": row.next_attempt_at if row.status == "failed" else None}


def _view(db: Session, channel: TenantAlertChannel) -> dict:
    cfg = channel.config_json or {}
    last = db.scalar(select(AlertOutbox).where(AlertOutbox.alert_channel_id == channel.id)
                     .order_by(AlertOutbox.id.desc()).limit(1))
    return {"id": channel.id, "name": channel.name, "enabled": channel.enabled, "host": cfg.get("host", ""),
            "events": cfg.get("events", []), "created_at": channel.created_at,
            "last_delivery": _delivery(last) if last else None}


def _check_events(events: list[str]) -> None:
    unknown = sorted(set(events) - set(service.EVENTS))
    if unknown:
        raise HTTPException(status_code=422, detail=f"Unknown events: {', '.join(unknown)[:200]}")


def _refused(exc: Exception) -> HTTPException:
    if isinstance(exc, vault.VaultError):
        return HTTPException(status_code=503, detail=(
            f"The secret vault is not available ({exc.code}). The operator must configure "
            "THREATFORGE_VAULT_KEY_FILE."))
    return HTTPException(status_code=422, detail=f"This destination cannot be used ({exc.code}).")


@router.get("")
def list_webhooks(db: Session = Depends(get_db), tid: int = Depends(current_tenant_id)):
    return {"vault_ready": vault.is_ready(), "events": service.EVENTS,
            "webhooks": [_view(db, c) for c in service.live_channels(db, tid)]}


@router.post("", status_code=201)
def create_webhook(payload: WebhookIn, request: Request, db: Session = Depends(get_db),
                   principal: Principal = Depends(require_admin), tid: int = Depends(current_tenant_id)):
    _check_events(payload.events)
    if len(service.live_channels(db, tid)) >= service.MAX_CHANNELS:
        raise HTTPException(status_code=409, detail=f"Limit of {service.MAX_CHANNELS} webhooks reached.")
    try:
        channel, secret = service.create_channel(db, tenant_id=tid, name=payload.name.strip(), url=payload.url,
                                                 events=payload.events, actor=principal.subject)
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="A webhook with this name already exists.")
    except (sender.SendError, vault.VaultError) as exc:
        db.rollback()
        raise _refused(exc) from None
    _audit(db, principal, tid, request, "webhook.create", channel.id,
           {"host": channel.config_json["host"], "events": channel.config_json["events"]})
    return {**_view(db, channel), "signing_secret": secret}


@router.patch("/{channel_id}")
def update_webhook(channel_id: int, payload: WebhookUpdate, request: Request, db: Session = Depends(get_db),
                   principal: Principal = Depends(require_admin), tid: int = Depends(current_tenant_id)):
    channel = _owned(db, channel_id, tid)
    if payload.events is not None:
        _check_events(payload.events)
    try:
        if payload.url is not None:
            service.change_url(db, channel, payload.url)
        if payload.events is not None:
            channel.config_json = {**channel.config_json, "events": sorted(set(payload.events))}
        if payload.name is not None:
            channel.name = payload.name.strip()
        if payload.enabled is not None:
            channel.enabled = payload.enabled
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="A webhook with this name already exists.")
    except (sender.SendError, vault.VaultError) as exc:
        db.rollback()
        raise _refused(exc) from None
    _audit(db, principal, tid, request, "webhook.update", channel.id,
           {"fields": sorted(payload.model_dump(exclude_none=True)), "host": channel.config_json["host"],
            "enabled": channel.enabled})
    return _view(db, channel)


@router.post("/{channel_id}/rotate-secret")
def rotate_secret(channel_id: int, request: Request, db: Session = Depends(get_db),
                  principal: Principal = Depends(require_admin), tid: int = Depends(current_tenant_id)):
    channel = _owned(db, channel_id, tid)
    secret = service.new_signing_secret()
    try:
        service.put_secret(db, channel, "signing_secret", secret)
        db.commit()
    except vault.VaultError as exc:
        db.rollback()
        raise _refused(exc) from None
    _audit(db, principal, tid, request, "webhook.rotate_secret", channel.id, {})
    return {"id": channel.id, "signing_secret": secret}


@router.post("/{channel_id}/test", status_code=202)
def test_webhook(channel_id: int, request: Request, db: Session = Depends(get_db),
                 principal: Principal = Depends(require_admin), tid: int = Depends(current_tenant_id)):
    channel = _owned(db, channel_id, tid)
    if not channel.enabled:
        raise HTTPException(status_code=409, detail="Enable the webhook before testing it.")
    waiting = db.scalar(select(AlertOutbox.id).where(
        AlertOutbox.alert_channel_id == channel.id, AlertOutbox.template == service.TEST_EVENT,
        AlertOutbox.status.in_(("pending", "sending"))).limit(1))
    if waiting is not None:
        raise HTTPException(status_code=409, detail="A test event is already waiting for delivery.")
    service.enqueue_test(db, channel)
    db.commit()
    _audit(db, principal, tid, request, "webhook.test", channel.id, {})
    return _view(db, channel)


@router.delete("/{channel_id}", status_code=204)
def delete_webhook(channel_id: int, request: Request, db: Session = Depends(get_db),
                   principal: Principal = Depends(require_admin), tid: int = Depends(current_tenant_id)):
    channel = _owned(db, channel_id, tid)
    service.remove_channel(db, channel, principal.subject)
    db.commit()
    _audit(db, principal, tid, request, "webhook.delete", channel_id, {"name": channel.name})


@router.get("/{channel_id}/deliveries")
def list_deliveries(channel_id: int, limit: int = Query(50, ge=1, le=200), db: Session = Depends(get_db),
                    tid: int = Depends(current_tenant_id)):
    channel = _owned(db, channel_id, tid)
    return [_delivery(row) for row in db.scalars(select(AlertOutbox).where(
        AlertOutbox.alert_channel_id == channel.id).order_by(AlertOutbox.id.desc()).limit(limit))]


@router.post("/{channel_id}/deliveries/{delivery_id}/retry", status_code=202)
def retry_delivery(channel_id: int, delivery_id: int, request: Request, db: Session = Depends(get_db),
                   principal: Principal = Depends(require_admin), tid: int = Depends(current_tenant_id)):
    channel = _owned(db, channel_id, tid)
    row = db.get(AlertOutbox, delivery_id)
    if row is None or row.alert_channel_id != channel.id:
        raise HTTPException(status_code=404, detail="Delivery not found.")
    if row.status not in ("failed", "dead_letter"):
        raise HTTPException(status_code=409, detail="Only a failed delivery can be sent again.")
    service.retry(row)
    row.updated_at = utcnow()
    db.commit()
    _audit(db, principal, tid, request, "webhook.retry", channel.id, {"delivery_id": row.id})
    return _delivery(row)
