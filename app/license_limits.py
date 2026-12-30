"""Seat and tenant limits carried by the Enterprise license.

Limits apply only while a valid Enterprise license is active. Community itself
has no limit, so an expired or missing license never blocks a registration.
Reaching a limit blocks new seats only; existing users keep their access.
"""
from __future__ import annotations

from datetime import datetime, timezone

from fastapi import HTTPException
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app import config, enterprise_adapter, tenant_guard
from app.models import Tenant, User

WARN_DAYS = 14
_LOCK_KEY = 0x54464C49  # "TFLI": serializes seat checks on PostgreSQL


def _limit(name: str) -> int | None:
    if (config.EDITION or "community").lower() != "enterprise":
        return None
    status = enterprise_adapter.get_enterprise_status()
    if not status.get("valid"):
        return None
    value = (status.get("limits") or {}).get(name)
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        return None
    return value


def active_users(db: Session) -> int:
    """Active customer users. Platform operators do not use a seat."""
    return db.scalar(select(func.count()).select_from(User).where(
        User.is_active.is_(True), User.is_operator.is_(False), User.tenant_id.is_not(None))) or 0


def active_tenants(db: Session) -> int:
    return db.scalar(select(func.count()).select_from(Tenant).where(Tenant.status == "active")) or 0


def _ensure(db: Session, name: str, count, label: str) -> None:
    limit = _limit(name)
    if limit is None:
        return
    if db.get_bind().dialect.name == "postgresql":
        # Two simultaneous registrations must not take the same last seat.
        db.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": _LOCK_KEY})
    with tenant_guard.platform(db):  # the license covers the whole installation
        used = count(db)
    if used >= limit:
        raise HTTPException(status_code=402, detail=(
            f"License limit reached: {limit} active {label}. "
            f"Contact {config.THREATFORGE_ENTERPRISE_CONTACT_EMAIL} to increase it."))


def ensure_user_seat(db: Session) -> None:
    """Call before creating or reactivating a customer user."""
    _ensure(db, "max_users", active_users, "users")


def ensure_tenant_seat(db: Session) -> None:
    """Call before creating or reactivating a tenant."""
    _ensure(db, "max_tenants", active_tenants, "tenants")


def expiry_notice(status: dict, *, now: datetime | None = None) -> dict:
    """What the interface should warn about: ``none``, ``expiring`` or ``expired``."""
    out = {"state": "none", "trial": bool(status.get("trial")), "days_remaining": None,
           "expires_at": status.get("expires_at") or None}
    try:
        expires = datetime.fromisoformat(str(status.get("expires_at") or "").replace("Z", "+00:00"))
    except ValueError:
        return out
    if expires.tzinfo is None:
        expires = expires.replace(tzinfo=timezone.utc)
    seconds = (expires - (now or datetime.now(timezone.utc))).total_seconds()
    if status.get("reason") == "expired" or (status.get("valid") and seconds <= 0):
        out.update(state="expired", days_remaining=0)
    elif status.get("valid"):
        out["days_remaining"] = int((seconds + 86399) // 86400)
        if out["days_remaining"] <= WARN_DAYS:
            out["state"] = "expiring"
    return out
