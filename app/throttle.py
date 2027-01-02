"""Limit of attempts, kept in the database so that it holds with several servers.

Keys are stored as a hash. An attempt counts before the answer is known; the caller
clears the key after a success. A refused attempt does not extend the wait.
"""
from __future__ import annotations

import hashlib
from datetime import timedelta

from fastapi import HTTPException, Request
from sqlalchemy import delete, func, select, text
from sqlalchemy.orm import Session

from app import audit, config
from app.models import AuthAttempt, utcnow

KEEP = max(timedelta(days=1), timedelta(seconds=config.JWT_TTL_SECONDS))  # also how long a sign-out is remembered


def _digest(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def allow(db: Session, *rules: tuple[str, int, int]) -> bool:
    """``(key, limit, seconds)``. Records one attempt in each key, or nothing. Commits."""
    now = utcnow()
    hashed = sorted((_digest(key), limit, seconds) for key, limit, seconds in rules)
    for digest, limit, seconds in hashed:
        if db.get_bind().dialect.name == "postgresql":
            # Attempts sent at the same time must not pass together.
            db.execute(text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"), {"key": digest})
        used = db.scalar(select(func.count()).select_from(AuthAttempt).where(
            AuthAttempt.key == digest, AuthAttempt.created_at > now - timedelta(seconds=seconds)))
        if used >= limit:
            db.rollback()
            return False
    db.add_all([AuthAttempt(key=digest, created_at=now) for digest, _, _ in hashed])
    db.execute(delete(AuthAttempt).where(AuthAttempt.created_at < now - KEEP)
               .execution_options(synchronize_session=False))
    db.commit()
    return True


def check(db: Session, *rules: tuple[str, int, int]) -> None:
    if not allow(db, *rules):
        raise HTTPException(status_code=429, detail="Too many attempts. Wait a few minutes.")


def mark(db: Session, key: str) -> None:
    """Remember a fact for :data:`KEEP`. The caller commits."""
    db.add(AuthAttempt(key=_digest(key), created_at=utcnow()))


def seen(db: Session, key: str) -> bool:
    return db.scalar(select(AuthAttempt.id).where(AuthAttempt.key == _digest(key)).limit(1)) is not None


def clear(db: Session, *keys: str) -> None:
    """The caller commits."""
    db.execute(delete(AuthAttempt).where(AuthAttempt.key.in_([_digest(key) for key in keys]))
               .execution_options(synchronize_session=False))


def address(request: Request | None) -> str:
    """Address of the client, or empty when it cannot be trusted to be only one person.

    Without a declared proxy, everyone may arrive with the address of the proxy or of
    Docker, and one person would block all the others.
    """
    return (audit._client_ip(request) or "") if config.TRUSTED_PROXY_HOPS else ""
