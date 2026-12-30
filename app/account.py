"""Password recovery by e-mail, and help for the operator of the server.

    python -m app.account reset-mfa person@example.com

turns off the two-factor sign-in of someone who lost the phone and the recovery codes.
Use it for the only platform administrator; everyone else is helped in the screen.
"""
from __future__ import annotations

import logging
import sys
from datetime import timedelta, timezone

from fastapi import Request
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app import audit, config, mailer, mfa, throttle
from app.models import PasswordReset, Tenant, User, utcnow
from app.security import generate_invite_token, hash_password, hash_token

LOG = logging.getLogger("threatforge.account")
MINUTES = 30


def _can_sign_in(db: Session, user: User | None) -> bool:
    if user is None or not user.is_active:
        return False
    return user.is_operator or db.scalar(select(Tenant.status).where(Tenant.id == user.tenant_id)) == "active"


def send_reset_link(email: str, request: Request | None = None) -> None:
    """Runs after the answer, so that the answer is the same for an unknown address."""
    from app.database import SessionLocal
    try:
        with SessionLocal() as db:
            user = db.scalar(select(User).where(User.email == email))
            if not _can_sign_in(db, user):
                return
            now = utcnow()
            db.execute(delete(PasswordReset).where(
                (PasswordReset.user_id == user.id) | (PasswordReset.expires_at < now))  # only the last link works
                .execution_options(synchronize_session=False))
            token, digest = generate_invite_token()
            db.add(PasswordReset(user_id=user.id, token_hash=digest, created_at=now,
                                 expires_at=now + timedelta(minutes=MINUTES)))
            db.commit()
            # After "#", the token is not sent to servers and does not reach their logs.
            sent = mailer.send_password_reset(user.email, f"{config.APP_BASE_URL}/reset#token={token}", MINUTES)
            audit.record(db, actor=user.email, actor_role=user.role, tenant_id=user.tenant_id,
                         action="auth.reset_requested", target_type="user", target_id=user.id,
                         request=request, detail={"email_sent": sent})
    except Exception as exc:
        LOG.error("password recovery failed: %s", type(exc).__name__)


def reset_password(db: Session, token: str, password: str, request: Request | None = None) -> User | None:
    """Use the link once. Ends the open sessions; the two-factor sign-in stays on."""
    row = db.scalar(select(PasswordReset).where(PasswordReset.token_hash == hash_token(token)).with_for_update())
    if row is None:
        return None
    expires = row.expires_at if row.expires_at.tzinfo else row.expires_at.replace(tzinfo=timezone.utc)
    user = db.get(User, row.user_id)
    if expires < utcnow() or not _can_sign_in(db, user):
        return None
    user.hashed_password = hash_password(password)
    user.pwd_version += 1
    db.delete(row)
    throttle.clear(db, *login_keys(user.email, request))
    db.commit()
    audit.record(db, actor=user.email, actor_role=user.role, tenant_id=user.tenant_id,
                 action="auth.reset_password", target_type="user", target_id=user.id, request=request)
    mailer.send_password_changed(user.email)
    return user


def login_keys(email: str, request: Request | None) -> list[str]:
    address = throttle.address(request)
    return [f"login:{email}|{address}", f"login:{email}"] if address else [f"login:{email}"]


def main(argv: list[str]) -> int:
    if len(argv) != 2 or argv[0] != "reset-mfa":
        print("usage: python -m app.account reset-mfa E-MAIL", file=sys.stderr)
        return 2
    from app.database import SessionLocal
    with SessionLocal() as db:
        user = db.scalar(select(User).where(User.email == argv[1].strip().lower()))
        if user is None:
            print("user not found", file=sys.stderr)
            return 1
        removed = mfa.remove(db, user)
        db.commit()
        if removed:
            audit.record(db, actor="server", tenant_id=user.tenant_id, action="user.reset_mfa",
                         target_type="user", target_id=user.id)
    print("two-factor sign-in turned off" if removed else "two-factor sign-in was not on")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
