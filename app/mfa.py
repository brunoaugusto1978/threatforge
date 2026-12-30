"""Two-factor sign-in with an authenticator app (TOTP, RFC 6238) and recovery codes.

The secret is stored encrypted, by the vault when it is configured, otherwise by a key
derived from ``JWT_SECRET``. Recovery codes are random and stored as a hash. A code
works once.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import secrets
import struct
import time
from urllib.parse import quote

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import config, password_ref, throttle, vault
from app.models import User, UserMfa, utcnow

LOG = logging.getLogger("threatforge.mfa")
ISSUER = "ThreatForge"
PERIOD, DIGITS, WINDOW = 30, 6, 1
RECOVERY_CODES = 10
_LIMIT = (5, 900)  # wrong codes: the password is already known when this matters


def totp(secret: bytes, step: int) -> str:
    digest = hmac.new(secret, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 15
    return str((int.from_bytes(digest[offset:offset + 4], "big") & 0x7FFFFFFF) % 10 ** DIGITS).zfill(DIGITS)


def matching_step(secret: bytes, code: str, *, after: int = 0, now: float | None = None) -> int | None:
    """The time step of a valid code that is newer than ``after``."""
    current = int((time.time() if now is None else now) // PERIOD)
    found = None
    for step in range(current - WINDOW, current + WINDOW + 1):
        if hmac.compare_digest(totp(secret, step), code) and step > after:
            found = step
    return found


def _aad(user_id: int) -> bytes:
    return f"tf-mfa-v1|{int(user_id)}".encode()


def _seal(row: UserMfa, secret: bytes) -> None:
    key_id, key = password_ref._wrapping_keys()[0]
    row.key_id, row.sealed = key_id, vault.seal(key, secret.hex(), _aad(row.user_id))


def _secret(row: UserMfa) -> bytes | None:
    key = dict(password_ref._wrapping_keys()).get(row.key_id)
    if key is None:
        return None  # JWT_SECRET changed without a vault: a recovery code still works
    return bytes.fromhex(vault.unseal(key, bytes(row.sealed), _aad(row.user_id)))


def _digest(code: str) -> str:
    return hashlib.sha256(code.encode()).hexdigest()


def _clean(code: str) -> str:
    return "".join(ch for ch in str(code or "").lower() if ch.isalnum())


def is_enabled(db: Session, user_id: int) -> bool:
    return db.scalar(select(UserMfa.enabled_at).where(UserMfa.user_id == user_id)) is not None


def setup_required(db: Session, user_id: int | None) -> bool:
    return config.REQUIRE_MFA and user_id is not None and not is_enabled(db, user_id)


def _row(db: Session, user_id: int) -> UserMfa | None:
    """Locked, so that one code cannot be used twice at the same time."""
    return db.scalar(select(UserMfa).where(UserMfa.user_id == user_id).with_for_update()
                     .execution_options(populate_existing=True))


def _new_codes(row: UserMfa) -> list[str]:
    alphabet = "abcdefghjkmnpqrstuvwxyz23456789"
    codes = ["".join(secrets.choice(alphabet) for _ in range(12)) for _ in range(RECOVERY_CODES)]
    row.recovery = [_digest(code) for code in codes]
    return ["-".join((c[:4], c[4:8], c[8:])) for c in codes]


def begin(db: Session, user: User) -> dict:
    """Create a secret that only counts after :func:`enable`. The caller commits."""
    row = _row(db, user.id)
    if row is not None and row.enabled_at is not None:
        raise HTTPException(status_code=409, detail="Two-factor sign-in is already on.")
    if row is None:
        row = UserMfa(user_id=user.id, recovery=[], last_step=0, created_at=utcnow())
        db.add(row)
    secret = secrets.token_bytes(20)
    _seal(row, secret)
    db.flush()
    key = base64.b32encode(secret).decode()
    label = quote(f"{ISSUER}:{user.email[:60]}", safe="")
    return {"secret": key, "uri": f"otpauth://totp/{label}?secret={key}&issuer={ISSUER}"}


def _use(row: UserMfa, code: str, *, recovery: bool = True) -> str | None:
    """``totp`` or ``recovery`` when the code is valid; it cannot be used again."""
    value = _clean(code)
    if len(value) == DIGITS and value.isdigit():
        secret = _secret(row)
        step = matching_step(secret, value, after=row.last_step) if secret else None
        if step is not None:
            row.last_step = step
            return "totp"
    elif recovery and value:
        digest = _digest(value)
        left = [item for item in row.recovery or [] if not hmac.compare_digest(item, digest)]
        if len(left) < len(row.recovery or []):
            row.recovery = left
            return "recovery"
    return None


def verify(db: Session, user_id: int, code: str) -> str:
    """Check a code of someone whose password is already verified. The caller commits."""
    key = f"mfa:{user_id}"
    throttle.check(db, (key, *_LIMIT))
    row = _row(db, user_id)
    kind = _use(row, code) if row is not None and row.enabled_at is not None else None
    if kind is None:
        db.rollback()
        raise HTTPException(status_code=401, detail="The code is not valid. Use a new one.")
    throttle.clear(db, key)
    db.flush()  # the used code must survive a new read of the row
    return kind


def enable(db: Session, user: User, code: str) -> list[str]:
    """Turn on after proving that the app works. Returns the recovery codes, once."""
    throttle.check(db, (f"mfa:{user.id}", *_LIMIT))
    row = _row(db, user.id)
    if row is None or row.enabled_at is not None:
        raise HTTPException(status_code=409, detail="Start the two-factor setup again.")
    if _use(row, code, recovery=False) is None:
        db.rollback()
        raise HTTPException(status_code=422, detail="The code is not valid. Check the clock of your phone.")
    row.enabled_at = utcnow()
    throttle.clear(db, f"mfa:{user.id}")
    return _new_codes(row)


def new_recovery_codes(db: Session, user_id: int) -> list[str]:
    return _new_codes(_row(db, user_id))


def remove(db: Session, user: User) -> bool:
    """Turn off and end the open sessions. The caller commits."""
    row = _row(db, user.id)
    if row is None:
        return False
    db.delete(row)
    user.pwd_version += 1
    return True


def prepare_at_startup(session_factory) -> None:
    """After the vault is configured, the secrets must not depend on ``JWT_SECRET``."""
    with session_factory() as db:
        try:
            rewrap(db)
            db.commit()
        except vault.VaultError as exc:
            LOG.error("two-factor secrets are not available: %s", exc.code)


def rewrap(db: Session) -> int:
    """Encrypt with the active vault key what uses another one. The caller commits."""
    key_id, changed = password_ref._wrapping_keys()[0][0], 0
    for row in db.scalars(select(UserMfa).where(UserMfa.key_id != key_id)):
        secret = _secret(row)
        if secret is not None:
            _seal(row, secret)
            changed += 1
    return changed
