"""References for leaked passwords: the same password always gives the same reference.

A plain hash of a password can be reversed by trying common passwords, so a copy of
the database would reveal them. The reference is an HMAC with a random key that is
stored encrypted: by the vault when it is configured, otherwise by a key derived from
``JWT_SECRET``. Neither is in the database.

:func:`prepare` runs at startup. The first time, it also replaces the plain hashes
written by versions before 0.17.0 and removes secrets they left in the details.
"""
from __future__ import annotations

import hashlib
import hmac
import logging
import os
from functools import lru_cache

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app import config, exposure_ingest as ing, tenant_guard, vault
from app.models import CredentialIdentity, ExposureFinding, InvestigationCase, PasswordKey

LOG = logging.getLogger("threatforge.password_ref")
_AAD = b"tf-password-ref-v1"
_APP = "app:"


@lru_cache(maxsize=1)
def _app_key() -> tuple[str, bytes]:
    # Slow on purpose: the database must not help anyone to guess a weak JWT_SECRET.
    key = hashlib.pbkdf2_hmac("sha256", config.JWT_SECRET.encode(), b"threatforge-password-ref", 600_000)
    return _APP + hashlib.sha256(b"id:" + key).hexdigest()[:12], key


def _wrapping_keys() -> list[tuple[str, bytes]]:
    """The first one encrypts; all of them decrypt."""
    try:
        return [*vault._keys(), _app_key()]
    except vault.VaultError as exc:
        if exc.code != "vault_not_configured":
            raise  # a damaged key file must not look like a missing one
        return [_app_key()]


def _open(row: PasswordKey, keys: list) -> bytes:
    wrapping = dict(keys).get(row.key_id)
    if wrapping is None:
        raise vault.VaultError("vault_key_missing")
    return bytes.fromhex(vault.unseal(wrapping, bytes(row.sealed), _AAD))


def _seal(row: PasswordKey, key: bytes, keys: list) -> None:
    row.key_id, row.sealed = keys[0][0], vault.seal(keys[0][1], key.hex(), _AAD)


def reference(key: bytes, tenant_id: int, digest: str) -> str:
    return hmac.new(key, f"{int(tenant_id)}|{digest}".encode(), hashlib.sha256).hexdigest()


def maker(db: Session, tenant_id: int):
    """``digest -> reference`` for one tenant. Raises ``VaultError`` without the key."""
    row = db.get(PasswordKey, 1)
    if row is None:
        with tenant_guard.platform(db):  # the key serves the whole installation
            prepare(db)
        row = db.get(PasswordKey, 1)
    key = _open(row, _wrapping_keys())
    return lambda digest: reference(key, tenant_id, digest)


def rewrap(db: Session) -> bool:
    """Encrypt the key again with the active vault key. The caller commits."""
    row = db.get(PasswordKey, 1)
    keys = _wrapping_keys()
    if row is None or row.key_id == keys[0][0]:
        return False
    _seal(row, _open(row, keys), keys)
    return True


def _convert(db: Session, key: bytes) -> int:
    """Replace what older versions stored. All in one transaction."""
    changed, taken = 0, set()

    def upgrade(detail: dict, tenant_id: int) -> dict:
        def ref(digest: str) -> str:
            return reference(key, tenant_id, digest)
        new = ing.redact_detail(detail, ref)
        if detail.get("fingerprint") and detail.get("secret_masked"):  # written by this application
            new["fingerprint"] = ref(str(detail["fingerprint"]))
        return new

    for finding in db.scalars(select(ExposureFinding).execution_options(yield_per=500)):
        old = finding.detail or {}
        new = upgrade(old, finding.tenant_id)
        if new != old:
            current = ing.dedup_key(finding.tenant_id, finding.exposure_type, new)
            if current not in taken and finding.dedup_key == ing.legacy_dedup_key(
                    finding.tenant_id, finding.exposure_type, old):
                finding.dedup_key = current
                taken.add(current)
            finding.detail = new
            changed += 1
    for identity in db.scalars(select(CredentialIdentity).execution_options(yield_per=500)):
        if identity.password_hashes:
            identity.password_hashes = [reference(key, identity.tenant_id, h) for h in identity.password_hashes]
    for case in db.scalars(select(InvestigationCase).execution_options(yield_per=500)):
        snapshot = case.finding_snapshot or {}
        old = snapshot.get("detail")
        if snapshot.get("exposure_finding_id") and isinstance(old, dict):
            new = upgrade(old, case.tenant_id)
            if new != old:
                snapshot = {**snapshot, "detail": new}
                if snapshot.get("dedup_key"):
                    snapshot["dedup_key"] = ing.dedup_key(case.tenant_id, snapshot.get("exposure_type"), new)
                case.finding_snapshot = snapshot
    return changed


def prepare(db: Session) -> None:
    """Create the key and convert old records, once. Later, follow a change of vault key."""
    row = db.get(PasswordKey, 1)
    keys = _wrapping_keys()
    if row is not None and row.key_id not in dict(keys) and row.key_id.startswith(_APP):
        # JWT_SECRET was changed without a vault: old references stop matching new ones.
        LOG.warning("the password reference key could not be recovered; a new one was created")
        _seal(row, os.urandom(32), keys)
    elif row is not None:
        rewrap(db)
    else:
        key = os.urandom(32)
        row = PasswordKey(id=1)
        _seal(row, key, keys)
        db.add(row)
        db.flush()
        LOG.info("password references created; findings updated: %s", _convert(db, key))
    db.flush()


def prepare_at_startup(session_factory) -> None:
    with session_factory() as db:
        try:
            prepare(db)
            db.commit()
        except vault.VaultError as exc:
            LOG.error("password references are not available: %s", exc.code)
        except IntegrityError:
            db.rollback()  # another process did it at the same time
            if db.get(PasswordKey, 1) is None:
                raise
