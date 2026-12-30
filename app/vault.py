"""Encrypted storage for secrets that customers type in the interface.

Values are sealed with AES-256-GCM and bound to their tenant, purpose and
reference, so a row copied to another tenant does not decrypt. The master key
stays outside the database, in the file named by ``THREATFORGE_VAULT_KEY_FILE``:
one base64 key of 32 bytes per line. The first line encrypts; the others only
decrypt, which allows rotation:

    openssl rand -base64 32             print a new key
    python -m app.vault status          keys loaded and secrets per key
    python -m app.vault rotate          re-encrypt everything with the first key

Losing the key makes the stored secrets unreadable; they must be typed again.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import os
import sys
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import PasswordKey, UserMfa, VaultSecret

REF_PREFIX = "secretref://vault/"
MAX_VALUE_BYTES = 8192


class VaultError(Exception):
    """Carries a stable code; never the value or the key."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


def _key_id(key: bytes) -> str:
    return hashlib.sha256(b"threatforge-vault:" + key).hexdigest()[:16]


def _keys() -> list[tuple[str, bytes]]:
    path = os.getenv("THREATFORGE_VAULT_KEY_FILE", "").strip()
    if not path:
        raise VaultError("vault_not_configured")
    try:
        with open(path, encoding="ascii") as handle:
            lines = handle.read(4096).splitlines()
    except (OSError, UnicodeError):
        raise VaultError("vault_key_unreadable") from None
    keys = []
    for line in (item.strip() for item in lines):
        if not line or line.startswith("#"):
            continue
        try:
            key = base64.b64decode(line, validate=True)
        except (binascii.Error, ValueError):
            raise VaultError("vault_key_invalid") from None
        if len(key) != 32:
            raise VaultError("vault_key_invalid")
        keys.append((_key_id(key), key))
    if not keys:
        raise VaultError("vault_not_configured")
    return keys


def is_ready() -> bool:
    try:
        return bool(_keys())
    except VaultError:
        return False


def _aad(tenant_id: int, ref_id: str, scope: str, name: str) -> bytes:
    return "\x00".join(["tf-vault-v1", str(int(tenant_id)), ref_id, scope, name]).encode()


def seal(key: bytes, value: str, aad: bytes) -> bytes:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, value.encode("utf-8"), aad)


def unseal(key: bytes, blob: bytes, aad: bytes) -> str:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    try:
        return AESGCM(key).decrypt(blob[:12], blob[12:], aad).decode("utf-8")
    except (InvalidTag, ValueError):
        raise VaultError("vault_decrypt_failed") from None


def store(db: Session, *, tenant_id: int, scope: str, name: str, value: str) -> str:
    """Encrypt a value and return its reference. The caller commits."""
    if not value or len(value.encode("utf-8")) > MAX_VALUE_BYTES:
        raise VaultError("vault_value_invalid")
    key_id, key = _keys()[0]
    ref_id = uuid.uuid4().hex
    db.add(VaultSecret(id=ref_id, tenant_id=tenant_id, scope=scope, name=name, key_id=key_id,
                       sealed=seal(key, value, _aad(tenant_id, ref_id, scope, name))))
    db.flush()
    return REF_PREFIX + ref_id


def _row(db: Session, tenant_id: int, ref: str) -> VaultSecret | None:
    if not str(ref or "").startswith(REF_PREFIX):
        return None
    row = db.get(VaultSecret, ref[len(REF_PREFIX):])
    return row if row is not None and row.tenant_id == tenant_id else None


def _open(row: VaultSecret, keys: dict[str, bytes]) -> str:
    key = keys.get(row.key_id)
    if key is None:
        raise VaultError("vault_key_missing")
    return unseal(key, bytes(row.sealed), _aad(row.tenant_id, row.id, row.scope, row.name))


def load(db: Session, *, tenant_id: int, ref: str) -> str:
    row = _row(db, tenant_id, ref)
    if row is None:
        raise VaultError("vault_secret_not_found")
    return _open(row, dict(_keys()))


def delete(db: Session, *, tenant_id: int, ref: str) -> None:
    row = _row(db, tenant_id, ref)
    if row is not None:
        db.delete(row)


def rotate(db: Session) -> int:
    """Re-encrypt every secret with the first key. All or nothing."""
    keys = _keys()
    key_id, key = keys[0]
    changed = 0
    for row in db.scalars(select(VaultSecret).where(VaultSecret.key_id != key_id)):
        value = _open(row, dict(keys))
        row.sealed = seal(key, value, _aad(row.tenant_id, row.id, row.scope, row.name))
        row.key_id = key_id
        changed += 1
    from app import mfa, password_ref
    changed += password_ref.rewrap(db) + mfa.rewrap(db)
    db.commit()
    return changed


def main(argv: list[str]) -> int:
    command = argv[0] if len(argv) == 1 else ""
    if command not in ("status", "rotate"):
        print("usage: python -m app.vault status|rotate", file=sys.stderr)
        return 2
    from collections import Counter

    from app.database import SessionLocal
    try:
        with SessionLocal() as db:
            if command == "rotate":
                print(f"re-encrypted: {rotate(db)}")
                return 0
            loaded = [key_id for key_id, _ in _keys()]
            used = Counter(db.scalars(select(VaultSecret.key_id)))
            used.update(k for column in (PasswordKey.key_id, UserMfa.key_id)
                        for k in db.scalars(select(column)) if not k.startswith("app:"))
            print(f"active key: {loaded[0]} | keys loaded: {len(loaded)}")
            for key_id, count in used.items():
                print(f"secrets with {key_id}: {count}" + ("" if key_id in loaded else " (KEY MISSING)"))
            return 1 if set(used) - set(loaded) else 0
    except VaultError as exc:
        print(f"vault error: {exc.code}", file=sys.stderr)
        return 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main(sys.argv[1:]))
