"""Armazenamento de evidências. Hash SHA-256 calculado no servidor durante leitura
em chunks (limite aplicado durante a leitura, não após carregar tudo na memória).
storage_key é gerado pelo servidor (UUID); nunca usa o filename do usuário no path."""
from __future__ import annotations

import hashlib
import re
import shutil
import uuid
from pathlib import Path

from app import config


class EvidenceTooLarge(Exception):
    pass


class EvidenceConfigError(Exception):
    pass


# assinaturas (magic bytes) para sniff mínimo no servidor
_MAGIC = {
    "application/pdf": [b"%PDF"],
    "image/png": [b"\x89PNG\r\n\x1a\n"],
    "image/jpeg": [b"\xff\xd8\xff"],
    "image/gif": [b"GIF87a", b"GIF89a"],
    "application/zip": [b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"],
}
_TEXT_LIKE = {"text/plain", "text/csv", "application/json", "message/rfc822"}


def sniff_ok(declared: str, head: bytes) -> bool:
    """Valida o conteúdo contra o MIME declarado (anti content-type forjado)."""
    if declared == "image/webp":
        return len(head) >= 12 and head[0:4] == b"RIFF" and head[8:12] == b"WEBP"
    if declared in _MAGIC:
        return any(head.startswith(sig) for sig in _MAGIC[declared])
    if declared in _TEXT_LIKE:
        if b"\x00" in head:   # binário disfarçado de texto
            return False
        if declared == "application/json":
            stripped = head.lstrip()
            if stripped and stripped[:1] not in (b"{", b"[", b"\"", b"-") and not stripped[:1].isdigit():
                return False
        return True
    return False


_STORAGE_KEY_RE = re.compile(r"^[1-9][0-9]*/[1-9][0-9]*/[0-9a-f]{32}\.bin$")


def _positive_id(value: int, name: str) -> int:
    if not isinstance(value, int) or value <= 0:
        raise EvidenceConfigError(f"invalid {name}")
    return value


def _base_dir() -> Path:
    base = Path(config.EVIDENCE_STORAGE_DIR).expanduser()
    if not base.is_absolute():
        base = Path.cwd() / base
    return base.resolve()


def _new_storage_key(tenant_id: int, case_id: int) -> str:
    tid = _positive_id(tenant_id, "tenant_id")
    cid = _positive_id(case_id, "case_id")
    return f"{tid}/{cid}/{uuid.uuid4().hex}.bin"


def _full(storage_key: str) -> Path:
    if not isinstance(storage_key, str) or not _STORAGE_KEY_RE.fullmatch(storage_key):
        raise EvidenceConfigError("invalid evidence storage key")

    base = _base_dir()
    full = (base / storage_key).resolve()
    try:
        full.relative_to(base)
    except ValueError as exc:
        raise EvidenceConfigError("invalid evidence storage path") from exc
    return full


def save_stream(upload, tenant_id: int, case_id: int) -> dict:
    """Lê o upload em chunks, calcula SHA-256 e (se backend=local) grava em disco.
    Retorna {sha256, size, storage_key|None, backend}."""
    backend = config.EVIDENCE_STORAGE_BACKEND
    if backend not in ("local", "none"):
        raise EvidenceConfigError(f"invalid EVIDENCE_STORAGE_BACKEND: {backend!r}")
    h = hashlib.sha256()
    size = 0
    storage_key = None
    out = None
    full = None
    if backend == "local":
        storage_key = _new_storage_key(tenant_id, case_id)
        full = _full(storage_key)
        full.parent.mkdir(parents=True, exist_ok=True)
        out = full.open("wb")
    try:
        while True:
            chunk = upload.file.read(1024 * 1024)
            if not chunk:
                break
            size += len(chunk)
            if size > config.EVIDENCE_MAX_BYTES:
                raise EvidenceTooLarge()
            h.update(chunk)
            if out:
                out.write(chunk)
    except EvidenceTooLarge:
        if out:
            out.close()
            out = None
        if full and full.exists():
            full.unlink()
        raise
    finally:
        if out:
            out.close()
    return {"sha256": h.hexdigest(), "size": size,
            "storage_key": storage_key, "backend": backend}


def path_for(storage_key: str) -> str:
    return str(_full(storage_key))


def delete_key(storage_key: str | None) -> None:
    if not storage_key:
        return
    full = _full(storage_key)
    try:
        if full.exists():
            full.unlink()
    except OSError:
        pass


def exists(storage_key: str) -> bool:
    try:
        return _full(storage_key).is_file()
    except EvidenceConfigError:
        return False


def delete_tenant(tenant_id: int) -> None:
    """Every file of one customer. ``OSError`` if something could not be deleted."""
    folder = _base_dir() / str(_positive_id(tenant_id, "tenant_id"))
    if folder.is_symlink():
        raise OSError("the folder of the customer is a link")
    if folder.exists():
        shutil.rmtree(folder)
