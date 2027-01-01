"""Export and deletion of one customer. Part of ThreatForge Enterprise: the private package says
what may leave and how long a deletion waits; this module reads, writes the file and deletes.
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
import tempfile
import zipfile
from datetime import date, datetime, timezone

from fastapi import HTTPException
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app import audit, enterprise_adapter, evidence_store
from app.database import Base
from app.models import CaseEvidence, Tenant, TenantDeletion, TenantUsage, utcnow

LOG = logging.getLogger("threatforge.customer_data")
WAITING, FILES, DONE = "waiting", "files", "done"


def package():
    """An expired license must not prevent a customer from leaving with its data."""
    return getattr(enterprise_adapter.load_saas(), "customer_data", None)


def require_package():
    found = package()
    if found is None:
        raise HTTPException(status_code=402, detail=(
            "Export and deletion of a customer are part of ThreatForge Enterprise."))
    return found


# ---------- export ----------
def _plain(value):
    if isinstance(value, datetime):
        return (value if value.tzinfo else value.replace(tzinfo=timezone.utc)).astimezone(timezone.utc).isoformat()
    if isinstance(value, date):
        return value.isoformat()
    raise TypeError(f"cannot export {type(value).__name__}")  # bytes, for example, never leave


class _Entry:
    """One file inside the zip, measured while it is written."""

    def __init__(self, archive: zipfile.ZipFile, name: str) -> None:
        self.file, self.digest, self.size = archive.open(name, "w", force_zip64=True), hashlib.sha256(), 0

    def write(self, data: bytes) -> None:
        self.file.write(data)
        self.digest.update(data)
        self.size += len(data)

    def close(self) -> dict:
        self.file.close()
        return {"bytes": self.size, "sha256": self.digest.hexdigest()}


def _rows(db: Session, name: str, rule: dict, tenant_id: int):
    table = Base.metadata.tables[name]
    if rule["through"]:
        column, parent = rule["through"]
        owner = Base.metadata.tables[parent]
        mine = table.c[column].in_(select(owner.c.id).where(owner.c.tenant_id == tenant_id))
    else:
        mine = (table.c.id if name == "tenants" else table.c.tenant_id) == tenant_id
    return db.execute(select(*(table.c[c] for c in rule["columns"])).where(mine)
                      .order_by(*table.primary_key.columns).execution_options(yield_per=500)).mappings()


def _evidence_name(row) -> str:
    """The name came from a person: it must not create folders or hidden files when extracted."""
    name = re.sub(r"[^A-Za-z0-9._-]", "_", row.filename or "file").lstrip(".")[-100:] or "file"
    return f"evidence/case-{row.case_id}/{row.id}-{name}"


def export(db: Session, tenant: Tenant):
    """(temporary file, name, records). The file disappears when it is closed."""
    rules, now = require_package(), utcnow()
    tables = {t.name: [c.name for c in t.columns] for t in Base.metadata.sorted_tables}
    plan, manifest, records, missing = rules.plan(tables), {}, 0, []
    out = tempfile.TemporaryFile()
    try:
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
            for name, rule in plan.items():
                entry, count = _Entry(archive, f"data/{name}.json"), 0
                entry.write(b"[")
                for row in _rows(db, name, rule, tenant.id):
                    text = json.dumps({k: rules.clean(v) for k, v in row.items()}, ensure_ascii=False, default=_plain)
                    entry.write((",\n" if count else "\n").encode() + text.encode("utf-8", "replace"))
                    count += 1
                entry.write(b"\n]\n")
                manifest[f"data/{name}.json"] = {"records": count, **entry.close()}
                records += count
            for row in db.scalars(select(CaseEvidence).where(
                    CaseEvidence.tenant_id == tenant.id, CaseEvidence.storage_key.is_not(None)).order_by(CaseEvidence.id)):
                name = _evidence_name(row)
                try:
                    source = open(evidence_store.path_for(row.storage_key), "rb")
                except (OSError, evidence_store.EvidenceConfigError):
                    missing.append(row.id)
                    continue
                with source:
                    entry = _Entry(archive, name)
                    while chunk := source.read(1024 * 1024):
                        entry.write(chunk)
                    manifest[name] = entry.close()
            archive.writestr("README.txt", rules.readme(tenant.name, now, len(missing)))
            archive.writestr("manifest.json", json.dumps(
                {"exported_at": _plain(now), "files": manifest, "evidence_not_found": missing}, indent=1))
    except Exception:
        out.close()
        raise
    return out, rules.file_name(tenant.slug, now), records


# ---------- deletion ----------
def pending(db: Session, tenant_ids) -> dict[int, TenantDeletion]:
    return {row.tenant_id: row for row in db.scalars(select(TenantDeletion).where(
        TenantDeletion.tenant_id.in_(tenant_ids), TenantDeletion.status == WAITING))}


def request_deletion(db: Session, tenant: Tenant, typed_name: str, actor: str) -> TenantDeletion:
    """Suspend now and delete later. The caller commits."""
    rules = require_package()
    if not rules.confirmed(tenant.name, typed_name):
        raise HTTPException(status_code=422, detail="Type the exact name of the customer to confirm.")
    if db.get(TenantDeletion, tenant.id) is not None:
        raise HTTPException(status_code=409, detail="The deletion of this customer was already requested.")
    now = utcnow()
    row = TenantDeletion(tenant_id=tenant.id, name=tenant.name, status=WAITING, previous_status=tenant.status,
                         requested_by=actor, requested_at=now, delete_after=rules.delete_after(now))
    db.add(row)
    tenant.status = "suspended"
    return row


def _tenant_tables():
    return [t for t in Base.metadata.sorted_tables if "tenant_id" in t.columns and t.name != TenantDeletion.__tablename__]


def _purge(db: Session, tenant_id: int, rules) -> None:
    row = db.scalar(select(TenantDeletion).where(TenantDeletion.tenant_id == tenant_id).with_for_update())
    if row is None or row.status != WAITING:
        return  # canceled meanwhile, or done by another server
    keys = list(db.scalars(select(CaseEvidence.storage_key).where(
        CaseEvidence.tenant_id == tenant_id, CaseEvidence.storage_key.is_not(None))))
    if keys and not any(evidence_store.exists(key) for key in keys):
        raise RuntimeError("the evidence storage is not reachable from this service")

    def count() -> dict[str, int]:
        return {t.name: n for t in _tenant_tables() if (
            n := db.scalar(select(func.count()).select_from(t).where(t.c.tenant_id == tenant_id)))}
    before = count()
    usage = db.execute(select(TenantUsage.__table__).where(TenantUsage.tenant_id == tenant_id)
                       .order_by(TenantUsage.month)).mappings()
    row.receipt = rules.receipt([dict(u) for u in usage], sum(before.values()), len(keys))
    # children first: some tables refuse the deletion of a parent that is still in use
    for table in reversed(_tenant_tables()):
        db.execute(delete(table).where(table.c.tenant_id == tenant_id))
    db.execute(delete(Tenant.__table__).where(Tenant.id == tenant_id))
    left = count()
    if left:
        raise RuntimeError(f"rows left in {', '.join(sorted(left))}")
    row.status, row.purged_at = FILES, utcnow()
    audit.record(db, actor="webhook-worker", actor_role="service", tenant_id=None, action="tenant.deleted",
                 target_type="tenant", target_id=tenant_id, commit=False)
    db.commit()


def purge_due(session_factory) -> dict:
    """Called several times a day by a worker. Each customer is deleted completely or not at all."""
    rules, result = package(), {"deleted": 0, "failed": 0}
    if rules is None:
        return result
    with session_factory() as db:
        due = list(db.scalars(select(TenantDeletion.tenant_id).where(
            TenantDeletion.status == WAITING, TenantDeletion.delete_after <= utcnow())))
    for tenant_id in due:
        try:
            with session_factory() as db:
                _purge(db, tenant_id, rules)
        except Exception as exc:
            result["failed"] += 1
            LOG.error("customer not deleted tenant=%s error_type=%s %s", tenant_id, type(exc).__name__,
                      exc if isinstance(exc, RuntimeError) else "")
    with session_factory() as db:  # also the files of an earlier try
        for row in db.scalars(select(TenantDeletion).where(TenantDeletion.status == FILES)):
            try:
                evidence_store.delete_tenant(row.tenant_id)
                row.status = DONE
                result["deleted"] += 1
            except OSError as exc:
                result["failed"] += 1
                LOG.error("evidence not deleted tenant=%s error_type=%s", row.tenant_id, type(exc).__name__)
        db.commit()
    return result


def deletions(db: Session) -> list[dict]:
    """Requested and finished deletions, the newest first. Proof for the provider."""
    return [{name: getattr(row, name) for name in (
        "tenant_id", "name", "status", "requested_by", "requested_at", "delete_after", "purged_at", "receipt")}
        for row in db.scalars(select(TenantDeletion).order_by(TenantDeletion.requested_at.desc()))]
