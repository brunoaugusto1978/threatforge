"""Credential Intelligence — aggregation per identity (email dossier).

Materialized incrementally from credential_exposure findings inside the existing
ingest pipeline. NEVER stores plaintext: only distinct password references
(``app.password_ref``), for unique-password counting and reuse detection.
"""
from __future__ import annotations

import hashlib

from sqlalchemy import select

from app.models import CredentialIdentity, ExposureFinding, MonitoredAsset, utcnow


def _norm(v) -> str:
    return str(v or "").strip().lower()


def identity_hash(tid: int, email: str) -> str:
    return hashlib.sha256(f"{tid}|{_norm(email)}".encode("utf-8")).hexdigest()


def _value_hash(v: str) -> str:
    return hashlib.sha256(_norm(v).encode("utf-8")).hexdigest()


def _add(lst, val):
    if val and val not in lst:
        lst = list(lst) + [val]
    return lst


def update_identity(db, tid: int, finding, outcome: str, principal=None) -> bool:
    """Atualiza (ou cria) o dossiê da identidade a partir de um credential finding."""
    detail = finding.detail or {}
    email = _norm(detail.get("email"))
    if not email or "@" not in email:
        return
    ihash = identity_hash(tid, email)
    ci = db.scalar(select(CredentialIdentity).where(
        CredentialIdentity.tenant_id == tid, CredentialIdentity.identity_hash == ihash))
    if ci is None:
        ci = CredentialIdentity(
            tenant_id=tid, identity_hash=ihash, email=email,
            domain=email.split("@", 1)[1], first_seen=utcnow(), last_seen=utcnow(),
            leak_count=0, password_hashes=[], sources=[], stealer_families=[], max_risk=0)
        db.add(ci)
        db.flush()

    if outcome == "created":
        ci.leak_count = int(ci.leak_count or 0) + 1
    pw = detail.get("password_ref")
    if pw:
        ci.password_hashes = _add(ci.password_hashes or [], pw)
    ci.sources = _add(ci.sources or [], detail.get("source_kind") or finding.source)
    if detail.get("stealer_family"):
        ci.stealer_families = _add(ci.stealer_families or [], detail.get("stealer_family"))
    ci.last_seen = utcnow()
    ci.max_risk = max(int(ci.max_risk or 0), int(finding.risk_score or 0))

    # VIP hit: e-mail bate com um monitored_asset (identity/email)
    new_vip_hit = False
    if ci.vip_asset_id is None:
        vip = db.scalar(select(MonitoredAsset).where(
            MonitoredAsset.tenant_id == tid,
            MonitoredAsset.value_hash == _value_hash(email),
            MonitoredAsset.asset_type.in_(("identity", "email"))))
        if vip is not None:
            ci.vip_asset_id = vip.id
            new_vip_hit = True
    db.add(ci)
    db.flush()

    if new_vip_hit:
        _fire_vip_alert(db, tid, ci, principal)
    return new_vip_hit


def rebuild_after_removal(db, tid: int, emails) -> dict[str, int]:
    """Bring the dossiers in line with the findings that remain. The caller commits.

    ``emails`` are the addresses of the findings just removed: their dossiers are counted
    again. A dossier left without any finding is deleted, including those that undoing an
    import left behind before 0.17.1. Status and VIP link of the others are kept.
    """
    db.flush()
    identities = list(db.scalars(
        select(CredentialIdentity).where(CredentialIdentity.tenant_id == tid)
        .order_by(CredentialIdentity.id).with_for_update().execution_options(populate_existing=True)))
    affected, remaining = {_norm(e) for e in emails}, {}
    for row in db.execute(select(
            ExposureFinding.detail, ExposureFinding.source, ExposureFinding.risk_score,
            ExposureFinding.first_seen, ExposureFinding.last_seen).where(
            ExposureFinding.tenant_id == tid, ExposureFinding.exposure_type == "credential_exposure")
            .order_by(ExposureFinding.id)):
        email = _norm((row.detail or {}).get("email"))
        rows = remaining.setdefault(email, [])
        if email in affected:
            rows.append(row)
    result = {"identities_removed": 0, "identities_updated": 0}
    for ci in identities:
        if ci.email not in remaining:
            db.delete(ci)
            result["identities_removed"] += 1
            continue
        if ci.email not in affected:
            continue
        rows, passwords, sources, families = remaining[ci.email], [], [], []
        for row in rows:
            detail = row.detail or {}
            passwords = _add(passwords, detail.get("password_ref"))
            sources = _add(sources, detail.get("source_kind") or row.source)
            families = _add(families, detail.get("stealer_family"))
        ci.leak_count = len(rows)
        ci.password_hashes, ci.sources, ci.stealer_families = passwords, sources, families
        ci.max_risk = max(int(row.risk_score or 0) for row in rows)
        ci.first_seen = min(row.first_seen for row in rows)
        ci.last_seen = max(row.last_seen for row in rows)
        result["identities_updated"] += 1
    db.flush()
    return result


def _fire_vip_alert(db, tid, ci, principal) -> None:
    """Dispara o alerta prioritário de VIP credential leak (best-effort) + audit."""
    from app import alerts, audit  # import local p/ evitar ciclos
    asset = db.get(MonitoredAsset, ci.vip_asset_id)
    if asset is None or asset.tenant_id != tid:
        return
    alerts.queue_vip_event(db, asset, ci)
    try:
        alerts.send_vip_credential_alert(asset, ci)
    except Exception:
        pass  # canais são best-effort; nunca quebram a ingestão
    audit.record(
        db, actor=(principal.subject if principal else "system"),
        actor_role=(principal.role if principal else None), tenant_id=tid,
        operator_user_id=(principal.user_id if principal else None),
        action="credential.vip_hit", target_type="credential_identity",
        target_id=ci.id, request=None, commit=False,
        detail={"asset_id": asset.id, "domain": ci.domain, "leak_count": ci.leak_count})


def reuse_partner_count(db, tid: int, ci) -> int:
    """Nº de outras identidades que compartilham ao menos uma senha (password_ref)."""
    hashes = set(ci.password_hashes or [])
    if not hashes:
        return 0
    partners = set()
    for other in db.scalars(select(CredentialIdentity).where(
            CredentialIdentity.tenant_id == tid, CredentialIdentity.id != ci.id)):
        if hashes & set(other.password_hashes or []):
            partners.add(other.id)
    return len(partners)
