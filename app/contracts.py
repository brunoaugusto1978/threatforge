"""Domains of each customer: which ones are monitored and the use of each month. The contract and
the billing report are part of ThreatForge Enterprise: this module only reads and writes the
tables, and the private package has the rules.

What counts is each registered domain among the official ones of the brands that are not
archived, once per customer. ``shop.brand.com`` is part of ``brand.com`` and does not count
apart. Look-alike domains that are found never count.
"""
from __future__ import annotations

from collections.abc import Iterable

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import enterprise_adapter, license_limits
from app.brand import suffix_updates
from app.brand.public_suffix import registered_domain
from app.models import Brand, Tenant, TenantContract, TenantUsage, utcnow

MONTHS = 12
_TERMS = ("price_cents", "extra_cents", "currency")


def rules():
    return getattr(enterprise_adapter.load_saas(), "contract", None)


def editor():
    """The package, with a valid license. Otherwise ``None``: nobody can define a contract."""
    return rules() if license_limits.is_licensed() else None


def unique(domains: Iterable[str]) -> set[str]:
    return {registered_domain(d.strip().lower()) for d in domains if d.strip()}


def domains_of(db: Session, tenant_ids: Iterable[int]) -> dict[int, set[str]]:
    suffix_updates.use_latest(db)
    ids = list(tenant_ids)
    out: dict[int, set[str]] = {tenant_id: set() for tenant_id in ids}
    for brand in db.scalars(select(Brand).where(Brand.tenant_id.in_(ids), Brand.status != "archived")):
        out[brand.tenant_id] |= unique(brand.domain_list())
    return out


def record_month(db: Session, tenant_id: int | None = None) -> int:
    """Measure the current month of every active customer, or of one. The caller commits.

    The terms of the contract are copied to the month, so a later change never alters the
    report of a month that is over.
    """
    package = rules()
    if package is None:
        return 0
    license_limits.lock(db)  # a worker and an operator may measure together
    now = utcnow()
    month = package.month(now)
    active = select(Tenant.id).where(Tenant.status == "active")
    ids = list(db.scalars(active if tenant_id is None else active.where(Tenant.id == tenant_id)))
    rows = {row.tenant_id: row for row in db.scalars(
        select(TenantUsage).where(TenantUsage.month == month, TenantUsage.tenant_id.in_(ids)))}
    terms = {row.tenant_id: row for row in db.scalars(
        select(TenantContract).where(TenantContract.tenant_id.in_(ids)))}
    for customer, domains in domains_of(db, ids).items():
        row = rows.get(customer)
        if package.is_new_peak(row.domains if row else None, len(domains)):
            if row is None:
                row = TenantUsage(tenant_id=customer, month=month)
                db.add(row)
            row.domains, row.names = len(domains), ",".join(sorted(domains))
        contract = terms.get(customer)
        row.contracted = contract.domains if contract else None
        for name in _TERMS:
            setattr(row, name, getattr(contract, name) if contract else None)
        row.measured_at = now
    return len(ids)


def view(db: Session, tenant_id: int) -> dict:
    """What the customer itself sees: no prices."""
    domains = sorted(domains_of(db, [tenant_id])[tenant_id])
    hosts = {host.strip().lower() for brand in db.scalars(
        select(Brand).where(Brand.tenant_id == tenant_id, Brand.status != "archived")) for host in brand.domain_list()}
    row, package = db.get(TenantContract, tenant_id), rules()
    limit = row.domains if row is not None and package is not None else None
    return {"domains": domains, "used": len(domains),
            "subdomains": sorted(hosts - set(domains)), "contracted": limit,
            "extra": package.extra(len(domains), limit) if package is not None else 0}


def operator_view(db: Session, tenant_id: int) -> dict:
    months = db.scalars(select(TenantUsage).where(TenantUsage.tenant_id == tenant_id)
                        .order_by(TenantUsage.month.desc()).limit(MONTHS))
    row = db.get(TenantContract, tenant_id)
    return {**view(db, tenant_id), "editable": editor() is not None,
            "terms": {name: getattr(row, name) if row is not None else None for name in _TERMS},
            "months": [{"month": m.month, "domains": m.domains, "contracted": m.contracted} for m in months]}


def _billing():
    package = getattr(enterprise_adapter.load_saas(), "billing", None)
    if package is None:
        raise HTTPException(status_code=402, detail="The billing report is part of ThreatForge Enterprise.")
    return package


def report(db: Session, month: str | None = None) -> dict:
    """The measures of a month, or of the current one, sent to the private package."""
    package = _billing()
    current = rules().month(utcnow())
    month = month or current
    rows = db.execute(select(TenantUsage, Tenant).join(Tenant, Tenant.id == TenantUsage.tenant_id)
                      .where(TenantUsage.month == month).order_by(Tenant.name, Tenant.id))
    return package.report(
        month, current=current, measured=list(db.scalars(select(TenantUsage.month).distinct())),
        rows=[{"tenant_id": tenant.id, "name": tenant.name, "status": tenant.status, "domains": row.domains,
               "names": row.names.split(",") if row.names else [], "contracted": row.contracted,
               **{name: getattr(row, name) for name in _TERMS}, "measured_at": row.measured_at}
              for row, tenant in rows])


def spreadsheet(data: dict, *, comma: bool) -> str:
    return _billing().spreadsheet(data, comma=comma)
