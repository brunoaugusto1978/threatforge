"""Domains of each customer: which ones are monitored, how many were contracted, the use of
each month and the billing report. The contract is part of ThreatForge Enterprise; its rules
are in the private package. Going above the contract blocks nothing: it is reported.

What counts is each registered domain among the official ones of the brands that are not
archived, once per customer. ``shop.brand.com`` is part of ``brand.com`` and does not count
apart. Look-alike domains that are found never count.
"""
from __future__ import annotations

import csv
import io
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


def report(db: Session, month: str | None = None) -> dict:
    """Use and amounts of every customer in a month. ``None`` is the current one."""
    package = rules()
    if package is None:
        raise HTTPException(status_code=402, detail="The billing report is part of ThreatForge Enterprise.")
    current = package.month(utcnow())
    month = month or current
    customers, totals = [], {}
    found = db.execute(select(TenantUsage, Tenant).join(Tenant, Tenant.id == TenantUsage.tenant_id)
                       .where(TenantUsage.month == month).order_by(Tenant.name, Tenant.id))
    for row, tenant in found:
        amounts = package.bill(row.domains, row.contracted, row.price_cents, row.extra_cents)
        customers.append({
            "tenant_id": tenant.id, "name": tenant.name, "status": tenant.status, "domains": row.domains,
            "names": row.names.split(",") if row.names else [], "contracted": row.contracted,
            **{name: getattr(row, name) for name in _TERMS}, **amounts, "measured_at": row.measured_at})
        if amounts["total_cents"] is not None:
            totals[row.currency] = totals.get(row.currency, 0) + amounts["total_cents"]
    months = set(db.scalars(select(TenantUsage.month).distinct())) | {current}
    return {"month": month, "closed": month < current, "months": sorted(months, reverse=True),
            "customers": customers, "totals": dict(sorted(totals.items())),
            "without_price": sum(c["total_cents"] is None for c in customers)}


def _cell(text: str) -> str:
    """A name typed by someone must not become a formula in the spreadsheet."""
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def report_csv(data: dict, *, comma: bool) -> str:
    """``comma`` is for spreadsheets of countries that write 49,90."""
    def money(cents):
        if cents is None:
            return ""
        return f"{cents // 100}{',' if comma else '.'}{cents % 100:02d}"

    out = io.StringIO()
    sheet = csv.writer(out, delimiter=";" if comma else ",")
    sheet.writerow(["month", "closed", "customer_id", "customer", "status", "contracted_domains", "domains_used",
                    "extra_domains", "currency", "price_per_domain", "price_per_extra_domain", "contracted_amount",
                    "extra_amount", "total", "last_measured_utc", "domains"])
    for c in data["customers"]:
        each_extra = c["price_cents"] if c["extra_cents"] is None else c["extra_cents"]
        sheet.writerow([
            data["month"], "yes" if data["closed"] else "no", c["tenant_id"], _cell(c["name"]), c["status"],
            "" if c["contracted"] is None else c["contracted"], c["domains"], c["extra"], c["currency"] or "",
            money(c["price_cents"]), money(each_extra), money(c["contracted_cents"]),
            money(c["extra_total_cents"]), money(c["total_cents"]),
            c["measured_at"].strftime("%Y-%m-%d %H:%M"), " ".join(c["names"])])
    return "\ufeff" + out.getvalue()  # the mark makes Excel read accents correctly
