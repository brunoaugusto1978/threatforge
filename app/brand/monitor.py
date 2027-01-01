"""Continuous brand monitoring: which brand is due, and what happens after a run.

Community owns the queue and the scan. When to run again and how often to examine
a known domain is decided by the planner of the private Enterprise package.
"""
from __future__ import annotations

import logging
import re
from datetime import datetime, timedelta, timezone

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app import audit
from app.brand import subdomains
from app.brand.scanner import scan_brand
from app.models import Brand, BrandMonitor, Tenant, utcnow

LOG = logging.getLogger("threatforge.brand.monitor")
ACTOR = "brand-worker"
INTERVALS = (6, 12, 24)
LEASE = timedelta(minutes=60)
SHORTEST_WAIT = timedelta(minutes=10)
LATE_AFTER = timedelta(minutes=15)
_CODE = re.compile(r"^[a-z][a-z0-9_]{1,59}$")


def as_utc(value: datetime | None) -> datetime | None:
    return value.replace(tzinfo=timezone.utc) if value is not None and value.tzinfo is None else value


def configure(db: Session, brand: Brand, *, enabled: bool, interval_hours: int,
              analyze_pages: bool = False) -> BrandMonitor:
    """Turn on (first run now) or off. The caller commits."""
    row = db.get(BrandMonitor, brand.id)
    if row is None:
        row = BrandMonitor(brand_id=brand.id, tenant_id=brand.tenant_id, failures=0, result={})
        db.add(row)
    row.enabled, row.interval_hours, row.analyze_pages = enabled, interval_hours, analyze_pages
    row.next_run_at = utcnow() if enabled else None
    row.failures, row.error_code = 0, None
    return row


def view(row: BrandMonitor) -> dict:
    now, due, lease = utcnow(), as_utc(row.next_run_at), as_utc(row.lease_until)
    running = lease is not None and lease > now
    return {"brand_id": row.brand_id, "enabled": row.enabled, "interval_hours": row.interval_hours,
            "analyze_pages": row.analyze_pages, "next_run_at": due, "last_success_at": as_utc(row.last_success_at), "running": running,
            # nobody picked it up: the service is stopped or not licensed
            "late": bool(row.enabled and not running and due is not None and now - due > LATE_AFTER),
            "error_code": row.error_code, "result": row.result or {}}


def claim(db: Session) -> int | None:
    now = utcnow()
    row = db.scalar(
        select(BrandMonitor)
        .join(Brand, Brand.id == BrandMonitor.brand_id).join(Tenant, Tenant.id == BrandMonitor.tenant_id)
        .where(BrandMonitor.enabled.is_(True), Brand.status == "active", Tenant.status == "active",
               BrandMonitor.next_run_at <= now,
               or_(BrandMonitor.lease_until.is_(None), BrandMonitor.lease_until < now))
        .order_by(BrandMonitor.next_run_at).limit(1).with_for_update(of=BrandMonitor, skip_locked=True))
    if row is None:
        return None
    row.lease_until = now + LEASE
    brand_id = row.brand_id
    db.commit()
    return brand_id


def _subdomains(db: Session, brand_id: int, beat) -> dict:
    """A failure here is reported and never discards the scan of look-alike domains."""
    try:
        return subdomains.scan(db, brand_id, beat=beat, wait=True)
    except Exception as exc:
        db.rollback()
        LOG.error("subdomain search failed brand=%s error_type=%s", brand_id, type(exc).__name__)
        return {"subdomains": None, "new_subdomains": 0, "abandoned": None, "subdomain_search": "internal_error"}


def run(session_factory, brand_id: int, planner, *, beat=lambda: None) -> str:
    """Scan one claimed brand and schedule the next run."""
    started, result, code = utcnow(), None, None
    try:
        with session_factory() as db:
            brand, row = db.get(Brand, brand_id), db.get(BrandMonitor, brand_id)
            if brand is None or row is None:
                return "gone"
            result = scan_brand(brand, db, recheck_after=planner.recheck_after, beat=beat, unattended=True,
                                reopen_after=planner.reopen_after if row.analyze_pages else None)
            if result.get("error"):
                result, code = None, "brand_changed"
            else:
                result.update(_subdomains(db, brand_id, beat))
    except Exception as exc:
        value = str(getattr(exc, "code", ""))
        code = value if _CODE.match(value) else "internal_error"
        LOG.error("brand scan failed brand=%s code=%s error_type=%s", brand_id, code, type(exc).__name__)
    with session_factory() as db:
        row = db.scalar(select(BrandMonitor).where(BrandMonitor.brand_id == brand_id).with_for_update())
        if row is None:
            return "gone"
        now = utcnow()
        row.lease_until = None
        if result is not None:
            row.failures, row.error_code, row.last_success_at = 0, None, now
            row.result = {k: result[k] for k in ("checked", "new_findings", "updated_findings", "alerts_sent",
                                                 "pending", "pages_opened", "phishing_pages", "certificates", "dns_errors", "ignored_endings", "subdomains",
                                                 "new_subdomains", "abandoned", "subdomain_search")}
            audit.record(db, actor=ACTOR, actor_role="service", tenant_id=row.tenant_id, action="brand.monitor_run",
                         target_type="brand", target_id=brand_id, detail=dict(row.result), commit=False)
        else:
            row.failures, row.error_code = (row.failures or 0) + 1, code
        due = as_utc(row.next_run_at)
        if row.enabled and (due is None or due <= started):  # otherwise it was reconfigured meanwhile
            plan = planner.next_run({"ok": result is not None, "failures": row.failures,
                                     "pending": (result or {}).get("pending", 0),
                                     "interval_hours": row.interval_hours}, now)
            row.next_run_at = max(plan, now + SHORTEST_WAIT)
        db.commit()
    return "done" if result is not None else "failed"
