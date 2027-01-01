"""Brand scan: finds look-alike domains, scores them and records what changed.

The network part (:mod:`app.brand.discovery`) runs with no open transaction. The
result is saved in one short transaction with the brand row locked, so a manual
scan and the monitor can never record the same domain twice.
"""
from __future__ import annotations

import logging
import time
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import alerts, evidence_store
from app.brand import discovery, pages, suffix_updates
from app.brand.scoring import score_finding
from app.brand.typosquat import brand_label
from app.connectors.urlhaus import UrlhausConnector
from app.models import Brand, BrandFinding, utcnow
from app.phishing.service import brand_profile

logger = logging.getLogger(__name__)
MAX_PAGES = 10                      # pages opened per run
MAX_DEEP = 40                       # names examined in detail per run; the rest wait for the next one
BACK_ONLINE_AFTER = timedelta(hours=24)  # shorter absences are treated as instability
# A manual scan answers inside one browser request, which ends after about 5 minutes.
MANUAL_DNS_SECONDS, MANUAL_SECONDS = 150, 220
_MANUAL_RECHECK = timedelta(hours=1)


def _time(value: str | None) -> datetime | None:
    try:
        return datetime.fromisoformat(value) if value else None
    except ValueError:
        return None


def _urlhaus(name: str) -> bool:
    answer = UrlhausConnector().enrich("domain", name, None) or {}
    if answer.get("skipped"):
        raise discovery.SourceError("not_configured")
    return bool(answer.get("listed"))


def _merge(old: dict, host: dict, facts: dict | None, now: datetime, last_seen: datetime | None) -> tuple[dict, bool]:
    """New evidence on top of the old one, and whether the domain is back after a long absence."""
    out = {k: v for k, v in old.items() if k not in ("unverified", "cert_age_days", "age_days")}
    live = host["state"] == discovery.LIVE
    out.update(resolves=live, registered=host["state"] != discovery.ABSENT, ips=host["ips"],
               similarity=host["similarity"])
    out.setdefault("mx", False)
    out.setdefault("urlhaus_listed", False)
    if not out.get("registered_at") and old.get("age_days") is not None and last_seen is not None:
        out["registered_at"] = (last_seen - timedelta(days=old["age_days"])).isoformat()  # before 0.14.0
    if host.get("cert_since"):
        out["cert_since"] = host["cert_since"]
    watch = dict(old.get("watch") or {})
    if facts is not None:
        facts = dict(facts)
        if facts.get("registered_at", "") is None:
            facts.pop("registered_at")
        out.update(facts)
        if "mx" in facts or "mx" in facts["unverified"]:
            watch["examined_at"] = now.isoformat()
            # a source that is not configured is not worth asking again before the usual time
            watch["incomplete"] = any(key != "urlhaus_listed" for key in facts["unverified"])
    if not out["registered"]:
        out["mx"] = False
    out["age_days"] = discovery.days_since(out.get("registered_at"))
    out["cert_age_days"] = discovery.days_since(out.get("cert_since"))
    back = False
    if live:
        since = _time(watch.pop("offline_since", None))
        back = since is not None and now - since >= BACK_ONLINE_AFTER
    elif old.get("resolves"):
        watch["offline_since"] = now.isoformat()
    out["watch"] = watch
    return out, back


def _utc(value: datetime | None) -> datetime | None:
    return value.replace(tzinfo=timezone.utc) if value is not None and value.tzinfo is None else value


def scan_brand(brand: Brand, db: Session, deep: bool = True, *, recheck_after=lambda verdict: _MANUAL_RECHECK,
               beat=lambda: None, unattended: bool = False,
               reopen_after=None) -> dict:
    """Run one scan and alert what is new, worse or back online.

    ``deep=False`` skips e-mail, registration and URLhaus lookups. With
    ``reopen_after``, the pages of domains with a risk signal are opened. Raises
    ``discovery.SourceError`` when DNS cannot be trusted; nothing is saved then.
    """
    suffix_updates.use_latest(db)
    brand_id, tenant_id, configured = brand.id, brand.tenant_id, brand.official_domains
    own = brand.domain_list()
    if not own:
        return {"error": "brand has no registered official domains"}
    allowed = {d for b in db.scalars(select(Brand).where(Brand.tenant_id == tenant_id)) for d in b.domain_list()}
    profile, label = brand_profile(brand), brand_label(own[0])
    known = {f.domain: (f.verdict, f.status, dict(f.evidence or {}), _utc(f.last_seen))
             for f in db.scalars(select(BrandFinding).where(BrandFinding.brand_id == brand_id))}
    db.commit()  # no transaction stays open while waiting for the network

    now, started = utcnow(), time.monotonic()
    with discovery.client() as http:
        found = discovery.discover(own, allowed, set(known), http, beat=beat,
                                   seconds=None if unattended else MANUAL_DNS_SECONDS)
        hosts = found["hosts"]
        queue = []
        for name, host in hosts.items():
            if host["state"] == discovery.ABSENT:
                continue
            verdict, status, evidence, _ = known.get(name, (None, "new", {}, None))
            if status == "false_positive":
                continue
            examined = _time((evidence.get("watch") or {}).get("examined_at"))
            if not deep:
                if verdict is None:
                    queue.append((0, name))
            elif examined is None:
                queue.append((0 if verdict is None else 1, name))
            elif evidence["watch"].get("incomplete"):
                queue.append((3, name))  # after the others, so it cannot take their place
            elif now - examined >= recheck_after(verdict) or (host["state"] == discovery.LIVE
                                                              and not evidence.get("resolves")):
                queue.append((2, name))
        # new names first, the most similar ones before
        queue.sort(key=lambda item: (item[0], -hosts[item[1]]["similarity"], item[1]))
        facts = {}
        for _, name in queue[:MAX_DEEP]:
            if not unattended and time.monotonic() - started > MANUAL_SECONDS:
                break
            beat()
            facts[name] = discovery.inspect(name, hosts[name]["state"], http, deep=deep, urlhaus=_urlhaus)

    opened, waiting = {}, []
    if reopen_after is not None:
        for name, host in hosts.items():
            _, status, old, last_seen = known.get(name, (None, "new", {}, None))
            evidence, back = _merge(old, host, facts.get(name), now, last_seen)
            score, _, factors = score_finding(name, host["similarity"], evidence, label)
            if status not in pages.CLOSED and pages.has_risk(evidence, factors) and (
                    back or pages.due(evidence, now, reopen_after)):
                waiting.append(("page" in evidence, -score, name))
        waiting.sort()  # never opened first, then the riskiest
        for _, _, name in waiting[:MAX_PAGES]:
            beat()
            opened[name] = pages.read(name, profile)

    brand = db.scalar(select(Brand).where(Brand.id == brand_id).with_for_update()
                      .execution_options(populate_existing=True))
    if brand is None or brand.status == "archived" or brand.official_domains != configured:
        db.rollback()
        return {"error": "the brand changed during the scan; nothing was saved"}
    rows = {f.domain: f for f in db.scalars(select(BrandFinding).where(BrandFinding.brand_id == brand_id)
                                            .execution_options(populate_existing=True))}
    new, to_alert, updated, files = [], [], 0, []
    for name, host in hosts.items():
        row = rows.get(name)
        if row is None:
            if host["state"] == discovery.ABSENT:
                continue  # it was a finding, and somebody removed it during the scan
            row = BrandFinding(tenant_id=tenant_id, brand_id=brand_id, domain=name,
                               source=host["source"] if host["source"] != "known" else "typosquat",
                               status="new", alerted=False)
            db.add(row)
            new.append(row)
        else:
            updated += 1
        previous = row.verdict
        row.evidence, back = _merge(dict(row.evidence or {}), host, facts.get(name), now, _utc(row.last_seen))
        if name in opened:
            files.append(pages.attach(db, row, brand.name, opened[name], actor="brand-worker", user_id=None, now=now))
        row.similarity = host["similarity"]
        row.score, row.verdict, row.score_factors = score_finding(name, row.similarity, row.evidence, label)
        if host["state"] != discovery.ABSENT:
            row.last_seen = now
        reason = alerts.alert_reason(row, previous_verdict=previous, back_online=back)
        if reason:
            to_alert.append((row, reason))
    db.flush()
    for row, reason in to_alert:
        alerts.mark_alerted(row)
        alerts.queue_finding_event(db, brand, row, reason=reason)
    brand.last_scan_at = utcnow()
    try:
        db.commit()
    except Exception:
        db.rollback()
        for key in files:
            evidence_store.delete_key(key)
        raise
    for row, reason in to_alert:  # best-effort channels, after the result is safe
        beat()
        alerts.send_finding_alert(brand, row, reason)

    return {
        "brand": brand.name,
        "candidates_generated": found["checked"] + found["not_checked"],
        "checked": found["checked"],
        "new_findings": len(new),
        "updated_findings": updated,
        "alerts_sent": len(to_alert),
        "new_finding_ids": [f.id for f in new],
        "not_checked": found["not_checked"],
        "pending": len(queue) - len(facts) + len(waiting) - len(opened),
        "pages_opened": len(opened),
        "phishing_pages": sum(res["verdict"] == "phishing_likely" for res in opened.values()),
        "certificates": found["certificates"],
        "dns_errors": found["dns_errors"],
        "ignored_endings": found["ignored_endings"],
    }
