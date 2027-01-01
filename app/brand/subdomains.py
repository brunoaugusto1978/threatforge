"""Real subdomains of a customer: which ones exist, which are new, which were abandoned.

Names come from public certificates and from the official domains of the brand. Nothing is
tried by guessing and no port is scanned: only public DNS is asked. They are kept as
``subdomain`` rows of the attack surface, and never count as domains of the contract.

Abandoned means that the name is an alias (CNAME) of another one that does not exist. If the
service behind it lets anybody take that name, a stranger can publish in this address.

The first successful search of a domain only records what exists, without alerting each name.
"""
from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import alerts, surface_discovery
from app.brand import discovery, suffix_updates
from app.brand.discovery import ABSENT, LIVE, REGISTERED, SourceError
from app.brand.public_suffix import registered_domain
from app.models import Brand, SurfaceAsset, utcnow

MAX_HOSTS = 3000        # per registered domain in one search
MANUAL_SECONDS = 200    # a browser request ends after about 5 minutes
CERTIFICATE_PAUSE = 13  # the public service accepts about five requests a minute
_CNAME = 5


# ---------- network ----------
def certificate_hosts(domain: str, http, *, timeout: float = 65.0) -> dict[str, str]:
    """Names under the domain in certificates, expired ones too: those are often the forgotten ones."""
    status, rows = discovery._get(http, discovery.CRTSH_URL, timeout=timeout, q=f"%.{domain}", output="json")
    if status != 200 or not isinstance(rows, list):
        raise SourceError("no_valid_answer")
    newest: dict[str, str] = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        start = str(row.get("not_before") or "")
        for name in str(row.get("name_value") or "").lower().splitlines():
            name = name.strip().removeprefix("*.")
            if name.endswith("." + domain) and discovery._HOST.match(name):
                newest[name] = max(start, newest.get(name, ""))
    return {name: newest[name] for name in sorted(newest, key=newest.get, reverse=True)[:MAX_HOSTS]}


def look_up(host: str, http) -> dict:
    """State, addresses and alias of a host. ``missing`` is the alias target that does not exist."""
    answer = discovery._doh(host, "A", http)
    records = [r for r in answer.get("Answer") or [] if isinstance(r, dict)]
    aliases = [str(r.get("data", "")).lower().rstrip(".") for r in records if r.get("type") == _CNAME]
    target = aliases[-1] if aliases else None
    out = {"state": LIVE, "alias": target, "missing": None, "ips": sorted(
        str(r["data"]) for r in records if r.get("type") == 1 and r.get("data"))}
    if out["ips"]:
        return out
    if answer["Status"] == 3:
        out["state"] = REGISTERED if target else ABSENT
        # asked again by its own name, so one wrong answer is not enough to raise an alert
        if target and discovery._doh(target, "A", http)["Status"] == 3:
            out["missing"] = target
        return out
    more = discovery._doh(host, "AAAA", http).get("Answer") or []
    out["ips"] = sorted(str(r["data"]) for r in more if r.get("type") == 28 and r.get("data"))
    out["state"] = LIVE if out["ips"] else REGISTERED
    return out


def search(apexes: dict[str, set[str]], http, *, beat=lambda: None, seconds: float | None = None,
           wait: bool = False) -> dict:
    """``apexes``: registered domain -> names already known. The answer has one entry for each.

    A failed certificate search still checks the known names.
    """
    deadline = None if seconds is None else time.monotonic() + seconds
    out = {}
    for index, (apex, known) in enumerate(apexes.items()):
        certificates, listed = {}, "ok"
        try:
            if index or wait:
                time.sleep(CERTIFICATE_PAUSE)
            beat()
            certificates = certificate_hosts(apex, http, timeout=65.0 if seconds is None else seconds / 4)
        except SourceError as exc:
            listed = exc.code
        beat()

        def check(host):
            if deadline is not None and time.monotonic() > deadline:
                return host, None
            try:
                return host, look_up(host, http)
            except SourceError:
                return host, None

        names = list(dict.fromkeys((apex, *sorted(known), *certificates)))
        hosts, unanswered = {}, 0
        with ThreadPoolExecutor(discovery.WORKERS) as pool:
            for position, (host, found) in enumerate(pool.map(check, names)):
                if position % 100 == 0:
                    beat()
                if found is None:
                    unanswered += 1
                else:
                    hosts[host] = {**found, "certificate_since": certificates.get(host)}
        out[apex] = {"listed": listed, "hosts": hosts, "unanswered": unanswered}
    return out


# ---------- records ----------
def apexes_of(brand: Brand) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for domain in brand.domain_list():
        host = domain.strip().lower()
        out.setdefault(registered_domain(host), set()).add(host)
    return out


def _rows(db: Session, tenant_id: int, apexes) -> dict[str, SurfaceAsset]:
    """Also the names imported by hand or found by the older discovery."""
    rows = db.scalars(select(SurfaceAsset).where(
        SurfaceAsset.tenant_id == tenant_id, SurfaceAsset.asset_type == "subdomain")
        .order_by(SurfaceAsset.id).execution_options(populate_existing=True))
    return {row.value.strip().lower(): row for row in rows if registered_domain(row.value.strip().lower()) in apexes}


def _risk(apex: str, missing: str | None) -> bool:
    """A missing name under the same domain can only be created by its owner."""
    return missing is not None and registered_domain(missing) != apex


def scan(db: Session, brand_id: int, *, beat=lambda: None, seconds: float | None = None, wait: bool = False) -> dict:
    """Search, record and alert. Nothing is saved for a name whose DNS did not answer."""
    suffix_updates.use_latest(db)
    brand = db.get(Brand, brand_id)
    tenant_id, configured = brand.tenant_id, brand.official_domains
    apexes = apexes_of(brand)
    own = set().union(*apexes.values())
    for host in _rows(db, tenant_id, apexes):
        apexes[registered_domain(host)].add(host)
    db.commit()  # no transaction stays open while waiting for the network

    with discovery.client() as http:
        found = search(apexes, http, beat=beat, seconds=seconds, wait=wait)

    brand = db.scalar(select(Brand).where(Brand.id == brand_id).with_for_update()
                      .execution_options(populate_existing=True))
    if brand is None or brand.status == "archived" or brand.official_domains != configured:
        db.rollback()
        return {"subdomains": 0, "new_subdomains": 0, "abandoned": 0, "subdomain_search": "brand_changed"}
    now, rows = utcnow(), _rows(db, tenant_id, apexes)
    total, new, abandoned = 0, 0, 0
    notices, failures = [], []
    for apex, result in found.items():
        main = (rows[apex].detail or {}).get("watch") or {} if apex in rows else {}
        known_before, fresh = bool(main.get("listed_at")), []
        for host, seen in result["hosts"].items():
            row = rows.get(host)
            if row is None:
                if seen["state"] == ABSENT and host != apex:
                    continue  # only a memory in an old certificate
                row, _ = surface_discovery._upsert(
                    db, tenant_id, brand_id, "subdomain", host, "ct_log" if seen["certificate_since"] else "dns",
                    {"apex": apex}, None)
                rows[host] = row
                if host != apex and host not in own:
                    fresh.append(host)
            watch = dict((row.detail or {}).get("watch") or {})
            watch.update(state=seen["state"], ips=seen["ips"], alias=seen["alias"], missing=seen["missing"],
                         checked_at=now.isoformat(), at_risk=_risk(apex, seen["missing"]))
            if seen["certificate_since"]:
                watch["certificate_since"] = seen["certificate_since"]
            if host == apex and result["listed"] == "ok":
                watch["listed_at"] = now.isoformat()
            if not watch["at_risk"]:
                watch.pop("alerted", None)
            elif row.status != "ignored" and watch.get("alerted") != seen["missing"]:
                watch["alerted"] = seen["missing"]
                notices.append(("subdomain.abandoned", {
                    "host": host, "points_to": seen["missing"], "asset_id": row.id}))
            if seen["state"] != ABSENT:
                row.last_seen = now
            row.detail = {**(row.detail or {}), "apex": apex, "watch": watch}
        if fresh and known_before:
            notices.append(("subdomain.discovered", {"domain": apex, "count": len(fresh), "hosts": sorted(fresh)[:50]}))
        new += len(fresh)
        if result["listed"] != "ok":
            failures.append(result["listed"])
        elif result["unanswered"]:
            failures.append("dns_incomplete")
    for host, row in rows.items():
        watch = (row.detail or {}).get("watch") or {}
        if host not in apexes and watch.get("state") not in (None, ABSENT):
            total += 1
        abandoned += bool(watch.get("at_risk")) and row.status != "ignored"
    db.flush()
    for kind, data in notices:
        alerts.queue_subdomain_event(db, brand, kind, data, now)
    db.commit()
    for kind, data in notices:  # best-effort channels, after the result is safe
        beat()
        alerts.send_subdomain_alert(brand, kind, data)
    return {"subdomains": total, "new_subdomains": new, "abandoned": abandoned,
            "subdomain_search": failures[0] if failures else "ok"}


def view(db: Session, brand: Brand) -> dict:
    """What the screen shows, the abandoned ones first."""
    apexes = apexes_of(brand)
    items, searched = [], {}
    for host, row in _rows(db, brand.tenant_id, apexes).items():
        watch = (row.detail or {}).get("watch") or {}
        if host in apexes:
            searched[host] = watch.get("listed_at")
        if host not in apexes or watch.get("at_risk"):
            items.append({
                "id": row.id, "host": host, "domain": registered_domain(host), "status": row.status,
                "state": watch.get("state"), "ips": watch.get("ips") or [], "alias": watch.get("alias"),
                "missing": watch.get("missing"), "at_risk": bool(watch.get("at_risk")),
                "first_seen": row.first_seen, "checked_at": watch.get("checked_at")})
    items.sort(key=lambda i: (not (i["at_risk"] and i["status"] != "ignored"), i["state"] == ABSENT, i["host"]))
    return {"domains": [{"domain": apex, "searched_at": searched.get(apex)} for apex in sorted(apexes)],
            "subdomains": items}
