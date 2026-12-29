"""Is a page that is offline from here offline for everybody?

A phishing kit can hide from one address, so "I cannot open it" is weak evidence. It
is compared with what others publish or see, strongest first:

* ``registry``: the domain is on hold or being deleted, and stops working everywhere;
* ``dns``: public DNS says that the name, or its address, no longer exists;
* ``probes``: optional, other countries cannot open it (Globalping). It refuses names
  that are already in public phishing lists, so it can only complement the others.

``elsewhere`` holds evidence against the removal. One piece is enough to not trust it.
"""
from __future__ import annotations

import ipaddress
import os
import time

from app.brand import discovery
from app.phishing import rdap, safe_fetch

HOLD = {"client hold", "server hold", "redemption period", "pending delete"}
GLOBALPING = "https://api.globalping.io/v1/measurements"
COUNTRIES = ("BR", "US", "DE", "JP")
WAIT = 25.0


def _registry(host: str) -> bool:
    record = rdap.domain(host) or {}
    # RFC 8056 uses spaces; some registries keep the EPP spelling (clientHold)
    states = {"".join(f" {c.lower()}" if c.isupper() else c for c in str(s)).strip().lower().replace("  ", " ")
              for s in record.get("status") or []}
    return bool(states & HOLD)


def probes(url: str, token: str, http, *, sleep=time.sleep) -> dict[str, list[str]]:
    """Countries where the page is ``offline``, ``online`` or ``unknown``."""
    target = safe_fetch.parse_target(url)
    path, _, query = target.path.partition("?")
    headers = {"Authorization": f"Bearer {token}"}
    try:
        r = http.post(GLOBALPING, timeout=15.0, headers=headers, json={
            "type": "http", "target": target.host, "locations": [{"country": c, "limit": 1} for c in COUNTRIES],
            "measurementOptions": {"protocol": target.scheme.upper(), "port": target.port,
                                   "request": {"method": "GET", "path": path, "query": query}}})
        if r.status_code in (400, 422):
            raise discovery.SourceError("refused_address")
        if r.status_code == 401:
            raise discovery.SourceError("token_refused")
        if r.status_code == 429:
            raise discovery.SourceError("limit_reached")
        if r.status_code not in (200, 202):
            raise discovery.SourceError("no_valid_answer")
        ident, deadline = str(r.json()["id"]), time.monotonic() + WAIT
        while True:
            sleep(1.0)
            answer = http.get(f"{GLOBALPING}/{ident}", timeout=15.0, headers=headers).json()
            if answer.get("status") != "in-progress":
                break
            if time.monotonic() > deadline:
                raise discovery.SourceError("no_valid_answer")
        out: dict[str, list[str]] = {"offline": [], "online": [], "unknown": []}
        for row in answer["results"]:
            result, text = row["result"], str(row["result"].get("rawOutput") or "")
            code, state = int(result.get("statusCode") or 0), "unknown"
            if result.get("status") == "finished" and code:
                state = "offline" if code in (404, 410) else "online" if code < 400 else "unknown"
            elif result.get("failureSource") == "target" and any(
                    word in text for word in ("ENOTFOUND", "ENODATA", "ECONNREFUSED", "EHOSTUNREACH")):
                state = "offline"
            out[state].append(str(row["probe"]["country"]))
        return out
    except discovery.SourceError:
        raise
    except Exception as exc:  # noqa: BLE001 — an external answer in an unexpected shape
        raise discovery.SourceError("no_valid_answer") from exc


def confirm(url: str, host: str, *, local_dns_failed: bool) -> dict:
    """``confirmed_by``, ``elsewhere`` and ``not_checked``. Never raises."""
    out: dict[str, list[str]] = {"confirmed_by": [], "elsewhere": [], "not_checked": []}
    try:
        ipaddress.ip_address(host)
        named = False
    except ValueError:
        named = True
    with discovery.client() as http:
        if named:
            try:
                if _registry(host):
                    out["confirmed_by"].append("registry")
            except rdap.NoAnswer:
                out["not_checked"].append("registry")
            try:
                if discovery.resolve_public(host, http)[0] != discovery.LIVE:
                    out["confirmed_by"].append("dns")
                elif local_dns_failed:
                    out["elsewhere"].append("dns")  # the problem is the resolver of this host
            except discovery.SourceError:
                out["not_checked"].append("dns")
        token = os.getenv("THREATFORGE_GLOBALPING_TOKEN", "").strip()
        if token and not out["confirmed_by"]:
            try:
                seen = probes(url, token, http)
                if seen["online"]:
                    out["elsewhere"] += seen["online"]
                elif len(seen["offline"]) >= 2:
                    out["confirmed_by"].append("probes")
            except discovery.SourceError as exc:
                out["not_checked"].append(f"probes ({exc.code})")
    return out
