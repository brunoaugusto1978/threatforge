"""Registration data (RDAP) from the registry that is responsible for a name or address.

IANA publishes which one answers. The shared ``rdap.org`` redirector is only used when
that list is not available or has no entry, because it often does not answer.
"""
from __future__ import annotations

import ipaddress
import json
import time

from app.brand.discovery import registrable
from app.phishing import safe_fetch

IANA = "https://data.iana.org/rdap/{}.json"
SHARED = "https://rdap.org"
TTL = 24 * 3600
_lists: dict[str, tuple[float, list]] = {}


class NoAnswer(Exception):
    """Nobody answered: different from "there is no such record"."""


def _get(url: str) -> dict | None:
    """The document, or None when the server says that it does not exist."""
    try:
        got = safe_fetch.fetch(url, total_timeout=10.0, accept="application/rdap+json, application/json")
        if got.status == 404:
            return None
        document = json.loads(got.body) if got.status == 200 else None
    except (safe_fetch.FetchError, ValueError, RecursionError):
        raise NoAnswer from None
    if not isinstance(document, dict):
        raise NoAnswer
    return document


def _services(kind: str) -> list:
    known = _lists.get(kind)
    if known is None or time.monotonic() - known[0] > TTL:
        services = (_get(IANA.format(kind)) or {}).get("services")
        if not isinstance(services, list):
            raise NoAnswer
        known = _lists[kind] = (time.monotonic(), services)
    return known[1]


def _server(kind: str, matches) -> str:
    try:
        for keys, urls in _services(kind):
            if any(matches(str(key)) for key in keys):
                return next(u for u in urls if u.startswith("https://")).rstrip("/")
    except (NoAnswer, StopIteration, ValueError, TypeError):
        pass
    return SHARED


def domain(host: str) -> dict | None:
    """Record of the registered domain a host belongs to."""
    ending = host.rsplit(".", 1)[-1]
    server = _server("dns", lambda key: key.lower() == ending)
    labels = host.split(".")
    names = [registrable(host), *(".".join(labels[i:]) for i in range(max(0, len(labels) - 3), len(labels) - 1))]
    for name in dict.fromkeys(names):
        found = _get(f"{server}/domain/{name}")
        if found is not None:
            return found
    return None


def registrar(document: dict) -> dict | None:
    """The registrar has its own record, with the contacts that a registry may leave out."""
    for link in document.get("links") or []:
        if (isinstance(link, dict) and link.get("rel") == "related" and "rdap" in str(link.get("type"))
                and str(link.get("href")).startswith("https://")):
            return _get(link["href"])
    return None


def network(ip: str) -> dict | None:
    address = ipaddress.ip_address(ip)
    return _get(f"{_server(f'ipv{address.version}', lambda key: address in ipaddress.ip_network(key))}/ip/{ip}")
