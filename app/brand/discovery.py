"""Look-alike domains in public DNS, registration and certificate records.

No database here. A source that does not answer raises ``SourceError``: "could
not check" must never be recorded as "nothing there".
"""
from __future__ import annotations

import re
import secrets
import socket
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from app.brand.similarity import ratio
from app.brand.typosquat import TLDS, brand_label, generate, split_domain

CRTSH_URL = "https://crt.sh/"
DOH_URL = "https://dns.google/resolve"
RDAP_SERVICES_URL = "https://data.iana.org/rdap/dns.json"  # which registry answers for each ending
RDAP_SERVICES_TTL = 24 * 3600
USER_AGENT = "ThreatForge (open-source CTI; brand-monitor)"
LIVE, REGISTERED, ABSENT = "live", "registered", "absent"
WORKERS = 32
MAX_NAMES = 2000            # generated names per run
MAX_CERT_NAMES = 500
MIN_CERT_LABEL = 4          # a shorter name matches too many unrelated certificates
MAX_DNS_ERRORS = 0.10
RDAP_PAUSE = 1.0
_HOST = re.compile(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$")
_TYPES = {"A": 1, "NS": 2, "MX": 15, "AAAA": 28}
_SECOND_LEVEL = {"com", "net", "org", "gov", "edu", "co", "ac", "mil", "or", "ne", "go", "adv", "app", "art", "blog",
                 "coop", "dev", "eco", "emp", "eng", "esp", "etc", "far", "flog", "fst", "g12", "ind", "inf", "jus",
                 "leg", "log", "med", "mp", "nom", "ong", "psi", "radio", "rec", "srv", "tec", "tur", "tv", "vet",
                 "wiki", "bet", "ia", "social", "xyz", "seg"}
_ABSENT_CODES = {socket.EAI_NONAME}
_SKIPPED = object()
_registries: dict = {"at": None, "urls": {}}
_NO_ADDRESS = getattr(socket, "EAI_NODATA", None)

# Nameservers of parked or for-sale domains. The default nameservers of a registrar
# do not belong here: active phishing uses them too.
PARKING_PROVIDERS = (
    "sedoparking", "sedo.com", "bodis", "parkingcrew", "above.com", "dan.com",
    "afternic", "hugedomains", "voodoo.com", "parklogic", "fabulous.com",
    "namedrive", "sav.com", "undeveloped", "cashparking", "domainmarket",
    "uniregistry", "parkingpage", "1plus.net", "porkbun-parking", "skenzo",
)


class SourceError(Exception):
    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


def client():
    import httpx
    return httpx.Client(headers={"User-Agent": USER_AGENT}, follow_redirects=True,
                        limits=httpx.Limits(max_connections=WORKERS, max_keepalive_connections=WORKERS))


def _get(http, url: str, *, timeout: float, **params):
    """(status, JSON). JSON is None unless the answer is 200."""
    try:
        r = http.get(url, params=params or None, timeout=timeout)
        return r.status_code, r.json() if r.status_code == 200 else None
    except Exception as exc:
        raise SourceError("no_valid_answer") from exc


# ---------- names ----------
def is_official(domain: str, official) -> bool:
    return any(domain == own or domain.endswith("." + own) for own in official)


def registrable(domain: str) -> str:
    """Domain that was registered, without a public suffix list: good enough to ask
    RDAP, which answers 404 when it is wrong."""
    parts = domain.split(".")
    two = ".".join(parts[-2:])
    keep = 3 if two in TLDS or (len(parts[-1]) == 2 and len(parts) > 2 and parts[-2] in _SECOND_LEVEL) else 2
    return ".".join(parts[-keep:])


# ---------- sources ----------
def resolve(domain: str) -> tuple[str, list[str]]:
    try:
        infos = socket.getaddrinfo(domain + ".", None)  # the final dot disables local search suffixes
        return LIVE, sorted({i[4][0] for i in infos})
    except socket.gaierror as exc:
        if _NO_ADDRESS is not None and exc.errno == _NO_ADDRESS:
            return REGISTERED, []  # the name exists without an address; it may still receive e-mail
        if exc.errno in _ABSENT_CODES:
            return ABSENT, []
        raise SourceError("dns_unavailable") from exc
    except (OSError, UnicodeError) as exc:
        raise SourceError("dns_unavailable") from exc


def resolve_public(domain: str, http) -> tuple[str, list[str]]:
    """Same answer as :func:`resolve`, from public DNS over HTTPS."""
    for attempt in (1, 2):
        try:
            for kind in ("A", "AAAA"):
                answer = _doh(domain, kind, http)
                records = answer.get("Answer") or []
                ips = sorted(str(r["data"]) for r in records if r.get("type") == _TYPES[kind] and r.get("data"))
                if ips:
                    return LIVE, ips
                if answer["Status"] == 3:  # an alias to a missing name still belongs to somebody
                    return (REGISTERED if records else ABSENT), []
            return REGISTERED, []
        except SourceError:
            if attempt == 2:
                raise
    raise AssertionError("unreachable")


def pick_lookup(http):
    """Public DNS when it can be reached from here, otherwise the resolver of this host."""
    try:
        if resolve_public("example.com", http)[0] == LIVE:
            return lambda name: resolve_public(name, http)
    except SourceError:
        pass
    return resolve


def certificates(label: str, http, *, timeout: float = 65.0) -> dict[str, str]:
    """Names containing the brand -> start of the oldest certificate still valid.

    The oldest one is used because a renewal is not news.
    """
    status, rows = _get(http, CRTSH_URL, timeout=timeout, q=f"%{label}%", output="json", exclude="expired")
    if status != 200 or not isinstance(rows, list):
        raise SourceError("no_valid_answer")
    since: dict[str, str] = {}
    for row in rows:
        start = str(row.get("not_before") or "")
        for name in str(row.get("name_value") or "").lower().splitlines():
            name = name.strip().removeprefix("*.").removeprefix("www.")
            if label in name and _HOST.match(name) and (name not in since or start < since[name]):
                since[name] = start
    newest = sorted(since, key=since.get, reverse=True)[:MAX_CERT_NAMES]
    return {name: since[name] for name in newest}


def _doh(domain: str, kind: str, http) -> dict:
    status, answer = _get(http, DOH_URL, timeout=8.0, name=domain, type=kind)
    if status != 200 or not isinstance(answer, dict) or answer.get("Status") not in (0, 3):
        raise SourceError("no_valid_answer")
    return answer


def dns_records(domain: str, kind: str, http) -> list[str]:
    return [str(a.get("data", "")).lower() for a in _doh(domain, kind, http).get("Answer") or []
            if a.get("type") == _TYPES[kind]]


def nameservers(domain: str, http) -> list[str]:
    return sorted(ns.rstrip(".") for ns in dns_records(registrable(domain), "NS", http))


def accepts_mail(domain: str, http) -> bool:
    """A null MX (``0 .``, RFC 7505) says the domain does not receive e-mail."""
    return any(record.split()[-1:] not in ([], ["."]) for record in dns_records(domain, "MX", http))


def _registry_url(ending: str, http) -> str | None:
    """Address of the registry, from the IANA list, or None if it has no RDAP service."""
    if _registries["at"] is None or time.monotonic() - _registries["at"] > RDAP_SERVICES_TTL:
        status, answer = _get(http, RDAP_SERVICES_URL, timeout=15.0)
        services = answer.get("services") if status == 200 and isinstance(answer, dict) else None
        if not services:
            raise SourceError("no_valid_answer")
        _registries["urls"] = {name.lower(): next((u for u in urls if u.startswith("https://")), None)
                               for names, urls in services for name in names}
        _registries["at"] = time.monotonic()
    return _registries["urls"].get(ending)


def registered_at(domain: str, http) -> str | None:
    """Asks the registry itself: the shared rdap.org redirector often does not answer."""
    name = registrable(domain)
    base = _registry_url(name.rsplit(".", 1)[-1], http)
    if base is None:
        return None
    status, answer = _get(http, f"{base.rstrip('/')}/domain/{name}", timeout=12.0)
    if status == 404:
        return None
    if status != 200 or not isinstance(answer, dict):
        raise SourceError("no_valid_answer")
    for event in answer.get("events") or []:
        if event.get("eventAction") == "registration" and days_since(event.get("eventDate")) is not None:
            return str(event["eventDate"])
    return None


def is_parked(servers: list[str]) -> bool:
    return any(ns == p or ns.endswith("." + p) if "." in p else p in ns
               for ns in servers for p in PARKING_PROVIDERS)


def days_since(value: str | None) -> int | None:
    try:
        then = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    then = then if then.tzinfo else then.replace(tzinfo=timezone.utc)
    return max(0, (datetime.now(timezone.utc) - then).days)


# ---------- run ----------
def _wildcard_endings(endings: set[str], lookup, pool) -> set[str]:
    """Endings where an invented name also "exists": their answers prove nothing."""
    probe = "tf-" + secrets.token_hex(10)

    def answers(ending):
        try:
            return lookup(f"{probe}.{ending}")[0] != ABSENT
        except SourceError:
            return True
    ordered = sorted(endings)
    return {ending for ending, bad in zip(ordered, pool.map(answers, ordered)) if bad}


def discover(own: list[str], allowed: set[str], known: set[str], http, *,
             lookup=None, beat=lambda: None, seconds: float | None = None) -> dict:
    """Which look-alike names exist now. ``known`` names are looked up again, first.

    With ``seconds``, names left when the time ends are counted in ``not_checked``.
    They are the least likely ones.
    """
    deadline = None if seconds is None else time.monotonic() + seconds
    lookup = lookup or pick_lookup(http)
    labels = list(dict.fromkeys(brand_label(d) for d in own))
    first = {label: next(d for d in own if brand_label(d) == label) for label in labels}
    names: dict[str, str] = {}
    for label in labels:
        names.update(dict.fromkeys(generate(first[label], MAX_NAMES // len(labels)), "typosquat"))

    # the resolver must know a name that exists; otherwise every answer is worthless
    if lookup("example.com")[0] != LIVE:
        raise SourceError("dns_unavailable")
    with ThreadPoolExecutor(WORKERS) as pool:
        ignored = _wildcard_endings({split_domain(n)[1] for n in names}, lookup, pool)
    if "com" in ignored:
        raise SourceError("dns_rewrites_answers")
    names = {n: s for n, s in names.items() if split_domain(n)[1] not in ignored}
    beat()

    since: dict[str, str] = {}
    searchable = [label for label in labels if len(label) >= MIN_CERT_LABEL]
    cert_status = "ok" if searchable else "name_too_short"
    try:
        for i, label in enumerate(searchable):
            if deadline is not None and i:
                raise SourceError("out_of_time")
            if i:
                time.sleep(13)  # the public service accepts about five requests a minute
            since.update(certificates(label, http, timeout=65.0 if seconds is None else min(65.0, seconds / 3)))
            beat()
    except SourceError as exc:
        cert_status = exc.code
    for name in since:
        names.setdefault(name, "ct_log")
    # most important first: known names, names seen in certificates, then the generated ones
    ordered = dict.fromkeys((*sorted(known), *since, *names))
    names = {n: names.get(n, "known") for n in ordered if not is_official(n, allowed)}

    def check(name):
        if deadline is not None and time.monotonic() > deadline:
            return name, _SKIPPED
        try:
            return name, lookup(name)
        except SourceError:
            return name, None

    hosts, errors, skipped = {}, 0, 0
    with ThreadPoolExecutor(WORKERS) as pool:
        for i, (name, answer) in enumerate(pool.map(check, names)):
            if i % 100 == 0:
                beat()
            if answer is _SKIPPED:
                skipped += 1
            elif answer is None:
                errors += 1
            elif answer[0] != ABSENT or name in known:
                hosts[name] = {"source": names[name], "state": answer[0], "ips": answer[1],
                               "cert_since": since.get(name),
                               "similarity": round(max(ratio(name, d) for d in own) * 100)}
    checked = len(names) - skipped
    if errors > checked * MAX_DNS_ERRORS or (names and not checked):
        raise SourceError("dns_unavailable")
    return {"checked": checked, "not_checked": skipped, "hosts": hosts, "dns_errors": errors, "certificates": cert_status,
            "ignored_endings": sorted(ignored)}


def inspect(name: str, state: str, http, *, deep: bool, urlhaus=None) -> dict:
    """Facts about one existing name. A failed source is listed in ``unverified``
    and leaves no value, so the caller keeps what was known before."""
    facts: dict = {"unverified": []}

    def ask(key, call):
        try:
            facts[key] = call()
        except Exception:  # one source must not lose the others
            facts["unverified"].append(key)

    ask("nameservers", lambda: nameservers(name, http))
    if "nameservers" in facts:
        facts["parked"] = is_parked(facts["nameservers"])
    if deep:
        ask("mx", lambda: accepts_mail(name, http))
        ask("registered_at", lambda: registered_at(name, http))
        time.sleep(RDAP_PAUSE)
        if urlhaus is not None:
            ask("urlhaus_listed", lambda: urlhaus(name))
    return facts
