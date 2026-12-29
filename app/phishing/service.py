"""Persistence and orchestration for phishing analyses and takedowns."""
from __future__ import annotations

import hashlib
import io
import ipaddress
import logging
from datetime import timedelta
from types import SimpleNamespace

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import config, evidence_store
from app.alerting import service as webhooks
from app.models import (Brand, CaseEvidence, InvestigationCase, PhishingAnalysis,
                        TakedownRequest, utcnow)
from app.phishing import analyzer, rdap, removal, safe_fetch, takedown

logger = logging.getLogger(__name__)
MAX_HISTORY = 200
MAX_PER_MINUTE = 10


def too_many(db: Session, tenant_id: int) -> bool:
    """Analyses asked by people; the ones of the monitoring have their own limit."""
    return (db.scalar(select(func.count()).select_from(PhishingAnalysis).where(
        PhishingAnalysis.tenant_id == tenant_id, PhishingAnalysis.created_by != "brand-worker",
        PhishingAnalysis.created_at >= utcnow() - timedelta(minutes=1))) or 0) >= MAX_PER_MINUTE


def brand_profile(brand: Brand) -> analyzer.BrandProfile:
    terms: list[str] = [k.strip() for k in (brand.keywords or "").split(",") if k.strip()]
    for group in (brand.variations, brand.aliases, brand.products):
        terms.extend(str(v) for v in (group or []) if v)
    return analyzer.BrandProfile(brand.name, brand.domain_list(), terms)


def _favicon(page_url: str, icon: str, budget: float = 6.0) -> str:
    try:
        url = icon or safe_fetch.urljoin(page_url, "/favicon.ico")
        got = safe_fetch.fetch(url, max_bytes=200_000, total_timeout=budget, accept="image/*")
    except safe_fetch.FetchError:
        return ""
    # An HTML error page served with 200 would make unrelated sites "match".
    if got.status != 200 or not got.body or "html" in got.headers.get("content-type", "").lower():
        return ""
    return analyzer.icon_hash(got.body)


def inspect(url: str, profile: analyzer.BrandProfile, *, compare: bool = True) -> dict:
    """Fetch and score a URL without touching the database.

    Policy refusals (``FetchError.blocked``) propagate; network failures become an
    ``unavailable`` result, because "the page is down" is a valid observation.
    """
    try:
        got = safe_fetch.fetch(url)
    except safe_fetch.FetchError as exc:
        if exc.blocked:
            raise
        host = analyzer.host_of(url)
        return {"url": url, "final_url": "", "host": host, "ip": "", "http_status": 0,
                "verdict": "unavailable", "score": 0, "factors": [], "facts": {},
                "content_sha256": "", "error_code": exc.code, "body": b"", "redirects": []}
    html = analyzer.decode_body(got.body, got.headers.get("content-type", ""))
    reference, icon, ref_icon = None, "", ""
    official = analyzer.under(got.host, profile.official_domains)
    if compare and not official and got.status < 400 and profile.official_domains:
        icon = _favicon(got.final_url, analyzer.extract(html, got.final_url).icon)
        try:
            ref = safe_fetch.fetch(f"https://{profile.official_domains[0]}/", total_timeout=10.0)
            if ref.status == 200:
                reference = analyzer.extract(
                    analyzer.decode_body(ref.body, ref.headers.get("content-type", "")), ref.final_url)
                ref_icon = _favicon(ref.final_url, reference.icon) if icon else ""
        except safe_fetch.FetchError as exc:
            logger.info("official page unavailable for comparison: %s", exc.code)
    res = analyzer.analyze(html, got.final_url, profile, http_status=got.status,
                           reference=reference, favicon=icon, reference_favicon=ref_icon,
                           tls_valid=got.tls_valid)
    facts = {**res["facts"], "tls_valid": got.tls_valid, "truncated": got.truncated,
             "headers": got.headers, "compared_with_official": reference is not None}
    return {"url": got.requested_url, "final_url": got.final_url, "host": got.host, "ip": got.ip,
            "http_status": got.status, "verdict": res["verdict"], "score": res["score"],
            "factors": res["factors"], "facts": facts, "error_code": "",
            "content_sha256": hashlib.sha256(got.body).hexdigest(), "body": got.body,
            "redirects": got.redirects}


def inspect_site(domain: str, profile: analyzer.BrandProfile) -> dict:
    """The home page of a domain: HTTPS, and plain HTTP when HTTPS does not answer."""
    first = inspect(f"https://{domain}/", profile)
    if first["error_code"] in ("", "dns_failure"):
        return first
    second = inspect(f"http://{domain}/", profile)
    return first if second["error_code"] else second


def create_analysis(db: Session, *, tenant_id: int, brand: Brand, url: str,
                    actor: str, user_id: int | None, open_case: bool) -> PhishingAnalysis:
    brand_id, brand_name, profile = brand.id, brand.name, brand_profile(brand)
    db.commit()  # no transaction stays open while the page is read
    res = inspect(url, profile)
    row, stored_key = save_analysis(db, tenant_id=tenant_id, brand_id=brand_id, brand_name=brand_name, res=res,
                                    actor=actor, user_id=user_id, open_case=open_case)
    try:
        db.commit()
    except Exception:
        db.rollback()
        evidence_store.delete_key(stored_key)
        raise
    db.refresh(row)
    return row


def save_analysis(db: Session, *, tenant_id: int, brand_id: int, brand_name: str, res: dict, actor: str,
                  user_id: int | None, open_case: bool, announce: bool = True) -> tuple[PhishingAnalysis, str | None]:
    """Record a result of :func:`inspect`. The caller commits, and deletes the
    returned evidence file if the commit fails."""
    row = PhishingAnalysis(
        tenant_id=tenant_id, brand_id=brand_id, brand_name=brand_name,
        url=res["url"][:2048], final_url=res["final_url"][:2048], host=res["host"][:255],
        ip=res["ip"], http_status=res["http_status"], verdict=res["verdict"], score=res["score"],
        factors=res["factors"], evidence={**res["facts"], "redirects": res["redirects"],
                                           "collected_from": config.COLLECTION_ORIGIN},
        content_sha256=res["content_sha256"], error_code=res["error_code"], created_by=actor)
    db.add(row)
    db.flush()
    stored_key = None
    if open_case and res["verdict"] not in ("official", "unavailable"):
        case = InvestigationCase(
            tenant_id=tenant_id, brand_id=brand_id, title=f"Phishing: {row.host}"[:255],
            description="\n".join([f"URL: {takedown.defang(row.final_url)}",
                                   f"Verdict: {row.verdict} ({row.score}/100)",
                                   *[f"- {f['reason']}" for f in row.factors]]),
            severity="alto" if row.verdict == "phishing_likely" else "medio",
            status="open", created_by_user_id=user_id)
        db.add(case)
        db.flush()
        row.case_id = case.id
        meta = evidence_store.save_stream(
            SimpleNamespace(file=io.BytesIO(res["body"])), tenant_id, case.id)
        stored_key = meta["storage_key"]
        # Stored as text/plain so the hostile page can never render from this origin.
        db.add(CaseEvidence(
            tenant_id=tenant_id, case_id=case.id, filename=f"phishing-{row.id}.html.txt",
            mime_type="text/plain", size_bytes=meta["size"], sha256=meta["sha256"], origin="other",
            description=f"HTML captured from {takedown.defang(row.final_url)}"[:2000],
            storage_backend=meta["backend"], storage_key=stored_key, uploaded_by_user_id=user_id))
    if announce and row.verdict == "phishing_likely":
        webhooks.emit(db, tenant_id=tenant_id, event_type="phishing.detected", key=str(row.id), data={
            "analysis_id": row.id, "case_id": row.case_id, "brand": brand_name, "url": row.url,
            "final_url": row.final_url, "host": row.host, "ip": row.ip, "verdict": row.verdict,
            "score": row.score, "content_sha256": row.content_sha256, "factors": row.factors})
    return row, stored_key


def find_contacts(host: str, ip: str) -> tuple[list[dict], list[str]]:
    """(published abuse mailboxes, who did not answer). Contacts are never guessed."""
    contacts: list[dict] = []
    failed: list[str] = []

    def look(kind: str, *steps) -> None:
        document = None
        try:
            for step in steps:
                document = step(document)
                mails = takedown.abuse_emails(document) if document else []
                if mails:
                    contacts.extend({"kind": kind, "email": m} for m in mails)
                if mails or not document:
                    return
        except rdap.NoAnswer:
            failed.append(kind)

    try:
        ipaddress.ip_address(host)
    except ValueError:
        look("registrar", lambda _: rdap.domain(host), rdap.registrar)
    if ip:
        look("hosting", lambda _: rdap.network(ip))
    return contacts, failed


def add_history(row: TakedownRequest, kind: str, actor: str, **detail) -> None:
    entry = {"at": utcnow().isoformat(), "kind": kind, "actor": actor, **detail}
    row.history = [*(row.history or []), entry][-MAX_HISTORY:]


def queue_status_event(db: Session, row: TakedownRequest, previous: str, confirmed_by: list | None = None) -> None:
    """Tell the tenant's webhooks that a takedown moved. The caller commits."""
    webhooks.emit(db, tenant_id=row.tenant_id, event_type="takedown.status_changed",
                  key=f"{row.id}:{row.status}:{utcnow().isoformat()}",
                  data={"takedown_id": row.id, "analysis_id": row.analysis_id, "url": row.url,
                        "host": row.host, "previous_status": previous, "status": row.status,
                        "last_outcome": row.last_outcome, "confirmed_by": confirmed_by or []})


def recheck(db: Session, row: TakedownRequest, *, actor: str) -> dict:
    """Observe the URL again and move the takedown forward when justified."""
    analysis = db.get(PhishingAnalysis, row.analysis_id)
    brand = db.get(Brand, row.brand_id) if row.brand_id else None
    profile = brand_profile(brand) if brand else analyzer.BrandProfile(
        analysis.brand_name if analysis else "", [])
    try:
        seen = inspect(row.url, profile)
    except safe_fetch.FetchError as exc:
        # e.g. the name now resolves to a private address (common sinkhole)
        seen = {"error_code": exc.code, "http_status": 0, "verdict": "", "content_sha256": ""}
    outcome = takedown.classify_check(
        error_code=seen["error_code"], http_status=seen["http_status"], verdict=seen["verdict"],
        same_content=bool(analysis and seen["content_sha256"]
                          and seen["content_sha256"] == analysis.content_sha256))
    proof: dict = {}
    if outcome == "offline":
        proof = removal.confirm(row.url, row.host, local_dns_failed=seen["error_code"] == "dns_failure")
        if proof["elsewhere"]:
            outcome = "inconclusive"
    now = utcnow()
    state = takedown.apply_check(status=row.status, outcome=outcome, offline_since=row.offline_since,
                                 monitor_until=row.monitor_until, now=now)
    previous = row.status
    row.status, row.offline_since = state["status"], state["offline_since"]
    row.monitor_until, row.last_checked_at, row.last_outcome = state["monitor_until"], now, outcome
    if row.status in takedown.TERMINAL:
        row.next_check_at = None
    add_history(row, "check", actor, outcome=outcome, http_status=seen["http_status"],
                error_code=seen["error_code"], status=row.status,
                collected_from=config.COLLECTION_ORIGIN,
                redirects=[{"url": r["url"], "status": r["status"]} for r in seen.get("redirects") or []],
                final_url=seen.get("final_url", ""), **proof)
    if state["changed"]:
        queue_status_event(db, row, previous, proof.get("confirmed_by"))
    db.commit()
    db.refresh(row)
    return {"outcome": outcome, "previous_status": previous, "changed": state["changed"]}
