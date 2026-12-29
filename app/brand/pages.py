"""Opens the page of a look-alike domain and links the conclusion to its finding.

The network part runs without a database session. A page that has not changed is
not recorded again, and a phishing page is announced and preserved only once.
"""
from __future__ import annotations

import logging
from datetime import datetime

from sqlalchemy.orm import Session

from app import evidence_store
from app.brand.scoring import RISK_SIGNALS
from app.models import BrandFinding, PhishingAnalysis
from app.phishing import safe_fetch, service

LOG = logging.getLogger("threatforge.brand.pages")
CLOSED = ("false_positive", "takedown_requested")  # a takedown has its own follow-up


def has_risk(evidence: dict, factors: list[dict]) -> bool:
    """A reason to open the page: recent registration, e-mail, new certificate or URLhaus."""
    return bool(evidence.get("resolves") and not evidence.get("parked")
                and RISK_SIGNALS & {f["name"] for f in factors})


def due(evidence: dict, now: datetime, after) -> bool:
    """``after(verdict)`` says how long the last conclusion is good for."""
    page = evidence.get("page") or {}
    try:
        return now - datetime.fromisoformat(page["at"]) >= after(page["verdict"])
    except (KeyError, ValueError):
        return True


def read(domain: str, profile) -> dict:
    """Never raises: an address that must not be visited is also a conclusion."""
    try:
        return service.inspect_site(domain, profile)
    except safe_fetch.FetchError as exc:
        return {"verdict": "not_opened", "score": 0, "error_code": exc.code, "content_sha256": ""}


def attach(db: Session, finding: BrandFinding, brand_name: str, res: dict, *, actor: str, user_id: int | None,
           now: datetime) -> str | None:
    """Record the result and put its summary in the evidence. The caller scores the
    finding, commits, and deletes the returned file if the commit fails."""
    previous = dict((finding.evidence or {}).get("page") or {})
    row_id, key = previous.get("analysis_id"), None
    last = db.get(PhishingAnalysis, row_id) if row_id else None
    same = last is not None and (last.verdict, last.content_sha256, last.final_url, last.error_code) == (
        res["verdict"], res["content_sha256"], res.get("final_url", "")[:2048], res["error_code"])
    if res["verdict"] != "not_opened" and not same:
        first = res["verdict"] == "phishing_likely" and not previous.get("phishing_at")
        args = dict(tenant_id=finding.tenant_id, brand_id=finding.brand_id, brand_name=brand_name, res=res,
                    actor=actor, user_id=user_id, announce=first)
        try:
            with db.begin_nested():
                row, key = service.save_analysis(db, open_case=first, **args)
        except (evidence_store.EvidenceTooLarge, evidence_store.EvidenceConfigError, OSError) as exc:
            LOG.error("page evidence not stored error_type=%s", type(exc).__name__)
            row, key = service.save_analysis(db, open_case=False, **args)
        row_id = row.id
    page = {"verdict": res["verdict"], "score": res["score"], "error_code": res["error_code"],
            "analysis_id": row_id, "at": now.isoformat()}
    if res["verdict"] == "phishing_likely" or previous.get("phishing_at"):
        page["phishing_at"] = previous.get("phishing_at") or now.isoformat()
    finding.evidence = {**(finding.evidence or {}), "page": page}
    return key
