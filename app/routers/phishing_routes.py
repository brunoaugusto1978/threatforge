"""Phishing analysis and takedown — tenant-scoped (cross-tenant -> 404).

RBAC: viewer reads; analyst analyzes, drafts and follows up. ThreatForge never
sends a notice from here: "notified" records that a person sent it.
"""
from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import audit, evidence_store
from app.auth import Principal, current_tenant_id, require_analyst, require_viewer
from app.database import get_db
from app.models import Brand, PhishingAnalysis, TakedownRequest, utcnow
from app.phishing import safe_fetch, service, takedown

router = APIRouter(prefix="/phishing", tags=["phishing"], dependencies=[Depends(require_viewer)])


class AnalyzeIn(BaseModel):
    url: str = Field(min_length=4, max_length=2048)
    brand_id: int
    open_case: bool = False


class TakedownIn(BaseModel):
    language: Literal["pt", "en"] = "en"


class TakedownUpdate(BaseModel):
    status: Literal["notified", "closed", "cancelled"]
    note: str = Field(default="", max_length=500)


def _audit(db, principal, tid, request, action, target_type, target_id, detail):
    audit.record(db, actor=principal.subject, actor_role=principal.role, tenant_id=tid,
                 operator_user_id=principal.user_id, action=action, target_type=target_type,
                 target_id=target_id, request=request, detail=detail)


def _owned(db: Session, model, row_id: int, tid: int, label: str):
    row = db.get(model, row_id)
    if row is None or row.tenant_id != tid:
        raise HTTPException(status_code=404, detail=f"{label} not found.")
    return row


def _analysis(a: PhishingAnalysis) -> dict:
    return {k: getattr(a, k) for k in (
        "id", "brand_id", "brand_name", "case_id", "url", "final_url", "host", "ip", "http_status",
        "verdict", "score", "factors", "evidence", "content_sha256", "error_code", "created_by",
        "created_at")}


def _takedown(t: TakedownRequest) -> dict:
    return {k: getattr(t, k) for k in (
        "id", "analysis_id", "brand_id", "url", "host", "status", "contacts", "notice_subject",
        "notice_body", "notify_count", "last_notified_at", "last_checked_at", "last_outcome",
        "offline_since", "monitor_until", "next_check_at", "history", "created_by", "created_at")}


@router.post("/analyses", status_code=201)
def analyze(payload: AnalyzeIn, request: Request, db: Session = Depends(get_db),
            principal: Principal = Depends(require_analyst), tid: int = Depends(current_tenant_id)):
    brand = _owned(db, Brand, payload.brand_id, tid, "Brand")
    if service.too_many(db, tid):
        raise HTTPException(status_code=429, detail="Too many analyses. Try again in a minute.")
    url = payload.url.strip().replace("[.]", ".").replace("[:]", ":")
    if url.lower().startswith("hxxp"):
        url = "http" + url[4:]
    if "://" not in url:
        url = "https://" + url
    try:
        row = service.create_analysis(db, tenant_id=tid, brand=brand, url=url,
                                      actor=principal.subject, user_id=principal.user_id,
                                      open_case=payload.open_case)
    except safe_fetch.FetchError as exc:
        _audit(db, principal, tid, request, "phishing.blocked", "brand", brand.id, {"reason": exc.code})
        raise HTTPException(status_code=422, detail=f"This URL cannot be analyzed ({exc.code}).")
    except (evidence_store.EvidenceTooLarge, evidence_store.EvidenceConfigError):
        db.rollback()
        raise HTTPException(status_code=500, detail="The captured page could not be stored as evidence.")
    _audit(db, principal, tid, request, "phishing.analyze", "phishing_analysis", row.id,
           {"host": row.host, "verdict": row.verdict, "score": row.score, "case_id": row.case_id})
    return _analysis(row)


@router.get("/analyses")
def list_analyses(verdict: str | None = None, brand_id: int | None = None,
                  limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0),
                  db: Session = Depends(get_db), tid: int = Depends(current_tenant_id)):
    stmt = select(PhishingAnalysis).where(PhishingAnalysis.tenant_id == tid)
    if verdict:
        stmt = stmt.where(PhishingAnalysis.verdict == verdict)
    if brand_id is not None:
        stmt = stmt.where(PhishingAnalysis.brand_id == brand_id)
    return [_analysis(a) for a in db.scalars(
        stmt.order_by(PhishingAnalysis.id.desc()).limit(limit).offset(offset))]


@router.get("/analyses/{analysis_id}")
def get_analysis(analysis_id: int, db: Session = Depends(get_db), tid: int = Depends(current_tenant_id)):
    return _analysis(_owned(db, PhishingAnalysis, analysis_id, tid, "Analysis"))


@router.post("/analyses/{analysis_id}/takedown", status_code=201)
def create_takedown(analysis_id: int, payload: TakedownIn, request: Request,
                    db: Session = Depends(get_db), principal: Principal = Depends(require_analyst),
                    tid: int = Depends(current_tenant_id)):
    a = _owned(db, PhishingAnalysis, analysis_id, tid, "Analysis")
    if a.verdict not in ("phishing_likely", "suspicious", "inconclusive"):
        raise HTTPException(status_code=422, detail=f"A takedown needs evidence; this verdict is '{a.verdict}'.")
    existing = db.scalar(select(TakedownRequest).where(
        TakedownRequest.tenant_id == tid, TakedownRequest.url == a.final_url,
        TakedownRequest.status.not_in(tuple(takedown.TERMINAL))))
    if existing is not None:
        raise HTTPException(status_code=409, detail={
            "message": "This URL already has an open takedown.", "existing_takedown_id": existing.id})
    brand = db.get(Brand, a.brand_id) if a.brand_id else None
    subject, body = takedown.build_notice(
        brand=a.brand_name, official_domains=brand.domain_list() if brand else [], url=a.final_url,
        host=a.host, ip=a.ip, observed_at=a.created_at, content_sha256=a.content_sha256,
        factors=a.factors, language=payload.language)
    contacts, failed = service.find_contacts(a.host, a.ip)
    row = TakedownRequest(tenant_id=tid, analysis_id=a.id, brand_id=a.brand_id, url=a.final_url,
                          host=a.host, status="draft", contacts=contacts,
                          notice_subject=subject, notice_body=body, created_by=principal.subject)
    service.add_history(row, "created", principal.subject, contacts_failed=failed)
    db.add(row)
    db.commit()
    db.refresh(row)
    _audit(db, principal, tid, request, "takedown.create", "takedown", row.id,
           {"host": row.host, "contacts": len(row.contacts)})
    return _takedown(row)


@router.get("/takedowns")
def list_takedowns(status: str | None = None, limit: int = Query(100, ge=1, le=500),
                   offset: int = Query(0, ge=0), db: Session = Depends(get_db),
                   tid: int = Depends(current_tenant_id)):
    stmt = select(TakedownRequest).where(TakedownRequest.tenant_id == tid)
    if status:
        stmt = stmt.where(TakedownRequest.status == status)
    return [_takedown(t) for t in db.scalars(
        stmt.order_by(TakedownRequest.id.desc()).limit(limit).offset(offset))]


@router.get("/takedowns/{takedown_id}")
def get_takedown(takedown_id: int, db: Session = Depends(get_db), tid: int = Depends(current_tenant_id)):
    return _takedown(_owned(db, TakedownRequest, takedown_id, tid, "Takedown"))


@router.patch("/takedowns/{takedown_id}")
def update_takedown(takedown_id: int, payload: TakedownUpdate, request: Request,
                    db: Session = Depends(get_db), principal: Principal = Depends(require_analyst),
                    tid: int = Depends(current_tenant_id)):
    row = _owned(db, TakedownRequest, takedown_id, tid, "Takedown")
    previous = row.status
    if not takedown.can_transition(previous, payload.status):
        raise HTTPException(status_code=409, detail=f"Cannot move from '{previous}' to '{payload.status}'.")
    row.status = payload.status
    if payload.status == "notified":
        row.notify_count += 1
        row.last_notified_at = utcnow()
        row.next_check_at = None
    service.add_history(row, "status", principal.subject, status=row.status, note=payload.note)
    if row.status != previous:
        service.queue_status_event(db, row, previous)
    db.commit()
    db.refresh(row)
    _audit(db, principal, tid, request, "takedown.update", "takedown", row.id,
           {"from": previous, "to": row.status})
    return _takedown(row)


@router.post("/takedowns/{takedown_id}/contacts")
def refresh_contacts(takedown_id: int, request: Request, db: Session = Depends(get_db),
                     principal: Principal = Depends(require_analyst),
                     tid: int = Depends(current_tenant_id)):
    """Ask the registries again. Contacts found before stay when nobody answers."""
    row = _owned(db, TakedownRequest, takedown_id, tid, "Takedown")
    if row.status in takedown.TERMINAL:
        raise HTTPException(status_code=409, detail="This takedown is closed.")
    analysis = db.get(PhishingAnalysis, row.analysis_id)
    contacts, failed = service.find_contacts(row.host, analysis.ip if analysis else "")
    row.contacts = [*contacts, *(c for c in row.contacts or [] if c["kind"] in failed)]
    service.add_history(row, "contacts", principal.subject, contacts_failed=failed)
    db.commit()
    db.refresh(row)
    _audit(db, principal, tid, request, "takedown.contacts", "takedown", row.id, {"contacts": len(row.contacts)})
    return _takedown(row)


@router.post("/takedowns/{takedown_id}/recheck")
def recheck_takedown(takedown_id: int, request: Request, db: Session = Depends(get_db),
                     principal: Principal = Depends(require_analyst),
                     tid: int = Depends(current_tenant_id)):
    row = _owned(db, TakedownRequest, takedown_id, tid, "Takedown")
    if row.status not in ("notified", "removed", "reappeared"):
        raise HTTPException(status_code=409, detail="Record the notice before checking for removal.")
    result = service.recheck(db, row, actor=principal.subject)
    _audit(db, principal, tid, request, "takedown.recheck", "takedown", row.id,
           {"outcome": result["outcome"], "status": row.status})
    return {**_takedown(row), "check": result}
