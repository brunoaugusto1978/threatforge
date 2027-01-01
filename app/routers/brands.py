from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import audit, evidence_store, features
from app.alerts import mark_alerted, queue_finding_event, send_finding_alert
from app.auth import Principal, current_tenant_id, require_admin, require_analyst, require_viewer
from app.brand import monitor, pages, subdomains
from app.brand.discovery import SourceError
from app.brand.scanner import scan_brand
from app.brand.scoring import score_finding
from app.brand.typosquat import brand_label
from app.database import get_db
from app.models import Brand, BrandFinding, BrandMonitor, utcnow
from app.phishing import service as phishing_service
from app.schemas import (
    BrandCreate,
    BrandMonitorUpdate,
    BrandOut,
    BrandUpdate,
    FindingOut,
    FindingStatusUpdate,
    ScanResult,
)

router = APIRouter(prefix="/brands", tags=["brands"], dependencies=[Depends(require_viewer)])


def _owned_brand(db: Session, brand_id: int, tid: int) -> Brand:
    brand = db.get(Brand, brand_id)
    if brand is None or brand.tenant_id != tid:
        raise HTTPException(status_code=404, detail="Brand not found.")
    return brand


def _owned_finding(db: Session, finding_id: int, tid: int) -> BrandFinding:
    f = db.get(BrandFinding, finding_id)
    if f is None or f.tenant_id != tid:
        raise HTTPException(status_code=404, detail="Finding not found.")
    return f


@router.post("", response_model=BrandOut, status_code=201,
             dependencies=[Depends(require_analyst)])
def create_brand(payload: BrandCreate, db: Session = Depends(get_db),
                 tid: int = Depends(current_tenant_id)):
    if db.scalar(select(Brand).where(Brand.tenant_id == tid, Brand.name == payload.name)):
        raise HTTPException(status_code=409, detail="Brand already registered.")
    brand = Brand(
        tenant_id=tid,
        name=payload.name,
        official_domains=",".join(payload.official_domains),
        keywords=",".join(payload.keywords) if payload.keywords else None,
        variations=payload.variations or None,
        aliases=payload.aliases or None,
        products=payload.products or None,
        subdomains=payload.subdomains or None,
        social_profiles=payload.social_profiles or None,
        sensitive_terms=payload.sensitive_terms or None,
        logo_url=payload.logo_url or None,
    )
    db.add(brand)
    db.commit()
    db.refresh(brand)
    return brand


@router.get("", response_model=list[BrandOut])
def list_brands(db: Session = Depends(get_db), tid: int = Depends(current_tenant_id)):
    return list(db.scalars(
        select(Brand).where(Brand.tenant_id == tid).order_by(Brand.id.desc())))


@router.get("/monitor")
def list_monitors(db: Session = Depends(get_db), tid: int = Depends(current_tenant_id)):
    """Continuous monitoring of every brand of the tenant."""
    rows = db.scalars(select(BrandMonitor).where(BrandMonitor.tenant_id == tid).order_by(BrandMonitor.brand_id))
    return {"licensed": features.is_enabled(features.Feature.FEEDS_REALTIME),
            "intervals": monitor.INTERVALS, "monitors": [monitor.view(row) for row in rows]}


@router.put("/{brand_id}/monitor")
def set_monitor(brand_id: int, payload: BrandMonitorUpdate, request: Request,
                db: Session = Depends(get_db), principal: Principal = Depends(require_admin),
                tid: int = Depends(current_tenant_id)):
    """Turn continuous monitoring on (the first run starts now) or off."""
    brand = _owned_brand(db, brand_id, tid)
    if payload.enabled:
        features.ensure_enabled(features.Feature.FEEDS_REALTIME)
        if brand.status == "archived":
            raise HTTPException(status_code=422, detail="Brand is archived; unarchive to monitor.")
    row = monitor.configure(db, brand, enabled=payload.enabled, interval_hours=payload.interval_hours,
                            analyze_pages=payload.analyze_pages)
    audit.record(db, actor=principal.subject, actor_role=principal.role, tenant_id=tid,
                 operator_user_id=principal.user_id, action="brand.monitor_updated",
                 target_type="brand", target_id=brand_id, request=request,
                 detail=payload.model_dump(), commit=False)
    db.commit()
    return monitor.view(row)


@router.get("/{brand_id}", response_model=BrandOut)
def get_brand(brand_id: int, db: Session = Depends(get_db),
              tid: int = Depends(current_tenant_id)):
    return _owned_brand(db, brand_id, tid)


@router.patch("/{brand_id}", response_model=BrandOut,
              dependencies=[Depends(require_admin)])
def update_brand(brand_id: int, payload: BrandUpdate, request: Request,
                 db: Session = Depends(get_db),
                 principal: Principal = Depends(require_admin),
                 tid: int = Depends(current_tenant_id),
                 clear_findings: bool = False):
    """Edita name/official_domains da marca. Tenant-scoped + audit.
    platform_admin (via X-Tenant-Id) edita qualquer tenant; tenant_admin edita o
    proprio. support_operator/viewer e analyst nao editam (require_admin)."""
    brand = _owned_brand(db, brand_id, tid)
    changes: dict = {}
    if payload.name is not None and payload.name != brand.name:
        dup = db.scalar(select(Brand).where(
            Brand.tenant_id == tid, Brand.name == payload.name, Brand.id != brand_id))
        if dup is not None:
            raise HTTPException(status_code=409, detail="Brand already registered.")
        changes["name"] = {"from": brand.name, "to": payload.name}
        brand.name = payload.name
    if payload.official_domains is not None:
        new_csv = ",".join(payload.official_domains)
        if new_csv != (brand.official_domains or ""):
            changes["official_domains"] = {"from": brand.official_domains, "to": new_csv}
            brand.official_domains = new_csv
    cleared = 0
    if clear_findings and "official_domains" in changes:
        rows = db.query(BrandFinding).filter(
            BrandFinding.tenant_id == tid, BrandFinding.brand_id == brand_id).all()
        cleared = len(rows)
        for r in rows:
            db.delete(r)
    db.commit()
    db.refresh(brand)
    audit.record(db, actor=principal.subject, actor_role=principal.role, tenant_id=tid,
                 operator_user_id=principal.user_id, action="brand.update",
                 target_type="brand", target_id=brand_id, request=request,
                 detail={"changes": changes, "findings_cleared": cleared})
    return brand


@router.post("/{brand_id}/archive", response_model=BrandOut,
             dependencies=[Depends(require_admin)])
def archive_brand(brand_id: int, request: Request, db: Session = Depends(get_db),
                  principal: Principal = Depends(require_admin),
                  tid: int = Depends(current_tenant_id)):
    """Arquiva a marca (preserva histórico/findings; para novos scans)."""
    brand = _owned_brand(db, brand_id, tid)
    before = brand.status
    if brand.status != "archived":
        brand.status = "archived"
        brand.archived_at = utcnow()
        db.commit()
        db.refresh(brand)
    audit.record(db, actor=principal.subject, actor_role=principal.role, tenant_id=tid,
                 operator_user_id=principal.user_id, action="brand.archive",
                 target_type="brand", target_id=brand_id, request=request,
                 detail={"status": {"from": before, "to": "archived"}, "name": brand.name})
    return brand


@router.post("/{brand_id}/unarchive", response_model=BrandOut,
             dependencies=[Depends(require_admin)])
def unarchive_brand(brand_id: int, request: Request, db: Session = Depends(get_db),
                    principal: Principal = Depends(require_admin),
                    tid: int = Depends(current_tenant_id)):
    brand = _owned_brand(db, brand_id, tid)
    before = brand.status
    brand.status = "active"
    brand.archived_at = None
    db.commit()
    db.refresh(brand)
    audit.record(db, actor=principal.subject, actor_role=principal.role, tenant_id=tid,
                 operator_user_id=principal.user_id, action="brand.unarchive",
                 target_type="brand", target_id=brand_id, request=request,
                 detail={"status": {"from": before, "to": "active"}, "name": brand.name})
    return brand


@router.delete("/{brand_id}", status_code=204)
def delete_brand(brand_id: int, request: Request, confirm_name: str = "",
                 force: bool = False, db: Session = Depends(get_db),
                 principal: Principal = Depends(require_admin),
                 tid: int = Depends(current_tenant_id)):
    """Exclui a marca. Exige confirm_name == nome da marca. Se houver findings
    vinculados, bloqueia (409) salvo force=true (que remove os findings junto)."""
    brand = _owned_brand(db, brand_id, tid)
    if confirm_name != brand.name:
        raise HTTPException(status_code=422,
                            detail="Confirme enviando confirm_name igual ao nome da marca.")
    fcount = db.scalar(select(func.count()).select_from(BrandFinding).where(
        BrandFinding.tenant_id == tid, BrandFinding.brand_id == brand_id)) or 0
    if fcount and not force:
        raise HTTPException(status_code=409,
                            detail=f"Brand has {fcount} findings; pass force=true to delete them too.")
    snapshot = {"name": brand.name, "official_domains": brand.official_domains,
                "status": brand.status}
    row = db.get(BrandMonitor, brand_id)
    if row is not None:
        db.delete(row)
        db.flush()
    db.delete(brand)  # findings caem por ON DELETE CASCADE
    db.commit()
    audit.record(db, actor=principal.subject, actor_role=principal.role, tenant_id=tid,
                 operator_user_id=principal.user_id, action="brand.delete",
                 target_type="brand", target_id=brand_id, request=request,
                 detail={"deleted": snapshot, "findings_deleted": fcount})


@router.post("/{brand_id}/scan", response_model=ScanResult)
def scan(brand_id: int, request: Request, deep: bool = True,
         db: Session = Depends(get_db),
         principal: Principal = Depends(require_analyst),
         tid: int = Depends(current_tenant_id)):
    brand = _owned_brand(db, brand_id, tid)
    if brand.status == "archived":
        raise HTTPException(status_code=422, detail="Brand is archived; unarchive to scan.")

    try:
        result = scan_brand(brand, db, deep=deep)
    except SourceError as exc:
        raise HTTPException(status_code=503, detail=f"The scan could not run ({exc.code}). Nothing was changed.")
    if result.get("error"):
        raise HTTPException(status_code=422, detail=result["error"])
    audit.record(db, actor=principal.subject, actor_role=principal.role, tenant_id=tid,
                 action="brand.scan", target_type="brand", target_id=brand_id,
                 request=request,
                 detail={"deep": deep, "new_findings": result.get("new_findings"),
                         "alerts_sent": result["alerts_sent"]})
    return result


@router.get("/{brand_id}/subdomains")
def list_subdomains(brand_id: int, db: Session = Depends(get_db), tid: int = Depends(current_tenant_id)):
    """Real subdomains of the brand. To ignore one: ``PATCH /surface/assets/{id}``."""
    return subdomains.view(db, _owned_brand(db, brand_id, tid))


@router.post("/{brand_id}/subdomains/scan")
def scan_subdomains(brand_id: int, request: Request, db: Session = Depends(get_db),
                    principal: Principal = Depends(require_analyst), tid: int = Depends(current_tenant_id)):
    brand = _owned_brand(db, brand_id, tid)
    if brand.status == "archived":
        raise HTTPException(status_code=422, detail="Brand is archived; unarchive to scan.")
    result = subdomains.scan(db, brand_id, seconds=subdomains.MANUAL_SECONDS)
    audit.record(db, actor=principal.subject, actor_role=principal.role, tenant_id=tid,
                 operator_user_id=principal.user_id, action="brand.subdomain_scan", target_type="brand",
                 target_id=brand_id, request=request, detail=result)
    return result


@router.get("/{brand_id}/findings", response_model=list[FindingOut])
def list_findings(
    brand_id: int,
    verdict: str | None = None,
    status: str | None = None,
    min_score: int = 0,
    db: Session = Depends(get_db),
    tid: int = Depends(current_tenant_id),
):
    _owned_brand(db, brand_id, tid)
    stmt = (
        select(BrandFinding)
        .where(BrandFinding.tenant_id == tid, BrandFinding.brand_id == brand_id,
               BrandFinding.score >= min_score)
        .order_by(BrandFinding.score.desc(), BrandFinding.last_seen.desc())
    )
    if verdict:
        stmt = stmt.where(BrandFinding.verdict == verdict)
    if status:
        stmt = stmt.where(BrandFinding.status == status)
    return list(db.scalars(stmt))


@router.patch("/findings/{finding_id}", response_model=FindingOut,
              dependencies=[Depends(require_analyst)])
def update_finding_status(
    finding_id: int, payload: FindingStatusUpdate, db: Session = Depends(get_db),
    tid: int = Depends(current_tenant_id),
):
    f = _owned_finding(db, finding_id, tid)
    f.status = payload.status
    db.commit()
    db.refresh(f)
    return f


@router.post("/findings/{finding_id}/page", response_model=FindingOut)
def analyze_finding_page(finding_id: int, request: Request, db: Session = Depends(get_db),
                         principal: Principal = Depends(require_analyst), tid: int = Depends(current_tenant_id)):
    """Open the home page of the domain once and use the conclusion in the score."""
    f = _owned_finding(db, finding_id, tid)
    if phishing_service.too_many(db, tid):
        raise HTTPException(status_code=429, detail="Too many analyses. Try again in a minute.")
    brand = db.get(Brand, f.brand_id)
    domain, profile = f.domain, phishing_service.brand_profile(brand)
    db.commit()  # no transaction stays open while the page is read
    res = pages.read(domain, profile)
    f = db.scalar(select(BrandFinding).where(BrandFinding.id == finding_id).with_for_update()
                  .execution_options(populate_existing=True))
    if f is None:
        raise HTTPException(status_code=404, detail="Finding not found.")
    brand = db.get(Brand, f.brand_id)
    key = pages.attach(db, f, brand.name, res, actor=principal.subject, user_id=principal.user_id, now=utcnow())
    f.score, f.verdict, f.score_factors = score_finding(
        f.domain, f.similarity, f.evidence, brand_label((brand.domain_list() or [""])[0]))
    try:
        db.commit()
    except Exception:
        db.rollback()
        evidence_store.delete_key(key)
        raise
    audit.record(db, actor=principal.subject, actor_role=principal.role, tenant_id=tid,
                 operator_user_id=principal.user_id, action="brand.page_analyzed", target_type="brand_finding",
                 target_id=finding_id, request=request, detail={"domain": domain, "verdict": res["verdict"]})
    db.refresh(f)
    return f


@router.post("/findings/{finding_id}/alert", dependencies=[Depends(require_analyst)])
def resend_alert(finding_id: int, db: Session = Depends(get_db),
                 tid: int = Depends(current_tenant_id)):
    f = _owned_finding(db, finding_id, tid)
    brand = db.get(Brand, f.brand_id)
    queue_finding_event(db, brand, f, resend=True)
    summary = send_finding_alert(brand, f)
    mark_alerted(f)
    db.commit()
    return {"sent": True, "summary": summary}
