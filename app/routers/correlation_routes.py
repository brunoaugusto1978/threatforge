"""Correlation Engine API — logical graph across entities (tenant-scoped).

GET /correlation?entity=finding:{id}|asset:{id}|observable:{id}|email:{v}|domain:{v}|hash:{v}
Returns {seed, nodes, edges, identifiers}. Cross-tenant / unknown entity -> 404.
Read-only; investigations are opened via existing endpoints (e.g. exposure case).
"""
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app import config, correlation, exposure_ingest as ing
from app.auth import Principal, current_tenant_id, require_viewer
from app.database import get_db

router = APIRouter(prefix="/correlation", tags=["correlation"],
                   dependencies=[Depends(require_viewer)])

_ENTITY_KINDS = {"finding", "asset", "observable", "surface", "email", "domain", "hash", "ip"}


@router.get("")
def get_correlation(entity: str = Query(..., description="finding:{id} | asset:{id} | observable:{id} | email:{v} | domain:{v} | hash:{v}"),
                    db: Session = Depends(get_db), principal: Principal = Depends(require_viewer),
                    tid: int = Depends(current_tenant_id)):
    kind, sep, ref = entity.partition(":")
    if not sep or kind not in _ENTITY_KINDS or not ref:
        raise HTTPException(status_code=422, detail="invalid entity selector.")
    if kind in ("finding", "asset", "observable", "surface"):
        try:
            ref = int(ref)
        except ValueError:
            raise HTTPException(status_code=422, detail="invalid entity id.")
    graph = correlation.correlate(db, tid, kind, ref)
    if graph is None:
        raise HTTPException(status_code=404, detail="entity not found.")
    return ing.mask_tree(graph, principal.effective_role(), config.EXPOSURE_PII_MASKING)
