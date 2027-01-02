"""Gestão de tenants, API keys e operadores.

Regras:
- Platform Admin: administra a plataforma (criar/bloquear/excluir tenants,
  criar operadores, gerar/revogar API keys, etc.).
- Support Operator/Viewer: provides support ONLY for assigned tenants; no
  destructive/administrative actions.
"""
import re

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from fastapi.responses import StreamingResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import audit, contracts, customer_data, features, invites, license_limits, mailer
from app.auth import (
    Principal,
    operator_can_access_tenant,
    require_operator,
    require_platform_admin,
)
from app.brand import monitor, suffix_updates
from app.brand.typosquat import brand_label
from app.database import get_db
from app.models import (
    ApiKey,
    Brand,
    OperatorTenantAccess,
    Tenant,
    TenantContract,
    TenantInvite,
    User,
    utcnow,
)
from app.routers.auth_routes import turn_off_mfa, with_mfa
from app.schemas import (
    ApiKeyCreate,
    ApiKeyOut,
    InviteCreate,
    InviteOut,
    OperatorCreate,
    OperatorOut,
    OperatorUpdate,
    TenantAccessGrant,
    TenantAccessOut,
    TenantContractIn,
    TenantCreate,
    TenantDeletionIn,
    TenantOut,
)
from app.security import generate_api_key, generate_password, hash_password

router = APIRouter(tags=["tenants"], dependencies=[Depends(require_operator)])


def _slugify(name: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    return s or "tenant"


def _assert_tenant_access(db: Session, principal: Principal, tenant_id: int) -> Tenant:
    tenant = db.get(Tenant, tenant_id)
    if tenant is None:
        raise HTTPException(status_code=404, detail="Tenant not found.")
    if not operator_can_access_tenant(db, principal, tenant_id):
        raise HTTPException(status_code=403, detail="Operator has no access to this tenant.")
    return tenant


# ============ DOMAINS ============
def _clean_contract(*terms) -> dict:
    package = contracts.editor()
    if package is None:
        raise HTTPException(status_code=402, detail=(
            "The contract of a customer needs a valid ThreatForge Enterprise license."))
    try:
        return package.clean(*terms)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


def _check_new_domains(db: Session, payload: TenantCreate) -> None:
    """One organization is one tenant, with all its domains."""
    suffix_updates.use_latest(db)
    wanted = contracts.unique(payload.domains)
    if payload.contracted_domains is not None:
        _clean_contract(payload.contracted_domains)
    if payload.monitor:
        features.ensure_enabled(features.Feature.FEEDS_REALTIME)
    if wanted:
        names = {t.id: t.name for t in db.scalars(select(Tenant))}
        for tenant_id, domains in contracts.domains_of(db, names).items():
            if domains & wanted:
                raise HTTPException(status_code=409, detail=(
                    f"{sorted(domains & wanted)[0]} already belongs to {names[tenant_id]}. "
                    "Add the other domains of this customer there."))


def _register_domains(db: Session, tenant: Tenant, payload: TenantCreate, actor: str) -> None:
    """Domains with the same name (``brand.com``, ``brand.com.br``) are one brand, the others one each,
    because each name is searched and scored on its own."""
    groups: dict[str, list[str]] = {}
    for domain in dict.fromkeys(payload.domains):
        groups.setdefault(brand_label(domain), []).append(domain)
    for index, domains in enumerate(groups.values()):
        brand = Brand(tenant_id=tenant.id, name=domains[0] if index else tenant.name, official_domains=",".join(domains))
        db.add(brand)
        db.flush()
        if payload.monitor:
            monitor.configure(db, brand, enabled=True, interval_hours=12)
    if payload.contracted_domains is not None:
        db.add(TenantContract(tenant_id=tenant.id, domains=payload.contracted_domains, updated_by=actor))
    db.flush()
    contracts.record_month(db, tenant.id)


def _with_domains(db: Session, tenants: list[Tenant]) -> list[Tenant]:
    ids = [tenant.id for tenant in tenants]
    domains = contracts.domains_of(db, ids)
    limits = {row.tenant_id: row.domains for row in db.scalars(
        select(TenantContract).where(TenantContract.tenant_id.in_(ids)))}
    leaving = customer_data.pending(db, ids)
    for tenant in tenants:
        tenant.delete_after = leaving[tenant.id].delete_after if tenant.id in leaving else None
        tenant.domains, tenant.contracted_domains = sorted(domains[tenant.id]), limits.get(tenant.id)
    return tenants


@router.get("/tenants/{tenant_id}/domains")
def tenant_domains(tenant_id: int, db: Session = Depends(get_db), principal: Principal = Depends(require_operator)):
    _assert_tenant_access(db, principal, tenant_id)
    return contracts.operator_view(db, tenant_id)


@router.put("/tenants/{tenant_id}/contract")
def set_contract(tenant_id: int, payload: TenantContractIn, request: Request, db: Session = Depends(get_db),
                 principal: Principal = Depends(require_platform_admin)):
    """What the customer contracted. Domains above it are not blocked, only reported. ``null`` in
    ``domains`` removes the contract, also without a license."""
    _assert_tenant_access(db, principal, tenant_id)
    new = None
    if payload.domains is not None:
        new = _clean_contract(payload.domains, payload.price_cents, payload.extra_cents, payload.currency)
    license_limits.lock(db)  # two operators may define it for the first time together
    row = db.get(TenantContract, tenant_id)
    before = {name: getattr(row, name) for name in ("domains", "price_cents", "extra_cents", "currency")} if row else None
    if new is None and row is not None:
        db.delete(row)
    elif new is not None:
        if row is None:
            row = TenantContract(tenant_id=tenant_id)
            db.add(row)
        for name, value in new.items():
            setattr(row, name, value)
        row.updated_by = principal.subject
    db.flush()
    contracts.record_month(db, tenant_id)
    audit.record(db, actor=principal.subject, actor_role="platform_admin", tenant_id=tenant_id,
                 operator_user_id=principal.user_id, action="tenant.set_contract", target_type="tenant",
                 target_id=tenant_id, request=request, detail={"from": before, "to": new}, commit=False)
    db.commit()
    return contracts.operator_view(db, tenant_id)


_MONTH = Query(default=None, pattern=r"^20\d\d-(0[1-9]|1[0-2])$")


@router.get("/billing", dependencies=[Depends(require_platform_admin)])
def billing(month: str | None = _MONTH, db: Session = Depends(get_db)):
    """Use of every customer in a month, and what to charge."""
    return contracts.report(db, month)


@router.get("/billing.csv")
def billing_csv(request: Request, month: str | None = _MONTH, decimal: str = Query(default="point", pattern="^(point|comma)$"),
                db: Session = Depends(get_db), principal: Principal = Depends(require_platform_admin)):
    data = contracts.report(db, month)
    audit.record(db, actor=principal.subject, actor_role="platform_admin", tenant_id=None,
                 operator_user_id=principal.user_id, action="billing.export", target_type="billing",
                 target_id=data["month"], request=request)
    return Response(contracts.spreadsheet(data, comma=decimal == "comma"), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="threatforge-billing-{data["month"]}.csv"'})


# ============ EXPORT AND DELETION ============
def _customer(db: Session, tenant_id: int) -> Tenant:
    tenant = db.scalar(select(Tenant).where(Tenant.id == tenant_id).with_for_update())
    if tenant is None:
        raise HTTPException(status_code=404, detail="Tenant not found.")
    return tenant


@router.get("/tenants/{tenant_id}/export")
def export_customer(tenant_id: int, request: Request, db: Session = Depends(get_db),
                    principal: Principal = Depends(require_platform_admin)):
    """Everything that belongs to the customer, in one zip. Never a password, a key or a token."""
    customer_data.require_package()
    tenant = db.get(Tenant, tenant_id)
    if tenant is None:
        raise HTTPException(status_code=404, detail="Tenant not found.")
    out, name, records = customer_data.export(db, tenant)
    audit.record(db, actor=principal.subject, actor_role="platform_admin", tenant_id=tenant_id,
                 operator_user_id=principal.user_id, action="tenant.export", target_type="tenant",
                 target_id=tenant_id, request=request, detail={"records": records})
    size = out.seek(0, 2)
    out.seek(0)

    def chunks():
        with out:
            while data := out.read(1024 * 1024):
                yield data
    return StreamingResponse(chunks(), media_type="application/zip", headers={
        "Content-Disposition": f'attachment; filename="{name}"', "Content-Length": str(size)})


@router.get("/deletions", dependencies=[Depends(require_platform_admin)])
def list_deletions(db: Session = Depends(get_db)):
    return customer_data.deletions(db)


@router.post("/tenants/{tenant_id}/deletion")
def request_deletion(tenant_id: int, payload: TenantDeletionIn, request: Request, db: Session = Depends(get_db),
                     principal: Principal = Depends(require_platform_admin)):
    """Suspends the customer now. The data is deleted for good when the waiting time ends."""
    customer_data.require_package()
    row = customer_data.request_deletion(db, _customer(db, tenant_id), payload.confirm_name, principal.subject)
    audit.record(db, actor=principal.subject, actor_role="platform_admin", tenant_id=tenant_id,
                 operator_user_id=principal.user_id, action="tenant.deletion_requested", target_type="tenant",
                 target_id=tenant_id, request=request, detail={"delete_after": row.delete_after.isoformat()}, commit=False)
    db.commit()
    return {"delete_after": row.delete_after}


@router.delete("/tenants/{tenant_id}/deletion", response_model=TenantOut)
def cancel_deletion(tenant_id: int, request: Request, db: Session = Depends(get_db),
                    principal: Principal = Depends(require_platform_admin)):
    """The customer returns to the status it had before. Always possible while it waits."""
    tenant = _customer(db, tenant_id)
    row = customer_data.pending(db, [tenant_id]).get(tenant_id)
    if row is None:
        raise HTTPException(status_code=404, detail="There is no deletion to cancel.")
    if row.previous_status == "active":
        license_limits.ensure_tenant_seat(db)
    tenant.status = row.previous_status
    db.delete(row)
    audit.record(db, actor=principal.subject, actor_role="platform_admin", tenant_id=tenant_id,
                 operator_user_id=principal.user_id, action="tenant.deletion_canceled", target_type="tenant",
                 target_id=tenant_id, request=request, commit=False)
    db.commit()
    db.refresh(tenant)
    return _with_domains(db, [tenant])[0]


# ============ TENANTS ============
@router.post("/tenants", status_code=201)  # sem response_model: retorna link/convite extras
def create_tenant(payload: TenantCreate, request: Request, db: Session = Depends(get_db),
                  principal: Principal = Depends(require_platform_admin)):
    base = _slugify(payload.name)
    slug = base
    i = 2
    while db.scalar(select(Tenant).where(Tenant.slug == slug)):
        slug = f"{base}-{i}"
        i += 1
    if db.scalar(select(User).where(User.email == payload.admin_email)):
        raise HTTPException(status_code=409, detail="E-mail de admin já em uso.")
    _check_new_domains(db, payload)
    license_limits.ensure_tenant_seat(db)
    license_limits.ensure_user_seat(db)

    tenant = Tenant(name=payload.name, slug=slug, status="active")
    db.add(tenant)
    db.flush()
    _register_domains(db, tenant, payload, principal.subject)
    audit.record(db, actor=principal.subject, actor_role="platform_admin", tenant_id=tenant.id,
                 operator_user_id=principal.user_id, action="tenant.create",
                 target_type="tenant", target_id=tenant.id, request=request,
                 detail={"name": tenant.name, "admin": payload.admin_email, "domains": payload.domains,
                         "contracted_domains": payload.contracted_domains}, commit=False)

    if payload.admin_password:
        admin = User(email=payload.admin_email, hashed_password=hash_password(payload.admin_password),
                     role="admin", is_operator=False, tenant_id=tenant.id, is_active=True)
        db.add(admin)
        db.commit()
        db.refresh(tenant)
        return TenantOut.model_validate(_with_domains(db, [tenant])[0]).model_dump()

    admin = User(email=payload.admin_email,
                 hashed_password=hash_password(generate_password(20)),
                 role="admin", is_operator=False, tenant_id=tenant.id, is_active=False)
    db.add(admin)
    db.commit()
    db.refresh(tenant)
    db.refresh(admin)
    inv = invites.create_invite(db, tenant=tenant, email=payload.admin_email, role="admin",
                                user=admin, invited_by=principal.subject, request=request)
    out = TenantOut.model_validate(_with_domains(db, [tenant])[0]).model_dump()
    out["invite_link"] = inv["link"]
    out["invite_email_sent"] = inv["email_sent"]
    out["admin_email"] = payload.admin_email
    return out


@router.get("/tenants", response_model=list[TenantOut])
def list_tenants(db: Session = Depends(get_db), principal: Principal = Depends(require_operator)):
    stmt = select(Tenant).order_by(Tenant.id)
    if principal.operator_role != "platform_admin":
        # support: only assigned and active tenants
        allowed = select(OperatorTenantAccess.tenant_id).where(
            OperatorTenantAccess.operator_user_id == principal.user_id,
            OperatorTenantAccess.is_active == True,  # noqa: E712
        )
        stmt = stmt.where(Tenant.id.in_(allowed))
    return _with_domains(db, list(db.scalars(stmt)))


@router.patch("/tenants/{tenant_id}", response_model=TenantOut)
def set_tenant_status(tenant_id: int, request: Request, status: str,
                      db: Session = Depends(get_db),
                      principal: Principal = Depends(require_platform_admin)):
    """Ativar/bloquear tenant — apenas Platform Admin."""
    if status not in ("active", "suspended"):
        raise HTTPException(status_code=422, detail="status deve ser active|suspended.")
    tenant = db.get(Tenant, tenant_id)
    if tenant is None:
        raise HTTPException(status_code=404, detail="Tenant not found.")
    if status == "active" and customer_data.pending(db, [tenant_id]):
        raise HTTPException(status_code=409, detail="This customer is going to be deleted. Cancel the deletion first.")
    if status == "active" and tenant.status != "active":
        license_limits.ensure_tenant_seat(db)
    tenant.status = status
    db.commit()
    db.refresh(tenant)
    audit.record(db, actor=principal.subject, actor_role="platform_admin", tenant_id=tenant_id,
                 operator_user_id=principal.user_id, action="tenant.set_status",
                 target_type="tenant", target_id=tenant_id, request=request,
                 detail={"status": status})
    return _with_domains(db, [tenant])[0]


@router.get("/tenants/{tenant_id}/stats")
def tenant_stats(tenant_id: int, db: Session = Depends(get_db),
                 principal: Principal = Depends(require_operator)):
    from app.models import BrandFinding, Observable

    tenant = _assert_tenant_access(db, principal, tenant_id)

    def c(model):
        return db.scalar(select(func.count()).select_from(model)
                         .where(model.tenant_id == tenant_id)) or 0
    return {
        "tenant_id": tenant_id, "name": tenant.name, "status": tenant.status,
        "users": c(User), "brands": c(Brand), "observables": c(Observable),
        "findings": c(BrandFinding),
    }


# ============ CONVITES ============
@router.get("/tenants/{tenant_id}/invites", response_model=list[InviteOut])
def list_invites(tenant_id: int, db: Session = Depends(get_db),
                 principal: Principal = Depends(require_operator)):
    _assert_tenant_access(db, principal, tenant_id)
    return list(db.query(TenantInvite).filter(TenantInvite.tenant_id == tenant_id)
                .order_by(TenantInvite.id.desc()))


@router.post("/tenants/{tenant_id}/invites")
def create_or_resend_invite(tenant_id: int, payload: InviteCreate, request: Request,
                            db: Session = Depends(get_db),
                            principal: Principal = Depends(require_operator)):
    tenant = _assert_tenant_access(db, principal, tenant_id)
    other = db.query(User).filter(User.email == payload.email).first()
    # Who has the link chooses the password, so support must not obtain more access than it has.
    resend = principal.operator_role != "platform_admin" and payload.role == "admin"
    if principal.operator_role == "support_viewer":
        raise HTTPException(status_code=403, detail="Read-only support cannot invite.")
    if resend:
        waiting = other is not None and not other.is_active and other.role == "admin" and db.scalar(
            select(TenantInvite.id).where(TenantInvite.tenant_id == tenant_id, TenantInvite.email == payload.email,
                                          TenantInvite.role == "admin").limit(1)) is not None
        if not waiting:
            raise HTTPException(status_code=403, detail="Only a Platform Admin can invite an administrator.")
        if not mailer.smtp_configured():
            raise HTTPException(status_code=409, detail="Without e-mail, a Platform Admin must send this invitation.")
    if other is not None and other.tenant_id not in (None, tenant_id):
        raise HTTPException(status_code=409, detail="E-mail já pertence a outro tenant.")
    # Who has the link chooses the password, so it must not open an account that is not the invited one.
    if other is not None and other.is_operator:
        raise HTTPException(status_code=409, detail="This e-mail belongs to a platform operator.")
    if other is not None and other.is_active and principal.operator_role != "platform_admin":
        raise HTTPException(status_code=409, detail="This person already has access.")
    if other is None or not other.is_active:
        license_limits.ensure_user_seat(db)
    inv = invites.create_invite(db, tenant=tenant, email=payload.email, role=payload.role,
                                user=other, invited_by=principal.subject, request=request)
    return {"invite_id": inv["invite"].id, "email": payload.email,
            "invite_link": None if resend else inv["link"], "email_sent": inv["email_sent"]}


@router.post("/tenants/{tenant_id}/invites/{invite_id}/revoke", status_code=204)
def revoke_invite(tenant_id: int, invite_id: int, request: Request,
                  db: Session = Depends(get_db),
                  principal: Principal = Depends(require_platform_admin)):
    inv = db.get(TenantInvite, invite_id)
    if inv is None or inv.tenant_id != tenant_id:
        raise HTTPException(status_code=404, detail="Invitation not found.")
    if inv.status == "pending":
        inv.status = "revoked"
        db.commit()
    audit.record(db, actor=principal.subject, actor_role="platform_admin", tenant_id=tenant_id,
                 operator_user_id=principal.user_id, action="invite.revoke",
                 target_type="invite", target_id=invite_id, request=request)


# ============ API KEYS ============
@router.post("/tenants/{tenant_id}/api-keys")
def create_api_key(tenant_id: int, payload: ApiKeyCreate, request: Request,
                   db: Session = Depends(get_db),
                   principal: Principal = Depends(require_platform_admin)):
    tenant = db.get(Tenant, tenant_id)
    if tenant is None:
        raise HTTPException(status_code=404, detail="Tenant not found.")
    full, prefix, digest = generate_api_key()
    row = ApiKey(tenant_id=tenant_id, label=payload.label, prefix=prefix,
                 key_hash=digest, role=payload.role, active=True)
    db.add(row)
    db.commit()
    db.refresh(row)
    audit.record(db, actor=principal.subject, actor_role="platform_admin", tenant_id=tenant_id,
                 operator_user_id=principal.user_id, action="apikey.create",
                 target_type="api_key", target_id=row.id, request=request,
                 detail={"label": payload.label, "role": payload.role})
    return {"id": row.id, "tenant_id": tenant_id, "label": row.label, "role": row.role,
            "api_key": full, "note": "Store it now — it will not be displayed again."}


@router.get("/tenants/{tenant_id}/api-keys", response_model=list[ApiKeyOut])
def list_api_keys(tenant_id: int, db: Session = Depends(get_db),
                  principal: Principal = Depends(require_operator)):
    # support can list entries for troubleshooting without the secret, prefix only
    _assert_tenant_access(db, principal, tenant_id)
    return list(db.scalars(select(ApiKey).where(ApiKey.tenant_id == tenant_id)
                           .order_by(ApiKey.id)))


@router.delete("/tenants/{tenant_id}/api-keys/{key_id}", status_code=204)
def revoke_api_key(tenant_id: int, key_id: int, request: Request,
                   db: Session = Depends(get_db),
                   principal: Principal = Depends(require_platform_admin)):
    row = db.get(ApiKey, key_id)
    if row is None or row.tenant_id != tenant_id:
        raise HTTPException(status_code=404, detail="API key not found.")
    row.active = False
    db.commit()
    audit.record(db, actor=principal.subject, actor_role="platform_admin", tenant_id=tenant_id,
                 operator_user_id=principal.user_id, action="apikey.revoke",
                 target_type="api_key", target_id=key_id, request=request)


# ============ OPERADORES (somente Platform Admin) ============
@router.post("/operators", response_model=OperatorOut, status_code=201)
def create_operator(payload: OperatorCreate, request: Request, db: Session = Depends(get_db),
                    principal: Principal = Depends(require_platform_admin)):
    if db.scalar(select(User).where(User.email == payload.email)):
        raise HTTPException(status_code=409, detail="E-mail já em uso.")
    op = User(email=payload.email,
              hashed_password=hash_password(payload.password or generate_password(16)),
              role="admin", is_operator=True, operator_role=payload.operator_role,
              tenant_id=None, is_active=True)
    db.add(op)
    db.commit()
    db.refresh(op)
    audit.record(db, actor=principal.subject, actor_role="platform_admin",
                 operator_user_id=principal.user_id, action="operator.create",
                 target_type="user", target_id=op.id, request=request,
                 detail={"email": op.email, "operator_role": op.operator_role})
    return op


@router.get("/operators", response_model=list[OperatorOut],
            dependencies=[Depends(require_platform_admin)])
def list_operators(db: Session = Depends(get_db)):
    return with_mfa(db, db.scalars(select(User).where(User.is_operator == True)  # noqa: E712
                                   .order_by(User.id)))


@router.post("/operators/{operator_id}/reset-mfa")
def reset_operator_mfa(operator_id: int, request: Request, db: Session = Depends(get_db),
                       principal: Principal = Depends(require_platform_admin)):
    op = db.get(User, operator_id)
    if op is None or not op.is_operator:
        raise HTTPException(status_code=404, detail="Operator not found.")
    return turn_off_mfa(db, op, principal, request)


@router.patch("/operators/{operator_id}", response_model=OperatorOut)
def update_operator(operator_id: int, payload: OperatorUpdate, request: Request,
                    db: Session = Depends(get_db),
                    principal: Principal = Depends(require_platform_admin)):
    op = db.get(User, operator_id)
    if op is None or not op.is_operator:
        raise HTTPException(status_code=404, detail="Operator not found.")
    # protection: do not demote/deactivate yourself (prevents super admin lockout)
    if principal.user_id == operator_id:
        if payload.operator_role and payload.operator_role != "platform_admin":
            raise HTTPException(status_code=400, detail="Não é possível rebaixar a própria account.")
        if payload.is_active is False:
            raise HTTPException(status_code=400, detail="Não é possível desativar a própria account.")
    if payload.operator_role is not None:
        op.operator_role = payload.operator_role
    if payload.is_active is not None:
        op.is_active = payload.is_active
        if not payload.is_active:
            op.pwd_version += 1  # terminates sessions
    db.commit()
    db.refresh(op)
    audit.record(db, actor=principal.subject, actor_role="platform_admin",
                 operator_user_id=principal.user_id, action="operator.update",
                 target_type="user", target_id=op.id, request=request,
                 detail={"operator_role": payload.operator_role, "is_active": payload.is_active})
    return op


# ---- acesso de operador a tenants ----
@router.get("/operators/{operator_id}/tenant-access", response_model=list[TenantAccessOut],
            dependencies=[Depends(require_platform_admin)])
def list_tenant_access(operator_id: int, db: Session = Depends(get_db)):
    return list(db.scalars(select(OperatorTenantAccess)
                           .where(OperatorTenantAccess.operator_user_id == operator_id)
                           .order_by(OperatorTenantAccess.id)))


@router.post("/operators/{operator_id}/tenant-access", response_model=TenantAccessOut, status_code=201)
def grant_tenant_access(operator_id: int, payload: TenantAccessGrant, request: Request,
                        db: Session = Depends(get_db),
                        principal: Principal = Depends(require_platform_admin)):
    op = db.get(User, operator_id)
    if op is None or not op.is_operator:
        raise HTTPException(status_code=404, detail="Operator not found.")
    if db.get(Tenant, payload.tenant_id) is None:
        raise HTTPException(status_code=404, detail="Tenant not found.")
    existing = db.scalar(select(OperatorTenantAccess).where(
        OperatorTenantAccess.operator_user_id == operator_id,
        OperatorTenantAccess.tenant_id == payload.tenant_id))
    if existing:
        existing.is_active = True
        existing.access_role = payload.access_role
        existing.revoked_at = None
        existing.revoked_by = None
        row = existing
    else:
        row = OperatorTenantAccess(operator_user_id=operator_id, tenant_id=payload.tenant_id,
                                   access_role=payload.access_role, is_active=True,
                                   created_by=principal.subject)
        db.add(row)
    db.commit()
    db.refresh(row)
    audit.record(db, actor=principal.subject, actor_role="platform_admin",
                 tenant_id=payload.tenant_id, operator_user_id=principal.user_id,
                 action="operator.grant_access", target_type="user", target_id=operator_id,
                 request=request, detail={"tenant_id": payload.tenant_id, "role": payload.access_role})
    return row


@router.delete("/operators/{operator_id}/tenant-access/{tenant_id}", status_code=204)
def revoke_tenant_access(operator_id: int, tenant_id: int, request: Request,
                         db: Session = Depends(get_db),
                         principal: Principal = Depends(require_platform_admin)):
    row = db.scalar(select(OperatorTenantAccess).where(
        OperatorTenantAccess.operator_user_id == operator_id,
        OperatorTenantAccess.tenant_id == tenant_id))
    if row is None:
        raise HTTPException(status_code=404, detail="Access not found.")
    row.is_active = False
    row.revoked_at = utcnow()
    row.revoked_by = principal.subject
    db.commit()
    audit.record(db, actor=principal.subject, actor_role="platform_admin", tenant_id=tenant_id,
                 operator_user_id=principal.user_id, action="operator.revoke_access",
                 target_type="user", target_id=operator_id, request=request,
                 detail={"tenant_id": tenant_id})
