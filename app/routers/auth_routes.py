"""Authentication and user management routes."""
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request, Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import account, audit, config, license_limits, mailer, mfa, qr, tenant_guard, throttle
from app.auth import (
    Principal,
    current_tenant_id,
    ensure_tenant_active,
    get_identity,
    require_admin,
    signed_out_key,
)
from app.database import get_db
from app.models import User, UserMfa, utcnow
from app.schemas import (
    AdminResetPassword,
    ChangePasswordRequest,
    ForgotPassword,
    LoginRequest,
    MeOut,
    MfaCode,
    MfaConfirm,
    MfaPassword,
    ResetPassword,
    UserCreate,
    UserOut,
    UserUpdate,
)
from app.security import (
    create_token,
    decode_token,
    generate_password,
    hash_password,
    hash_secret,
    needs_rehash,
    verify_password,
)

router = APIRouter(tags=["auth"])

# Attempts to sign in, per person and address: (limit, seconds). See app/throttle.py.
_PER_PERSON, _ANYWHERE, _PER_ADDRESS, _RECOVERY = (5, 300), (30, 300), (60, 300), (5, 3600)

# Verified when the account does not exist, so response time does not reveal it.
_DUMMY_HASH = hash_secret(generate_password())


def _limit_login(db: Session, email: str, request: Request) -> list[str]:
    """Several addresses can try the same account, and one address several accounts."""
    keys, address = account.login_keys(email, request), throttle.address(request)
    if address:  # the first key is this person from this address
        throttle.check(db, (keys[0], *_PER_PERSON), (keys[1], *_ANYWHERE), (f"login-ip:{address}", *_PER_ADDRESS))
    else:
        throttle.check(db, (keys[0], *_PER_PERSON))
    return keys


def start_session(response: Response, user: User) -> None:
    _set_session_cookie(response, create_token(sub=str(user.id), role=user.role, pwd_version=user.pwd_version))


def _set_session_cookie(response: Response, token: str) -> None:
    response.set_cookie(
        key=config.COOKIE_NAME,
        value=token,
        max_age=config.JWT_TTL_SECONDS,
        httponly=True,
        secure=config.COOKIE_SECURE,
        samesite="strict",
        path="/",
    )


@router.post("/auth/login")
def login(payload: LoginRequest, request: Request, response: Response,
          db: Session = Depends(get_db)):
    email = payload.email.strip().lower()
    keys = _limit_login(db, email, request)
    user = db.scalar(select(User).where(User.email == email))
    # comparison always computes a hash to mitigate timing/user enumeration
    matches = verify_password(payload.password, user.hashed_password if user else _DUMMY_HASH)
    ok = matches and user is not None and user.is_active
    if not ok:
        audit.record(db, actor=email, action="auth.login_failed", request=request)
        # generic message: does not reveal whether the e-mail exists
        raise HTTPException(status_code=401, detail="Credenciais inválidas.")

    if not user.is_operator:
        ensure_tenant_active(db, user.tenant_id)
    factor = None
    if mfa.is_enabled(db, user.id):
        if not payload.code:
            return {"mfa_required": True}
        try:
            factor = mfa.verify(db, user.id, payload.code)
        except HTTPException:
            audit.record(db, actor=email, tenant_id=user.tenant_id, action="auth.mfa_failed", request=request)
            raise
    throttle.clear(db, *keys)
    user.last_login_at = utcnow()
    # transparent hash migration (PBKDF2 -> Argon2) without changing the password version.
    # protected: a legacy password outside the new policy must not block login.
    if needs_rehash(user.hashed_password):
        try:
            user.hashed_password = hash_password(payload.password)
        except ValueError:
            pass
    db.commit()
    start_session(response, user)
    audit.record(db, actor=user.email, actor_role=user.role, tenant_id=user.tenant_id,
                 action="auth.login", request=request, detail={"second_factor": factor} if factor else None)
    return {"email": user.email, "role": user.role, "is_operator": user.is_operator,
            "operator_role": user.operator_role}


@router.post("/auth/logout")
def logout(request: Request, response: Response,
           principal: Principal = Depends(get_identity), db: Session = Depends(get_db)):
    session = decode_token(request.cookies.get(config.COOKIE_NAME) or "")
    if principal.kind == "user" and session:
        throttle.mark(db, signed_out_key(session))  # a copy of the cookie stops working too
        db.commit()
    response.delete_cookie(config.COOKIE_NAME, path="/")
    audit.record(db, actor=principal.subject, actor_role=principal.role,
                 tenant_id=principal.tenant_id, action="auth.logout", request=request)
    return {"ok": True}


@router.get("/auth/me", response_model=MeOut)
def me(principal: Principal = Depends(get_identity), db: Session = Depends(get_db)):
    return MeOut(subject=principal.subject, role=principal.role, kind=principal.kind,
                 is_operator=principal.is_operator, operator_role=principal.operator_role,
                 tenant_id=principal.tenant_id,
                 mfa_setup_required=principal.kind == "user" and mfa.setup_required(db, principal.user_id))


# ---------- Password recovery (public) ----------
@router.get("/auth/options")
def sign_in_options():
    return {"password_recovery": mailer.smtp_configured()}


@router.post("/auth/forgot", status_code=202)
def forgot_password(payload: ForgotPassword, request: Request, background: BackgroundTasks,
                    db: Session = Depends(get_db)):
    """The answer never tells whether the e-mail has an account."""
    if not mailer.smtp_configured():
        raise HTTPException(status_code=503, detail="Ask an administrator to reset your password.")
    email, address = payload.email.strip().lower(), throttle.address(request)
    throttle.check(db, (f"forgot:{email}", *_RECOVERY),
                   *([(f"forgot-ip:{address}", 20, 3600)] if address else []))
    background.add_task(account.send_reset_link, email, request)
    return {"message": "If this e-mail has an account, a link is on its way."}


@router.post("/auth/reset")
def reset_password(payload: ResetPassword, request: Request, db: Session = Depends(get_db)):
    if account.reset_password(db, payload.token, payload.password, request) is None:
        raise HTTPException(status_code=400, detail="This link is not valid anymore. Ask for a new one.")
    return {"ok": True}


# ---------- Two-factor sign-in ----------
def _confirm_password(db: Session, principal: Principal, password: str) -> User:
    """An open session is not enough to change how the account is protected."""
    user = db.get(User, principal.user_id) if principal.kind == "user" and principal.user_id else None
    if user is None:
        raise HTTPException(status_code=400, detail="Available only for user accounts.")
    key = f"confirm:{user.id}"
    throttle.check(db, (key, 5, 300))
    if not verify_password(password, user.hashed_password):
        raise HTTPException(status_code=401, detail="Current password is incorrect.")
    throttle.clear(db, key)
    return user


def _audit_account(db: Session, user: User, action: str, request: Request) -> None:
    audit.record(db, actor=user.email, actor_role=user.role, tenant_id=user.tenant_id, action=action,
                 target_type="user", target_id=user.id, request=request)


@router.get("/auth/mfa")
def mfa_status(principal: Principal = Depends(get_identity), db: Session = Depends(get_db)):
    row = db.get(UserMfa, principal.user_id) if principal.user_id else None
    enabled = row is not None and row.enabled_at is not None
    return {"enabled": enabled, "required": config.REQUIRE_MFA,
            "recovery_codes_left": len(row.recovery or []) if enabled else 0}


@router.post("/auth/mfa/setup")
def mfa_setup(payload: MfaPassword, principal: Principal = Depends(get_identity), db: Session = Depends(get_db)):
    user = _confirm_password(db, principal, payload.password)
    result = mfa.begin(db, user)
    db.commit()
    return {**result, "qr": qr.svg_path(result["uri"])}


@router.post("/auth/mfa/enable")
def mfa_enable(payload: MfaCode, request: Request, response: Response,
               principal: Principal = Depends(get_identity), db: Session = Depends(get_db)):
    user = db.get(User, principal.user_id) if principal.kind == "user" and principal.user_id else None
    if user is None:
        raise HTTPException(status_code=400, detail="Available only for user accounts.")
    codes = mfa.enable(db, user, payload.code)
    user.pwd_version += 1  # sessions opened without the second factor end now
    db.commit()
    start_session(response, user)
    _audit_account(db, user, "auth.mfa_enabled", request)
    return {"recovery_codes": codes}


@router.post("/auth/mfa/recovery-codes")
def mfa_recovery_codes(payload: MfaConfirm, request: Request, principal: Principal = Depends(get_identity),
                       db: Session = Depends(get_db)):
    user = _confirm_password(db, principal, payload.password)
    mfa.verify(db, user.id, payload.code)
    codes = mfa.new_recovery_codes(db, user.id)
    db.commit()
    _audit_account(db, user, "auth.mfa_recovery_codes", request)
    return {"recovery_codes": codes}


@router.post("/auth/mfa/disable")
def mfa_disable(payload: MfaConfirm, request: Request, response: Response,
                principal: Principal = Depends(get_identity), db: Session = Depends(get_db)):
    if config.REQUIRE_MFA:
        raise HTTPException(status_code=409, detail="The two-factor sign-in is required on this server.")
    user = _confirm_password(db, principal, payload.password)
    mfa.verify(db, user.id, payload.code)
    mfa.remove(db, user)
    db.commit()
    start_session(response, user)
    _audit_account(db, user, "auth.mfa_disabled", request)
    return {"ok": True}


@router.post("/auth/change-password")
def change_password(
    payload: ChangePasswordRequest,
    request: Request,
    response: Response,
    principal: Principal = Depends(get_identity),
    db: Session = Depends(get_db),
):
    """Self-service: any user can change their own password."""
    user = _confirm_password(db, principal, payload.current_password)
    if verify_password(payload.new_password, user.hashed_password):
        raise HTTPException(status_code=400, detail="A nova password deve ser diferente da atual.")

    user.hashed_password = hash_password(payload.new_password)
    user.pwd_version += 1  # invalidates other sessions
    db.commit()
    start_session(response, user)  # so that this person is not signed out
    audit.record(db, actor=user.email, actor_role=user.role, tenant_id=user.tenant_id,
                 action="auth.change_password", target_type="user", target_id=user.id,
                 request=request)
    return {"ok": True}


# ---------- User management (admin only) ----------
@router.post("/users", response_model=UserOut, status_code=201)
def create_user(payload: UserCreate, request: Request, db: Session = Depends(get_db),
                principal: Principal = Depends(require_admin),
                tid: int = Depends(current_tenant_id)):
    with tenant_guard.platform(db):  # an e-mail is unique in the whole installation
        taken = db.scalar(select(User.id).where(User.email == payload.email)) is not None
    if taken:
        raise HTTPException(status_code=409, detail="E-mail já cadastrado.")
    license_limits.ensure_user_seat(db)
    user = User(
        email=payload.email,
        hashed_password=hash_password(payload.password),
        role=payload.role,
        tenant_id=tid,
        is_operator=False,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    audit.record(db, actor=principal.subject, actor_role=principal.role, tenant_id=tid,
                 action="user.create", target_type="user", target_id=user.id,
                 request=request, detail={"email": user.email, "role": user.role})
    return user


def with_mfa(db: Session, users) -> list[User]:
    """The same people, each with ``mfa_enabled`` for the lists."""
    users = list(users)
    enabled = set(db.scalars(select(UserMfa.user_id).where(
        UserMfa.enabled_at.is_not(None), UserMfa.user_id.in_([user.id for user in users]))))
    for user in users:
        user.mfa_enabled = user.id in enabled
    return users


@router.get("/users", response_model=list[UserOut], dependencies=[Depends(require_admin)])
def list_users(db: Session = Depends(get_db), tid: int = Depends(current_tenant_id)):
    return with_mfa(db, db.scalars(select(User).where(User.tenant_id == tid).order_by(User.id)))


def _owned_user(db: Session, user_id: int, tid: int) -> User:
    user = db.get(User, user_id)
    if user is None or user.tenant_id != tid:
        raise HTTPException(status_code=404, detail="User not found.")
    return user


@router.patch("/users/{user_id}", response_model=UserOut)
def update_user(
    user_id: int,
    payload: UserUpdate,
    request: Request,
    db: Session = Depends(get_db),
    principal: Principal = Depends(require_admin),
    tid: int = Depends(current_tenant_id),
):
    user = _owned_user(db, user_id, tid)

    # protection: admin cannot demote/deactivate themselves (prevents lockout)
    if principal.user_id == user_id:
        if payload.role is not None and payload.role != "admin":
            raise HTTPException(status_code=400, detail="Não é possível rebaixar a própria account.")
        if payload.is_active is False:
            raise HTTPException(status_code=400, detail="Não é possível desativar a própria account.")

    if payload.is_active and not user.is_active:
        license_limits.ensure_user_seat(db)
    if payload.role is not None:
        user.role = payload.role
    if payload.is_active is not None:
        user.is_active = payload.is_active
    if payload.password is not None:
        user.hashed_password = hash_password(payload.password)
        user.pwd_version += 1  # invalidates target user sessions
    db.commit()
    db.refresh(user)
    audit.record(db, actor=principal.subject, actor_role=principal.role, tenant_id=tid,
                 action="user.update", target_type="user", target_id=user.id,
                 request=request,
                 detail={"role": payload.role, "is_active": payload.is_active,
                         "password_changed": payload.password is not None})
    return user


@router.post("/users/{user_id}/reset-password")
def admin_reset_password(
    user_id: int,
    payload: AdminResetPassword,
    request: Request,
    db: Session = Depends(get_db),
    principal: Principal = Depends(require_admin),
    tid: int = Depends(current_tenant_id),
):
    """Admin resets any user password. If no password is sent,
    generates a temporary one and returns it only once for secure delivery to the user.
    The current target-user session is invalidated."""
    user = _owned_user(db, user_id, tid)

    temporary = None
    new_password = payload.new_password
    if not new_password:
        new_password = generate_password(16)
        temporary = new_password

    user.hashed_password = hash_password(new_password)
    user.pwd_version += 1
    db.commit()
    audit.record(db, actor=principal.subject, actor_role=principal.role, tenant_id=tid,
                 action="user.reset_password", target_type="user", target_id=user.id,
                 request=request, detail={"email": user.email})
    result = {"ok": True, "email": user.email}
    if temporary:
        result["temporary_password"] = temporary
        result["note"] = "Share this password with the user through a secure channel. It will not be displayed again."
    return result


@router.post("/users/{user_id}/reset-mfa")
def admin_reset_mfa(user_id: int, request: Request, db: Session = Depends(get_db),
                    principal: Principal = Depends(require_admin), tid: int = Depends(current_tenant_id)):
    """For someone who lost the phone and the recovery codes. Ends their sessions."""
    return turn_off_mfa(db, _owned_user(db, user_id, tid), principal, request)


def turn_off_mfa(db: Session, user: User, principal: Principal, request: Request) -> dict:
    if principal.user_id == user.id:
        raise HTTPException(status_code=400, detail="Use the account screen to change your own two-factor sign-in.")
    removed = mfa.remove(db, user)
    db.commit()
    if removed:
        audit.record(db, actor=principal.subject, actor_role=principal.role, tenant_id=user.tenant_id,
                     operator_user_id=principal.user_id if principal.is_operator else None,
                     action="user.reset_mfa", target_type="user", target_id=user.id,
                     request=request, detail={"email": user.email})
    return {"ok": True, "email": user.email, "was_on": removed}


@router.delete("/users/{user_id}", status_code=204)
def delete_user(
    user_id: int,
    request: Request,
    db: Session = Depends(get_db),
    principal: Principal = Depends(require_admin),
    tid: int = Depends(current_tenant_id),
):
    user = _owned_user(db, user_id, tid)
    if principal.user_id == user_id:
        raise HTTPException(status_code=400, detail="Não é possível excluir a própria account.")
    # prevents removing the last ACTIVE admin from the tenant
    if user.role == "admin":
        admins = db.scalar(
            select(func.count()).select_from(User).where(
                User.tenant_id == tid, User.role == "admin",
                User.is_active == True,  # noqa: E712
            )
        )
        if admins <= 1:
            raise HTTPException(status_code=400, detail="Não é possível remover o último admin.")
    email = user.email
    db.delete(user)
    db.commit()
    audit.record(db, actor=principal.subject, actor_role=principal.role, tenant_id=tid,
                 action="user.delete", target_type="user", target_id=user_id,
                 request=request, detail={"email": email})
