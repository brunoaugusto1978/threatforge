"""Invitation acceptance (public). Does not require authentication — the token is the proof.

The client never chooses the tenant: the binding comes from the invitation.
"""
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from sqlalchemy.orm import Session

from app import invites, mfa
from app.database import get_db
from app.routers.auth_routes import start_session
from app.schemas import InviteAccept, InviteValidateOut

router = APIRouter(tags=["invites"])


@router.get("/invites/validate", response_model=InviteValidateOut)
def validate_invite(token: str, db: Session = Depends(get_db)):
    if not token:
        return InviteValidateOut(valid=False, reason="Token ausente.")
    result = invites.validate_token(db, token)
    return InviteValidateOut(**result)


@router.post("/invites/accept")
def accept_invite(payload: InviteAccept, request: Request, response: Response,
                  db: Session = Depends(get_db)):
    try:
        user = invites.accept(db, payload.token, payload.password, request=request)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    # The invitation proves the e-mail, not the second factor: who has it signs in normally.
    if not mfa.is_enabled(db, user.id):
        start_session(response, user)
    return {"email": user.email, "role": user.role, "tenant_id": user.tenant_id}
