"""WebAuthn ceremonies and administrator authentication policy."""
import json
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import delete
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from webauthn import (
    base64url_to_bytes,
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from app.db import get_db
from app.models.authentication import (
    AuthenticationActivity,
    AuthenticationChallenge,
    AuthenticationPolicy,
    Passkey,
)
from app.models.user import User
from app.schemas.common import Page
from app.security import get_current_principal, require_permissions
from app.services.audit import log_action
from app.services.authentication import (
    activity_cutoff,
    consume_challenge,
    enforce_method,
    has_passkey,
    issue_tokens,
    policy_method,
    record_authentication_activity,
    rp_configuration,
    throttle_login_options,
)

router = APIRouter(tags=["authentication"])


class PolicyInput(BaseModel):
    method: Literal["password", "passkey", "either"]
    activity_retention_days: int | None = Field(default=None, ge=1, le=365)


class LoginOptionsInput(BaseModel):
    email: str = Field(min_length=1, max_length=255)


class CeremonyInput(BaseModel):
    challenge_id: uuid.UUID
    credential: dict

    @field_validator("credential")
    @classmethod
    def bound_credential(cls, value):
        if len(json.dumps(value)) > 32768:
            raise ValueError("Credential response too large")
        return value


class RegistrationInput(CeremonyInput):
    name: str = Field(default="My passkey", min_length=1, max_length=80)


class AuthenticationActivityOutput(BaseModel):
    id: str
    method: Literal["password", "passkey"]
    passkey_name: str | None
    browser: str
    operating_system: str
    new_environment: bool
    occurred_at: datetime


def policy_output(db):
    try:
        rp, origin = rp_configuration()
    except HTTPException:
        rp, origin = None, None
    policy = db.get(AuthenticationPolicy, 1)
    return {"method": policy_method(db), "activity_retention_days": policy.activity_retention_days if policy else 90,
            "passkey_available": rp is not None,
            "rp_id": rp, "origin": origin}


@router.get("/auth/policy")
def public_policy(db: Session = Depends(get_db)):
    value = policy_output(db)
    return {key: value[key] for key in ("method", "passkey_available")}


@router.get("/settings/authentication")
def get_policy(db: Session = Depends(get_db), principal=Depends(require_permissions("settings:manage"))):
    return policy_output(db)


@router.put("/settings/authentication")
def update_policy(body: PolicyInput, db: Session = Depends(get_db),
                  principal=Depends(require_permissions("settings:manage"))):
    # Share the same user lock as passkey deletion to preserve lockout protection.
    db.query(User).filter_by(id=principal.id).with_for_update().one()
    if body.method != "password":
        rp_configuration()
    if body.method == "passkey" and not has_passkey(db, principal.id):
        raise HTTPException(400, "Register your own passkey before requiring passkey authentication")
    policy = db.query(AuthenticationPolicy).filter_by(id=1).with_for_update().first()
    old = policy.method if policy else "password"
    if policy is None:
        policy = AuthenticationPolicy(id=1)
        db.add(policy)
    policy.method = body.method
    if body.activity_retention_days is not None:
        policy.activity_retention_days = body.activity_retention_days
    log_action(db, "auth.policy.updated", actor_id=principal.id, actor_email=principal.email,
               context={"previous_method": old, "method": body.method})
    db.commit()
    return policy_output(db)


def key_output(key):
    return {"id": str(key.id), "name": key.name, "created_at": key.created_at, "last_used_at": key.last_used_at}


@router.get("/auth/passkeys")
def list_passkeys(db: Session = Depends(get_db), principal=Depends(get_current_principal)):
    return [key_output(key) for key in db.query(Passkey).filter_by(user_id=principal.id).all()]


@router.get("/auth/activity", response_model=Page[AuthenticationActivityOutput])
def list_authentication_activity(
    limit: int = 50,
    offset: int = 0,
    db: Session = Depends(get_db),
    principal=Depends(get_current_principal),
):
    limit = max(1, min(limit, 100))
    query = db.query(AuthenticationActivity, Passkey.name).outerjoin(
        Passkey, AuthenticationActivity.passkey_id == Passkey.id,
    ).filter(
        AuthenticationActivity.user_id == principal.id,
        AuthenticationActivity.occurred_at >= activity_cutoff(db),
    )
    total = query.count()
    rows = query.order_by(AuthenticationActivity.occurred_at.desc()).offset(offset).limit(limit).all()
    return Page(
        items=[AuthenticationActivityOutput(
            id=str(activity.id), method=activity.method, passkey_name=passkey_name,
            browser=activity.browser, operating_system=activity.operating_system,
            new_environment=activity.new_environment, occurred_at=activity.occurred_at,
        ) for activity, passkey_name in rows],
        total=total, limit=limit, offset=offset,
    )


def save_options(db, user_id, purpose, options):
    now = datetime.now(UTC)
    db.execute(delete(AuthenticationChallenge).where(AuthenticationChallenge.expires_at <= now))
    challenge = AuthenticationChallenge(user_id=user_id, purpose=purpose, challenge=options.challenge,
                                        expires_at=now + timedelta(minutes=5))
    db.add(challenge)
    db.commit()
    return {"challenge_id": str(challenge.id), "options": json.loads(options_to_json(options))}


@router.post("/auth/passkeys/register/options")
def registration_options(db: Session = Depends(get_db), principal=Depends(get_current_principal)):
    rp, _ = rp_configuration()
    keys = db.query(Passkey).filter_by(user_id=principal.id).all()
    if len(keys) >= 10:
        raise HTTPException(400, "Maximum of 10 passkeys reached")
    options = generate_registration_options(
        rp_id=rp, rp_name="Account Discovery", user_id=uuid.UUID(principal.id).bytes,
        user_name=principal.email,
        exclude_credentials=[PublicKeyCredentialDescriptor(id=key.credential_id) for key in keys],
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.REQUIRED,
            user_verification=UserVerificationRequirement.REQUIRED),
    )
    return save_options(db, principal.id, "register", options)


@router.post("/auth/passkeys/register/verify", status_code=201)
def registration_verify(body: RegistrationInput, db: Session = Depends(get_db),
                        principal=Depends(get_current_principal)):
    rp, origin = rp_configuration()
    _, challenge = consume_challenge(db, body.challenge_id, "register", principal.id)
    try:
        result = verify_registration_response(credential=body.credential, expected_challenge=challenge,
                    expected_rp_id=rp, expected_origin=origin, require_user_verification=True)
    except Exception:
        log_action(db, "auth.passkey.registration_failed", actor_id=principal.id)
        db.commit()
        raise HTTPException(400, "Passkey verification failed. Start again.")
    # Serialize registration/deletion for this user, including enrollment sessions.
    db.query(User).filter_by(id=principal.id).with_for_update().one()
    if principal.enrollment_required and has_passkey(db, principal.id):
        raise HTTPException(403, "Enrollment complete. Sign in with your passkey.")
    if db.query(Passkey).filter_by(user_id=principal.id).count() >= 10:
        raise HTTPException(400, "Maximum of 10 passkeys reached")
    key = Passkey(user_id=principal.id, credential_id=result.credential_id,
                  public_key=result.credential_public_key, sign_count=result.sign_count, name=body.name)
    db.add(key)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "This passkey is already registered")
    log_action(db, "auth.passkey.registered", actor_id=principal.id, actor_email=principal.email,
               subject_id=str(key.id))
    db.commit()
    return key_output(key)


@router.delete("/auth/passkeys/{key_id}", status_code=204)
def delete_passkey(key_id: uuid.UUID, db: Session = Depends(get_db), principal=Depends(get_current_principal)):
    db.query(User).filter_by(id=principal.id).with_for_update().one()
    key = db.query(Passkey).filter_by(id=key_id, user_id=principal.id).first()
    if not key:
        raise HTTPException(404, "Passkey not found")
    if policy_method(db) == "passkey" and db.query(Passkey).filter_by(user_id=principal.id).count() <= 1:
        raise HTTPException(400, "Register another passkey before removing your last one")
    db.delete(key)
    log_action(db, "auth.passkey.deleted", actor_id=principal.id, actor_email=principal.email,
               subject_id=str(key_id))
    db.commit()


@router.post("/auth/passkeys/login/options")
def authentication_options(body: LoginOptionsInput, request: Request, db: Session = Depends(get_db)):
    enforce_method(db, "passkey")
    rp, _ = rp_configuration()
    throttle_login_options(db, request.client.host if request.client else "unknown")
    user = db.query(User).filter_by(email=body.email, is_active=True).first()
    keys = db.query(Passkey).filter_by(user_id=user.id).all() if user else []
    # A random descriptor keeps unknown accounts from triggering discoverable login.
    descriptors = [PublicKeyCredentialDescriptor(id=key.credential_id) for key in keys]
    options = generate_authentication_options(rp_id=rp,
        allow_credentials=descriptors or [PublicKeyCredentialDescriptor(id=secrets.token_bytes(32))],
        user_verification=UserVerificationRequirement.REQUIRED)
    return save_options(db, user.id if user else None, "login", options)


@router.post("/auth/passkeys/login/verify")
def authentication_verify(body: CeremonyInput, request: Request, db: Session = Depends(get_db)):
    enforce_method(db, "passkey")
    rp, origin = rp_configuration()
    user_id, challenge = consume_challenge(db, body.challenge_id, "login")
    user = db.query(User).filter_by(id=user_id, is_active=True).first() if user_id else None
    try:
        raw_id = base64url_to_bytes(body.credential.get("rawId", ""))
        key = db.query(Passkey).filter_by(user_id=user_id, credential_id=raw_id).with_for_update().first()
        if not user or not key:
            raise ValueError("Unknown credential")
        handle = body.credential.get("response", {}).get("userHandle")
        if handle and base64url_to_bytes(handle) != user.id.bytes:
            raise ValueError("Wrong user handle")
        result = verify_authentication_response(credential=body.credential,
            expected_challenge=challenge, expected_rp_id=rp, expected_origin=origin,
            credential_public_key=key.public_key, credential_current_sign_count=key.sign_count,
            require_user_verification=True)
    except Exception:
        db.rollback()
        log_action(db, "auth.passkey.login_failed", ip=request.client.host if request.client else None)
        db.commit()
        raise HTTPException(401, "Passkey authentication failed. Start again.")
    key.sign_count = result.new_sign_count
    key.last_used_at = datetime.now(UTC)
    user.last_login_at = key.last_used_at
    user.failed_login_attempts = 0
    record_authentication_activity(db, user, "passkey", request, key.id)
    log_action(db, "auth.passkey.login_success", actor_id=str(user.id), actor_email=user.email)
    db.commit()
    return issue_tokens(user, "passkey")
