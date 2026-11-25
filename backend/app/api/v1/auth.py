"""Authentication endpoints."""
from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.db import get_db
from app.models.user import User
from app.schemas.auth import (
    ChangePasswordRequest,
    LoginRequest,
    RefreshRequest,
    TokenResponse,
    UserOut,
)
from app.security import (
    Principal,
    decode_token,
    get_current_principal,
    hash_password,
    permissions_for_roles,
    verify_password,
)
from app.services.audit import log_action
from app.services.authentication import (
    enforce_method,
    has_passkey,
    issue_tokens,
    policy_method,
    record_authentication_activity,
    throttle_sign_in,
)

router = APIRouter(prefix="/auth", tags=["auth"])

# Account lockout: lock after this many consecutive failures, for a fixed time.
_MAX_FAILED_ATTEMPTS = 10
_LOCK_DURATION = timedelta(minutes=15)
# Computed once with the same scheme and cost as real password hashes.
_DUMMY_HASH = hash_password("dummy-password-for-constant-time-login")


def _aware(value: datetime) -> datetime:
    """SQLite hands timezone-aware columns back naive; they are stored as UTC."""
    return value if value.tzinfo else value.replace(tzinfo=UTC)

_PASSWORD_MIN_LEN = 12
_PASSWORD_PATTERN = re.compile(
    r"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[!@#$%^&*()_+\-=\[\]{};':\"\\|,.<>\/?]).{12,}$"
)


def validate_password_strength(password: str, *, username: str | None = None, email: str | None = None) -> None:
    if not _PASSWORD_PATTERN.match(password):
        raise HTTPException(
            status_code=400,
            detail=(
                "Password must be at least 12 characters and contain uppercase, "
                "lowercase, a digit, and a special character."
            ),
        )
    lowered = password.lower()
    if username and username.lower() in lowered:
        raise HTTPException(status_code=400, detail="Password must not contain the username.")
    if email and email.split("@")[0].lower() in lowered:
        raise HTTPException(status_code=400, detail="Password must not contain the email local-part.")


@router.post("/login", response_model=TokenResponse)
def login(body: LoginRequest, request: Request, db: Session = Depends(get_db)):
    throttle_sign_in(db, request.client.host if request.client else "unknown", "password")
    user = db.query(User).filter(User.email == body.email).first()
    if policy_method(db) == "passkey" and user and has_passkey(db, user.id):
        # A disabled authentication method must never lock out passkey users.
        enforce_method(db, "password")

    # Always run exactly one bcrypt verification, against a dummy hash of the same
    # scheme and cost when the user does not exist, so an unknown email takes as
    # long to reject as a wrong password or a locked account.
    password_ok = verify_password(body.password, user.password_hash if user else _DUMMY_HASH) and user is not None

    now = datetime.now(UTC)
    if user and user.locked_until and _aware(user.locked_until) > now:
        # Answer exactly like a wrong password; the hash above already ran, and
        # its result is neither used nor counted while the lock holds.
        log_action(
            db,
            "auth.login.locked",
            actor_id=str(user.id),
            actor_email=user.email,
            ip=request.client.host if request.client else None,
            user_agent=request.headers.get("user-agent"),
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")

    if not user or not password_ok:
        if user:
            user.failed_login_attempts += 1
            if user.failed_login_attempts >= _MAX_FAILED_ATTEMPTS:
                user.locked_until = now + _LOCK_DURATION
                user.failed_login_attempts = 0
        log_action(
            db,
            "auth.login.failed",
            actor_email=body.email,
            ip=request.client.host if request.client else None,
            user_agent=request.headers.get("user-agent"),
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")

    if not user.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account inactive")
    enrollment = policy_method(db) == "passkey" and not has_passkey(db, user.id)
    if not enrollment:
        enforce_method(db, "password")

    # Reset lockout counter on successful authentication.
    user.failed_login_attempts = 0
    user.locked_until = None
    user.last_login_at = datetime.now(UTC)
    record_authentication_activity(db, user, "password", request)

    log_action(
        db,
        "auth.login.success",
        actor_id=str(user.id),
        actor_email=user.email,
        ip=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
    )
    db.commit()
    return issue_tokens(user, "password", enrollment)


@router.post("/refresh", response_model=TokenResponse)
def refresh_token(body: RefreshRequest, db: Session = Depends(get_db)):
    data = decode_token(body.refresh_token)
    if data.get("type") != "refresh":
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token type")
    user = db.query(User).filter(User.id == data["sub"]).first()
    if not user or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found")
    method = data.get("amr", "password")
    if data.get("enrollment_required"):
        raise HTTPException(403, "Enrollment sessions cannot be refreshed")
    enforce_method(db, method)
    return issue_tokens(user, method)


@router.post("/change-password")
def change_password(
    body: ChangePasswordRequest,
    db: Session = Depends(get_db),
    principal: Principal = Depends(get_current_principal),
):
    user = db.query(User).filter(User.id == principal.id).first()
    if not user or not verify_password(body.current_password, user.password_hash):
        log_action(db, "auth.password_change_failed", actor_id=principal.id, actor_email=principal.email)
        db.commit()
        raise HTTPException(status_code=400, detail="Current password incorrect")
    if body.confirm_password is not None and body.new_password != body.confirm_password:
        raise HTTPException(status_code=400, detail="New password and confirmation do not match")
    if verify_password(body.new_password, user.password_hash):
        raise HTTPException(status_code=400, detail="New password must be different from current password")
    validate_password_strength(body.new_password, username=user.username, email=user.email)
    user.password_hash = hash_password(body.new_password)
    user.must_change_password = False
    log_action(db, "auth.password_changed", actor_id=principal.id, actor_email=principal.email)
    db.commit()
    return {"detail": "Password updated"}


@router.get("/me", response_model=UserOut)
def me(principal: Principal = Depends(get_current_principal), db: Session = Depends(get_db)):
    user = db.query(User).filter(User.id == principal.id).first()
    return UserOut(
        id=str(user.id),
        username=user.username,
        email=user.email,
        full_name=user.full_name,
        roles=principal.roles,
        is_active=user.is_active,
        must_change_password=user.must_change_password,
        permissions=sorted(permissions_for_roles(principal.roles)),
        authentication_method=principal.authentication_method,
        enrollment_required=principal.enrollment_required,
    )
