"""Shared authentication policy enforcement and token issuance."""
import hashlib
import hmac
import ipaddress
from datetime import UTC, datetime, timedelta
from typing import Literal
from urllib.parse import urlparse

from fastapi import HTTPException
from sqlalchemy import delete, update
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models.authentication import (
    AuthenticationActivity,
    AuthenticationChallenge,
    AuthenticationPolicy,
    AuthenticationRateLimit,
    Passkey,
)


def policy_method(db: Session) -> str:
    policy = db.get(AuthenticationPolicy, 1)
    return policy.method if policy else "password"


def rp_configuration() -> tuple[str, str]:
    settings = get_settings()
    local = settings.env in {"development", "test"}
    rp = settings.webauthn_rp_id or ("localhost" if local else "")
    origin = settings.webauthn_origin or ("http://localhost:5173" if local else "")
    parsed = urlparse(origin)
    host = parsed.hostname or ""
    if (not rp or not host or parsed.username or parsed.password or parsed.path or
            parsed.query or parsed.fragment or not (host == rp or host.endswith("." + rp)) or
            not (parsed.scheme == "https" or (parsed.scheme == "http" and host == "localhost" and local))):
        raise HTTPException(503, "Configure APP_WEBAUTHN_RP_ID and APP_WEBAUTHN_ORIGIN with a trusted HTTPS application origin")
    return rp, origin


def has_passkey(db: Session, user_id) -> bool:
    return db.query(Passkey.id).filter(Passkey.user_id == user_id).first() is not None


def activity_retention_days(db: Session) -> int:
    policy = db.get(AuthenticationPolicy, 1)
    return policy.activity_retention_days if policy else 90


def activity_cutoff(db: Session) -> datetime:
    return datetime.now(UTC) - timedelta(days=activity_retention_days(db))


def purge_expired_authentication_activities(db: Session) -> int:
    result = db.execute(delete(AuthenticationActivity).where(
        AuthenticationActivity.occurred_at < activity_cutoff(db),
    ))
    db.commit()
    return result.rowcount or 0


def _network_prefix(client_ip: str) -> str:
    try:
        address = ipaddress.ip_address(client_ip)
    except ValueError:
        return "unknown"
    prefix = 24 if address.version == 4 else 56
    return str(ipaddress.ip_network(f"{address}/{prefix}", strict=False))


def _client_label(user_agent: str) -> tuple[str, str]:
    value = user_agent.lower()
    if "edg/" in value:
        browser = "Microsoft Edge"
    elif "firefox/" in value:
        browser = "Firefox"
    elif "chrome/" in value or "crios/" in value:
        browser = "Chrome"
    elif "safari/" in value:
        browser = "Safari"
    else:
        browser = "Unknown browser"
    if "android" in value:
        operating_system = "Android"
    elif "iphone" in value or "ipad" in value or "ios" in value:
        operating_system = "iOS"
    elif "windows" in value:
        operating_system = "Windows"
    elif "mac os" in value or "macos" in value:
        operating_system = "macOS"
    elif "linux" in value:
        operating_system = "Linux"
    else:
        operating_system = "Unknown operating system"
    return browser, operating_system


def _environment_hash(user_id, client_ip: str, user_agent: str) -> str:
    normalized_agent = " ".join(user_agent.lower().split())
    value = f"{user_id}:{_network_prefix(client_ip)}:{normalized_agent}"
    return hmac.new(get_settings().secret_key.encode(), value.encode(), hashlib.sha256).hexdigest()


def record_authentication_activity(db: Session, user, method: str, request, passkey_id=None) -> AuthenticationActivity:
    client_ip = request.client.host if request.client else "unknown"
    user_agent = request.headers.get("user-agent", "")
    environment_hash = _environment_hash(user.id, client_ip, user_agent)
    previous = db.query(AuthenticationActivity).filter(
        AuthenticationActivity.user_id == user.id,
        AuthenticationActivity.occurred_at >= activity_cutoff(db),
    ).all()
    browser, operating_system = _client_label(user_agent)
    activity = AuthenticationActivity(
        user_id=user.id,
        passkey_id=passkey_id,
        method=method,
        environment_hash=environment_hash,
        browser=browser,
        operating_system=operating_system,
        new_environment=bool(previous) and not any(item.environment_hash == environment_hash for item in previous),
    )
    db.add(activity)
    return activity


def enforce_method(db: Session, method: str) -> None:
    policy = policy_method(db)
    if method not in {"password", "passkey"} or policy not in {method, "either"}:
        raise HTTPException(403, "Authentication policy changed. Sign in using the required method.")


def issue_tokens(user, method: str, enrollment: bool = False):
    from app.schemas.auth import TokenResponse
    from app.security import create_access_token, create_refresh_token

    claims = {"amr": method, "enrollment_required": enrollment}
    if enrollment:
        claims["exp"] = datetime.now(UTC) + timedelta(minutes=10)
    return TokenResponse(
        access_token=create_access_token(str(user.id), [r.name for r in user.roles], claims),
        refresh_token="" if enrollment else create_refresh_token(str(user.id), claims),
        expires_in=600 if enrollment else get_settings().access_token_ttl_min * 60,
        must_change_password=user.must_change_password,
        authentication_method=method,
        enrollment_required=enrollment,
    )


def consume_challenge(db: Session, challenge_id, purpose: str, user_id=None):
    query = delete(AuthenticationChallenge).where(
        AuthenticationChallenge.id == challenge_id,
        AuthenticationChallenge.purpose == purpose,
        AuthenticationChallenge.expires_at > datetime.now(UTC),
    )
    if user_id is not None:
        query = query.where(AuthenticationChallenge.user_id == user_id)
    row = db.execute(query.returning(AuthenticationChallenge)).scalar_one_or_none()
    # Persist consumption even if the submitted proof is invalid.
    if row:
        result = (row.user_id, row.challenge)
        db.commit()
        return result
    db.rollback()
    raise HTTPException(400, "Ceremony expired or already used. Please try again.")


def throttle_sign_in(db: Session, client_ip: str, scope: Literal["passkey", "password"]) -> None:
    """Atomic per-peer minute budget for one sign-in method, including unknown accounts.

    Each scope has its own budget, so spending one never blocks the other.

    HMAC keys avoid retaining raw client addresses; trusted proxy processing is
    the ASGI server's responsibility. Never trust a submitted forwarding header.
    """
    from sqlalchemy.dialects.postgresql import insert as pg_insert
    from sqlalchemy.dialects.sqlite import insert as sqlite_insert

    now = datetime.now(UTC)
    settings = get_settings()
    window = int(now.timestamp()) // 60
    key = hmac.new(settings.secret_key.encode(), f"{scope}:{client_ip}:{window}".encode(), hashlib.sha256).hexdigest()
    db.execute(delete(AuthenticationRateLimit).where(AuthenticationRateLimit.expires_at <= now))
    insert = sqlite_insert if db.get_bind().dialect.name == "sqlite" else pg_insert
    db.execute(insert(AuthenticationRateLimit).values(key=key, attempts=0,
        expires_at=now + timedelta(minutes=2)).on_conflict_do_nothing(index_elements=["key"]))
    accepted = db.execute(update(AuthenticationRateLimit).where(
        AuthenticationRateLimit.key == key,
        AuthenticationRateLimit.attempts < max(1, settings.rate_limit_login_per_min),
    ).values(attempts=AuthenticationRateLimit.attempts + 1).returning(AuthenticationRateLimit.key)).scalar_one_or_none()
    db.commit()
    if not accepted:
        raise HTTPException(429, "Too many sign-in attempts. Try again in a minute.", headers={"Retry-After": "60"})
