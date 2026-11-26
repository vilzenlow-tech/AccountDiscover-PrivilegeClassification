"""Ten consecutive failures lock the account for 15 minutes; they never deactivate it."""
from datetime import UTC, datetime, timedelta

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api.v1 import auth, users
from app.db import Base, get_db
from app.models.audit import AuditLog
from app.models.user import Role, User
from app.security import hash_password

CORRECT = "ChangeMe!123"
EMAIL = "viewer@local"
LOCK = timedelta(minutes=15)


@pytest.fixture
def factory():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    session_factory = sessionmaker(engine)
    with session_factory() as db:
        db.add(User(email="admin@local", password_hash=hash_password(CORRECT), roles=[Role(name="admin")]))
        db.add(User(email=EMAIL, password_hash=hash_password(CORRECT)))
        db.commit()
    yield session_factory
    engine.dispose()


@pytest.fixture
def client(factory, freezer):
    app = FastAPI()
    app.include_router(auth.router, prefix="/api/v1")
    app.include_router(users.router, prefix="/api/v1")

    def database():
        with factory() as db:
            yield db

    app.dependency_overrides[get_db] = database
    with TestClient(app) as test_client:
        yield test_client


def login(client, email, password):
    return client.post("/api/v1/auth/login", json={"email": email, "password": password})


def fail_login(client, freezer, times):
    for _ in range(times):
        freezer.tick(60)  # one attempt per minute stays under the per-IP budget
        assert login(client, EMAIL, "wrong").status_code == 401


def viewer(factory):
    with factory() as db:
        user = db.query(User).filter_by(email=EMAIL).one()
        db.expunge(user)
        return user


def as_utc(value):
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value


@pytest.fixture
def locked_user(client, factory, freezer):
    fail_login(client, freezer, 10)
    user = viewer(factory)
    assert user.locked_until is not None
    return user


def test_tenth_failure_locks_for_15_minutes_not_deactivates(client, factory, freezer):
    fail_login(client, freezer, 9)
    assert viewer(factory).locked_until is None
    fail_login(client, freezer, 1)
    now = datetime.now(UTC)
    user = viewer(factory)
    assert user.is_active is True
    assert as_utc(user.locked_until) == now + LOCK
    assert user.failed_login_attempts == 0


def test_correct_password_during_lock_gets_generic_401(client, factory, locked_user, freezer):
    freezer.tick(60)
    r = login(client, EMAIL, CORRECT)
    assert r.status_code == 401
    assert r.json()["detail"] == "Invalid credentials"
    assert "access_token" not in r.json()


def test_wrong_password_during_lock_gets_the_same_401(client, locked_user, freezer):
    freezer.tick(60)
    wrong = login(client, EMAIL, "wrong")
    freezer.tick(60)
    right = login(client, EMAIL, CORRECT)
    assert (wrong.status_code, wrong.json()) == (right.status_code, right.json())
    assert right.status_code == 401


def test_correct_password_during_lock_does_not_reset_the_counter(client, factory, locked_user, freezer):
    with factory() as db:
        user = db.query(User).filter_by(email=EMAIL).one()
        user.failed_login_attempts = 4
        db.commit()
    freezer.tick(60)
    assert login(client, EMAIL, CORRECT).status_code == 401
    assert viewer(factory).failed_login_attempts == 4


def test_lock_expires_on_its_own(client, locked_user, freezer):
    freezer.tick(LOCK + timedelta(seconds=1))
    assert login(client, EMAIL, CORRECT).status_code == 200


def test_lock_still_holds_just_before_expiry(client, factory, locked_user, freezer):
    remaining = as_utc(locked_user.locked_until) - datetime.now(UTC)
    freezer.tick(remaining - timedelta(seconds=1))
    assert login(client, EMAIL, CORRECT).status_code == 401


def test_success_after_lock_clears_the_lock(client, factory, locked_user, freezer):
    freezer.tick(LOCK + timedelta(seconds=1))
    assert login(client, EMAIL, CORRECT).status_code == 200
    user = viewer(factory)
    assert user.locked_until is None
    assert user.failed_login_attempts == 0


def test_admin_reactivation_clears_lock(client, factory, locked_user, freezer):
    freezer.tick(60)
    token = login(client, "admin@local", CORRECT).json()["access_token"]
    r = client.patch(
        f"/api/v1/users/{locked_user.id}/status",
        json={"is_active": True},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert r.status_code == 200
    assert viewer(factory).locked_until is None
    freezer.tick(60)
    assert login(client, EMAIL, CORRECT).status_code == 200


def test_locked_attempt_is_audited(client, factory, locked_user, freezer):
    freezer.tick(60)
    login(client, EMAIL, CORRECT)
    with factory() as db:
        last = db.query(AuditLog).order_by(AuditLog.occurred_at.desc()).first()
        assert last.action == "auth.login.locked"
        assert last.actor_email == EMAIL


def admin_headers(client, freezer):
    freezer.tick(60)
    token = login(client, "admin@local", CORRECT).json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def test_locked_user_is_listed_as_locked_and_enabling_returns_them_to_active(client, factory, locked_user, freezer):
    headers = admin_headers(client, freezer)
    assert client.get(f"/api/v1/users/{locked_user.id}", headers=headers).json()["status"] == "locked"
    listed = client.get("/api/v1/users", headers=headers).json()["items"]
    assert {u["email"]: u["status"] for u in listed}[EMAIL] == "locked"
    r = client.patch(f"/api/v1/users/{locked_user.id}/status", json={"is_active": True}, headers=headers)
    assert r.status_code == 200 and r.json()["status"] == "active"
    assert client.get(f"/api/v1/users/{locked_user.id}", headers=headers).json()["status"] == "active"


def test_expired_lock_is_no_longer_listed_as_locked(client, factory, locked_user, freezer):
    freezer.tick(LOCK + timedelta(seconds=1))
    headers = admin_headers(client, freezer)
    assert client.get(f"/api/v1/users/{locked_user.id}", headers=headers).json()["status"] == "active"


@pytest.fixture
def verify_calls(monkeypatch):
    calls = []
    real = auth.verify_password

    def spy(plain, hashed):
        calls.append(hashed)
        return real(plain, hashed)

    monkeypatch.setattr(auth, "verify_password", spy)
    return calls


@pytest.fixture
def arm_lock_during_bcrypt(factory, monkeypatch):
    """Once armed, another attempt locks the account after a request read it, before its verdict."""
    real = auth.verify_password
    lock = {}

    def verify_then_lock(plain, hashed):
        result = real(plain, hashed)
        with factory() as other:
            user = other.query(User).filter_by(email=EMAIL).one()
            user.locked_until = datetime.now(UTC) + LOCK
            user.failed_login_attempts = 3  # a sentinel no real count would leave here
            other.commit()
            lock["until"] = as_utc(user.locked_until)
        return result

    def arm():
        monkeypatch.setattr(auth, "verify_password", verify_then_lock)
        return lock

    return arm


def last_action(factory):
    with factory() as db:
        return db.query(AuditLog).order_by(AuditLog.occurred_at.desc()).first().action


def test_correct_password_cannot_clear_a_lock_set_after_it_was_read(
    client, factory, arm_lock_during_bcrypt, freezer
):
    lock = arm_lock_during_bcrypt()
    freezer.tick(60)
    r = login(client, EMAIL, CORRECT)
    assert (r.status_code, r.json()) == (401, {"detail": "Invalid credentials"})
    user = viewer(factory)
    assert as_utc(user.locked_until) == lock["until"]
    assert user.failed_login_attempts == 3
    assert user.last_login_at is None
    assert last_action(factory) == "auth.login.locked"


def test_wrong_password_landing_on_a_fresh_lock_neither_counts_nor_extends_it(
    client, factory, arm_lock_during_bcrypt, freezer
):
    lock = arm_lock_during_bcrypt()
    freezer.tick(60)
    r = login(client, EMAIL, "wrong")
    assert (r.status_code, r.json()) == (401, {"detail": "Invalid credentials"})
    user = viewer(factory)
    assert as_utc(user.locked_until) == lock["until"]
    assert user.failed_login_attempts == 3
    assert last_action(factory) == "auth.login.locked"


# --- /auth/change-password draws on the same budget, counter and lock -------------

NEW = "BetterPass123!"
LOCKED_CHANGE = (403, {"detail": "Account temporarily locked. Try again later."})
WRONG_CURRENT = (400, {"detail": "Current password incorrect"})
THROTTLED = (429, {"detail": "Too many sign-in attempts. Try again in a minute."})


def viewer_headers(client, freezer):
    freezer.tick(60)  # a fresh per-IP minute; this sign-in is its first attempt
    r = login(client, EMAIL, CORRECT)
    assert r.status_code == 200
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def change(client, headers, current, new=NEW):
    r = client.post(
        "/api/v1/auth/change-password",
        json={"current_password": current, "new_password": new, "confirm_password": new},
        headers=headers,
    )
    return r.status_code, r.json()


def fail_change(client, freezer, headers, times):
    for _ in range(times):
        freezer.tick(60)
        assert change(client, headers, "wrong") == WRONG_CURRENT


def password_unchanged(factory):
    from app.security import verify_password

    return verify_password(CORRECT, viewer(factory).password_hash)


def budget():
    from app.config import get_settings

    return get_settings().rate_limit_login_per_min


def test_change_password_is_throttled_by_the_sign_in_budget(client, factory, freezer):
    headers = viewer_headers(client, freezer)  # spends one attempt of this minute
    for _ in range(budget() - 1):
        assert change(client, headers, "wrong") == WRONG_CURRENT
    r = client.post(
        "/api/v1/auth/change-password",
        json={"current_password": CORRECT, "new_password": NEW, "confirm_password": NEW},
        headers=headers,
    )
    assert (r.status_code, r.json()) == THROTTLED
    assert r.headers["Retry-After"] == "60"
    assert password_unchanged(factory)
    freezer.tick(60)
    assert login(client, EMAIL, "wrong").status_code == 401  # the next minute has a fresh budget


def test_wrong_current_passwords_count_toward_the_lock(client, factory, freezer):
    headers = viewer_headers(client, freezer)
    fail_change(client, freezer, headers, 9)
    assert viewer(factory).failed_login_attempts == 9
    assert viewer(factory).locked_until is None
    fail_change(client, freezer, headers, 1)
    user = viewer(factory)
    assert user.is_active is True
    assert as_utc(user.locked_until) == datetime.now(UTC) + LOCK
    assert user.failed_login_attempts == 0
    freezer.tick(60)
    assert login(client, EMAIL, CORRECT).status_code == 401  # sign-in is locked too


def test_sign_in_and_change_password_failures_share_one_counter(client, factory, freezer):
    headers = viewer_headers(client, freezer)
    fail_login(client, freezer, 5)
    fail_change(client, freezer, headers, 5)
    assert viewer(factory).locked_until is not None


def test_locked_account_cannot_change_its_password(client, factory, freezer):
    headers = viewer_headers(client, freezer)
    fail_login(client, freezer, 10)
    locked_until = viewer(factory).locked_until
    freezer.tick(60)
    assert change(client, headers, CORRECT) == LOCKED_CHANGE
    freezer.tick(60)
    assert change(client, headers, "wrong") == LOCKED_CHANGE  # same answer: no oracle
    user = viewer(factory)
    assert password_unchanged(factory)
    assert user.locked_until == locked_until  # neither extended
    assert user.failed_login_attempts == 0  # nor counted
    assert last_action(factory) == "auth.password_change_locked"


def test_change_password_works_again_once_the_lock_expires(client, factory, freezer):
    headers = viewer_headers(client, freezer)
    fail_login(client, freezer, 10)
    freezer.tick(LOCK + timedelta(seconds=1))
    assert change(client, headers, CORRECT) == (200, {"detail": "Password updated"})


def test_successful_change_resets_the_counter(client, factory, freezer):
    headers = viewer_headers(client, freezer)
    fail_change(client, freezer, headers, 4)
    freezer.tick(60)
    assert change(client, headers, CORRECT) == (200, {"detail": "Password updated"})
    assert viewer(factory).failed_login_attempts == 0


@pytest.mark.parametrize("current", [CORRECT, "wrong"])
def test_lock_landing_during_the_current_password_check_wins(
    client, factory, freezer, arm_lock_during_bcrypt, current
):
    headers = viewer_headers(client, freezer)
    lock = arm_lock_during_bcrypt()
    freezer.tick(60)
    assert change(client, headers, current) == LOCKED_CHANGE
    user = viewer(factory)
    assert password_unchanged(factory)
    assert as_utc(user.locked_until) == lock["until"]
    assert user.failed_login_attempts == 3
    assert last_action(factory) == "auth.password_change_locked"


def test_every_rejection_runs_exactly_one_bcrypt_verification(client, factory, verify_calls, freezer):
    freezer.tick(60)
    assert login(client, "nobody@local", "wrong").status_code == 401
    assert len(verify_calls) == 1
    assert verify_calls[0] == auth._DUMMY_HASH
    fail_login(client, freezer, 10)  # the tenth failure locks the account
    assert len(verify_calls) == 11
    assert verify_calls[1] != auth._DUMMY_HASH
    freezer.tick(60)
    assert login(client, EMAIL, CORRECT).status_code == 401  # locked
    assert len(verify_calls) == 12
