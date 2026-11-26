"""PostgreSQL proof that concurrent wrong passwords cannot outrun the 15-minute lock.

Each attempt runs in its own thread, session, client and client IP, so the
per-IP budget never interferes. A barrier holds every request after it has
read the account and checked the password, so all of them race for the write.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import subprocess
import sys
import threading
import time
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, delete, func, select
from sqlalchemy.engine import make_url
from sqlalchemy.orm import sessionmaker

import app.models  # noqa: F401
from app.api.v1 import auth
from app.config import get_settings
from app.db import get_db
from app.models.audit import AuditLog
from app.models.authentication import AuthenticationRateLimit
from app.models.user import User
from app.security import create_access_token, hash_password

URL_ENV = "LIFECYCLE_BACKFILL_TEST_DATABASE_URL"
EXPECTED_DATABASE = "lifecycle_backfill_test"
BACKEND_DIR = Path(__file__).resolve().parents[1]
CORRECT = "ChangeMe!123"
ATTEMPTS = 12  # more than the ten failures the lock allows
WAIT = 60
LOCK = timedelta(minutes=15)
LOCKED_DETAIL = "Account temporarily locked. Try again later."


@pytest.fixture(scope="module")
def postgres_url():
    url = os.environ.get(URL_ENV)
    if not url:
        pytest.skip(f"set {URL_ENV} to run PostgreSQL lockout concurrency coverage")
    parsed = make_url(url)
    if parsed.get_backend_name() != "postgresql" or parsed.database != EXPECTED_DATABASE:
        pytest.fail(f"{URL_ENV} must target disposable database {EXPECTED_DATABASE!r}")
    subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=BACKEND_DIR,
        env=os.environ | {"APP_ENV": "test", "DATABASE_URL": url},
        check=True,
        capture_output=True,
        text=True,
    )
    return url


@pytest.fixture
def factory(postgres_url):
    engine = create_engine(postgres_url, pool_size=ATTEMPTS + 4, max_overflow=0)
    yield sessionmaker(bind=engine)
    engine.dispose()


@pytest.fixture
def account(factory):
    """One fresh user; teardown removes it and every row these requests wrote."""
    tag = uuid.uuid4()
    email = f"lockout-{tag.hex[:12]}@pg.local"
    # Addresses unique to this run, so cleanup never touches another test's budget.
    ips = [f"10.{tag.bytes[0]}.{tag.bytes[1]}.{i + 1}" for i in range(ATTEMPTS + 1)]
    with factory() as db:
        user = User(email=email, password_hash=hash_password(CORRECT))
        db.add(user)
        db.commit()
        user_id = user.id
    first_window = int(time.time()) // 60
    state = {"id": user_id, "email": email, "ips": ips, "first_window": first_window}
    yield state
    keys = _rate_limit_keys(ips, range(first_window, int(time.time()) // 60 + 1))
    with factory() as db:
        db.execute(delete(AuthenticationRateLimit).where(AuthenticationRateLimit.key.in_(keys)))
        db.execute(delete(AuditLog).where(AuditLog.actor_email == email))
        db.execute(delete(User).where(User.id == user_id))
        db.commit()


def _rate_limit_keys(ips, windows):
    secret = get_settings().secret_key.encode()
    return [
        hmac.new(secret, f"password:{ip}:{window}".encode(), hashlib.sha256).hexdigest()
        for ip in ips
        for window in windows
    ]


@pytest.fixture
def app(factory):
    application = FastAPI()
    application.include_router(auth.router, prefix="/api/v1")

    def database():
        with factory() as db:
            yield db

    application.dependency_overrides[get_db] = database
    return application


@pytest.fixture
def race_after_verify(monkeypatch):
    """Hold the first ATTEMPTS requests after their bcrypt check until all have done it."""
    barrier = threading.Barrier(ATTEMPTS, timeout=WAIT)
    calls = iter(range(ATTEMPTS))
    calls_lock = threading.Lock()
    real = auth.verify_password

    def verify_then_wait(plain, hashed):
        result = real(plain, hashed)
        with calls_lock:
            racing = next(calls, None) is not None
        if racing:
            barrier.wait()
        return result

    monkeypatch.setattr(auth, "verify_password", verify_then_wait)


def _concurrently(app, ips, send):
    responses: list = [None] * len(ips)
    errors: list[BaseException] = []

    def run(index, ip):
        try:
            responses[index] = send(TestClient(app, client=(ip, 50000)))
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=run, args=(i, ip)) for i, ip in enumerate(ips)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(WAIT * 2)
    assert not any(thread.is_alive() for thread in threads)
    assert errors == []
    return responses


def _user(factory, user_id):
    with factory() as db:
        user = db.get(User, user_id)
        db.expunge(user)
        return user


def _audit_counts(factory, email):
    with factory() as db:
        rows = db.execute(
            select(AuditLog.action, func.count())
            .where(AuditLog.actor_email == email)
            .group_by(AuditLog.action)
        ).all()
    return dict(rows)


def _assert_locked_once(factory, account, started):
    user = _user(factory, account["id"])
    assert user.is_active is True
    assert user.failed_login_attempts == 0
    assert user.locked_until is not None
    assert started + LOCK <= user.locked_until <= datetime.now(UTC) + LOCK


def _assert_budget_rows_found(factory, account):
    # Proves the teardown's key derivation matches the throttle's, so cleanup is complete.
    keys = _rate_limit_keys(
        account["ips"], range(account["first_window"], int(time.time()) // 60 + 1)
    )
    with factory() as db:
        found = db.scalar(
            select(func.count()).where(AuthenticationRateLimit.key.in_(keys))
        )
    assert found >= ATTEMPTS


@pytest.mark.integration
def test_concurrent_wrong_passwords_lock_the_account(app, factory, account, race_after_verify):
    started = datetime.now(UTC)
    responses = _concurrently(
        app,
        account["ips"][:ATTEMPTS],
        lambda c: c.post(
            "/api/v1/auth/login", json={"email": account["email"], "password": "wrong"}
        ),
    )

    assert [(r.status_code, r.json()) for r in responses] == [
        (401, {"detail": "Invalid credentials"})
    ] * ATTEMPTS
    _assert_locked_once(factory, account, started)
    # Exactly ten failures counted; the rest landed on the lock and neither counted nor extended it.
    assert _audit_counts(factory, account["email"]) == {
        "auth.login.failed": 10,
        "auth.login.locked": ATTEMPTS - 10,
    }
    _assert_budget_rows_found(factory, account)

    # The lock holds: the correct password from a fresh address is refused.
    fresh = TestClient(app, client=(account["ips"][ATTEMPTS], 50000))
    r = fresh.post(
        "/api/v1/auth/login", json={"email": account["email"], "password": CORRECT}
    )
    assert (r.status_code, r.json()) == (401, {"detail": "Invalid credentials"})


@pytest.mark.integration
def test_concurrent_wrong_current_passwords_lock_the_account(
    app, factory, account, race_after_verify
):
    token = create_access_token(
        str(account["id"]), [], {"amr": "password", "enrollment_required": False}
    )
    started = datetime.now(UTC)
    responses = _concurrently(
        app,
        account["ips"][:ATTEMPTS],
        lambda c: c.post(
            "/api/v1/auth/change-password",
            json={
                "current_password": "wrong",
                "new_password": "BetterPass123!",
                "confirm_password": "BetterPass123!",
            },
            headers={"Authorization": f"Bearer {token}"},
        ),
    )

    outcomes = sorted((r.status_code, r.json()["detail"]) for r in responses)
    assert outcomes == sorted(
        [(400, "Current password incorrect")] * 10 + [(403, LOCKED_DETAIL)] * (ATTEMPTS - 10)
    )
    _assert_locked_once(factory, account, started)
    assert _audit_counts(factory, account["email"]) == {
        "auth.password_change_failed": 10,
        "auth.password_change_locked": ATTEMPTS - 10,
    }
    _assert_budget_rows_found(factory, account)


@pytest.mark.integration
def test_correct_password_cannot_clear_a_lock_set_after_it_was_read(
    app, factory, account, monkeypatch
):
    """A lock committed between the account read and the verdict wins."""
    real = auth.verify_password
    lock_until = datetime.now(UTC) + LOCK

    def lock_lands_during_bcrypt(plain, hashed):
        result = real(plain, hashed)
        with factory() as other:
            row = other.get(User, account["id"])
            row.locked_until = lock_until
            row.failed_login_attempts = 0
            other.commit()
        return result

    monkeypatch.setattr(auth, "verify_password", lock_lands_during_bcrypt)
    client = TestClient(app, client=(account["ips"][0], 50000))
    r = client.post("/api/v1/auth/login", json={"email": account["email"], "password": CORRECT})

    assert (r.status_code, r.json()) == (401, {"detail": "Invalid credentials"})
    user = _user(factory, account["id"])
    assert user.locked_until == lock_until
    assert user.last_login_at is None
    assert _audit_counts(factory, account["email"]) == {"auth.login.locked": 1}
