"""Per-IP sign-in budget: password and passkey sign-in are throttled separately."""
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api.v1 import auth, passkeys
from app.config import get_settings
from app.db import Base, get_db
from app.models.authentication import AuthenticationPolicy
from app.models.user import Role, User
from app.security import hash_password

GOOD = "ChangeMe!123"


@pytest.fixture
def client(freezer):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    factory = sessionmaker(engine)
    with factory() as db:
        db.add(User(email="admin@local", password_hash=hash_password(GOOD), roles=[Role(name="admin")]))
        # Without a policy row the method is "password" and passkey options 403 before throttling.
        db.add(AuthenticationPolicy(id=1, method="either"))
        db.commit()
    app = FastAPI()
    app.include_router(auth.router, prefix="/api/v1")
    app.include_router(passkeys.router, prefix="/api/v1")

    def database():
        with factory() as db:
            yield db

    app.dependency_overrides[get_db] = database
    with TestClient(app) as test_client:
        yield test_client
    engine.dispose()


def login(client, email, password):
    return client.post("/api/v1/auth/login", json={"email": email, "password": password})


def passkey_options(client, email):
    return client.post("/api/v1/auth/passkeys/login/options", json={"email": email})


def budget():
    return get_settings().rate_limit_login_per_min


def exhaust_password_budget(client):
    for _ in range(budget()):
        assert login(client, "admin@local", "wrong").status_code == 401


def test_sixth_password_attempt_in_a_minute_is_throttled(client):
    exhaust_password_budget(client)
    r = login(client, "admin@local", "wrong")
    assert r.status_code == 429
    assert r.headers["Retry-After"] == "60"
    assert r.json()["detail"] == "Too many sign-in attempts. Try again in a minute."


def test_unknown_emails_spend_the_same_budget(client):
    for i in range(budget()):
        assert login(client, f"nobody{i}@local", "x").status_code == 401
    assert login(client, "admin@local", GOOD).status_code == 429


def test_password_and_passkey_budgets_are_separate(client):
    exhaust_password_budget(client)
    assert login(client, "admin@local", "wrong").status_code == 429
    assert passkey_options(client, "admin@local").status_code == 200


def test_next_minute_resets_budget(client, freezer):
    exhaust_password_budget(client)
    assert login(client, "admin@local", GOOD).status_code == 429
    freezer.tick(60)
    assert login(client, "admin@local", GOOD).status_code == 200
