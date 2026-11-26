"""Real WebAuthn signatures exercise policy, ceremony binding and replay protection."""
import base64
import hashlib
import json
import uuid
from datetime import UTC, datetime, timedelta
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path

import cbor2
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api.v1 import auth, passkeys
from app.db import Base, get_db
from app.models.authentication import AuthenticationActivity, AuthenticationChallenge
from app.models.user import Role, User
from app.security import decode_token, hash_password


def b64(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode()


@pytest.fixture
def setup(monkeypatch):
    from app.services import authentication
    monkeypatch.setattr(authentication, "rp_configuration", lambda: ("localhost", "http://localhost:5173"))
    monkeypatch.setattr(passkeys, "rp_configuration", authentication.rp_configuration)
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    factory = sessionmaker(engine)
    with factory() as db:
        admin = Role(name="admin")
        viewer = Role(name="viewer")
        db.add_all([User(email="admin@test.local", password_hash=hash_password("TestPass123!"), roles=[admin]),
                    User(email="viewer@test.local", password_hash=hash_password("TestPass123!"), roles=[viewer])])
        db.commit()
    app = FastAPI()
    app.include_router(auth.router, prefix="/api/v1")
    app.include_router(passkeys.router, prefix="/api/v1")
    def database():
        with factory() as db:
            yield db
    app.dependency_overrides[get_db] = database
    with TestClient(app) as client:
        yield client, factory
    engine.dispose()


def login(client, email="admin@test.local"):
    response = client.post("/api/v1/auth/login", json={"email": email, "password": "TestPass123!"})
    assert response.status_code == 200, response.text
    return response.json()


def headers(tokens):
    return {"Authorization": "Bearer " + tokens["access_token"]}


class Authenticator:
    def __init__(self):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.credential_id = uuid.uuid4().bytes

    def credential(self, options, registration=False, origin="http://localhost:5173", counter=1, uv=True):
        client_data = json.dumps({"type": "webauthn.create" if registration else "webauthn.get",
            "challenge": options["challenge"], "origin": origin}).encode()
        flags = (0x45 if registration else 0x05) if uv else (0x41 if registration else 0x01)
        auth_data = hashlib.sha256(b"localhost").digest() + bytes([flags]) + counter.to_bytes(4, "big")
        response = {"clientDataJSON": b64(client_data)}
        if registration:
            public = self.key.public_key().public_numbers()
            cose = cbor2.dumps({1: 2, 3: -7, -1: 1, -2: public.x.to_bytes(32, "big"), -3: public.y.to_bytes(32, "big")})
            auth_data += bytes(16) + len(self.credential_id).to_bytes(2, "big") + self.credential_id + cose
            response["attestationObject"] = b64(cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": auth_data}))
        else:
            response["authenticatorData"] = b64(auth_data)
            response["signature"] = b64(self.key.sign(auth_data + hashlib.sha256(client_data).digest(), ec.ECDSA(hashes.SHA256())))
        return {"id": b64(self.credential_id), "rawId": b64(self.credential_id), "type": "public-key", "response": response}


def register(client, tokens, device=None):
    device = device or Authenticator()
    options = client.post("/api/v1/auth/passkeys/register/options", headers=headers(tokens)).json()
    response = client.post("/api/v1/auth/passkeys/register/verify", headers=headers(tokens), json={
        "challenge_id": options["challenge_id"], "credential": device.credential(options["options"], registration=True),
        "name": "Security key"})
    assert response.status_code == 201, response.text
    return device, response.json()


def passkey_login(client, device, email="admin@test.local", **kwargs):
    options = client.post("/api/v1/auth/passkeys/login/options", json={"email": email}).json()
    body = {"challenge_id": options["challenge_id"], "credential": device.credential(options["options"], **kwargs)}
    return client.post("/api/v1/auth/passkeys/login/verify", json=body), body


def test_policy_enforcement_registration_and_refresh(setup):
    client, _ = setup
    tokens = login(client)
    assert client.get("/api/v1/auth/policy").json()["method"] == "password"
    assert client.put("/api/v1/settings/authentication", headers=headers(tokens), json={"method": "passkey"}).status_code == 400
    device, key = register(client, tokens)
    assert client.put("/api/v1/settings/authentication", headers=headers(tokens), json={"method": "passkey"}).status_code == 200
    assert client.get("/api/v1/auth/me", headers=headers(tokens)).status_code == 403
    assert client.post("/api/v1/auth/refresh", json={"refresh_token": tokens["refresh_token"]}).status_code == 403
    assert client.post("/api/v1/auth/login", json={"email": "admin@test.local", "password": "TestPass123!"}).status_code == 403
    response, body = passkey_login(client, device, counter=2)
    assert response.status_code == 200, response.text
    tokens = response.json()
    assert decode_token(tokens["access_token"])["amr"] == "passkey"
    assert client.post("/api/v1/auth/passkeys/login/verify", json=body).status_code == 400
    refreshed = client.post("/api/v1/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
    assert refreshed.status_code == 200
    assert refreshed.json()["authentication_method"] == "passkey"
    assert client.delete("/api/v1/auth/passkeys/" + key["id"], headers=headers(tokens)).status_code == 400
    assert client.put("/api/v1/settings/authentication", headers=headers(tokens), json={"method": "password"}).status_code == 200
    assert client.get("/api/v1/auth/me", headers=headers(tokens)).status_code == 403


def test_enrollment_has_no_settings_access_or_refresh(setup):
    client, _ = setup
    admin = login(client)
    register(client, admin)
    client.put("/api/v1/settings/authentication", headers=headers(admin), json={"method": "passkey"})
    tokens = login(client, "viewer@test.local")
    assert tokens["enrollment_required"] and not tokens["refresh_token"]
    assert client.get("/api/v1/auth/me", headers=headers(tokens)).json()["enrollment_required"]
    assert client.get("/api/v1/settings/authentication", headers=headers(tokens)).status_code == 403
    device, _ = register(client, tokens)
    assert client.get("/api/v1/auth/passkeys", headers=headers(tokens)).status_code == 200
    assert client.post("/api/v1/auth/passkeys/register/options", headers=headers(tokens)).status_code == 403
    response, _ = passkey_login(client, device, email="viewer@test.local", counter=2)
    assert response.status_code == 200
    assert not response.json()["enrollment_required"]


def test_disabled_password_method_cannot_lock_passkey_account(setup, freezer):
    client, factory = setup
    admin = login(client)
    device, _ = register(client, admin)
    client.put("/api/v1/settings/authentication", headers=headers(admin), json={"method": "passkey"})
    for _ in range(11):
        freezer.tick(60)  # this test is about lockout, not the per-minute sign-in budget
        response = client.post("/api/v1/auth/login", json={"email": "admin@test.local", "password": "wrong"})
        assert response.status_code == 403
    with factory() as db:
        user = db.query(User).filter_by(email="admin@test.local").one()
        assert user.is_active and user.failed_login_attempts == 0
    response, _ = passkey_login(client, device, counter=2)
    assert response.status_code == 200


@pytest.mark.parametrize("invalid", ["origin", "signature", "uv", "counter", "account"])
def test_reject_invalid_proofs_and_consume_challenge(setup, invalid):
    client, _ = setup
    tokens = login(client)
    device, _ = register(client, tokens)
    client.put("/api/v1/settings/authentication", headers=headers(tokens), json={"method": "either"})
    options = client.post("/api/v1/auth/passkeys/login/options", json={"email": "viewer@test.local" if invalid == "account" else "admin@test.local"}).json()
    proof = device.credential(options["options"], origin="https://evil.example" if invalid == "origin" else "http://localhost:5173",
                              uv=invalid != "uv", counter=1 if invalid == "counter" else 2)
    if invalid == "signature":
        proof["response"]["signature"] = b64(bytes(64))
    body = {"challenge_id": options["challenge_id"], "credential": proof}
    assert client.post("/api/v1/auth/passkeys/login/verify", json=body).status_code == 401
    assert client.post("/api/v1/auth/passkeys/login/verify", json=body).status_code == 400


def test_expired_registration_and_ownership(setup):
    client, factory = setup
    admin = login(client)
    viewer = login(client, "viewer@test.local")
    _, key = register(client, admin)
    assert client.delete("/api/v1/auth/passkeys/" + key["id"], headers=headers(viewer)).status_code == 404
    assert client.put("/api/v1/settings/authentication", headers=headers(viewer), json={"method": "either"}).status_code == 403
    options = client.post("/api/v1/auth/passkeys/register/options", headers=headers(admin)).json()
    with factory() as db:
        row = db.get(AuthenticationChallenge, uuid.UUID(options["challenge_id"]))
        row.expires_at = datetime.now(UTC) - timedelta(seconds=1)
        db.commit()
    body = {"challenge_id": options["challenge_id"], "credential": {}}
    assert client.post("/api/v1/auth/passkeys/register/verify", headers=headers(admin), json=body).status_code == 400


def test_origin_configuration_fails_closed(monkeypatch):
    from app.config import Settings
    from app.services import authentication
    monkeypatch.setattr(authentication, "get_settings", lambda: Settings(_env_file=None, APP_ENV="production"))
    from fastapi import HTTPException
    with pytest.raises(HTTPException) as error:
        authentication.rp_configuration()
    assert error.value.status_code == 503


def test_unknown_accounts_are_rate_limited_across_requests(setup):
    client, factory = setup
    admin = login(client)
    client.put("/api/v1/settings/authentication", headers=headers(admin), json={"method": "either"})
    from app.config import get_settings
    for index in range(get_settings().rate_limit_login_per_min):
        response = client.post("/api/v1/auth/passkeys/login/options", json={"email": f"unknown{index}@test.local"})
        assert response.status_code == 200
    response = client.post("/api/v1/auth/passkeys/login/options", json={"email": "another@test.local"})
    assert response.status_code == 429
    assert response.headers["retry-after"] == "60"
    with factory() as db:
        assert db.query(AuthenticationChallenge).count() == get_settings().rate_limit_login_per_min


def test_activity_retention_policy_defaults_to_90_and_rejects_invalid_values(setup):
    client, _ = setup
    tokens = login(client)

    assert client.get("/api/v1/settings/authentication", headers=headers(tokens)).json()["activity_retention_days"] == 90
    invalid = client.put("/api/v1/settings/authentication", headers=headers(tokens), json={
        "method": "password", "activity_retention_days": 0,
    })
    assert invalid.status_code == 422

    updated = client.put("/api/v1/settings/authentication", headers=headers(tokens), json={
        "method": "password", "activity_retention_days": 91,
    })
    assert updated.status_code == 200
    assert updated.json()["activity_retention_days"] == 91


def test_activity_skips_the_first_environment_and_flags_a_changed_one(setup):
    client, _ = setup
    first = client.post("/api/v1/auth/login", headers={"user-agent": "Chrome/120 macOS"}, json={
        "email": "admin@test.local", "password": "TestPass123!",
    })
    assert first.status_code == 200
    assert client.post("/api/v1/auth/login", headers={"user-agent": "Chrome/120 macOS"}, json={
        "email": "admin@test.local", "password": "TestPass123!",
    }).status_code == 200
    assert client.post("/api/v1/auth/login", headers={"user-agent": "Firefox/120 Linux"}, json={
        "email": "admin@test.local", "password": "TestPass123!",
    }).status_code == 200

    activities = client.get("/api/v1/auth/activity", headers=headers(first.json())).json()
    assert len(activities["items"]) == 3
    assert sum(row["new_environment"] for row in activities["items"]) == 1
    assert next(row for row in activities["items"] if row["browser"] == "Firefox")["new_environment"] is True
    assert all("environment_hash" not in row and "ip" not in row and "user_agent" not in row for row in activities["items"])


def test_activity_is_private_and_passkey_sign_ins_are_recorded(setup):
    client, _ = setup
    admin = login(client)
    viewer = login(client, "viewer@test.local")
    device, key = register(client, admin)
    client.put("/api/v1/settings/authentication", headers=headers(admin), json={"method": "either"})
    response, _ = passkey_login(client, device, counter=2)
    assert response.status_code == 200

    activities = client.get("/api/v1/auth/activity", headers=headers(response.json())).json()
    passkey_activity = next(row for row in activities["items"] if row["method"] == "passkey")
    assert passkey_activity["passkey_name"] == key["name"]
    viewer_activities = client.get("/api/v1/auth/activity", headers=headers(viewer)).json()
    assert viewer_activities["total"] == 1


def test_activity_endpoint_hides_events_past_the_retention_period(setup):
    client, factory = setup
    tokens = login(client)
    assert client.put("/api/v1/settings/authentication", headers=headers(tokens), json={
        "method": "password", "activity_retention_days": 1,
    }).status_code == 200
    with factory() as db:
        activity = db.query(AuthenticationActivity).one()
        activity.occurred_at = datetime.now(UTC) - timedelta(days=2)
        db.commit()

    assert client.get("/api/v1/auth/activity", headers=headers(tokens)).json()["total"] == 0


def test_activity_cleanup_deletes_rows_past_the_retention_period(setup):
    client, factory = setup
    login(client)
    with factory() as db:
        activity = db.query(AuthenticationActivity).one()
        activity.occurred_at = datetime.now(UTC) - timedelta(days=91)
        db.commit()
        from app.services.authentication import purge_expired_authentication_activities
        assert purge_expired_authentication_activities(db) == 1
        assert db.query(AuthenticationActivity).count() == 0


def test_activity_migration_assigns_an_occurrence_default(monkeypatch):
    path = Path(__file__).parents[1] / "alembic" / "versions" / "0015_authentication_activity.py"
    spec = spec_from_file_location("authentication_activity_migration", path)
    assert spec and spec.loader
    migration = module_from_spec(spec)
    spec.loader.exec_module(migration)
    created = {}

    class Operations:
        def add_column(self, *args):
            return None

        def create_check_constraint(self, *args):
            return None

        def create_table(self, name, *columns):
            created[name] = columns

        def create_index(self, *args):
            return None

    monkeypatch.setattr(migration, "op", Operations())
    migration.upgrade()

    occurred_at = next(column for column in created["authentication_activities"] if column.name == "occurred_at")
    assert occurred_at.server_default is not None


def load_authentication_migration(filename, connection):
    from alembic.migration import MigrationContext
    from alembic.operations import Operations

    path = Path(__file__).parents[1] / "alembic" / "versions" / filename
    spec = spec_from_file_location(filename, path)
    migration = module_from_spec(spec)
    spec.loader.exec_module(migration)
    migration.op = Operations(MigrationContext.configure(connection))
    return migration


def create_migrated_passkeys(connection, *, legacy=False):
    import sqlalchemy as sa

    connection.exec_driver_sql("CREATE TABLE users (id VARCHAR(36) PRIMARY KEY)")
    migration = load_authentication_migration("0014_passkey_authentication.py", connection)
    if legacy:
        # Model the schema shipped before the default fix, using real migration DDL.
        original_create = migration.op.create_table

        def without_default(name, *columns, **kwargs):
            if name == "passkeys":
                for column in columns:
                    if isinstance(column, sa.Column) and column.name == "created_at":
                        column.server_default = None
            return original_create(name, *columns, **kwargs)

        migration.op.create_table = without_default
    migration.upgrade()


def insert_migrated_passkey(connection):
    from app.models.authentication import Passkey

    with sessionmaker(bind=connection)() as db:
        key = Passkey(user_id=uuid.uuid4(), credential_id=uuid.uuid4().bytes,
                      public_key=b"public-key", sign_count=0, name="Migration key")
        db.add(key)
        db.flush()
        assert isinstance(key.created_at, datetime)
        db.commit()


def test_passkey_fresh_migration_supports_orm_registration():
    with create_engine("sqlite://").begin() as connection:
        create_migrated_passkeys(connection)
        insert_migrated_passkey(connection)


@pytest.mark.parametrize("foreign_keys", [False, True])
def test_passkey_repair_preserves_activity_and_guards_sqlite_foreign_keys(foreign_keys):
    from sqlalchemy import inspect
    from sqlalchemy.exc import IntegrityError

    with create_engine("sqlite://").begin() as connection:
        connection.exec_driver_sql(f"PRAGMA foreign_keys = {int(foreign_keys)}")
        create_migrated_passkeys(connection, legacy=True)
        connection.exec_driver_sql("INSERT INTO users VALUES ('user')")
        connection.exec_driver_sql("INSERT INTO passkeys (id,user_id,credential_id,public_key,sign_count,name,created_at) "
                                   "VALUES ('key','user',X'01',X'02',0,'Existing',CURRENT_TIMESTAMP)")
        connection.exec_driver_sql("CREATE TABLE authentication_activities (id TEXT PRIMARY KEY, "
                                   "passkey_id TEXT REFERENCES passkeys(id) ON DELETE SET NULL)")
        connection.exec_driver_sql("INSERT INTO authentication_activities VALUES ('activity','key')")
        migration = load_authentication_migration("0017_passkey_created_at_default.py", connection)
        if foreign_keys:
            with pytest.raises(RuntimeError, match="foreign_keys"):
                migration.upgrade()
        else:
            migration.upgrade()
            assert inspect(connection).get_columns("passkeys")[6]["default"] is not None
            insert_migrated_passkey(connection)
            migration.downgrade()
        columns = {column["name"]: column for column in inspect(connection).get_columns("passkeys")}
        assert columns["created_at"]["default"] is None
        assert connection.exec_driver_sql("SELECT passkey_id FROM authentication_activities WHERE id='activity'").scalar_one() == "key"
        assert connection.exec_driver_sql("SELECT name FROM passkeys WHERE id='key'").scalar_one() == "Existing"
        assert not inspect(connection).has_table("_alembic_tmp_passkeys")
        with pytest.raises(IntegrityError, match="created_at"):
            connection.exec_driver_sql("INSERT INTO passkeys (id,user_id,credential_id,public_key,sign_count,name) "
                                       "VALUES ('missing','user',X'03',X'04',0,'Missing timestamp')")
