"""Integration tests for the FastAPI application.

Uses an in-memory SQLite database via SQLAlchemy so no external Postgres
instance is required in CI. Celery tasks are mocked to execute synchronously.
"""
from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.collectors.base import CollectionResult, NormalizedAccount, ProbeResult, Target
from app.collectors.rhel import RHELCollector
from app.config import Settings
from app.db import Base, get_db
from app.main import app
from app.models.user import Role, User
from app.models.account import Account
from app.models.asset import Asset
from app.models.audit import AuditLog
from app.models.account_lifecycle import AccountLifecycleEvent, ExpectedAccountRule
from app.models.connector import Connector, Credential
from app.models.enums import AuthSource, EnabledStatus, EventDisposition, EventRisk, InteractiveStatus, LifecycleEventType, Platform, PrincipalType, PrivilegeClass, ConnectorKind, VaultBackend
from app.models.finding import PrivilegeFinding
from app.models.rule import ClassificationRule
from app.rules_engine.builtin_rules import BUILTIN_RULES
from app.security import hash_password

# ---------------------------------------------------------------------------
# SQLite test DB
# ---------------------------------------------------------------------------

TEST_DB_URL = "sqlite:///./test_adpct.db"

_engine = create_engine(TEST_DB_URL, connect_args={"check_same_thread": False})
TestSessionLocal = sessionmaker(bind=_engine, autocommit=False, autoflush=False)


def override_get_db():
    session = TestSessionLocal()
    try:
        yield session
    finally:
        session.close()


app.dependency_overrides[get_db] = override_get_db


def _startup_settings(**overrides):
    values = {
        "APP_ENV": "production",
        "APP_SECRET_KEY": "x" * 64,
        "COLLECTOR_MODE": "live",
        "DATABASE_URL": "postgresql+psycopg://adpct:adpct@postgres:5432/adpct",
        "DEMO_MODE": False,
        "DEMO_SEED_ENABLED": False,
    }
    values.update(overrides)
    return Settings(_env_file=None, **values)


@pytest.fixture(scope="session", autouse=True)
def create_tables():
    Base.metadata.create_all(bind=_engine)
    yield
    Base.metadata.drop_all(bind=_engine)
    import os
    if os.path.exists("test_adpct.db"):
        os.remove("test_adpct.db")


@pytest.fixture(scope="session")
def _seed_db():
    with TestSessionLocal() as db:
        admin_role = Role(name="admin", description="Admin")
        viewer_role = Role(name="viewer", description="Viewer")
        operator_role = Role(name="operator", description="Operator")
        analyst_role = Role(name="security_analyst", description="Analyst")
        auditor_role = Role(name="auditor", description="Auditor")
        db.add_all([admin_role, viewer_role, operator_role, analyst_role, auditor_role])
        db.flush()

        admin_user = User(
            email="admin@test.local",
            password_hash=hash_password("TestPass123!"),
            roles=[admin_role],
            must_change_password=False,
        )
        viewer_user = User(
            email="viewer@test.local",
            password_hash=hash_password("TestPass123!"),
            roles=[viewer_role],
            must_change_password=False,
        )
        auditor_user = User(
            email="auditor@test.local",
            password_hash=hash_password("TestPass123!"),
            roles=[auditor_role],
            must_change_password=False,
        )
        analyst_user = User(
            email="analyst@test.local",
            password_hash=hash_password("TestPass123!"),
            roles=[analyst_role],
            must_change_password=False,
        )
        db.add_all([admin_user, viewer_user, auditor_user, analyst_user])
        db.flush()

        asset = Asset(
            hostname="test-rhel-01.local",
            ip_address="192.168.1.10",
            platform=Platform.rhel,
            environment="test",
        )
        db.add(asset)
        db.flush()

        for rd in BUILTIN_RULES[:5]:
            db.add(ClassificationRule(**rd))
        db.commit()
        return {"admin_email": "admin@test.local", "viewer_email": "viewer@test.local", "auditor_email": "auditor@test.local", "analyst_email": "analyst@test.local", "asset_id": str(asset.id)}


@pytest.fixture
def client(_seed_db):
    return TestClient(app)


@pytest.fixture
def admin_token(client, _seed_db):
    r = client.post("/api/v1/auth/login", json={"email": _seed_db["admin_email"], "password": "TestPass123!"})
    assert r.status_code == 200
    return r.json()["access_token"]


@pytest.fixture
def viewer_token(client, _seed_db):
    r = client.post("/api/v1/auth/login", json={"email": _seed_db["viewer_email"], "password": "TestPass123!"})
    assert r.status_code == 200
    return r.json()["access_token"]


@pytest.fixture
def auditor_token(client, _seed_db):
    r = client.post("/api/v1/auth/login", json={"email": _seed_db["auditor_email"], "password": "TestPass123!"})
    assert r.status_code == 200
    return r.json()["access_token"]


@pytest.fixture
def analyst_token(client, _seed_db):
    r = client.post("/api/v1/auth/login", json={"email": _seed_db["analyst_email"], "password": "TestPass123!"})
    assert r.status_code == 200
    return r.json()["access_token"]


# ---------------------------------------------------------------------------
# Auth tests
# ---------------------------------------------------------------------------

class TestAuth:
    def test_login_success(self, client, _seed_db):
        r = client.post("/api/v1/auth/login", json={"email": _seed_db["admin_email"], "password": "TestPass123!"})
        assert r.status_code == 200
        data = r.json()
        assert "access_token" in data
        assert "refresh_token" in data

    def test_login_wrong_password(self, client, _seed_db):
        r = client.post("/api/v1/auth/login", json={"email": _seed_db["admin_email"], "password": "WRONG"})
        assert r.status_code == 401

    def test_me_requires_auth(self, client):
        r = client.get("/api/v1/auth/me")
        assert r.status_code == 401

    def test_me_with_token(self, client, admin_token):
        r = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {admin_token}"})
        assert r.status_code == 200
        assert r.json()["email"] == "admin@test.local"
        assert "admin" in r.json()["roles"]

    def test_refresh_token(self, client, _seed_db):
        r = client.post("/api/v1/auth/login", json={"email": _seed_db["admin_email"], "password": "TestPass123!"})
        refresh = r.json()["refresh_token"]
        r2 = client.post("/api/v1/auth/refresh", json={"refresh_token": refresh})
        assert r2.status_code == 200
        assert "access_token" in r2.json()

    def test_user_can_change_password_with_correct_current_password(self, client, admin_token):
        created = client.post(
            "/api/v1/users",
            json={
                "username": "changepw",
                "display_name": "Change Password",
                "email": "changepw@example.com",
                "role": "viewer",
                "temporary_password": "TempPass123!",
                "must_change_password": False,
                "is_active": True,
            },
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert created.status_code == 201
        login = client.post("/api/v1/auth/login", json={"email": "changepw@example.com", "password": "TempPass123!"})
        token = login.json()["access_token"]
        r = client.post(
            "/api/v1/auth/change-password",
            json={"current_password": "TempPass123!", "new_password": "BetterPass123!", "confirm_password": "BetterPass123!"},
            headers={"Authorization": f"Bearer {token}"},
        )
        assert r.status_code == 200

    def test_user_cannot_change_password_with_wrong_current_password(self, client, viewer_token):
        r = client.post(
            "/api/v1/auth/change-password",
            json={"current_password": "wrong", "new_password": "ViewerBetter123!", "confirm_password": "ViewerBetter123!"},
            headers={"Authorization": f"Bearer {viewer_token}"},
        )
        assert r.status_code == 400

    def test_weak_password_is_rejected(self, client, viewer_token):
        r = client.post(
            "/api/v1/auth/change-password",
            json={"current_password": "TestPass123!", "new_password": "weakpassword", "confirm_password": "weakpassword"},
            headers={"Authorization": f"Bearer {viewer_token}"},
        )
        assert r.status_code == 400


class TestAccountInventoryProfile:
    def test_production_seed_includes_canonical_detection_profiles(self):
        from app.seed import SCAN_PROFILES

        seeded = {profile["name"]: profile for profile in SCAN_PROFILES}
        assert seeded["Full Scan"]["platforms"] == []
        assert seeded["Full Scan"].get("probe_selection") is None
        assert seeded["Account Inventory"]["probe_selection"] == {
            "probes": [
                "getent_passwd",
                "lsuser",
                "passwd",
                "get_localusers",
                "get_localgroups_members",
                "services_runas",
                "scheduled_tasks_runas",
                "dba_users",
                "server_principals",
                "databases",
                "db_users_roles",
                "mysql_users",
                "pg_roles",
                "usersInfo",
                "acl_list",
            ]
        }

    def test_seed_defaults_creates_account_inventory_profile(self, client, admin_token):
        headers = {"Authorization": f"Bearer {admin_token}"}
        client.post("/api/v1/scan-profiles/seed-defaults", headers=headers)
        client.post("/api/v1/scan-profiles/seed-defaults", headers=headers)
        r = client.get("/api/v1/scan-profiles", headers=headers)
        assert r.status_code == 200
        names = [p["name"] for p in r.json()["items"]]
        assert names.count("Account Inventory") == 1

    def test_account_inventory_profile_is_narrowed_to_account_probes(
        self, client, admin_token
    ):
        headers = {"Authorization": f"Bearer {admin_token}"}
        client.post("/api/v1/scan-profiles/seed-defaults", headers=headers)
        r = client.get("/api/v1/scan-profiles", headers=headers)
        profile = next(p for p in r.json()["items"] if p["name"] == "Account Inventory")
        assert profile["description"] == (
            "Account enumeration only — cheap enough to run hourly for fast "
            "new-account detection"
        )
        assert profile["probe_selection"] == {
            "probes": [
                "getent_passwd",
                "lsuser",
                "passwd",
                "get_localusers",
                "get_localgroups_members",
                "services_runas",
                "scheduled_tasks_runas",
                "dba_users",
                "server_principals",
                "databases",
                "db_users_roles",
                "mysql_users",
                "pg_roles",
                "usersInfo",
                "acl_list",
            ]
        }
        full_scan = next(p for p in r.json()["items"] if p["name"] == "Full Scan")
        assert full_scan["probe_selection"] is None

    def test_account_inventory_selection_is_authoritative_for_every_collector(
        self, client, admin_token
    ):
        from app.collectors import COLLECTOR_REGISTRY, get_collector
        from app.services.lifecycle import enumeration_is_authoritative

        headers = {"Authorization": f"Bearer {admin_token}"}
        client.post("/api/v1/scan-profiles/seed-defaults", headers=headers)
        r = client.get("/api/v1/scan-profiles", headers=headers)
        profile = next(p for p in r.json()["items"] if p["name"] == "Account Inventory")
        for platform in COLLECTOR_REGISTRY:
            collector = get_collector(platform)
            assert enumeration_is_authoritative(
                profile["probe_selection"], collector.account_enumeration_probes
            ) is True

        missing_linux_probe = {
            "probes": [
                probe
                for probe in profile["probe_selection"]["probes"]
                if probe != "getent_passwd"
            ]
        }
        assert enumeration_is_authoritative(
            missing_linux_probe,
            get_collector(Platform.rhel).account_enumeration_probes,
        ) is False

    def test_profile_saved_through_api_stores_current_probe_names(self, client, admin_token):
        """R9: a profile written after the rename never persists legacy keys."""
        from app.models.job import ScanProfile

        def stored(profile_id):
            with TestSessionLocal() as db:
                return db.get(ScanProfile, uuid.UUID(profile_id)).probe_selection

        headers = {"Authorization": f"Bearer {admin_token}"}
        payload = {
            "name": "Legacy Inventory",
            "platforms": [],
            "mode": "safe",
            "probe_selection": {"probes": ["getent_passwd", "server_logins", "list_users"]},
        }
        canonical = {
            "probes": ["getent_passwd", "server_principals", "databases", "db_users_roles", "usersInfo"]
        }

        created = client.post("/api/v1/scan-profiles", json=payload, headers=headers)
        assert created.status_code == 201, created.text
        assert created.json()["probe_selection"] == canonical
        profile_id = created.json()["id"]
        assert stored(profile_id) == canonical

        updated = client.put(
            f"/api/v1/scan-profiles/{profile_id}",
            json={**payload, "probe_selection": {"probes": ["list_users", "usersInfo"]}},
            headers=headers,
        )
        assert updated.status_code == 200, updated.text
        assert updated.json()["probe_selection"] == {"probes": ["usersInfo"]}
        assert stored(profile_id) == {"probes": ["usersInfo"]}


class TestUserManagement:
    def test_admin_can_create_assign_disable_and_reset_user(self, client, admin_token):
        created = client.post(
            "/api/v1/users",
            json={
                "username": "operator1",
                "display_name": "Operator One",
                "email": "operator1@example.com",
                "role": "operator",
                "temporary_password": "TempPass123!",
                "must_change_password": True,
                "is_active": True,
            },
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert created.status_code == 201
        user_id = created.json()["id"]

        role = client.patch(
            f"/api/v1/users/{user_id}/role",
            json={"role": "auditor"},
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert role.status_code == 200
        assert role.json()["roles"] == ["auditor"]

        disabled = client.patch(
            f"/api/v1/users/{user_id}/status",
            json={"is_active": False},
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert disabled.status_code == 200
        assert disabled.json()["status"] == "disabled"

        reset = client.post(
            f"/api/v1/users/{user_id}/reset-password",
            json={"temporary_password": "ResetPass123!", "must_change_password": True},
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert reset.status_code == 200

    def test_operator_cannot_access_user_management_api(self, client, viewer_token):
        r = client.get("/api/v1/users", headers={"Authorization": f"Bearer {viewer_token}"})
        assert r.status_code == 403
        with TestSessionLocal() as db:
            assert db.query(AuditLog).filter(AuditLog.action == "auth.unauthorized").count() >= 1

    def test_must_change_password_blocks_normal_application_access(self, client, admin_token):
        created = client.post(
            "/api/v1/users",
            json={
                "username": "mustchange",
                "display_name": "Must Change",
                "email": "mustchange@example.com",
                "role": "viewer",
                "temporary_password": "TempPass123!",
                "must_change_password": True,
                "is_active": True,
            },
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert created.status_code == 201
        login = client.post("/api/v1/auth/login", json={"email": "mustchange@example.com", "password": "TempPass123!"})
        token = login.json()["access_token"]
        blocked = client.get("/api/v1/assets", headers={"Authorization": f"Bearer {token}"})
        assert blocked.status_code == 403

    def test_disabled_user_cannot_login(self, client, admin_token):
        created = client.post(
            "/api/v1/users",
            json={
                "username": "disabled1",
                "display_name": "Disabled User",
                "email": "disabled1@example.com",
                "role": "viewer",
                "temporary_password": "TempPass123!",
                "must_change_password": False,
                "is_active": False,
            },
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert created.status_code == 201
        login = client.post("/api/v1/auth/login", json={"email": "disabled1@example.com", "password": "TempPass123!"})
        assert login.status_code in {401, 403}

    def test_unauthenticated_user_cannot_access_protected_api(self, client):
        r = client.get("/api/v1/users")
        assert r.status_code == 401

    def test_auditor_and_viewer_cannot_launch_scan(self, client, auditor_token, viewer_token):
        body = {"scan_type": "basic_discovery", "selected_platforms": ["rhel"], "all_enabled": True, "credential_mode": "none"}
        assert client.post("/api/v1/scans", json=body, headers={"Authorization": f"Bearer {auditor_token}"}).status_code == 403
        assert client.post("/api/v1/scans", json=body, headers={"Authorization": f"Bearer {viewer_token}"}).status_code == 403


# ---------------------------------------------------------------------------
# Assets tests
# ---------------------------------------------------------------------------

class TestAssets:
    def test_list_requires_auth(self, client):
        r = client.get("/api/v1/assets")
        assert r.status_code == 401

    def test_list_assets(self, client, viewer_token):
        r = client.get("/api/v1/assets", headers={"Authorization": f"Bearer {viewer_token}"})
        assert r.status_code == 200
        assert "items" in r.json()
        assert r.json()["total"] >= 1

    def test_create_asset(self, client, admin_token):
        r = client.post(
            "/api/v1/assets",
            json={"hostname": "new-rhel-01.test", "platform": "rhel", "environment": "test"},
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert r.status_code == 201
        assert r.json()["hostname"] == "new-rhel-01.test"

    def test_create_asset_viewer_forbidden(self, client, viewer_token):
        r = client.post(
            "/api/v1/assets",
            json={"hostname": "no-perm.test", "platform": "rhel"},
            headers={"Authorization": f"Bearer {viewer_token}"},
        )
        assert r.status_code == 403

    def test_get_asset(self, client, admin_token, _seed_db):
        r = client.get(f"/api/v1/assets/{_seed_db['asset_id']}", headers={"Authorization": f"Bearer {admin_token}"})
        assert r.status_code == 200
        assert r.json()["id"] == _seed_db["asset_id"]

    def test_search_assets_by_ip_and_owner(self, client, admin_token):
        with TestSessionLocal() as db:
            db.add(
                Asset(
                    hostname="search-target.local",
                    ip_address="203.0.113.42",
                    platform=Platform.rhel,
                    owner="Identity Operations",
                    environment="prod",
                )
            )
            db.commit()

        by_ip = client.get("/api/v1/assets?search=203.0.113.42", headers={"Authorization": f"Bearer {admin_token}"})
        assert by_ip.status_code == 200
        assert any(item["hostname"] == "search-target.local" for item in by_ip.json()["items"])

        by_owner = client.get("/api/v1/assets?search=Identity", headers={"Authorization": f"Bearer {admin_token}"})
        assert by_owner.status_code == 200
        assert any(item["hostname"] == "search-target.local" for item in by_owner.json()["items"])

    def test_download_asset_import_template(self, client, admin_token):
        from io import BytesIO
        from openpyxl import load_workbook

        r = client.get(
            "/api/v1/assets/import/template/excel",
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert r.status_code == 200
        assert r.headers["content-type"] == "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
        wb = load_workbook(BytesIO(r.content))
        assert wb.sheetnames == ["Assets", "Instructions"]
        headers = [cell.value for cell in wb["Assets"][1]]
        assert headers[:2] == ["hostname", "platform"]
        assert "connector_name" in headers


# ---------------------------------------------------------------------------
# Rules tests
# ---------------------------------------------------------------------------

class TestRules:
    def test_list_rules(self, client, viewer_token):
        r = client.get("/api/v1/rules", headers={"Authorization": f"Bearer {viewer_token}"})
        assert r.status_code == 200
        assert r.json()["total"] >= 1

    def test_viewer_cannot_create_rule(self, client, viewer_token):
        r = client.post(
            "/api/v1/rules",
            json={"rule_key": "test_rule", "name": "Test", "predicate": {"uid_equals": 0}, "classify_as": "full_admin", "explanation_template": "test", "confidence": 90, "risk_modifier": 0, "priority": 100, "enabled": True},
            headers={"Authorization": f"Bearer {viewer_token}"},
        )
        assert r.status_code == 403


# ---------------------------------------------------------------------------
# Accounts tests
# ---------------------------------------------------------------------------

class TestAccounts:
    def test_list_accounts_empty(self, client, viewer_token):
        r = client.get("/api/v1/accounts", headers={"Authorization": f"Bearer {viewer_token}"})
        assert r.status_code == 200

    def test_privileged_accounts(self, client, viewer_token):
        r = client.get("/api/v1/accounts/privileged", headers={"Authorization": f"Bearer {viewer_token}"})
        assert r.status_code == 200

    def test_windows_local_and_domain_account_origin(self, client, admin_token, _seed_db):
        with TestSessionLocal() as db:
            asset = db.query(Asset).filter(Asset.id == _seed_db["asset_id"]).one()
            asset.platform = Platform.windows
            local_account = Account(
                asset_id=asset.id,
                platform=Platform.windows,
                source_type="windows_local",
                account_name="local_admin",
                principal_type=PrincipalType.human,
                auth_source=AuthSource.local,
                enabled_status=EnabledStatus.enabled,
                interactive_status=InteractiveStatus.unknown,
                privilege_classification=PrivilegeClass.non_privileged,
                principal_source="Local",
                evidence_summary={"sid": "S-1-5-21-local-1001"},
                discovered_at=datetime.now(UTC),
            )
            domain_account = Account(
                asset_id=asset.id,
                platform=Platform.windows,
                source_type="windows_domain_user",
                account_name="DEMO\\domain_admin",
                principal_type=PrincipalType.human,
                auth_source=AuthSource.ad,
                enabled_status=EnabledStatus.enabled,
                interactive_status=InteractiveStatus.unknown,
                privilege_classification=PrivilegeClass.non_privileged,
                principal_source="ActiveDirectory",
                evidence_summary={"domain": "DEMO", "sid": "S-1-5-21-domain-1101"},
                discovered_at=datetime.now(UTC),
            )
            db.add_all([local_account, domain_account])
            db.commit()

        local = client.get("/api/v1/accounts?account_origin=local", headers={"Authorization": f"Bearer {admin_token}"})
        assert local.status_code == 200
        assert any(item["account_name"] == "local_admin" and item["account_origin"] == "local" for item in local.json()["items"])
        assert all(item["account_name"] != "DEMO\\domain_admin" for item in local.json()["items"])

        domain = client.get("/api/v1/accounts?account_origin=domain", headers={"Authorization": f"Bearer {admin_token}"})
        assert domain.status_code == 200
        domain_item = next(item for item in domain.json()["items"] if item["account_name"] == "DEMO\\domain_admin")
        assert domain_item["account_origin"] == "domain"
        assert domain_item["account_domain"] == "DEMO"

    def test_live_account_without_scan_evidence_is_rejected(self, monkeypatch, _seed_db):
        from app.services.scan_service import _upsert_accounts

        monkeypatch.setattr("app.services.scan_persistence.get_settings", lambda: type("Settings", (), {"collector_mode": "live"})())
        result = CollectionResult(
            platform=Platform.rhel,
            probes=[],
            accounts=[NormalizedAccount(account_name="evidence_free", source_type="local")],
        )

        with TestSessionLocal() as db:
            asset = db.query(Asset).filter(Asset.id == _seed_db["asset_id"]).first()
            with pytest.raises(RuntimeError, match="raw scan evidence"):
                _upsert_accounts(db, asset, result)

    def test_live_account_stores_raw_evidence_refs(self, monkeypatch, _seed_db):
        from app.services.scan_service import _upsert_accounts

        monkeypatch.setattr("app.services.scan_service.get_settings", lambda: type("Settings", (), {"collector_mode": "live"})())
        result = CollectionResult(
            platform=Platform.rhel,
            probes=[
                ProbeResult(
                    probe_key="getent_passwd",
                    command="getent passwd",
                    exit_code=0,
                    stderr_excerpt=None,
                    output=["evidence_backed:x:1001:1001::/home/evidence_backed:/bin/bash"],
                    duration_ms=7,
                    collected_at=datetime.now(UTC),
                )
            ],
            accounts=[NormalizedAccount(account_name="evidence_backed", source_type="local")],
        )

        with TestSessionLocal() as db:
            asset = db.query(Asset).filter(Asset.id == _seed_db["asset_id"]).first()
            rows, _ = _upsert_accounts(db, asset, result, raw_evidence_refs=["raw-probe-id"])
            assert rows[0].raw_evidence_refs == ["raw-probe-id"]


class TestPrivilegeFindings:
    def _seed_finding(
        self,
        _seed_db,
        *,
        account_name: str = "svc_backup01",
        classification: PrivilegeClass = PrivilegeClass.operator_high_impact,
        collection_mode: str | None = None,
    ):
        with TestSessionLocal() as db:
            asset = db.query(Asset).filter(Asset.id == _seed_db["asset_id"]).first()
            rule = db.query(ClassificationRule).first()
            account = db.query(Account).filter(
                Account.asset_id == asset.id,
                Account.account_name == account_name,
                Account.auth_source == AuthSource.local,
            ).first()
            if not account:
                account = Account(
                    asset_id=asset.id,
                    platform=Platform.rhel,
                    source_type="linux_local",
                    account_name=account_name,
                    principal_type=PrincipalType.service,
                    auth_source=AuthSource.local,
                    enabled_status=EnabledStatus.enabled,
                    interactive_status=InteractiveStatus.interactive,
                    privilege_classification=classification,
                    privilege_confidence=95,
                    risk_score=88,
                    owner=None,
                    password_never_expires=True,
                    collection_mode=collection_mode,
                    evidence_summary={"pam_managed": False, "group": "Backup Operators"},
                    discovered_at=datetime.now(UTC),
                )
                db.add(account)
                db.flush()
            finding = PrivilegeFinding(
                account_id=account.id,
                rule_id=rule.id,
                rule_key=rule.rule_key,
                rule_version=rule.version,
                classification=classification,
                confidence=95,
                risk_score=88,
                is_winning=True,
                direct=True,
                inheritance_path=None,
                explanation=f"Account {account_name} is privileged through Backup Operators evidence.",
                matched_evidence={"group": "Backup Operators", "source": "unit-test"},
                evaluated_at=datetime.now(UTC),
            )
            db.add(finding)
            db.commit()
            return finding.id

    def test_findings_search_returns_enriched_rows(self, client, auditor_token, _seed_db):
        self._seed_finding(_seed_db)
        r = client.get(
            "/api/v1/findings",
            params={"search": "svc_backup backup", "pam_managed": False, "limit": 10},
            headers={"Authorization": f"Bearer {auditor_token}"},
        )
        assert r.status_code == 200
        body = r.json()
        assert body["total"] >= 1
        row = next(item for item in body["items"] if item["account_name"] == "svc_backup01")
        assert row["asset_hostname"] == "test-rhel-01.local"
        assert row["platform"] == "rhel"
        assert row["pam_managed"] is False
        assert row["owner"] is None

    def test_findings_hide_mock_and_non_privileged_by_default(self, client, auditor_token, _seed_db):
        self._seed_finding(_seed_db, account_name="mock_admin", collection_mode="mock")
        self._seed_finding(_seed_db, account_name="ordinary_user", classification=PrivilegeClass.non_privileged)
        for search in ("mock_admin", "ordinary_user"):
            r = client.get(
                "/api/v1/findings",
                params={"search": search, "limit": 50},
                headers={"Authorization": f"Bearer {auditor_token}"},
            )
            assert r.status_code == 200
            assert r.json()["total"] == 0

    def test_findings_require_privileged_finding_permission(self, client, viewer_token):
        r = client.get("/api/v1/findings", headers={"Authorization": f"Bearer {viewer_token}"})
        assert r.status_code == 403

    def test_findings_export_respects_rbac_and_filters(self, client, auditor_token, viewer_token, _seed_db):
        self._seed_finding(_seed_db)
        denied = client.get("/api/v1/findings/export/csv", headers={"Authorization": f"Bearer {viewer_token}"})
        assert denied.status_code == 403

        allowed = client.get(
            "/api/v1/findings/export/csv",
            params={"search": "svc_backup01", "pam_managed": False},
            headers={"Authorization": f"Bearer {auditor_token}"},
        )
        assert allowed.status_code == 200
        assert "text/csv" in allowed.headers["content-type"]
        assert "svc_backup01" in allowed.text


class TestProductionGuardrails:
    def test_app_env_must_be_explicit(self, monkeypatch):
        monkeypatch.delenv("APP_ENV", raising=False)
        with pytest.raises(Exception, match="APP_ENV"):
            Settings(_env_file=None, APP_SECRET_KEY="x" * 64, COLLECTOR_MODE="live")

    def test_production_startup_rejects_demo_mode(self):
        from app.config import validate_startup_settings

        with pytest.raises(RuntimeError, match="DEMO_MODE"):
            validate_startup_settings(_startup_settings(DEMO_MODE=True))

    def test_production_startup_rejects_default_secret(self):
        from app.config import validate_startup_settings

        with pytest.raises(RuntimeError, match="APP_SECRET_KEY"):
            validate_startup_settings(
                _startup_settings(APP_SECRET_KEY="dev-only-change-me", COLLECTOR_MODE="live")
            )

    def test_production_startup_rejects_demo_seed_enabled(self):
        from app.config import validate_startup_settings

        with pytest.raises(RuntimeError, match="DEMO_SEED_ENABLED"):
            validate_startup_settings(_startup_settings(DEMO_SEED_ENABLED=True))

    def test_mock_collector_cannot_run_in_production(self, monkeypatch):
        monkeypatch.setattr(
            "app.collectors.base.get_settings",
            lambda: type("Settings", (), {"env": "production", "collector_mode": "mock"})(),
        )
        target = Target(
            asset_id="asset-1",
            hostname="prod-rhel.local",
            ip_address=None,
            instance=None,
            port=None,
            platform=Platform.rhel,
        )

        with pytest.raises(RuntimeError, match="Mock collectors"):
            RHELCollector().collect(target, credential=None)


class TestScans:
    def test_launch_requires_scan_type(self, client, admin_token):
        r = client.post(
            "/api/v1/scans",
            json={"all_enabled": True, "selected_platforms": ["rhel"]},
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert r.status_code == 422

    def test_launch_rejects_platform_asset_mismatch(self, client, admin_token, _seed_db):
        r = client.post(
            "/api/v1/scans",
            json={
                "scan_type": "full_discovery",
                "selected_platforms": ["mysql"],
                "asset_ids": [_seed_db["asset_id"]],
            },
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert r.status_code == 400
        assert "No target assets match" in r.json()["detail"]

    def test_viewer_cannot_launch_scan(self, client, viewer_token, _seed_db):
        r = client.post(
            "/api/v1/scans",
            json={
                "scan_type": "full_discovery",
                "selected_platforms": ["rhel"],
                "asset_ids": [_seed_db["asset_id"]],
            },
            headers={"Authorization": f"Bearer {viewer_token}"},
        )
        assert r.status_code == 403

    def test_launch_rejects_missing_connector_for_live_scan(
        self, client, admin_token, monkeypatch
    ):
        from app.workers import tasks

        monkeypatch.setattr(tasks.dispatch_job_task, "delay", lambda job_id: None)
        monkeypatch.setattr(
            "app.api.v1.scans.get_settings",
            lambda: type("Settings", (), {"collector_mode": "live"})(),
        )
        with TestSessionLocal() as db:
            asset = Asset(
                hostname="no-connector-rhel.local",
                ip_address="192.0.2.77",
                platform=Platform.rhel,
                environment="test",
            )
            db.add(asset)
            db.flush()
            asset_id = str(asset.id)
            db.commit()

        r = client.post(
            "/api/v1/scans",
            json={
                "scan_type": "credentialed_discovery",
                "selected_platforms": ["rhel"],
                "asset_ids": [asset_id],
                "credential_mode": "asset",
            },
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert r.status_code == 400
        assert "active connector with a linked credential" in r.json()["detail"]

    def test_launch_persists_scan_selection_metadata(self, client, admin_token, monkeypatch):
        from app.workers import tasks

        monkeypatch.setattr(tasks.dispatch_job_task, "delay", lambda job_id: None)
        monkeypatch.setattr("app.services.vault.get_vault", lambda backend=None: type("Vault", (), {"resolve": lambda _self, _ref: "secret"})())
        with TestSessionLocal() as db:
            cred = Credential(
                name="scan-test-rhel",
                vault_backend=VaultBackend.local,
                vault_ref="test://scan-test-rhel",
                username="root",
                auth_method="password",
            )
            db.add(cred)
            db.flush()
            db.add(
                Connector(
                    name="scan-test-ssh",
                    kind=ConnectorKind.ssh,
                    credential_id=cred.id,
                    is_active=True,
                )
            )
            db.commit()

        r = client.post(
            "/api/v1/scans",
            json={
                "name": "RHEL password policy scan",
                "scan_type": "password_policy",
                "selected_platforms": ["rhel"],
                "credential_mode": "asset",
                "all_enabled": True,
                "note": "test launch metadata",
            },
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert r.status_code == 201, r.text
        data = r.json()
        assert data["name"] == "RHEL password policy scan"
        assert data["scan_type"] == "password_policy"
        assert data["selected_platforms"] == ["rhel"]
        assert data["credential_mode"] == "asset"
        assert data["collect_password_policy"] is True

    def test_launch_writes_audit_log(self, client, admin_token, monkeypatch):
        from app.workers import tasks

        monkeypatch.setattr(tasks.dispatch_job_task, "delay", lambda job_id: None)
        monkeypatch.setattr("app.services.vault.get_vault", lambda backend=None: type("Vault", (), {"resolve": lambda _self, _ref: "secret"})())
        with TestSessionLocal() as db:
            asset = Asset(
                hostname="audit-rhel.local",
                ip_address="192.0.2.88",
                platform=Platform.rhel,
                environment="test",
            )
            cred = Credential(
                name="audit-rhel",
                vault_backend=VaultBackend.local,
                vault_ref="test://audit-rhel",
                username="root",
                auth_method="password",
            )
            db.add_all([asset, cred])
            db.flush()
            conn = Connector(
                name="audit-ssh",
                kind=ConnectorKind.ssh,
                credential_id=cred.id,
                is_active=True,
            )
            db.add(conn)
            db.flush()
            asset.connector_id = conn.id
            asset_id = str(asset.id)
            db.commit()

        r = client.post(
            "/api/v1/scans",
            json={
                "scan_type": "credentialed_discovery",
                "selected_platforms": ["rhel"],
                "asset_ids": [asset_id],
                "credential_mode": "asset",
            },
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert r.status_code == 201, r.text
        job_id = r.json()["id"]

        with TestSessionLocal() as db:
            entry = (
                db.query(AuditLog)
                .filter(AuditLog.action == "scan.launched", AuditLog.subject_id == job_id)
                .first()
            )
            assert entry is not None
            assert entry.actor_email == "admin@test.local"

    def test_launch_rejects_missing_vault_secret(self, client, admin_token, monkeypatch):
        from app.workers import tasks

        monkeypatch.setattr(tasks.dispatch_job_task, "delay", lambda job_id: None)

        class MissingVault:
            def resolve(self, _ref):
                raise LookupError("missing")

        monkeypatch.setattr("app.services.vault.get_vault", lambda backend=None: MissingVault())
        monkeypatch.setattr("app.api.v1.scans.get_settings", lambda: type("Settings", (), {"collector_mode": "live"})())
        with TestSessionLocal() as db:
            asset = Asset(
                hostname="vault-missing-rhel.local",
                ip_address="192.0.2.50",
                platform=Platform.rhel,
                environment="test",
            )
            cred = Credential(
                name="missing-secret-rhel",
                vault_backend=VaultBackend.local,
                vault_ref="local/missing-secret-rhel",
                username="root",
                auth_method="password",
            )
            db.add_all([asset, cred])
            db.flush()
            conn = Connector(
                name="missing-secret-ssh",
                kind=ConnectorKind.ssh,
                credential_id=cred.id,
                is_active=True,
            )
            db.add(conn)
            db.flush()
            asset.connector_id = conn.id
            asset_id = str(asset.id)
            db.commit()

        r = client.post(
            "/api/v1/scans",
            json={
                "scan_type": "credentialed_discovery",
                "selected_platforms": ["rhel"],
                "asset_ids": [asset_id],
                "credential_mode": "asset",
            },
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert r.status_code == 400
        assert "vault secret material is missing" in r.json()["detail"]
        assert "missing-secret-rhel" in r.json()["detail"]


# ---------------------------------------------------------------------------
# Dashboard tests
# ---------------------------------------------------------------------------

class TestDashboard:
    def test_metrics(self, client, viewer_token):
        r = client.get("/api/v1/dashboard/metrics", headers={"Authorization": f"Bearer {viewer_token}"})
        assert r.status_code == 200
        data = r.json()
        assert "total_assets" in data
        assert "privileged_accounts" in data
        assert "by_platform" in data


# ---------------------------------------------------------------------------
# Health
# ---------------------------------------------------------------------------

def test_health(client):
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"


def test_status_exposes_non_secret_runtime_flags(client):
    r = client.get("/api/v1/status")
    assert r.status_code == 200
    assert set(r.json()) == {"env", "demo_mode", "collector_mode"}


class TestHousekeepingExport:
    def test_housekeeping_csv_requires_auth(self, client):
        r = client.get("/api/v1/exports/housekeeping/csv")
        assert r.status_code == 401

    def test_housekeeping_csv_returns_csv(self, client, admin_token):
        r = client.get(
            "/api/v1/exports/housekeeping/csv",
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert r.status_code == 200
        assert "text/csv" in r.headers["content-type"]
        # Header row is always written, even with zero matching accounts.
        assert "risk_rating" in r.text.splitlines()[0]

    def test_accounts_csv_includes_account_origin(self, client, admin_token, _seed_db):
        with TestSessionLocal() as db:
            asset = db.query(Asset).filter(Asset.id == _seed_db["asset_id"]).one()
            asset.platform = Platform.windows
            db.add(Account(
                asset_id=asset.id,
                platform=Platform.windows,
                source_type="windows_domain_user",
                account_name="DEMO\\export_admin",
                principal_type=PrincipalType.human,
                auth_source=AuthSource.ad,
                enabled_status=EnabledStatus.enabled,
                interactive_status=InteractiveStatus.interactive,
                privilege_classification=PrivilegeClass.full_admin,
                principal_source="ActiveDirectory",
                evidence_summary={"domain": "DEMO"},
                discovered_at=datetime.now(UTC),
            ))
            db.commit()

        r = client.get("/api/v1/exports/accounts/csv", headers={"Authorization": f"Bearer {admin_token}"})
        assert r.status_code == 200
        header = r.text.splitlines()[0]
        assert "account_origin" in header
        assert "account_domain" in header
        assert "principal_source" in header
        assert "DEMO\\export_admin" in r.text
        assert ",domain,DEMO,ActiveDirectory," in r.text

    def test_accounts_filter_by_activity_status(self, client, admin_token):
        r = client.get(
            "/api/v1/accounts?activity_status=inactive_90d",
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert r.status_code == 200


class TestLifecycle:
    @pytest.fixture(autouse=True)
    def _clean_lifecycle_rows(self):
        with TestSessionLocal() as db:
            db.query(AccountLifecycleEvent).delete()
            db.query(AuditLog).filter(AuditLog.action.like("lifecycle.%")).delete(
                synchronize_session=False
            )
            db.commit()
        yield
        with TestSessionLocal() as db:
            db.query(AccountLifecycleEvent).delete()
            db.query(AuditLog).filter(AuditLog.action.like("lifecycle.%")).delete(
                synchronize_session=False
            )
            db.commit()

    @staticmethod
    def _seed_event(
        *,
        name: str,
        detected_at: datetime,
        event_id: uuid.UUID | None = None,
        platform: Platform = Platform.windows,
        event_type: LifecycleEventType = LifecycleEventType.created,
        privileged: bool = False,
        risk: EventRisk = EventRisk.low,
        disposition: EventDisposition = EventDisposition.pending,
        collection_mode: str | None = "live",
        asset_id: str | None = None,
    ) -> uuid.UUID:
        with TestSessionLocal() as db:
            frozen_asset_id = uuid.UUID(str(asset_id)) if asset_id else uuid.UUID(int=0)
            event = AccountLifecycleEvent(
                id=event_id,
                asset_id=asset_id,
                asset_id_at_event=frozen_asset_id,
                asset_hostname_at_event=f"snapshot-{name}",
                account_name=name,
                auth_source=AuthSource.local,
                platform=platform,
                native_id=f"native-{name}",
                event_type=event_type,
                detected_at=detected_at,
                privilege_classification_at_event=(
                    PrivilegeClass.full_admin
                    if privileged
                    else PrivilegeClass.non_privileged
                ),
                is_privileged_at_event=privileged,
                principal_type_at_event=PrincipalType.human,
                enabled_status_at_event=EnabledStatus.enabled,
                asset_criticality_at_event="high" if privileged else "low",
                asset_environment_at_event="prod" if privileged else "test",
                risk_at_event=risk,
                collection_mode=collection_mode,
                disposition=disposition,
            )
            db.add(event)
            db.commit()
            return event.id

    def _seed_standard_events(self, asset_id: str):
        now = datetime.now(UTC).replace(microsecond=0)
        rows = {
            "live_windows_created": (
                now - timedelta(minutes=1),
                self._seed_event(
                    name="api-lifecycle-live-windows-created",
                    detected_at=now - timedelta(minutes=1),
                    platform=Platform.windows,
                    privileged=True,
                    risk=EventRisk.critical,
                    asset_id=asset_id,
                ),
            ),
            "live_mysql_created": (
                now - timedelta(days=2),
                self._seed_event(
                    name="api-lifecycle-live-mysql-created",
                    detected_at=now - timedelta(days=2),
                    platform=Platform.mysql,
                    risk=EventRisk.medium,
                    disposition=EventDisposition.expected_provisioned,
                ),
            ),
            "real_mysql_disappeared": (
                now - timedelta(days=3),
                self._seed_event(
                    name="api-lifecycle-real-mysql-disappeared",
                    detected_at=now - timedelta(days=3),
                    platform=Platform.mysql,
                    event_type=LifecycleEventType.disappeared,
                    risk=EventRisk.low,
                    disposition=EventDisposition.accepted_risk,
                    collection_mode=None,
                ),
            ),
            "live_rhel_renamed": (
                now - timedelta(days=4),
                self._seed_event(
                    name="api-lifecycle-live-rhel-renamed",
                    detected_at=now - timedelta(days=4),
                    platform=Platform.rhel,
                    event_type=LifecycleEventType.renamed,
                    privileged=True,
                    risk=EventRisk.high,
                ),
            ),
            "mock_mysql_created": (
                now,
                self._seed_event(
                    name="api-lifecycle-mock-mysql-created",
                    detected_at=now,
                    platform=Platform.mysql,
                    privileged=True,
                    risk=EventRisk.critical,
                    collection_mode="mock",
                ),
            ),
        }
        return rows

    @staticmethod
    def _headers(token: str) -> dict[str, str]:
        return {"Authorization": f"Bearer {token}"}

    def test_events_requires_auth(self, client):
        r = client.get("/api/v1/lifecycle/events")
        assert r.status_code == 401

    def test_events_returns_page(self, client, admin_token, _seed_db):
        self._seed_standard_events(_seed_db["asset_id"])
        r = client.get(
            "/api/v1/lifecycle/events?limit=1&offset=1",
            headers=self._headers(admin_token),
        )
        assert r.status_code == 200
        body = r.json()
        assert {"items", "total", "limit", "offset"}.issubset(body.keys())
        assert body["total"] == 4
        assert body["limit"] == 1
        assert body["offset"] == 1
        assert [item["account_name"] for item in body["items"]] == [
            "api-lifecycle-live-mysql-created"
        ]

    def test_events_tied_timestamps_have_stable_non_overlapping_pages(
        self, client, admin_token
    ):
        detected_at = datetime.now(UTC).replace(microsecond=0)
        inserted_ids = [uuid.UUID(int=value) for value in (2, 3, 1)]
        expected_ids = [uuid.UUID(int=value) for value in (3, 2, 1)]
        for event_id in inserted_ids:
            self._seed_event(
                event_id=event_id,
                name=f"api-lifecycle-tied-{event_id.int}",
                detected_at=detected_at,
            )

        first = client.get(
            "/api/v1/lifecycle/events?limit=2&offset=0",
            headers=self._headers(admin_token),
        ).json()
        second = client.get(
            "/api/v1/lifecycle/events?limit=2&offset=2",
            headers=self._headers(admin_token),
        ).json()

        first_ids = [item["id"] for item in first["items"]]
        second_ids = [item["id"] for item in second["items"]]
        assert first_ids == [str(expected_ids[0]), str(expected_ids[1])]
        assert second_ids == [str(expected_ids[2])]
        assert len(set(first_ids + second_ids)) == 3

    def test_events_filter_by_event_type(self, client, admin_token, _seed_db):
        self._seed_standard_events(_seed_db["asset_id"])
        r = client.get(
            "/api/v1/lifecycle/events?event_type=created",
            headers=self._headers(admin_token),
        )
        assert r.status_code == 200
        assert {item["account_name"] for item in r.json()["items"]} == {
            "api-lifecycle-live-windows-created",
            "api-lifecycle-live-mysql-created",
        }

    def test_events_filter_real_rows_across_supported_dimensions(
        self, client, admin_token, _seed_db
    ):
        rows = self._seed_standard_events(_seed_db["asset_id"])
        start = rows["live_mysql_created"][0]
        end = rows["live_windows_created"][0]
        plus_eight = timezone(timedelta(hours=8))
        params = {
            "event_type": "created",
            "is_privileged": "true",
            "risk": "critical",
            "disposition": "pending",
            "scope": "os",
            "platform": "windows",
            "asset_id": _seed_db["asset_id"],
            "date_from": start.astimezone(plus_eight).isoformat(),
            "date_to": end.astimezone(plus_eight).isoformat(),
            "collection_mode": "live",
        }
        r = client.get(
            "/api/v1/lifecycle/events",
            params=params,
            headers=self._headers(admin_token),
        )
        assert r.status_code == 200
        assert r.json()["total"] == 1
        assert r.json()["items"][0]["account_name"] == (
            "api-lifecycle-live-windows-created"
        )

    def test_events_scope_maps_os_and_database_platforms(
        self, client, admin_token, _seed_db
    ):
        self._seed_standard_events(_seed_db["asset_id"])
        os_page = client.get(
            "/api/v1/lifecycle/events?scope=os",
            headers=self._headers(admin_token),
        ).json()
        db_page = client.get(
            "/api/v1/lifecycle/events?scope=db",
            headers=self._headers(admin_token),
        ).json()
        assert {item["platform"] for item in os_page["items"]} == {"windows", "rhel"}
        assert {item["platform"] for item in db_page["items"]} == {"mysql"}
        assert db_page["total"] == 2

    def test_events_exclude_mock_by_default_and_allow_explicit_mock_filter(
        self, client, admin_token, _seed_db
    ):
        self._seed_standard_events(_seed_db["asset_id"])
        default_page = client.get(
            "/api/v1/lifecycle/events", headers=self._headers(admin_token)
        ).json()
        mock_page = client.get(
            "/api/v1/lifecycle/events?collection_mode=mock",
            headers=self._headers(admin_token),
        ).json()
        assert all(item["collection_mode"] != "mock" for item in default_page["items"])
        assert [item["account_name"] for item in mock_page["items"]] == [
            "api-lifecycle-mock-mysql-created"
        ]

    def test_events_date_boundaries_are_inclusive_and_normalized_to_utc(
        self, client, admin_token, _seed_db
    ):
        rows = self._seed_standard_events(_seed_db["asset_id"])
        plus_eight = timezone(timedelta(hours=8))
        date_from = rows["live_mysql_created"][0].astimezone(plus_eight).isoformat()
        date_to = rows["live_windows_created"][0].astimezone(plus_eight).isoformat()
        r = client.get(
            "/api/v1/lifecycle/events",
            params={"date_from": date_from, "date_to": date_to},
            headers=self._headers(admin_token),
        )
        assert r.status_code == 200
        assert [item["account_name"] for item in r.json()["items"]] == [
            "api-lifecycle-live-windows-created",
            "api-lifecycle-live-mysql-created",
        ]

    def test_events_rejects_contradictory_date_range(self, client, admin_token):
        r = client.get(
            "/api/v1/lifecycle/events",
            params={
                "date_from": "2026-08-11T00:00:00Z",
                "date_to": "2026-08-10T23:59:59Z",
            },
            headers=self._headers(admin_token),
        )
        assert r.status_code == 422

    def test_events_rejects_unknown_event_type(self, client, admin_token):
        r = client.get(
            "/api/v1/lifecycle/events?event_type=not_a_type",
            headers=self._headers(admin_token),
        )
        assert r.status_code == 422

    @pytest.mark.parametrize(
        "query",
        ["scope=network", "collection_mode=synthetic"],
    )
    def test_events_rejects_malformed_scope_and_collection_mode(
        self, client, admin_token, query
    ):
        r = client.get(
            f"/api/v1/lifecycle/events?{query}",
            headers=self._headers(admin_token),
        )
        assert r.status_code == 422

    def test_metrics_includes_coverage_beside_counts(
        self, client, admin_token, _seed_db
    ):
        self._seed_standard_events(_seed_db["asset_id"])
        r = client.get(
            "/api/v1/lifecycle/metrics", headers=self._headers(admin_token)
        )
        assert r.status_code == 200
        body = r.json()
        assert "coverage" in body, "counts must never be shown without coverage"
        assert "coverage_pct" in body["coverage"]
        assert body["totals"] == {
            "created": 2,
            "created_privileged": 1,
            "created_normal": 1,
            "disappeared": 1,
            "renamed": 1,
            "pending": 2,
            "pending_privileged": 1,
        }

    def test_metrics_requires_auth(self, client):
        r = client.get("/api/v1/lifecycle/metrics")
        assert r.status_code == 401

    def test_viewer_and_auditor_can_read_events_and_metrics(
        self, client, viewer_token, auditor_token
    ):
        for token in (viewer_token, auditor_token):
            headers = self._headers(token)
            assert client.get("/api/v1/lifecycle/events", headers=headers).status_code == 200
            assert client.get("/api/v1/lifecycle/metrics", headers=headers).status_code == 200

    def test_metrics_includes_scope_platform_and_daily_timeseries(
        self, client, admin_token, _seed_db
    ):
        rows = self._seed_standard_events(_seed_db["asset_id"])
        r = client.get(
            "/api/v1/lifecycle/metrics", headers=self._headers(admin_token)
        )
        assert r.status_code == 200
        body = r.json()
        assert body["by_scope"] == {
            "os": {"created": 1, "privileged": 1},
            "db": {"created": 1, "privileged": 0},
        }
        assert body["by_platform"] == [
            {"platform": "mysql", "created": 1, "privileged": 0},
            {"platform": "windows", "created": 1, "privileged": 1},
        ]
        series = {point["date"]: point for point in body["timeseries"]}
        recent_day = rows["live_windows_created"][0].date().isoformat()
        older_day = rows["live_mysql_created"][0].date().isoformat()
        assert series[recent_day] == {
            "date": recent_day,
            "normal": 0,
            "privileged": 1,
        }
        assert series[older_day] == {
            "date": older_day,
            "normal": 1,
            "privileged": 0,
        }

    def test_metrics_daily_series_splits_events_across_midnight_utc(
        self, client, admin_token
    ):
        midnight = datetime.now(UTC).replace(hour=0, minute=0, second=0, microsecond=0)
        before = midnight - timedelta(minutes=1)
        after = midnight + timedelta(minutes=1)
        self._seed_event(name="api-lifecycle-before-midnight", detected_at=before)
        self._seed_event(
            name="api-lifecycle-after-midnight",
            detected_at=after,
            privileged=True,
        )

        r = client.get(
            "/api/v1/lifecycle/metrics", headers=self._headers(admin_token)
        )
        assert r.status_code == 200
        series = {point["date"]: point for point in r.json()["timeseries"]}
        assert series[before.date().isoformat()]["normal"] == 1
        assert series[after.date().isoformat()]["privileged"] == 1

    def test_metrics_postgresql_daily_bucket_explicitly_converts_to_utc(self):
        from sqlalchemy.dialects import postgresql

        from app.api.v1.lifecycle import _daily_bucket

        compiled = str(
            _daily_bucket("postgresql").compile(
                dialect=postgresql.dialect(),
                compile_kwargs={"literal_binds": True},
            )
        )
        assert "timezone('UTC', account_lifecycle_events.detected_at)" in compiled

    def test_viewer_cannot_set_disposition(self, client, viewer_token):
        event_id = self._seed_event(
            name="api-lifecycle-viewer-denied", detected_at=datetime.now(UTC)
        )
        r = client.post(
            f"/api/v1/lifecycle/events/{event_id}/disposition",
            json={"disposition": "expected_provisioned"},
            headers=self._headers(viewer_token),
        )
        assert r.status_code == 403

    def test_auditor_cannot_set_disposition(self, client, auditor_token):
        event_id = self._seed_event(
            name="api-lifecycle-auditor-denied", detected_at=datetime.now(UTC)
        )
        r = client.post(
            f"/api/v1/lifecycle/events/{event_id}/disposition",
            json={"disposition": "accepted_risk"},
            headers=self._headers(auditor_token),
        )
        assert r.status_code == 403

    def test_admin_sets_disposition_and_creates_audit_log(self, client, admin_token):
        event_id = self._seed_event(
            name="api-lifecycle-admin-disposition", detected_at=datetime.now(UTC)
        )
        r = client.post(
            f"/api/v1/lifecycle/events/{event_id}/disposition",
            json={
                "disposition": "unauthorized_revoked",
                "note": "Revoked after investigation",
                "ticket_reference": "INC-8008",
            },
            headers=self._headers(admin_token),
        )
        assert r.status_code == 200
        assert r.json()["disposition"] == "unauthorized_revoked"
        assert r.json()["disposition_by"] == "admin@test.local"
        assert r.json()["disposition_at"] is not None
        with TestSessionLocal() as db:
            event = db.get(AccountLifecycleEvent, event_id)
            assert event.disposition_note == "Revoked after investigation"
            assert event.ticket_reference == "INC-8008"
            audit = db.query(AuditLog).filter(
                AuditLog.action == "lifecycle.disposition",
                AuditLog.subject_id == str(event_id),
            ).one()
            assert audit.actor_email == "admin@test.local"
            assert audit.context == {"disposition": "unauthorized_revoked"}

    def test_disposition_accepts_ticket_reference_at_database_limit(
        self, client, admin_token
    ):
        event_id = self._seed_event(
            name="api-lifecycle-ticket-max", detected_at=datetime.now(UTC)
        )
        ticket_reference = "T" * 128
        r = client.post(
            f"/api/v1/lifecycle/events/{event_id}/disposition",
            json={
                "disposition": "accepted_risk",
                "ticket_reference": ticket_reference,
            },
            headers=self._headers(admin_token),
        )
        assert r.status_code == 200
        assert r.json()["ticket_reference"] == ticket_reference

    def test_disposition_rejects_ticket_reference_above_database_limit(
        self, client, admin_token
    ):
        event_id = self._seed_event(
            name="api-lifecycle-ticket-too-long", detected_at=datetime.now(UTC)
        )
        r = client.post(
            f"/api/v1/lifecycle/events/{event_id}/disposition",
            json={
                "disposition": "accepted_risk",
                "ticket_reference": "T" * 129,
            },
            headers=self._headers(admin_token),
        )
        assert r.status_code == 422

    def test_security_analyst_can_set_disposition(self, client, analyst_token):
        event_id = self._seed_event(
            name="api-lifecycle-analyst-disposition", detected_at=datetime.now(UTC)
        )
        r = client.post(
            f"/api/v1/lifecycle/events/{event_id}/disposition",
            json={"disposition": "expected_provisioned"},
            headers=self._headers(analyst_token),
        )
        assert r.status_code == 200
        assert r.json()["disposition_by"] == "analyst@test.local"

    def test_disposition_on_missing_event_is_404(self, client, admin_token):
        r = client.post(
            "/api/v1/lifecycle/events/00000000-0000-0000-0000-000000000000/disposition",
            json={"disposition": "expected_provisioned"},
            headers=self._headers(admin_token),
        )
        assert r.status_code == 404

    @pytest.mark.parametrize(
        "disposition",
        ["pending", "not_applicable", "not_reviewed_backfill", "auto_suppressed"],
    )
    def test_disposition_rejects_machine_written_values(
        self, client, admin_token, disposition
    ):
        event_id = self._seed_event(
            name=f"api-lifecycle-reject-{disposition}", detected_at=datetime.now(UTC)
        )
        r = client.post(
            f"/api/v1/lifecycle/events/{event_id}/disposition",
            json={"disposition": disposition},
            headers=self._headers(admin_token),
        )
        assert r.status_code == 422

    def test_bulk_disposition_requires_writer_role(
        self, client, viewer_token, auditor_token
    ):
        event_id = self._seed_event(
            name="api-lifecycle-bulk-denied", detected_at=datetime.now(UTC)
        )
        body = {"event_ids": [str(event_id)], "disposition": "accepted_risk"}
        for token in (viewer_token, auditor_token):
            r = client.post(
                "/api/v1/lifecycle/events/disposition-bulk",
                json=body,
                headers=self._headers(token),
            )
            assert r.status_code == 403

    @pytest.mark.parametrize(
        "event_ids",
        [
            [],
            [str(uuid.UUID(int=value)) for value in range(501)],
            [str(uuid.UUID(int=1)), str(uuid.UUID(int=1))],
        ],
        ids=["empty", "over-limit", "duplicate"],
    )
    def test_bulk_disposition_rejects_ambiguous_or_unbounded_event_ids(
        self, client, admin_token, event_ids
    ):
        r = client.post(
            "/api/v1/lifecycle/events/disposition-bulk",
            json={"event_ids": event_ids, "disposition": "accepted_risk"},
            headers=self._headers(admin_token),
        )
        assert r.status_code == 422

    def test_security_analyst_bulk_disposition_persists_metadata_and_audit_identity(
        self, client, analyst_token
    ):
        event_id = self._seed_event(
            name="api-lifecycle-analyst-bulk", detected_at=datetime.now(UTC)
        )
        r = client.post(
            "/api/v1/lifecycle/events/disposition-bulk",
            json={
                "event_ids": [str(event_id)],
                "disposition": "accepted_risk",
                "note": "Analyst approved",
                "ticket_reference": "RISK-128",
            },
            headers=self._headers(analyst_token),
        )
        assert r.status_code == 200
        assert r.json() == {"updated": 1}
        with TestSessionLocal() as db:
            event = db.get(AccountLifecycleEvent, event_id)
            assert event.disposition == EventDisposition.accepted_risk
            assert event.disposition_at is not None
            assert event.disposition_by == "analyst@test.local"
            assert event.disposition_note == "Analyst approved"
            assert event.ticket_reference == "RISK-128"
            analyst = db.query(User).filter(User.email == "analyst@test.local").one()
            audit = db.query(AuditLog).filter(
                AuditLog.action == "lifecycle.disposition_bulk"
            ).one()
            assert audit.actor_id == str(analyst.id)
            assert audit.actor_email == "analyst@test.local"

    def test_bulk_disposition_updates_found_ids_and_audits_partial_request(
        self, client, admin_token
    ):
        found_id = self._seed_event(
            name="api-lifecycle-bulk-found", detected_at=datetime.now(UTC)
        )
        missing_id = uuid.uuid4()
        r = client.post(
            "/api/v1/lifecycle/events/disposition-bulk",
            json={
                "event_ids": [str(found_id), str(missing_id)],
                "disposition": "false_positive_rename",
                "note": "Known source rename",
            },
            headers=self._headers(admin_token),
        )
        assert r.status_code == 200
        assert r.json() == {"updated": 1}
        with TestSessionLocal() as db:
            event = db.get(AccountLifecycleEvent, found_id)
            assert event.disposition == EventDisposition.false_positive_rename
            audit = db.query(AuditLog).filter(
                AuditLog.action == "lifecycle.disposition_bulk"
            ).one()
            assert audit.context == {
                "count": 1,
                "disposition": "false_positive_rename",
            }

    def test_bulk_disposition_with_only_missing_ids_reports_zero(
        self, client, admin_token
    ):
        r = client.post(
            "/api/v1/lifecycle/events/disposition-bulk",
            json={
                "event_ids": [str(uuid.uuid4())],
                "disposition": "accepted_risk",
            },
            headers=self._headers(admin_token),
        )
        assert r.status_code == 200
        assert r.json() == {"updated": 0}


class TestExpectedAccounts:
    @pytest.fixture(autouse=True)
    def _clean_expected_account_rows(self):
        with TestSessionLocal() as db:
            db.query(AccountLifecycleEvent).filter(
                AccountLifecycleEvent.suppressed_by_rule_id.is_not(None)
            ).delete(synchronize_session=False)
            db.query(ExpectedAccountRule).delete()
            db.query(AuditLog).filter(
                AuditLog.action.like("expected_account.%")
            ).delete(synchronize_session=False)
            db.commit()
        yield
        with TestSessionLocal() as db:
            db.query(AccountLifecycleEvent).filter(
                AccountLifecycleEvent.suppressed_by_rule_id.is_not(None)
            ).delete(synchronize_session=False)
            db.query(ExpectedAccountRule).delete()
            db.query(AuditLog).filter(
                AuditLog.action.like("expected_account.%")
            ).delete(synchronize_session=False)
            db.commit()

    @staticmethod
    def _headers(token: str) -> dict[str, str]:
        return {"Authorization": f"Bearer {token}"}

    @staticmethod
    def _body(**overrides):
        body = {
            "name": "service accounts",
            "scope": "global",
            "target": {},
            "account_name_glob": "svc_*",
            "approved_by": "ciso@example.com",
        }
        body.update(overrides)
        return body

    def test_list_requires_auth(self, client):
        assert client.get("/api/v1/expected-accounts").status_code == 401

    @pytest.mark.parametrize(
        ("token_fixture", "expected_status"),
        [
            ("admin_token", 200),
            ("analyst_token", 200),
            ("auditor_token", 200),
            ("viewer_token", 403),
        ],
    )
    def test_list_role_matrix(self, client, request, token_fixture, expected_status):
        token = request.getfixturevalue(token_fixture)
        response = client.get(
            "/api/v1/expected-accounts", headers=self._headers(token)
        )
        assert response.status_code == expected_status

    @pytest.mark.parametrize(
        ("token_fixture", "expected_status"),
        [
            ("admin_token", 201),
            ("analyst_token", 201),
            ("auditor_token", 403),
            ("viewer_token", 403),
        ],
    )
    def test_create_role_matrix(
        self, client, request, token_fixture, expected_status
    ):
        token = request.getfixturevalue(token_fixture)
        response = client.post(
            "/api/v1/expected-accounts",
            json=self._body(name=f"rule-{token_fixture}"),
            headers=self._headers(token),
        )
        assert response.status_code == expected_status

    def test_create_requires_approved_by(self, client, admin_token):
        body = self._body()
        body.pop("approved_by")
        response = client.post(
            "/api/v1/expected-accounts",
            json=body,
            headers=self._headers(admin_token),
        )
        assert response.status_code == 422

    def test_create_rejects_blank_approval_identity(self, client, admin_token):
        response = client.post(
            "/api/v1/expected-accounts",
            json=self._body(approved_by="   "),
            headers=self._headers(admin_token),
        )
        assert response.status_code == 422

    def test_create_and_list_rule_with_audit_record(self, client, admin_token):
        response = client.post(
            "/api/v1/expected-accounts",
            json=self._body(match_principal_types=["service"]),
            headers=self._headers(admin_token),
        )
        assert response.status_code == 201, response.text
        created = response.json()
        assert created["active"] is True
        assert created["match_principal_types"] == ["service"]

        listed = client.get(
            "/api/v1/expected-accounts", headers=self._headers(admin_token)
        )
        assert listed.status_code == 200
        assert listed.json()["items"] == [created]
        with TestSessionLocal() as db:
            audit = db.query(AuditLog).filter(
                AuditLog.action == "expected_account.create"
            ).one()
            assert audit.actor_email == "admin@test.local"
            assert audit.subject_id == created["id"]
            assert audit.context == {
                "glob": "svc_*",
                "approved_by": "ciso@example.com",
            }

    @pytest.mark.parametrize(
        ("scope", "target"),
        [
            ("global", {}),
            ("platform", {"platform": "windows"}),
            ("asset", {"asset_id": "11111111-1111-1111-1111-111111111111"}),
            (
                "asset_group",
                {"asset_ids": ["11111111-1111-1111-1111-111111111111"]},
            ),
            ("tag", {"key": "environment", "value": "prod"}),
        ],
    )
    def test_create_accepts_scope_specific_targets(
        self, client, admin_token, scope, target
    ):
        response = client.post(
            "/api/v1/expected-accounts",
            json=self._body(name=f"{scope}-rule", scope=scope, target=target),
            headers=self._headers(admin_token),
        )
        assert response.status_code == 201, response.text
        assert response.json()["target"] == target

    @pytest.mark.parametrize(
        ("scope", "target"),
        [
            ("global", {"platform": "windows"}),
            ("platform", {}),
            ("platform", {"platform": "not-a-platform"}),
            ("asset", {"asset_id": "not-a-uuid"}),
            ("asset_group", {"asset_ids": []}),
            ("asset_group", {"asset_ids": ["not-a-uuid"]}),
            ("tag", {"key": "", "value": "prod"}),
            ("tag", {"key": "environment"}),
        ],
    )
    def test_create_rejects_invalid_scope_specific_targets(
        self, client, admin_token, scope, target
    ):
        response = client.post(
            "/api/v1/expected-accounts",
            json=self._body(scope=scope, target=target),
            headers=self._headers(admin_token),
        )
        assert response.status_code == 422

    def test_create_rejects_unknown_scope_and_principal_type(
        self, client, admin_token
    ):
        unknown_scope = client.post(
            "/api/v1/expected-accounts",
            json=self._body(scope="tenant"),
            headers=self._headers(admin_token),
        )
        unknown_principal = client.post(
            "/api/v1/expected-accounts",
            json=self._body(match_principal_types=["robot"]),
            headers=self._headers(admin_token),
        )
        assert unknown_scope.status_code == 422
        assert unknown_principal.status_code == 422

    @pytest.mark.parametrize("scope", ["asset", "asset_group"])
    def test_uuid_targets_are_canonicalized_and_match_actual_assets(
        self, client, admin_token, scope
    ):
        from app.services.lifecycle import rule_matches

        canonical = "abcdefab-cdef-abcd-efab-cdefabcdefab"
        noncanonical = "{ABCDEFAB-CDEF-ABCD-EFAB-CDEFABCDEFAB}"
        target = (
            {"asset_id": noncanonical}
            if scope == "asset"
            else {"asset_ids": [noncanonical]}
        )
        response = client.post(
            "/api/v1/expected-accounts",
            json=self._body(scope=scope, target=target),
            headers=self._headers(admin_token),
        )
        assert response.status_code == 201, response.text
        persisted_target = response.json()["target"]
        assert persisted_target == (
            {"asset_id": canonical}
            if scope == "asset"
            else {"asset_ids": [canonical]}
        )
        with TestSessionLocal() as db:
            rule = db.get(ExpectedAccountRule, uuid.UUID(response.json()["id"]))
            assert rule_matches(
                rule,
                account_name="svc_worker",
                principal_type=PrincipalType.human,
                platform=Platform.windows,
                asset_id=canonical,
                asset_tags={},
                now=datetime.now(UTC),
            ) is True

    def test_asset_group_target_accepts_500_ids_and_rejects_amplification(
        self, client, admin_token
    ):
        boundary = [str(uuid.UUID(int=value)) for value in range(1, 501)]
        accepted = client.post(
            "/api/v1/expected-accounts",
            json=self._body(scope="asset_group", target={"asset_ids": boundary}),
            headers=self._headers(admin_token),
        )
        overflow = client.post(
            "/api/v1/expected-accounts",
            json=self._body(
                name="overflow",
                scope="asset_group",
                target={"asset_ids": boundary + [str(uuid.UUID(int=501))]},
            ),
            headers=self._headers(admin_token),
        )
        duplicate = client.post(
            "/api/v1/expected-accounts",
            json=self._body(
                name="duplicate",
                scope="asset_group",
                target={"asset_ids": [boundary[0], boundary[0]]},
            ),
            headers=self._headers(admin_token),
        )
        assert accepted.status_code == 201, accepted.text
        assert len(accepted.json()["target"]["asset_ids"]) == 500
        assert overflow.status_code == 422
        assert duplicate.status_code == 422

    @pytest.mark.parametrize("field", ["name", "account_name_glob"])
    def test_name_and_glob_enforce_database_length_boundaries(
        self, client, admin_token, field
    ):
        accepted = client.post(
            "/api/v1/expected-accounts",
            json=self._body(**{field: "x" * 255}),
            headers=self._headers(admin_token),
        )
        rejected = client.post(
            "/api/v1/expected-accounts",
            json=self._body(**{field: "x" * 256}),
            headers=self._headers(admin_token),
        )
        assert accepted.status_code == 201, accepted.text
        assert rejected.status_code == 422

    def test_expiry_must_be_timezone_aware(self, client, admin_token):
        naive = client.post(
            "/api/v1/expected-accounts",
            json=self._body(expires_at="2026-09-01T12:00:00"),
            headers=self._headers(admin_token),
        )
        aware = client.post(
            "/api/v1/expected-accounts",
            json=self._body(
                name="aware-expiry", expires_at="2026-09-01T20:00:00+08:00"
            ),
            headers=self._headers(admin_token),
        )
        assert naive.status_code == 422
        assert aware.status_code == 201, aware.text

    def test_list_is_stably_ordered_and_paginated(self, client, admin_token):
        rule_ids = []
        for index in range(3):
            response = client.post(
                "/api/v1/expected-accounts",
                json=self._body(name=f"ordered-{index}"),
                headers=self._headers(admin_token),
            )
            assert response.status_code == 201
            rule_ids.append(response.json()["id"])
        with TestSessionLocal() as db:
            for index, rule_id in enumerate(rule_ids):
                db.get(ExpectedAccountRule, uuid.UUID(rule_id)).created_at = datetime(
                    2026, 8, 8, index, tzinfo=UTC
                )
            db.commit()

        response = client.get(
            "/api/v1/expected-accounts?limit=1&offset=1",
            headers=self._headers(admin_token),
        )
        assert response.status_code == 200
        assert response.json()["total"] == 3
        assert response.json()["limit"] == 1
        assert response.json()["offset"] == 1
        assert [item["name"] for item in response.json()["items"]] == ["ordered-1"]

    @pytest.mark.parametrize("query", ["limit=0", "limit=501", "offset=-1"])
    def test_list_rejects_invalid_pagination(self, client, admin_token, query):
        response = client.get(
            f"/api/v1/expected-accounts?{query}",
            headers=self._headers(admin_token),
        )
        assert response.status_code == 422

    def test_admin_updates_rule_and_audits_change(
        self, client, admin_token, analyst_token
    ):
        created = client.post(
            "/api/v1/expected-accounts",
            json=self._body(),
            headers=self._headers(admin_token),
        ).json()
        denied = client.patch(
            f"/api/v1/expected-accounts/{created['id']}",
            json={"name": "analyst edit"},
            headers=self._headers(analyst_token),
        )
        updated = client.patch(
            f"/api/v1/expected-accounts/{created['id']}",
            json={"name": "updated rule", "account_name_glob": "app_*"},
            headers=self._headers(admin_token),
        )
        assert denied.status_code == 403
        assert updated.status_code == 200
        assert updated.json()["name"] == "updated rule"
        assert updated.json()["account_name_glob"] == "app_*"
        with TestSessionLocal() as db:
            audit = db.query(AuditLog).filter(
                AuditLog.action == "expected_account.update"
            ).one()
            assert audit.actor_email == "admin@test.local"
            assert audit.subject_id == created["id"]

    def test_update_validates_boundaries_and_timezone(self, client, admin_token):
        created = client.post(
            "/api/v1/expected-accounts",
            json=self._body(),
            headers=self._headers(admin_token),
        ).json()
        for payload in (
            {"name": "x" * 256},
            {"account_name_glob": "x" * 256},
            {"expires_at": "2026-09-01T12:00:00"},
        ):
            response = client.patch(
                f"/api/v1/expected-accounts/{created['id']}",
                json=payload,
                headers=self._headers(admin_token),
            )
            assert response.status_code == 422

    @pytest.mark.parametrize("field", ["name", "account_name_glob", "active"])
    def test_update_rejects_null_for_non_nullable_fields(
        self, client, admin_token, field
    ):
        created = client.post(
            "/api/v1/expected-accounts",
            json=self._body(),
            headers=self._headers(admin_token),
        ).json()
        response = client.patch(
            f"/api/v1/expected-accounts/{created['id']}",
            json={field: None},
            headers=self._headers(admin_token),
        )
        assert response.status_code == 422

    def test_deactivate_preserves_rule_and_suppressed_event_evidence(
        self, client, admin_token, analyst_token, _seed_db
    ):
        created = client.post(
            "/api/v1/expected-accounts",
            json=self._body(),
            headers=self._headers(admin_token),
        ).json()
        rule_id = uuid.UUID(created["id"])
        with TestSessionLocal() as db:
            event = AccountLifecycleEvent(
                asset_id=uuid.UUID(_seed_db["asset_id"]),
                asset_id_at_event=uuid.UUID(_seed_db["asset_id"]),
                asset_hostname_at_event="test-rhel-01.local",
                account_name="svc_retained",
                auth_source=AuthSource.local,
                platform=Platform.rhel,
                event_type=LifecycleEventType.created,
                detected_at=datetime.now(UTC),
                privilege_classification_at_event=PrivilegeClass.privileged_service,
                is_privileged_at_event=True,
                principal_type_at_event=PrincipalType.service,
                enabled_status_at_event=EnabledStatus.enabled,
                risk_at_event=EventRisk.high,
                collection_mode="live",
                disposition=EventDisposition.auto_suppressed,
                suppressed_by_rule_id=rule_id,
            )
            db.add(event)
            db.commit()
            event_id = event.id

        denied = client.delete(
            f"/api/v1/expected-accounts/{created['id']}",
            headers=self._headers(analyst_token),
        )
        response = client.delete(
            f"/api/v1/expected-accounts/{created['id']}",
            headers=self._headers(admin_token),
        )
        assert denied.status_code == 403
        assert response.status_code == 204
        with TestSessionLocal() as db:
            rule = db.get(ExpectedAccountRule, rule_id)
            event = db.get(AccountLifecycleEvent, event_id)
            assert rule is not None
            assert rule.active is False
            assert event.suppressed_by_rule_id == rule_id
            audit = db.query(AuditLog).filter(
                AuditLog.action == "expected_account.deactivate"
            ).one()
            assert audit.actor_email == "admin@test.local"
            assert audit.subject_id == created["id"]
