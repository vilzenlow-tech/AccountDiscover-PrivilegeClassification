"""Detection-readiness schedule API tests."""
from __future__ import annotations

from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Query, sessionmaker

from app.db import Base, get_db
from app.main import app
from app.models.enums import ScanMode
from app.models.job import ScanProfile, ScheduledScan
from app.models.user import Role, User
from app.security import hash_password


@pytest.fixture
def session_factory(tmp_path):
    engine = create_engine(
        f"sqlite:///{tmp_path / 'detection-readiness.db'}",
        connect_args={"check_same_thread": False},
    )
    session_factory = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    Base.metadata.create_all(bind=engine)

    with session_factory() as db:
        admin_role = Role(name="admin", description="Admin")
        viewer_role = Role(name="viewer", description="Viewer")
        analyst_role = Role(name="security_analyst", description="Security analyst")
        db.add_all([admin_role, viewer_role, analyst_role])
        db.flush()
        db.add_all(
            [
                User(
                    email="readiness-admin@test.local",
                    password_hash=hash_password("TestPass123!"),
                    roles=[admin_role],
                    must_change_password=False,
                ),
                User(
                    email="readiness-viewer@test.local",
                    password_hash=hash_password("TestPass123!"),
                    roles=[viewer_role],
                    must_change_password=False,
                ),
                User(
                    email="readiness-analyst@test.local",
                    password_hash=hash_password("TestPass123!"),
                    roles=[analyst_role],
                    must_change_password=False,
                ),
                ScanProfile(
                    name="Full Scan",
                    platforms=[],
                    mode=ScanMode.safe,
                    target_scope={"all_enabled": True},
                ),
            ]
        )
        db.commit()

    yield session_factory

    Base.metadata.drop_all(bind=engine)
    engine.dispose()


@pytest.fixture
def client(session_factory):
    def override_get_db():
        with session_factory() as db:
            yield db

    app.dependency_overrides[get_db] = override_get_db
    try:
        yield TestClient(app)
    finally:
        app.dependency_overrides.clear()


def _token(client: TestClient, email: str) -> str:
    response = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": "TestPass123!"},
    )
    assert response.status_code == 200
    return response.json()["access_token"]


@pytest.fixture
def admin_token(client):
    return _token(client, "readiness-admin@test.local")


@pytest.fixture
def viewer_token(client):
    return _token(client, "readiness-viewer@test.local")


@pytest.fixture
def analyst_token(client):
    return _token(client, "readiness-analyst@test.local")


class TestDetectionReadiness:
    def test_coverage_requires_auth(self, client):
        response = client.get("/api/v1/schedules/coverage")
        assert response.status_code == 401

    def test_coverage_reports_manual_only_when_no_schedule_exists(
        self, client, admin_token
    ):
        response = client.get(
            "/api/v1/schedules/coverage",
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert response.status_code == 200
        body = response.json()
        assert body["detection_mode"] in {
            "manual_only",
            "no_assets",
            "partial",
            "automatic",
        }
        assert "assets_unscheduled" in body
        assert "enabled_schedule_count" in body

    def test_viewer_cannot_enable_default_schedule(self, client, viewer_token):
        response = client.post(
            "/api/v1/schedules/enable-default",
            headers={"Authorization": f"Bearer {viewer_token}"},
        )
        assert response.status_code == 403

    def test_enable_default_creates_schedule_and_is_idempotent(
        self, client, admin_token
    ):
        headers = {"Authorization": f"Bearer {admin_token}"}
        first = client.post("/api/v1/schedules/enable-default", headers=headers)
        assert first.status_code == 201, first.text
        body = first.json()
        assert body["enabled"] is True
        assert body["next_run_at"] is not None

        second = client.post("/api/v1/schedules/enable-default", headers=headers)
        assert second.status_code == 409

    def test_security_analyst_can_enable_default_schedule(self, client, analyst_token):
        response = client.post(
            "/api/v1/schedules/enable-default",
            headers={"Authorization": f"Bearer {analyst_token}"},
        )

        assert response.status_code == 201
        assert response.json()["enabled"] is True

    def test_enable_default_never_falls_back_to_restricted_profile(
        self,
        client,
        admin_token,
        session_factory,
    ):
        with session_factory() as db:
            db.query(ScanProfile).delete()
            db.add(
                ScanProfile(
                    name="Restricted",
                    platforms=["rhel"],
                    mode=ScanMode.safe,
                    target_scope={"all_enabled": True},
                )
            )
            db.commit()

        response = client.post(
            "/api/v1/schedules/enable-default",
            headers={"Authorization": f"Bearer {admin_token}"},
        )

        assert response.status_code == 400
        assert "Full Scan" in response.json()["detail"]

    def test_enable_default_repairs_misconfigured_canonical_schedule(
        self,
        client,
        admin_token,
        session_factory,
    ):
        with session_factory() as db:
            full_scan = db.query(ScanProfile).filter_by(name="Full Scan").one()
            restricted = ScanProfile(
                name="Restricted repair",
                platforms=["rhel"],
                mode=ScanMode.safe,
                target_scope={"all_enabled": True},
            )
            db.add(restricted)
            db.flush()
            schedule = ScheduledScan(
                name="Daily discovery (all enabled assets)",
                description="broken",
                cron="0 9 * * 1",
                profile_id=restricted.id,
                scope={"asset_ids": []},
                enabled=False,
                requires_approval=True,
                next_run_at=None,
            )
            db.add(schedule)
            db.commit()
            schedule_id = str(schedule.id)
            full_scan_id = str(full_scan.id)

        response = client.post(
            "/api/v1/schedules/enable-default",
            headers={"Authorization": f"Bearer {admin_token}"},
        )

        assert response.status_code == 201, response.text
        body = response.json()
        assert body["id"] == schedule_id
        assert body["profile_id"] == full_scan_id
        assert body["cron"] == "0 2 * * *"
        assert body["scope"] == {"all_enabled": True}
        assert body["requires_approval"] is False
        assert body["enabled"] is True
        assert body["next_run_at"] is not None

        second = client.post(
            "/api/v1/schedules/enable-default",
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert second.status_code == 409

    def test_enable_default_unique_conflict_race_is_rolled_back(
        self, client, admin_token, session_factory, monkeypatch
    ):
        with session_factory() as db:
            profile = db.query(ScanProfile).filter(ScanProfile.name == "Full Scan").one()
            db.add(
                ScheduledScan(
                    name="Daily discovery (all enabled assets)",
                    description="Concurrent winner",
                    cron="0 2 * * *",
                    profile_id=profile.id,
                    scope={"all_enabled": True},
                    enabled=True,
                    requires_approval=False,
                    next_run_at=datetime.now(UTC),
                )
            )
            db.commit()

        original_first = Query.first

        def stale_schedule_lookup(query):
            entity = query.column_descriptions[0].get("entity")
            if entity is ScheduledScan:
                return None
            return original_first(query)

        monkeypatch.setattr(Query, "first", stale_schedule_lookup)
        race_client = TestClient(app, raise_server_exceptions=False)
        response = race_client.post(
            "/api/v1/schedules/enable-default",
            headers={"Authorization": f"Bearer {admin_token}"},
        )

        assert response.status_code == 409
        assert response.json() == {
            "detail": "The default discovery schedule already exists"
        }
        with session_factory() as db:
            assert db.query(ScheduledScan).count() == 1

    def test_enable_default_reports_coverage_after_creation(
        self, client, admin_token
    ):
        headers = {"Authorization": f"Bearer {admin_token}"}
        created = client.post("/api/v1/schedules/enable-default", headers=headers)
        assert created.status_code == 201, created.text

        response = client.get("/api/v1/schedules/coverage", headers=headers)
        assert response.status_code == 200
        assert response.json()["enabled_schedule_count"] == 0
        assert response.json()["detection_mode"] == "no_assets"
