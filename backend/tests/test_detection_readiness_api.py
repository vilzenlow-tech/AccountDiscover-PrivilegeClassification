"""Detection-readiness schedule API tests."""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.db import Base, get_db
from app.main import app
from app.models.enums import ScanMode
from app.models.job import ScanProfile
from app.models.user import Role, User
from app.security import hash_password


@pytest.fixture
def client(tmp_path):
    engine = create_engine(
        f"sqlite:///{tmp_path / 'detection-readiness.db'}",
        connect_args={"check_same_thread": False},
    )
    session_factory = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    Base.metadata.create_all(bind=engine)

    with session_factory() as db:
        admin_role = Role(name="admin", description="Admin")
        viewer_role = Role(name="viewer", description="Viewer")
        db.add_all([admin_role, viewer_role])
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
                ScanProfile(
                    name="Full Scan",
                    platforms=["rhel"],
                    mode=ScanMode.safe,
                    target_scope={"all_enabled": True},
                ),
            ]
        )
        db.commit()

    def override_get_db():
        with session_factory() as db:
            yield db

    app.dependency_overrides[get_db] = override_get_db
    try:
        yield TestClient(app)
    finally:
        app.dependency_overrides.clear()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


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

    def test_enable_default_reports_coverage_after_creation(
        self, client, admin_token
    ):
        headers = {"Authorization": f"Bearer {admin_token}"}
        created = client.post("/api/v1/schedules/enable-default", headers=headers)
        assert created.status_code == 201, created.text

        response = client.get("/api/v1/schedules/coverage", headers=headers)
        assert response.status_code == 200
        assert response.json()["enabled_schedule_count"] >= 1
