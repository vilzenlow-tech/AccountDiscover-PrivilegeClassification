"""Isolated FastAPI fixtures for scheduled-report API tests."""

from __future__ import annotations

import os
from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session, sessionmaker

import app.models  # noqa: F401
from app.db import Base, get_db
from app.main import app
from app.models.audit import AuditLog
from app.models.notification import Notification
from app.models.report_schedule import ReportRun, ReportSchedule
from app.models.user import Role, User
from app.security import hash_password


@pytest.fixture(scope="session", autouse=True)
def report_api_database(tmp_path_factory):
    database_dir = tmp_path_factory.mktemp(f"report-api-{os.getpid()}")
    database_path = database_dir / f"report_api_{os.getpid()}.db"
    engine = create_engine(
        f"sqlite:///{database_path}",
        connect_args={"check_same_thread": False},
    )
    report_api_session = sessionmaker(
        bind=engine,
        autocommit=False,
        autoflush=False,
    )

    @event.listens_for(engine, "connect")
    def _enable_foreign_keys(dbapi_connection, _record) -> None:
        dbapi_connection.execute("PRAGMA foreign_keys=ON")

    Base.metadata.create_all(bind=engine)
    with report_api_session() as db:
        users = []
        for role_name in (
            "admin",
            "security_analyst",
            "auditor",
            "operator",
            "viewer",
        ):
            role = Role(name=role_name, description=f"{role_name} test role")
            db.add(role)
            db.flush()
            users.append(
                User(
                    email=f"{role_name}@reports.test",
                    password_hash=hash_password("TestPass123!"),
                    roles=[role],
                    must_change_password=False,
                )
            )
        db.add_all(users)
        db.commit()
    yield report_api_session
    Base.metadata.drop_all(bind=engine)
    engine.dispose()


@pytest.fixture(autouse=True)
def clean_report_rows(report_api_database):
    yield
    with report_api_database() as db:
        db.query(Notification).delete()
        db.query(ReportRun).delete()
        db.query(ReportSchedule).delete()
        db.query(AuditLog).filter(AuditLog.action.like("report_%")).delete(
            synchronize_session=False
        )
        db.commit()


@pytest.fixture
def session_factory(report_api_database):
    return report_api_database


@pytest.fixture
def client(report_api_database):
    def _override_get_db() -> Iterator[Session]:
        session = report_api_database()
        try:
            yield session
        finally:
            session.close()

    previous = app.dependency_overrides.get(get_db)
    app.dependency_overrides[get_db] = _override_get_db
    try:
        yield TestClient(app)
    finally:
        if previous is None:
            app.dependency_overrides.pop(get_db, None)
        else:
            app.dependency_overrides[get_db] = previous


def _token(client: TestClient, role: str) -> str:
    response = client.post(
        "/api/v1/auth/login",
        json={
            "email": f"{role}@reports.test",
            "password": "TestPass123!",
        },
    )
    assert response.status_code == 200
    return response.json()["access_token"]


@pytest.fixture
def admin_token(client):
    return _token(client, "admin")


@pytest.fixture
def analyst_token(client):
    return _token(client, "security_analyst")


@pytest.fixture
def auditor_token(client):
    return _token(client, "auditor")


@pytest.fixture
def operator_token(client):
    return _token(client, "operator")


@pytest.fixture
def viewer_token(client):
    return _token(client, "viewer")
