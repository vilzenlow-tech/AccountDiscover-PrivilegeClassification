"""Report schedule API validation, permissions, and durable run-now tests."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

import pytest
from fastapi import HTTPException
from sqlalchemy.exc import IntegrityError

from app.models.enums import ReportType
from app.models.report_schedule import ReportRun, ReportSchedule
from app.security import ROLE_PERMISSIONS, Principal

pytest_plugins = ("tests.report_api_support",)


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _schedule_payload(name: str = "Daily PID report") -> dict:
    return {
        "name": name,
        "description": "Privileged creations",
        "report_type": "account_lifecycle",
        "cron": "0 7 * * *",
        "parameters": {
            "event_types": ["created"],
            "only_privileged": True,
            "scope": "os",
            "min_risk": "high",
            "window_days": 7,
        },
        "format": "csv",
        "email_recipients": ["Audit@Example.com", "audit@example.com"],
    }


def _create(client, token: str, name: str = "Daily PID report"):
    return client.post(
        "/api/v1/report-schedules",
        json=_schedule_payload(name),
        headers=_auth(token),
    )


def test_report_permissions_are_least_privilege():
    assert {
        permission
        for permission in ROLE_PERMISSIONS["admin"]
        if permission.startswith("reports:")
    } == {"reports:read", "reports:manage", "reports:admin", "reports:export"}
    assert {
        permission
        for permission in ROLE_PERMISSIONS["security_analyst"]
        if permission.startswith("reports:")
    } == {"reports:read", "reports:manage", "reports:export"}
    assert {
        permission
        for permission in ROLE_PERMISSIONS["auditor"]
        if permission.startswith("reports:")
    } == {"reports:read", "reports:export"}
    assert not any(
        permission.startswith("reports:")
        for role in ("viewer", "operator")
        for permission in ROLE_PERMISSIONS[role]
    )


def test_schedule_list_requires_auth_and_read_permission(
    client,
    admin_token,
    analyst_token,
    auditor_token,
    operator_token,
    viewer_token,
):
    assert client.get("/api/v1/report-schedules").status_code == 401
    for token in (admin_token, analyst_token, auditor_token):
        assert client.get(
            "/api/v1/report-schedules", headers=_auth(token)
        ).status_code == 200
    for token in (operator_token, viewer_token):
        assert client.get(
            "/api/v1/report-schedules", headers=_auth(token)
        ).status_code == 403


def test_create_and_admin_mutation_permission_matrix(
    client,
    admin_token,
    analyst_token,
    auditor_token,
    operator_token,
    viewer_token,
):
    assert _create(client, admin_token, "Admin schedule").status_code == 201
    assert _create(client, analyst_token, "Analyst schedule").status_code == 201
    for index, token in enumerate((auditor_token, operator_token, viewer_token)):
        assert _create(client, token, f"Denied {index}").status_code == 403

    schedule_id = _create(client, admin_token, "Delete permission").json()["id"]
    for token in (analyst_token, auditor_token, operator_token, viewer_token):
        assert client.patch(
            f"/api/v1/report-schedules/{schedule_id}",
            json={"description": "denied"},
            headers=_auth(token),
        ).status_code == 403
        assert client.delete(
            f"/api/v1/report-schedules/{schedule_id}", headers=_auth(token)
        ).status_code == 403
    assert client.patch(
        f"/api/v1/report-schedules/{schedule_id}",
        json={"description": "admin update"},
        headers=_auth(admin_token),
    ).status_code == 200
    assert client.delete(
        f"/api/v1/report-schedules/{schedule_id}", headers=_auth(admin_token)
    ).status_code == 204


def test_create_trims_fields_sets_future_next_run_and_dedupes_email(
    client, admin_token
):
    payload = _schedule_payload("  Daily trimmed  ")
    payload["description"] = "  review evidence  "
    payload["cron"] = "  0 7 * * *  "

    response = client.post(
        "/api/v1/report-schedules",
        json=payload,
        headers=_auth(admin_token),
    )

    assert response.status_code == 201, response.text
    body = response.json()
    assert body["name"] == "Daily trimmed"
    assert body["description"] == "review evidence"
    assert body["cron"] == "0 7 * * *"
    assert body["parameters"] == payload["parameters"]
    assert body["email_recipients"] == ["Audit@Example.com"]
    assert datetime.fromisoformat(body["next_run_at"]) > datetime.now(UTC)
    assert body["enabled"] is True


@pytest.mark.parametrize(
    "change",
    [
        {"name": "   "},
        {"name": "x" * 129},
        {"description": "x" * 513},
        {"cron": "not a cron"},
        {"cron": "0 0 31 2 *"},
        {"format": "pdf"},
        {"report_type": "other"},
        {"parameters": {"unknown": True}},
        {"parameters": {"_format": "csv"}},
        {"parameters": {"event_types": "created"}},
        {"parameters": {"only_privileged": 1}},
        {"parameters": {"scope": "all"}},
        {"parameters": {"min_risk": "HIGH"}},
        {"parameters": {"window_days": True}},
        {"parameters": {"window_days": -1}},
        {"parameters": {"window_days": 366}},
        {"parameters": {"window_days": "7"}},
        {"email_recipients": ["not-an-email"]},
        {"email_recipients": ["audit@example.com\r\nBcc: hidden@example.com"]},
        {"unexpected": "field"},
    ],
)
def test_create_rejects_invalid_public_input(client, admin_token, change):
    payload = _schedule_payload(f"Invalid {uuid.uuid4()}")
    payload.update(change)

    response = client.post(
        "/api/v1/report-schedules",
        json=payload,
        headers=_auth(admin_token),
    )

    assert response.status_code == 422


def test_parameters_use_independent_default_dicts():
    from app.schemas.reports import ReportScheduleCreate

    first = ReportScheduleCreate(name="one", cron="0 7 * * *")
    second = ReportScheduleCreate(name="two", cron="0 8 * * *")
    first.parameters["scope"] = "os"

    assert second.parameters == {}


def test_duplicate_name_is_conflict(client, admin_token):
    assert _create(client, admin_token, "Unique schedule").status_code == 201
    assert _create(client, admin_token, "Unique schedule").status_code == 409


def test_duplicate_name_flush_race_is_conflict():
    from app.api.v1.report_schedules import create_schedule
    from app.schemas.reports import ReportScheduleCreate

    class EmptyQuery:
        def filter(self, *_args):
            return self

        def first(self):
            return None

    class RacingDatabase:
        rolled_back = False

        def query(self, *_args):
            return EmptyQuery()

        def add(self, _row):
            return None

        def flush(self):
            raise IntegrityError("insert", {}, RuntimeError("unique name"))

        def rollback(self):
            self.rolled_back = True

    database = RacingDatabase()
    body = ReportScheduleCreate(name="Race", cron="0 7 * * *")

    with pytest.raises(HTTPException) as captured:
        create_schedule(
            body,
            database,
            Principal("actor", "admin@reports.test", ["admin"]),
        )

    assert captured.value.status_code == 409
    assert database.rolled_back is True


def test_patch_reuses_validation_and_controls_next_run(client, admin_token):
    created = _create(client, admin_token, "Patch transitions")
    schedule_id = created.json()["id"]

    disabled = client.patch(
        f"/api/v1/report-schedules/{schedule_id}",
        json={"enabled": False},
        headers=_auth(admin_token),
    )
    assert disabled.status_code == 200
    assert disabled.json()["next_run_at"] is None

    enabled = client.patch(
        f"/api/v1/report-schedules/{schedule_id}",
        json={"enabled": True},
        headers=_auth(admin_token),
    )
    assert enabled.status_code == 200
    assert datetime.fromisoformat(enabled.json()["next_run_at"]) > datetime.now(UTC)

    changed = client.patch(
        f"/api/v1/report-schedules/{schedule_id}",
        json={
            "cron": " 0 8 * * * ",
            "format": "xlsx",
            "parameters": {"window_days": 0, "scope": "db"},
            "email_recipients": ["One@Example.com", "one@example.com"],
        },
        headers=_auth(admin_token),
    )
    assert changed.status_code == 200, changed.text
    assert changed.json()["cron"] == "0 8 * * *"
    assert changed.json()["email_recipients"] == ["One@Example.com"]
    assert client.patch(
        f"/api/v1/report-schedules/{schedule_id}",
        json={"parameters": {"window_days": False}},
        headers=_auth(admin_token),
    ).status_code == 422


@pytest.mark.parametrize(
    "change",
    [
        {"cron": "invalid"},
        {"cron": "0 0 31 2 *"},
        {"format": "pdf"},
        {"parameters": {"_format": "csv"}},
        {"parameters": {"window_days": True}},
        {"email_recipients": ["bad address"]},
        {"enabled": None},
        {"enabled": "false"},
        {"enabled": 0},
        {"unknown": True},
    ],
)
def test_patch_rejects_invalid_public_input(client, admin_token, change):
    schedule_id = _create(client, admin_token, f"Patch invalid {uuid.uuid4()}").json()[
        "id"
    ]

    response = client.patch(
        f"/api/v1/report-schedules/{schedule_id}",
        json=change,
        headers=_auth(admin_token),
    )

    assert response.status_code == 422


def test_run_and_history_permission_matrix(
    client,
    admin_token,
    analyst_token,
    auditor_token,
    operator_token,
    viewer_token,
    monkeypatch,
):
    from app.workers import tasks

    schedule_id = _create(client, admin_token, "Endpoint permissions").json()["id"]
    monkeypatch.setattr(
        tasks,
        "run_report_task",
        type("Queue", (), {"apply_async": lambda *_a, **_k: None})(),
    )
    for token in (admin_token, analyst_token, auditor_token):
        assert client.get(
            f"/api/v1/report-schedules/{schedule_id}/runs",
            headers=_auth(token),
        ).status_code == 200
    for token in (operator_token, viewer_token):
        assert client.get(
            f"/api/v1/report-schedules/{schedule_id}/runs",
            headers=_auth(token),
        ).status_code == 403
    for token in (auditor_token, operator_token, viewer_token):
        assert client.post(
            f"/api/v1/report-schedules/{schedule_id}/run",
            headers=_auth(token),
        ).status_code == 403
    assert client.post(
        f"/api/v1/report-schedules/{schedule_id}/run",
        headers=_auth(analyst_token),
    ).status_code == 202


def test_list_is_deterministic_and_paginated(client, admin_token, session_factory):
    ids = [uuid.UUID(int=value) for value in (1, 2, 3)]
    created_at = datetime(2026, 8, 1, tzinfo=UTC)
    with session_factory() as db:
        for index, schedule_id in enumerate(ids):
            db.add(
                ReportSchedule(
                    id=schedule_id,
                    name=f"Ordered {index}",
                    report_type=ReportType.account_lifecycle,
                    cron="0 7 * * *",
                    created_at=created_at,
                )
            )
        db.commit()

    response = client.get(
        "/api/v1/report-schedules?limit=2&offset=1",
        headers=_auth(admin_token),
    )

    assert response.status_code == 200
    assert response.json()["total"] == 3
    assert [item["id"] for item in response.json()["items"]] == [str(ids[1]), str(ids[0])]


def test_run_history_missing_delete_retention_and_delivery_fields(
    client, admin_token, session_factory
):
    missing = uuid.UUID(int=0)
    assert client.get(
        f"/api/v1/report-schedules/{missing}/runs",
        headers=_auth(admin_token),
    ).status_code == 404
    schedule_id = uuid.UUID(_create(client, admin_token, "History").json()["id"])
    with session_factory() as db:
        run = ReportRun(
            schedule_id=schedule_id,
            report_type=ReportType.account_lifecycle,
            parameters={},
            window_start=datetime(2026, 8, 1, tzinfo=UTC),
            window_end=datetime(2026, 8, 2, tzinfo=UTC),
            status="success",
            delivery_status="queued",
            delivery_started_at=datetime(2026, 8, 2, 1, tzinfo=UTC),
        )
        db.add(run)
        db.commit()
        run_id = run.id

    history = client.get(
        f"/api/v1/report-schedules/{schedule_id}/runs",
        headers=_auth(admin_token),
    )
    assert history.status_code == 200
    item = history.json()["items"][0]
    assert item["status"] == "success"
    assert item["delivery_status"] == "queued"
    assert item["delivery_started_at"] is not None

    assert client.delete(
        f"/api/v1/report-schedules/{schedule_id}",
        headers=_auth(admin_token),
    ).status_code == 204
    with session_factory() as db:
        assert db.get(ReportRun, run_id).schedule_id is None
