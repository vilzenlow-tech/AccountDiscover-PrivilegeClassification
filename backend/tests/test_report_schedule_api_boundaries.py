"""Pagination and nested-collection boundaries for report schedule APIs."""

from __future__ import annotations

import os
import uuid
from pathlib import Path

import pytest
from pydantic import ValidationError

from app.models.enums import LifecycleEventType

pytest_plugins = ("tests.report_api_support",)

MAX_PAGE_OFFSET = 100_000
MAX_RECIPIENTS = 50


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _payload(name: str) -> dict:
    return {
        "name": name,
        "report_type": "account_lifecycle",
        "cron": "0 7 * * *",
        "parameters": {"event_types": ["created"], "window_days": 7},
        "format": "csv",
        "email_recipients": ["audit@example.com"],
    }


def _create(client, token: str, name: str) -> dict:
    response = client.post(
        "/api/v1/report-schedules",
        json=_payload(name),
        headers=_auth(token),
    )
    assert response.status_code == 201, response.text
    return response.json()


def test_report_api_database_is_temporary_and_process_scoped(session_factory):
    database_path = Path(session_factory.kw["bind"].url.database)

    assert database_path.name == f"report_api_{os.getpid()}.db"
    assert database_path.parent != Path.cwd()


@pytest.mark.parametrize("offset", [MAX_PAGE_OFFSET + 1, 10**100])
def test_schedule_list_rejects_oversized_offsets(client, admin_token, offset):
    response = client.get(
        f"/api/v1/report-schedules?offset={offset}",
        headers=_auth(admin_token),
    )

    assert response.status_code == 422


def test_schedule_list_accepts_maximum_offset(client, admin_token):
    response = client.get(
        f"/api/v1/report-schedules?offset={MAX_PAGE_OFFSET}",
        headers=_auth(admin_token),
    )

    assert response.status_code == 200
    assert response.json()["offset"] == MAX_PAGE_OFFSET


@pytest.mark.parametrize("offset", [MAX_PAGE_OFFSET + 1, 10**100])
def test_run_list_rejects_oversized_offsets(client, admin_token, offset):
    schedule_id = _create(client, admin_token, f"Run offset {offset}")["id"]

    response = client.get(
        f"/api/v1/report-schedules/{schedule_id}/runs?offset={offset}",
        headers=_auth(admin_token),
    )

    assert response.status_code == 422


def test_run_list_accepts_maximum_offset(client, admin_token):
    schedule_id = _create(client, admin_token, "Run max offset")["id"]

    response = client.get(
        f"/api/v1/report-schedules/{schedule_id}/runs?offset={MAX_PAGE_OFFSET}",
        headers=_auth(admin_token),
    )

    assert response.status_code == 200
    assert response.json()["offset"] == MAX_PAGE_OFFSET


def test_create_accepts_collection_maxima(client, admin_token):
    payload = _payload("Collection maxima")
    event_types = [event_type.value for event_type in LifecycleEventType]
    recipients = [f"audit{index}@example.com" for index in range(MAX_RECIPIENTS)]
    payload["parameters"]["event_types"] = event_types
    payload["email_recipients"] = recipients

    response = client.post(
        "/api/v1/report-schedules",
        json=payload,
        headers=_auth(admin_token),
    )

    assert response.status_code == 201, response.text
    assert response.json()["parameters"]["event_types"] == event_types
    assert response.json()["email_recipients"] == recipients


@pytest.mark.parametrize(
    "change",
    [
        {
            "parameters": {
                "event_types": [event_type.value for event_type in LifecycleEventType]
                + [LifecycleEventType.created.value]
            }
        },
        {
            "email_recipients": [
                f"audit{index}@example.com" for index in range(MAX_RECIPIENTS + 1)
            ]
        },
        {"parameters": {"event_types": [True]}},
        {"email_recipients": [True]},
    ],
)
def test_create_rejects_collection_overflow_and_non_strings(
    client, admin_token, change
):
    payload = _payload(f"Invalid collection {uuid.uuid4()}")
    payload.update(change)

    response = client.post(
        "/api/v1/report-schedules",
        json=payload,
        headers=_auth(admin_token),
    )

    assert response.status_code == 422


def test_create_dedupes_nested_collections_preserving_order(client, admin_token):
    payload = _payload("Deduped collections")
    payload["parameters"]["event_types"] = ["created", "disappeared", "created"]
    payload["email_recipients"] = [
        "First@Example.com",
        "second@example.com",
        "first@example.com",
    ]

    response = client.post(
        "/api/v1/report-schedules",
        json=payload,
        headers=_auth(admin_token),
    )

    assert response.status_code == 201, response.text
    assert response.json()["parameters"]["event_types"] == [
        "created",
        "disappeared",
    ]
    assert response.json()["email_recipients"] == [
        "First@Example.com",
        "second@example.com",
    ]


def test_patch_reuses_collection_maxima_and_dedupe(client, admin_token):
    schedule_id = _create(client, admin_token, "Patch collection boundary")["id"]
    event_types = [event_type.value for event_type in LifecycleEventType]
    recipients = [f"patch{index}@example.com" for index in range(MAX_RECIPIENTS)]

    accepted = client.patch(
        f"/api/v1/report-schedules/{schedule_id}",
        json={
            "parameters": {"event_types": event_types},
            "email_recipients": recipients,
        },
        headers=_auth(admin_token),
    )
    deduped = client.patch(
        f"/api/v1/report-schedules/{schedule_id}",
        json={
            "parameters": {"event_types": ["created", "renamed", "created"]},
            "email_recipients": ["Patch@Example.com", "patch@example.com"],
        },
        headers=_auth(admin_token),
    )

    assert accepted.status_code == 200, accepted.text
    assert accepted.json()["parameters"]["event_types"] == event_types
    assert accepted.json()["email_recipients"] == recipients
    assert deduped.status_code == 200, deduped.text
    assert deduped.json()["parameters"]["event_types"] == ["created", "renamed"]
    assert deduped.json()["email_recipients"] == ["Patch@Example.com"]


@pytest.mark.parametrize(
    "change",
    [
        {
            "parameters": {
                "event_types": [event_type.value for event_type in LifecycleEventType]
                + [LifecycleEventType.created.value]
            }
        },
        {
            "email_recipients": [
                f"patch{index}@example.com" for index in range(MAX_RECIPIENTS + 1)
            ]
        },
    ],
)
def test_patch_rejects_collection_overflow(client, admin_token, change):
    schedule_id = _create(client, admin_token, f"Patch overflow {uuid.uuid4()}")["id"]

    response = client.patch(
        f"/api/v1/report-schedules/{schedule_id}",
        json=change,
        headers=_auth(admin_token),
    )

    assert response.status_code == 422


def test_huge_event_types_stop_before_nested_validation(monkeypatch):
    from app.schemas import reports as report_schemas

    calls = 0

    def tracked_validation(_value):
        nonlocal calls
        calls += 1
        return [], False, None, None

    monkeypatch.setattr(report_schemas, "_validated_parameters", tracked_validation)
    with pytest.raises(ValidationError):
        report_schemas.ReportScheduleCreate(
            name="Huge events",
            cron="0 7 * * *",
            parameters={"event_types": ["created"] * 70_000},
        )
    assert calls == 0


def test_huge_recipients_stop_before_address_validation(monkeypatch):
    from app.schemas import reports as report_schemas

    calls = 0

    def tracked_validation(_value):
        nonlocal calls
        calls += 1
        return []

    monkeypatch.setattr(report_schemas, "_normalize_recipients", tracked_validation)
    with pytest.raises(ValidationError):
        report_schemas.ReportScheduleCreate(
            name="Huge recipients",
            cron="0 7 * * *",
            email_recipients=["audit@example.com"] * 70_000,
        )
    assert calls == 0
