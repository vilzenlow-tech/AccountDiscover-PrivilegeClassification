"""Safe read API for report-ready in-app notifications."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest

from app.models.notification import Notification

pytest_plugins = ("tests.report_api_support",)


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _notification(
    db,
    *,
    title: str,
    created_at: datetime,
    kind: str = "report.ready",
    context=None,
) -> Notification:
    row = Notification(
        kind=kind,
        severity="info",
        title=title,
        body=f"Body for {title}",
        context=context,
        created_at=created_at,
    )
    db.add(row)
    db.flush()
    return row


def test_report_notifications_require_auth_and_report_read_permission(
    client,
    admin_token,
    analyst_token,
    auditor_token,
    operator_token,
    viewer_token,
):
    assert client.get("/api/v1/report-notifications").status_code == 401
    for token in (admin_token, analyst_token, auditor_token):
        assert client.get(
            "/api/v1/report-notifications", headers=_auth(token)
        ).status_code == 200
    for token in (operator_token, viewer_token):
        assert client.get(
            "/api/v1/report-notifications", headers=_auth(token)
        ).status_code == 403


def test_report_notifications_filter_order_and_paginate_server_side(
    client,
    admin_token,
    session_factory,
):
    now = datetime(2026, 8, 12, 1, 0, tzinfo=UTC)
    with session_factory() as db:
        _notification(db, title="Old ready", created_at=now - timedelta(minutes=3))
        _notification(db, title="Newest unrelated", created_at=now, kind="scan.failed")
        _notification(db, title="Newest ready", created_at=now - timedelta(minutes=1))
        _notification(db, title="Middle ready", created_at=now - timedelta(minutes=2))
        db.commit()

    first = client.get(
        "/api/v1/report-notifications?limit=2&offset=0",
        headers=_auth(admin_token),
    )
    second = client.get(
        "/api/v1/report-notifications?limit=2&offset=2",
        headers=_auth(admin_token),
    )

    assert first.status_code == 200, first.text
    assert first.json()["total"] == 3
    assert [item["title"] for item in first.json()["items"]] == [
        "Newest ready",
        "Middle ready",
    ]
    assert [item["title"] for item in second.json()["items"]] == ["Old ready"]
    assert second.json() | {"items": []} == {
        "items": [],
        "total": 3,
        "limit": 2,
        "offset": 2,
    }


def test_report_notifications_marshal_only_safe_context_fields(
    client,
    admin_token,
    session_factory,
):
    run_id = uuid.uuid4()
    now = datetime(2026, 8, 12, 2, 0, tzinfo=UTC)
    with session_factory() as db:
        _notification(
            db,
            title="Valid context",
            created_at=now,
            context={
                "report_run_id": str(run_id),
                "filename": "nested/report.csv",
                "internal_secret": "must not escape",
            },
        )
        _notification(
            db,
            title="Wrong context shape",
            created_at=now - timedelta(minutes=1),
            context=["not", "a", "mapping"],
        )
        _notification(
            db,
            title="Wrong context values",
            created_at=now - timedelta(minutes=2),
            context={"report_run_id": {"bad": "value"}, "filename": ["bad"]},
        )
        _notification(
            db,
            title="Invalid run identifier",
            created_at=now - timedelta(minutes=3),
            context={"report_run_id": "not-a-uuid", "filename": "orphan.csv"},
        )
        db.commit()

    response = client.get(
        "/api/v1/report-notifications?limit=10&offset=0",
        headers=_auth(admin_token),
    )

    assert response.status_code == 200, response.text
    items = response.json()["items"]
    assert set(items[0]) == {
        "id",
        "title",
        "body",
        "created_at",
        "report_run_id",
        "filename",
    }
    assert items[0]["report_run_id"] == str(run_id)
    assert items[0]["filename"] == "nested_report.csv"
    assert items[1]["report_run_id"] is None
    assert items[1]["filename"] is None
    assert items[2]["report_run_id"] is None
    assert items[2]["filename"] is None
    assert items[3]["report_run_id"] is None
    assert items[3]["filename"] == "orphan.csv"


@pytest.mark.parametrize("query", ["limit=0", "limit=201", "offset=-1", "offset=100001"])
def test_report_notifications_reject_unbounded_pagination(
    client,
    admin_token,
    query,
):
    response = client.get(
        f"/api/v1/report-notifications?{query}",
        headers=_auth(admin_token),
    )

    assert response.status_code == 422
