"""Report artifact download authorization and safety boundaries."""

from __future__ import annotations

import gzip
import uuid
from datetime import UTC, datetime

from app.models.audit import AuditLog
from app.models.enums import ReportType
from app.models.report_schedule import ReportRun

pytest_plugins = ("tests.report_api_support",)


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _run(session_factory, *, raw=b"account_name\nalice\n", filename="report.csv"):
    with session_factory() as db:
        run = ReportRun(
            schedule_id=None,
            report_type=ReportType.account_lifecycle,
            parameters={},
            window_start=datetime(2026, 8, 1, tzinfo=UTC),
            window_end=datetime(2026, 8, 2, tzinfo=UTC),
            status="success",
            artifact_gzip=gzip.compress(raw, mtime=0) if raw is not None else None,
            artifact_filename=filename,
        )
        db.add(run)
        db.commit()
        return run.id


def test_download_requires_auth_and_read_export_permissions(
    client,
    session_factory,
    admin_token,
    analyst_token,
    auditor_token,
    operator_token,
    viewer_token,
):
    run_id = _run(session_factory)
    path = f"/api/v1/report-runs/{run_id}/download"

    assert client.get(path).status_code == 401
    for token in (operator_token, viewer_token):
        assert client.get(path, headers=_auth(token)).status_code == 403
    for token in (admin_token, analyst_token, auditor_token):
        assert client.get(path, headers=_auth(token)).status_code == 200


def test_csv_download_has_length_safe_filename_and_audit(
    client, session_factory, auditor_token
):
    raw = b"account_name\nalice\n"
    run_id = _run(
        session_factory,
        raw=raw,
        filename='../../private\r\nX-Leak: yes "report".csv',
    )

    response = client.get(
        f"/api/v1/report-runs/{run_id}/download",
        headers=_auth(auditor_token),
    )

    assert response.status_code == 200
    assert response.content == raw
    assert response.headers["content-type"].startswith("text/csv")
    assert response.headers["content-length"] == str(len(raw))
    disposition = response.headers["content-disposition"]
    assert "\r" not in disposition and "\n" not in disposition
    assert "/" not in disposition and "\\" not in disposition
    assert '"report"' not in disposition
    assert "x-leak" not in response.headers
    with session_factory() as db:
        audit = db.query(AuditLog).filter_by(
            action="report_run.download",
            subject_id=str(run_id),
        ).one()
        assert audit.subject_id == str(run_id)


def test_xlsx_download_uses_office_mime(client, session_factory, admin_token):
    raw = b"PK\x03\x04workbook"
    run_id = _run(session_factory, raw=raw, filename="evidence.xlsx")

    response = client.get(
        f"/api/v1/report-runs/{run_id}/download",
        headers=_auth(admin_token),
    )

    assert response.status_code == 200
    assert response.content == raw
    assert response.headers["content-type"].startswith(
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    )


def test_missing_run_or_artifact_is_not_found(client, session_factory, admin_token):
    missing = uuid.UUID(int=0)
    assert client.get(
        f"/api/v1/report-runs/{missing}/download",
        headers=_auth(admin_token),
    ).status_code == 404
    run_id = _run(session_factory, raw=None)
    assert client.get(
        f"/api/v1/report-runs/{run_id}/download",
        headers=_auth(admin_token),
    ).status_code == 404


def test_corrupt_artifact_returns_controlled_error(
    client, session_factory, admin_token
):
    run_id = _run(session_factory)
    with session_factory() as db:
        db.get(ReportRun, run_id).artifact_gzip = b"not gzip private@example.com"
        db.commit()

    response = client.get(
        f"/api/v1/report-runs/{run_id}/download",
        headers=_auth(admin_token),
    )

    assert response.status_code == 422
    assert "private@example.com" not in response.text


def test_oversize_artifact_stops_at_bounded_limit(
    client, session_factory, admin_token, monkeypatch
):
    from app.api.v1 import report_schedules

    monkeypatch.setattr(report_schedules, "_MAX_DOWNLOAD_BYTES", 32)
    run_id = _run(session_factory, raw=b"x" * 33)

    response = client.get(
        f"/api/v1/report-runs/{run_id}/download",
        headers=_auth(admin_token),
    )

    assert response.status_code == 413
    assert response.headers.get("content-length") != "33"
