"""Report run-now API durability and scheduler-parity tests."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from app.models.audit import AuditLog
from app.models.report_schedule import ReportRun, ReportSchedule

pytest_plugins = ("tests.report_api_support",)


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _schedule_payload(name: str) -> dict:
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


def _create(client, token: str, name: str):
    return client.post(
        "/api/v1/report-schedules",
        json=_schedule_payload(name),
        headers=_auth(token),
    )


def test_run_now_commits_exact_snapshot_and_audit_before_ambiguous_publish(
    client, analyst_token, session_factory, monkeypatch
):
    from app.workers import tasks

    created = _create(client, analyst_token, "Manual snapshot")
    schedule_id = uuid.UUID(created.json()["id"])
    published = []

    class AmbiguousQueue:
        def apply_async(self, *, args, task_id):
            run_id = uuid.UUID(args[0])
            with session_factory() as db:
                run = db.get(ReportRun, run_id)
                assert run is not None and run.status == "pending"
                audit = db.query(AuditLog).filter_by(
                    action="report_schedule.run_now",
                    subject_id=str(schedule_id),
                ).one()
                assert audit.subject_id == str(schedule_id)
            published.append((args, task_id))
            raise ConnectionError("accepted then acknowledgement lost")

    monkeypatch.setattr(tasks, "run_report_task", AmbiguousQueue())

    response = client.post(
        f"/api/v1/report-schedules/{schedule_id}/run",
        headers=_auth(analyst_token),
    )

    assert response.status_code == 202, response.text
    run_id = uuid.UUID(response.json()["id"])
    assert published == [([str(run_id)], f"report-run-{run_id}")]
    with session_factory() as db:
        run = db.get(ReportRun, run_id)
        assert run.status == "pending"
        assert run.parameters == {
            **_schedule_payload("Manual snapshot")["parameters"],
            "_format": "csv",
            "_schedule_name": "Manual snapshot",
            "_email_recipients": ["Audit@Example.com"],
        }
        assert run.window_end - run.window_start == timedelta(days=7)


def test_run_now_rejects_corrupt_non_dict_stored_parameters(
    client, analyst_token, session_factory, monkeypatch
):
    from app.workers import tasks

    schedule_id = uuid.UUID(_create(client, analyst_token, "Corrupt snapshot").json()["id"])
    with session_factory() as db:
        db.get(ReportSchedule, schedule_id).parameters = ["not", "a", "mapping"]
        db.commit()
    published = []
    monkeypatch.setattr(
        tasks,
        "run_report_task",
        type("Queue", (), {"apply_async": lambda *_a, **_k: published.append(True)})(),
    )

    response = client.post(
        f"/api/v1/report-schedules/{schedule_id}/run",
        headers=_auth(analyst_token),
    )

    assert response.status_code == 422
    assert published == []
    with session_factory() as db:
        assert db.query(ReportRun).filter_by(schedule_id=schedule_id).count() == 0


def test_run_now_normalizes_naive_prior_success_anchor(
    client, analyst_token, session_factory, monkeypatch
):
    from app.workers import tasks

    schedule_id = uuid.UUID(_create(client, analyst_token, "Naive anchor").json()["id"])
    anchor = datetime(2026, 8, 1, 3, 0)
    with session_factory() as db:
        db.get(ReportSchedule, schedule_id).last_success_at = anchor
        db.commit()
    monkeypatch.setattr(
        tasks,
        "run_report_task",
        type("Queue", (), {"apply_async": lambda *_a, **_k: None})(),
    )

    response = client.post(
        f"/api/v1/report-schedules/{schedule_id}/run",
        headers=_auth(analyst_token),
    )

    assert response.status_code == 202, response.text
    assert datetime.fromisoformat(response.json()["window_start"]) == anchor.replace(
        tzinfo=UTC
    )
