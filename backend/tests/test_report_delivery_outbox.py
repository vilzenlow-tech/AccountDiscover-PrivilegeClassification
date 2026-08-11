"""Durable report completion and claimed email-delivery outbox."""

from __future__ import annotations

import gzip
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import create_engine, event
from sqlalchemy.dialects import postgresql
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import sessionmaker

import app.models  # noqa: F401
from app.db import Base
from app.models.enums import ReportType
from app.models.notification import Notification
from app.models.report_schedule import ReportRun, ReportSchedule
from app.services import report_delivery, report_execution
from app.services.reports import ReportArtifact

NOW = datetime(2026, 8, 11, 6, 0, 30, tzinfo=UTC)
START = NOW - timedelta(days=7)


def _utc(value):
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


@pytest.fixture
def session_factory(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'report-outbox.db'}")

    @event.listens_for(engine, "connect")
    def _foreign_keys(dbapi_connection, _record):
        dbapi_connection.execute("PRAGMA foreign_keys=ON")

    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    yield factory
    engine.dispose()


def _artifact():
    return ReportArtifact(
        rows=[{"account_name": "alice"}],
        gzipped=gzip.compress(b"account_name\nalice\n", mtime=0),
        filename="account_lifecycle.csv",
        coverage={"coverage_pct": 100, "assets_total": 1, "assets_stale": 0},
    )


def _seed(
    session_factory,
    *,
    recipients=None,
    status="pending",
    delivery_status="not_requested",
    delivery_started_at=None,
    durable_artifact=False,
):
    with session_factory() as db:
        schedule = ReportSchedule(
            name=f"Outbox {uuid.uuid4()}",
            report_type=ReportType.account_lifecycle,
            cron="0 2 * * *",
            parameters={"window_days": 7},
            format="csv",
            enabled=True,
            email_recipients=recipients or [],
            next_run_at=NOW + timedelta(days=1),
        )
        db.add(schedule)
        db.flush()
        run = ReportRun(
            schedule_id=schedule.id,
            report_type=ReportType.account_lifecycle,
            parameters={
                "window_days": 7,
                "_format": "csv",
                "_schedule_name": "Frozen outbox report",
                "_email_recipients": recipients or [],
            },
            window_start=START,
            window_end=NOW,
            status=status,
            delivery_status=delivery_status,
            delivery_started_at=delivery_started_at,
        )
        db.add(run)
        db.flush()
        if durable_artifact:
            artifact = _artifact()
            run.started_at = START
            run.finished_at = NOW
            run.row_count = len(artifact.rows)
            run.coverage_snapshot = artifact.coverage
            run.artifact_gzip = artifact.gzipped
            run.artifact_filename = artifact.filename
            schedule.last_success_at = NOW
            db.add(
                Notification(
                    kind="report.ready",
                    severity="info",
                    title="Report ready: Frozen outbox report",
                    body="1 row.",
                    context={"report_run_id": str(run.id)},
                )
            )
        db.commit()
        return schedule.id, run.id


def test_generation_task_publishes_delivery_only_after_phase1_is_durable(
    monkeypatch, session_factory
):
    from app.workers import tasks

    schedule_id, run_id = _seed(
        session_factory,
        recipients=["audit@example.com"],
    )
    monkeypatch.setattr(report_execution, "generate_report", lambda *_a, **_k: _artifact())
    monkeypatch.setattr(tasks, "SessionLocal", session_factory)

    def forbidden_smtp(*_args, **_kwargs):
        raise AssertionError("SMTP ran inside phase 1")

    monkeypatch.setattr(report_execution, "deliver_report", forbidden_smtp, raising=False)
    monkeypatch.setattr(
        report_execution,
        "send_report_email",
        forbidden_smtp,
        raising=False,
    )
    queued = []

    class DeliveryQueue:
        def apply_async(self, *, args, task_id):
            assert args == [str(run_id)]
            assert task_id == f"report-delivery-{run_id}"
            with session_factory() as db:
                run = db.get(ReportRun, run_id)
                schedule = db.get(ReportSchedule, schedule_id)
                assert run.status == "success"
                assert run.delivery_status == "queued"
                assert run.delivery_started_at is not None
                assert run.artifact_gzip == _artifact().gzipped
                assert run.coverage_snapshot == _artifact().coverage
                assert _utc(schedule.last_success_at) == NOW
                assert (
                    db.query(Notification).filter_by(kind="report.ready").count()
                    == 1
                )
            queued.append(run_id)

    monkeypatch.setattr(tasks, "deliver_report_task", DeliveryQueue(), raising=False)

    result = tasks.run_report_task.run(str(run_id))

    assert result == {"status": "success", "rows": 1}
    assert queued == [run_id]


def test_no_recipients_commit_not_requested_without_email_publish(
    monkeypatch, session_factory
):
    from app.workers import tasks

    _, run_id = _seed(session_factory, recipients=[])
    monkeypatch.setattr(report_execution, "generate_report", lambda *_a, **_k: _artifact())
    monkeypatch.setattr(tasks, "SessionLocal", session_factory)
    queued = []
    monkeypatch.setattr(
        tasks,
        "deliver_report_task",
        type("Queue", (), {"apply_async": lambda *_a, **_k: queued.append(True)})(),
        raising=False,
    )

    tasks.run_report_task.run(str(run_id))

    with session_factory() as db:
        run = db.get(ReportRun, run_id)
        assert run.status == "success"
        assert run.delivery_status == "not_requested"
        assert run.delivery_started_at is None
        assert run.delivery_error is None
    assert queued == []


def test_ambiguous_delivery_publish_exception_keeps_success_queued(
    monkeypatch, session_factory
):
    from app.workers import tasks

    _, run_id = _seed(
        session_factory,
        recipients=["audit@example.com"],
    )
    monkeypatch.setattr(report_execution, "generate_report", lambda *_a, **_k: _artifact())
    monkeypatch.setattr(tasks, "SessionLocal", session_factory)
    published = []

    class AmbiguousQueue:
        def apply_async(self, *, args, task_id):
            published.append((args, task_id))
            raise ConnectionError("broker-secret private@example.com")

    monkeypatch.setattr(tasks, "deliver_report_task", AmbiguousQueue(), raising=False)

    result = tasks.run_report_task.run(str(run_id))

    with session_factory() as db:
        run = db.get(ReportRun, run_id)
        assert run.status == "success"
        assert run.delivery_status == "queued"
        assert run.delivery_started_at is not None
        assert run.delivery_error is None
    assert result == {"status": "success", "rows": 1}
    assert published == [([str(run_id)], f"report-delivery-{run_id}")]


def test_delivery_celery_task_validates_uuid_and_has_no_autoretry(
    monkeypatch, session_factory
):
    from app.services import report_execution as execution_module
    from app.workers import tasks

    _, run_id = _seed(
        session_factory,
        status="success",
        delivery_status="queued",
        delivery_started_at=NOW - timedelta(minutes=1),
        durable_artifact=True,
    )
    seen = []
    monkeypatch.setattr(tasks, "SessionLocal", session_factory)
    monkeypatch.setattr(
        execution_module,
        "deliver_report_run",
        lambda db, value: seen.append((db, value))
        or {"status": "success", "rows": 1},
        raising=False,
    )

    assert tasks.deliver_report_task.name == "adpct.deliver_report"
    assert getattr(tasks.deliver_report_task, "autoretry_for", ()) == ()
    assert tasks.deliver_report_task.run(str(run_id)) == {
        "status": "success",
        "rows": 1,
    }
    assert seen[0][1] == run_id

    seen.clear()
    assert tasks.deliver_report_task.run("not-a-uuid") == {
        "error": "invalid_run_id"
    }
    assert tasks.deliver_report_task.run(None) == {"error": "invalid_run_id"}
    assert seen == []


def test_phase1_commit_failure_never_starts_smtp(monkeypatch, session_factory):
    schedule_id, run_id = _seed(
        session_factory,
        recipients=["audit@example.com"],
    )
    monkeypatch.setattr(report_execution, "generate_report", lambda *_a, **_k: _artifact())
    sent = []
    monkeypatch.setattr(
        report_execution,
        "send_report_email",
        lambda *_a, **_k: sent.append(True),
        raising=False,
    )
    monkeypatch.setattr(
        report_execution,
        "deliver_report",
        lambda *_a, **_k: sent.append(True),
        raising=False,
    )

    with session_factory() as db:
        real_commit = db.commit
        commits = 0

        def fail_phase1_commit():
            nonlocal commits
            commits += 1
            if commits == 2:
                raise OperationalError("phase1", {}, RuntimeError("private detail"))
            real_commit()

        monkeypatch.setattr(db, "commit", fail_phase1_commit)
        result = report_execution.execute_report_run(db, run_id)

    with session_factory() as db:
        run = db.get(ReportRun, run_id)
        assert result == {"status": "running", "rows": 0}
        assert run.status == "running"
        assert run.artifact_gzip is None
        assert run.delivery_status == "not_requested"
        assert db.query(Notification).filter_by(kind="report.ready").count() == 0
        assert db.get(ReportSchedule, schedule_id).last_success_at is None
    assert sent == []


def test_email_failure_cannot_undo_durable_success(monkeypatch, session_factory):
    schedule_id, run_id = _seed(
        session_factory,
        recipients=["audit@example.com"],
    )
    monkeypatch.setattr(report_execution, "generate_report", lambda *_a, **_k: _artifact())

    with session_factory() as db:
        report_execution.execute_report_run(db, run_id)

    monkeypatch.setattr(
        report_execution,
        "send_report_email",
        lambda **_kwargs: "SMTP connection failed; email delivery skipped.",
        raising=False,
    )
    with session_factory() as db:
        result = report_execution.deliver_report_run(db, run_id, now=NOW)

    with session_factory() as db:
        run = db.get(ReportRun, run_id)
        assert result == {"status": "success", "rows": 1}
        assert run.status == "success"
        assert run.delivery_status == "failed"
        assert run.delivery_error == "SMTP connection failed; email delivery skipped."
        assert run.artifact_gzip == _artifact().gzipped
        assert _utc(db.get(ReportSchedule, schedule_id).last_success_at) == NOW
        assert db.query(Notification).filter_by(kind="report.ready").count() == 1


def test_duplicate_success_tasks_never_regenerate_or_duplicate_notification(
    monkeypatch, session_factory
):
    from app.workers import tasks

    _, run_id = _seed(
        session_factory,
        recipients=["audit@example.com"],
        status="success",
        delivery_status="pending",
        durable_artifact=True,
    )
    monkeypatch.setattr(
        report_execution,
        "generate_report",
        lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("regenerated")),
    )
    monkeypatch.setattr(tasks, "SessionLocal", session_factory)
    queued = []

    class DeliveryQueue:
        def apply_async(self, *, args, task_id):
            queued.append((args, task_id))

    monkeypatch.setattr(tasks, "deliver_report_task", DeliveryQueue(), raising=False)

    first = tasks.run_report_task.run(str(run_id))
    second = tasks.run_report_task.run(str(run_id))

    with session_factory() as db:
        assert db.query(Notification).filter_by(kind="report.ready").count() == 1
    assert first == second == {"status": "success", "rows": 1}
    assert queued == [([str(run_id)], f"report-delivery-{run_id}")]


def test_delivery_claim_is_idempotent_and_stale_sending_is_recoverable(
    monkeypatch, session_factory
):
    _, run_id = _seed(
        session_factory,
        recipients=["audit@example.com"],
        status="success",
        delivery_status="sending",
        delivery_started_at=NOW - timedelta(hours=2),
        durable_artifact=True,
    )
    sent = []
    monkeypatch.setattr(
        report_execution,
        "send_report_email",
        lambda **_kwargs: sent.append(True),
        raising=False,
    )

    with session_factory() as db:
        first = report_execution.deliver_report_run(db, run_id, now=NOW)
    with session_factory() as db:
        second = report_execution.deliver_report_run(
            db,
            run_id,
            now=NOW + timedelta(seconds=1),
        )

    with session_factory() as db:
        run = db.get(ReportRun, run_id)
        assert run.delivery_status == "sent"
        assert _utc(run.delivery_started_at) == NOW
        assert run.delivery_error is None
    assert first == second == {"status": "success", "rows": 1}
    assert sent == [True]


def test_post_smtp_commit_failure_preserves_outbox_for_same_id_retry(
    monkeypatch, session_factory
):
    _, run_id = _seed(
        session_factory,
        recipients=["audit@example.com"],
        status="success",
        delivery_status="pending",
        durable_artifact=True,
    )
    message_ids = []
    monkeypatch.setattr(
        report_delivery,
        "smtp_configured",
        lambda: True,
    )
    monkeypatch.setattr(
        report_delivery,
        "_send_email",
        lambda _recipients, **kwargs: message_ids.append(kwargs["message_id"]),
    )

    with session_factory() as db:
        real_commit = db.commit
        commits = 0

        def fail_completion_commit():
            nonlocal commits
            commits += 1
            if commits == 2:
                raise OperationalError("completion", {}, RuntimeError("private detail"))
            real_commit()

        monkeypatch.setattr(db, "commit", fail_completion_commit)
        result = report_execution.deliver_report_run(db, run_id, now=NOW)

    with session_factory() as db:
        run = db.get(ReportRun, run_id)
        assert result == {"status": "success", "rows": 1}
        assert run.status == "success"
        assert run.delivery_status == "sending"
        assert _utc(run.delivery_started_at) == NOW
        run.delivery_started_at = NOW - timedelta(hours=2)
        db.commit()

    with session_factory() as db:
        report_execution.deliver_report_run(
            db,
            run_id,
            now=NOW + timedelta(seconds=1),
        )

    with session_factory() as db:
        assert db.get(ReportRun, run_id).delivery_status == "sent"
        assert db.query(Notification).filter_by(kind="report.ready").count() == 1
    assert message_ids == [
        f"<report-run-{run_id.hex}@adpct.invalid>",
        f"<report-run-{run_id.hex}@adpct.invalid>",
    ]


def test_delivery_claim_statement_is_success_only_stale_aware_and_skip_locked():
    sql = str(
        report_execution._report_delivery_claim_statement(uuid.uuid4(), NOW).compile(
            dialect=postgresql.dialect()
        )
    ).upper()

    assert "REPORT_RUNS.STATUS =" in sql
    assert "REPORT_RUNS.DELIVERY_STATUS =" in sql
    assert "REPORT_RUNS.DELIVERY_STARTED_AT <=" in sql
    assert "FOR UPDATE SKIP LOCKED" in sql
