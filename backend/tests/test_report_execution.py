"""Report execution state machine and Celery boundary."""

from __future__ import annotations

import gzip
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import create_engine, event
from sqlalchemy.dialects import postgresql
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

import app.models  # noqa: F401
from app.db import Base
from app.models.enums import ReportType
from app.models.notification import Notification
from app.models.report_schedule import ReportRun, ReportSchedule
from app.services import report_execution
from app.services.reports import ReportArtifact, ReportSizeLimitExceeded

NOW = datetime(2026, 8, 11, 6, 0, 30, tzinfo=UTC)
START = NOW - timedelta(days=7)


def _utc(value):
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


@pytest.fixture
def session_factory(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'report-execution.db'}")

    @event.listens_for(engine, "connect")
    def _foreign_keys(dbapi_connection, _record):
        dbapi_connection.execute("PRAGMA foreign_keys=ON")

    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    yield factory
    engine.dispose()


def _seed(session_factory, *, status="pending", anchor=None, recipients=None):
    recipients = recipients or []
    with session_factory() as db:
        schedule = ReportSchedule(
            name="Original report",
            report_type=ReportType.account_lifecycle,
            cron="0 2 * * *",
            parameters={"window_days": 7},
            format="xlsx",
            enabled=True,
            email_recipients=recipients,
            last_success_at=anchor,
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
                "_schedule_name": "Snapshot report",
                "_email_recipients": recipients,
            },
            window_start=START,
            window_end=NOW,
            status=status,
        )
        db.add(run)
        db.commit()
        return schedule.id, run.id


def _artifact():
    return ReportArtifact(
        rows=[{"account_name": "alice"}, {"account_name": "bob"}],
        gzipped=gzip.compress(b"account_name\nalice\nbob\n", mtime=0),
        filename="account_lifecycle.csv",
        coverage={"coverage_pct": 100, "assets_total": 2, "assets_stale": 0},
    )


def test_success_claims_running_before_generation_and_commits_artifact_notification_anchor(
    monkeypatch, session_factory
):
    schedule_id, run_id = _seed(session_factory)

    def generate(db, **kwargs):
        with session_factory() as observe:
            claimed = observe.get(ReportRun, run_id)
            assert claimed.status == "running"
            assert claimed.started_at is not None
        assert kwargs["fmt"] == "csv"
        return _artifact()

    monkeypatch.setattr(report_execution, "generate_report", generate)

    with session_factory() as db:
        report_execution.execute_report_run(db, run_id)
    with session_factory() as db:
        result = report_execution.deliver_report_run(db, run_id, now=NOW)

    with session_factory() as db:
        run = db.get(ReportRun, run_id)
        schedule = db.get(ReportSchedule, schedule_id)
        assert result == {"status": "success", "rows": 2}
        assert run.status == "success"
        assert run.row_count == 2
        assert run.artifact_gzip == _artifact().gzipped
        assert run.artifact_filename == "account_lifecycle.csv"
        assert run.coverage_snapshot == _artifact().coverage
        assert run.error_detail is None
        assert run.delivery_error is None
        assert run.delivery_status == "not_requested"
        assert run.delivery_started_at is None
        assert run.finished_at is not None
        assert _utc(schedule.last_success_at) == NOW
        notifications = db.query(Notification).filter_by(kind="report.ready").all()
        assert len(notifications) == 1
        assert notifications[0].context["report_run_id"] == str(run_id)


def test_delivery_error_is_nonfatal_and_persisted(monkeypatch, session_factory):
    schedule_id, run_id = _seed(
        session_factory,
        recipients=["audit@example.com"],
    )
    monkeypatch.setattr(report_execution, "generate_report", lambda *args, **kwargs: _artifact())

    def deliver(*, run, **_kwargs):
        assert run.status == "success"
        assert run.artifact_gzip == _artifact().gzipped
        assert run.artifact_filename == "account_lifecycle.csv"
        assert run.row_count == 2
        assert run.coverage_snapshot == _artifact().coverage
        return "SMTP connection failed; email delivery skipped."

    monkeypatch.setattr(
        report_execution,
        "send_report_email",
        deliver,
        raising=False,
    )

    with session_factory() as db:
        report_execution.execute_report_run(db, run_id)
    with session_factory() as db:
        result = report_execution.deliver_report_run(db, run_id, now=NOW)

    with session_factory() as db:
        run = db.get(ReportRun, run_id)
        assert result["status"] == "success"
        assert run.delivery_status == "failed"
        assert run.delivery_error == "SMTP connection failed; email delivery skipped."
        assert _utc(db.get(ReportSchedule, schedule_id).last_success_at) == NOW


def test_unexpected_delivery_exception_stays_success_and_hides_details(
    monkeypatch, session_factory
):
    _, run_id = _seed(session_factory, recipients=["audit@example.com"])
    monkeypatch.setattr(report_execution, "generate_report", lambda *args, **kwargs: _artifact())
    monkeypatch.setattr(
        report_execution,
        "send_report_email",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            RuntimeError("smtp-secret private@example.com")
        ),
        raising=False,
    )

    with session_factory() as db:
        report_execution.execute_report_run(db, run_id)
    with session_factory() as db:
        result = report_execution.deliver_report_run(db, run_id, now=NOW)

    with session_factory() as db:
        run = db.get(ReportRun, run_id)
        assert result["status"] == "success"
        assert run.delivery_status == "failed"
        assert run.delivery_error == "Report delivery failed; email delivery skipped."
        assert "smtp-secret" not in run.delivery_error
        assert "private@example.com" not in run.delivery_error


@pytest.mark.parametrize(
    "failure",
    [
        ValueError("parameters.event_types private@example.com"),
        ReportSizeLimitExceeded("smtp-secret oversized"),
    ],
)
def test_generation_validation_and_size_failures_are_terminal_without_anchor(
    monkeypatch, session_factory, failure
):
    anchor = START - timedelta(days=1)
    schedule_id, run_id = _seed(session_factory, anchor=anchor)
    with session_factory() as db:
        run = db.get(ReportRun, run_id)
        run.delivery_status = "pending"
        run.delivery_started_at = NOW
        db.commit()
    delivered = []
    monkeypatch.setattr(
        report_execution,
        "generate_report",
        lambda *args, **kwargs: (_ for _ in ()).throw(failure),
    )
    monkeypatch.setattr(
        report_execution,
        "send_report_email",
        lambda *args, **kwargs: delivered.append(True),
        raising=False,
    )

    with session_factory() as db:
        result = report_execution.execute_report_run(db, run_id)

    with session_factory() as db:
        run = db.get(ReportRun, run_id)
        assert result == {"status": "failed", "rows": 0}
        assert run.status == "failed"
        assert run.error_detail == "Report generation failed."
        assert run.finished_at is not None
        assert run.artifact_gzip is None
        assert run.delivery_error is None
        assert run.delivery_status == "not_requested"
        assert run.delivery_started_at is None
        assert _utc(db.get(ReportSchedule, schedule_id).last_success_at) == anchor
        assert delivered == []
        failed = db.query(Notification).filter_by(kind="report.failed").one()
        assert failed.severity == "warning"
        assert failed.context == {
            "report_run_id": str(run_id),
            "category": "generation",
        }
        assert "private@example.com" not in repr(failed.__dict__)
        assert "smtp-secret" not in repr(failed.__dict__)


def test_malformed_persisted_snapshot_is_terminal_and_never_generates(
    monkeypatch, session_factory
):
    _, run_id = _seed(session_factory)
    with session_factory() as db:
        db.get(ReportRun, run_id).parameters = ["private@example.com"]
        db.commit()
    generated = []
    monkeypatch.setattr(
        report_execution,
        "generate_report",
        lambda *args, **kwargs: generated.append(True) or _artifact(),
    )

    with session_factory() as db:
        result = report_execution.execute_report_run(db, run_id)

    with session_factory() as db:
        run = db.get(ReportRun, run_id)
        assert result == {"status": "failed", "rows": 0}
        assert run.status == "failed"
        assert run.error_detail == "Report generation failed."
        assert generated == []
        assert db.query(Notification).filter_by(kind="report.failed").count() == 1


def test_poisoned_generation_session_is_rolled_back_before_marking_failed(
    monkeypatch, session_factory
):
    _, run_id = _seed(session_factory)

    def poison(db, **_kwargs):
        db.add(
            ReportSchedule(
                name="Original report",
                report_type=ReportType.account_lifecycle,
                cron="0 1 * * *",
                parameters={},
                format="csv",
            )
        )
        with pytest.raises(IntegrityError):
            db.flush()
        raise RuntimeError("private@example.com")

    monkeypatch.setattr(report_execution, "generate_report", poison)

    with session_factory() as db:
        result = report_execution.execute_report_run(db, run_id)

    with session_factory() as db:
        run = db.get(ReportRun, run_id)
        assert result["status"] == "failed"
        assert run.status == "failed"
        assert run.error_detail == "Report generation failed."
        assert "private@example.com" not in run.error_detail


@pytest.mark.parametrize("status", ["running", "success", "failed"])
def test_nonpending_run_is_idempotent_and_never_regenerates(
    monkeypatch, session_factory, status
):
    _, run_id = _seed(session_factory, status=status)
    generated = []

    def forbidden_generation(*args, **kwargs):
        generated.append(True)
        raise AssertionError("duplicate execution regenerated")

    monkeypatch.setattr(
        report_execution,
        "generate_report",
        forbidden_generation,
    )

    with session_factory() as db:
        result = report_execution.execute_report_run(db, run_id)

    assert result == {"status": status, "rows": 0}
    assert generated == []


def test_missing_run_is_stable_and_does_not_generate(monkeypatch, session_factory):
    monkeypatch.setattr(
        report_execution,
        "generate_report",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("missing run generated")),
    )

    with session_factory() as db:
        result = report_execution.execute_report_run(db, uuid.uuid4())

    assert result == {"error": "run_not_found"}


def test_schedule_edits_do_not_change_run_snapshots(monkeypatch, session_factory):
    schedule_id, run_id = _seed(
        session_factory,
        recipients=["old@example.com"],
    )
    captured = {}
    with session_factory() as db:
        schedule = db.get(ReportSchedule, schedule_id)
        schedule.name = "Renamed report"
        schedule.format = "xlsx"
        schedule.email_recipients = ["new@example.com"]
        db.commit()

    def generate(*args, **kwargs):
        captured["format"] = kwargs["fmt"]
        captured["parameters"] = kwargs["parameters"]
        return _artifact()

    def deliver(**kwargs):
        captured["name"] = kwargs["schedule_name"]

    monkeypatch.setattr(report_execution, "generate_report", generate)
    monkeypatch.setattr(report_execution, "send_report_email", deliver, raising=False)

    with session_factory() as db:
        report_execution.execute_report_run(db, run_id)
    with session_factory() as db:
        report_execution.deliver_report_run(db, run_id, now=NOW)

    assert captured["format"] == "csv"
    assert captured["name"] == "Snapshot report"
    assert captured["parameters"]["_email_recipients"] == ["old@example.com"]


def test_deleted_schedule_still_executes_from_snapshots(monkeypatch, session_factory):
    schedule_id, run_id = _seed(
        session_factory,
        recipients=["old@example.com"],
    )
    captured = {}
    with session_factory() as db:
        db.delete(db.get(ReportSchedule, schedule_id))
        db.commit()
        assert db.get(ReportRun, run_id).schedule_id is None

    monkeypatch.setattr(
        report_execution,
        "generate_report",
        lambda *args, **kwargs: captured.update(format=kwargs["fmt"]) or _artifact(),
    )
    monkeypatch.setattr(
        report_execution,
        "send_report_email",
        lambda **kwargs: captured.update(name=kwargs["schedule_name"]),
        raising=False,
    )

    with session_factory() as db:
        report_execution.execute_report_run(db, run_id)
    with session_factory() as db:
        result = report_execution.deliver_report_run(db, run_id, now=NOW)

    assert result["status"] == "success"
    assert captured == {"format": "csv", "name": "Snapshot report"}


def test_success_anchor_never_moves_backwards(monkeypatch, session_factory):
    future_anchor = NOW + timedelta(days=2)
    schedule_id, run_id = _seed(session_factory, anchor=future_anchor)
    monkeypatch.setattr(report_execution, "generate_report", lambda *args, **kwargs: _artifact())

    with session_factory() as db:
        report_execution.execute_report_run(db, run_id)

    with session_factory() as db:
        assert _utc(db.get(ReportSchedule, schedule_id).last_success_at) == future_anchor


def test_run_claim_statement_uses_postgres_skip_locked():
    sql = str(
        report_execution._report_run_claim_statement(uuid.uuid4()).compile(
            dialect=postgresql.dialect()
        )
    ).upper()
    assert "FOR UPDATE SKIP LOCKED" in sql
    assert "REPORT_RUNS.STATUS =" in sql


def test_celery_task_validates_uuid_uses_session_and_has_no_autoretry(
    monkeypatch, session_factory
):
    from app.services import report_execution as execution_module
    from app.workers import tasks

    _, run_id = _seed(session_factory)
    seen = []
    monkeypatch.setattr(tasks, "SessionLocal", session_factory)
    monkeypatch.setattr(
        execution_module,
        "execute_report_run",
        lambda db, value: seen.append((db, value)) or {"status": "success", "rows": 0},
    )

    assert tasks.run_report_task.name == "adpct.run_report"
    assert getattr(tasks.run_report_task, "autoretry_for", ()) == ()
    assert tasks.run_report_task.run(str(run_id)) == {"status": "success", "rows": 0}
    assert seen[0][1] == run_id

    seen.clear()
    assert tasks.run_report_task.run("not-a-uuid") == {"error": "invalid_run_id"}
    assert tasks.run_report_task.run(None) == {"error": "invalid_run_id"}
    assert seen == []
