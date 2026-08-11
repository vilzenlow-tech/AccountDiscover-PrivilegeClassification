"""Report dispatcher: durable claims, snapshots, and schedule isolation."""

from __future__ import annotations

import gzip
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import create_engine
from sqlalchemy.dialects import postgresql
from sqlalchemy.orm import sessionmaker

import app.models  # noqa: F401
from app.db import Base
from app.models.enums import ReportType
from app.models.report_schedule import ReportRun, ReportSchedule
from app.services import report_execution, scheduler
from app.services.reports import ReportArtifact

NOW = datetime(2026, 8, 11, 6, 0, 30, tzinfo=UTC)
_DEFAULT_NEXT_RUN = object()


@pytest.fixture
def session_factory(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'report-dispatch.db'}")
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    yield factory
    engine.dispose()


def _utc(value):
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def _schedule(db, *, name, next_run_at=_DEFAULT_NEXT_RUN, **overrides):
    values = {
        "name": name,
        "report_type": ReportType.account_lifecycle,
        "cron": "0 2 * * *",
        "parameters": {"window_days": 2, "event_types": ["created"]},
        "format": "csv",
        "enabled": True,
        "email_recipients": ["audit@example.com"],
        "next_run_at": (
            NOW - timedelta(days=3)
            if next_run_at is _DEFAULT_NEXT_RUN
            else next_run_at
        ),
    }
    values.update(overrides)
    row = ReportSchedule(**values)
    db.add(row)
    db.commit()
    return row.id


class _Queue:
    def __init__(self, session_factory, *, failing_name=None, task_prefix="report-run"):
        self.session_factory = session_factory
        self.failing_name = failing_name
        self.task_prefix = task_prefix
        self.calls = []
        self.visible_statuses = []

    def apply_async(self, *, args, task_id):
        run_id = uuid.UUID(args[0])
        assert task_id == f"{self.task_prefix}-{run_id}"
        with self.session_factory() as verify:
            run = verify.get(ReportRun, run_id)
            assert run is not None
            self.visible_statuses.append(run.status)
            schedule_name = run.parameters["_schedule_name"]
        self.calls.append(run_id)
        if schedule_name == self.failing_name:
            raise ConnectionError("broker private detail")


def _install(monkeypatch, session_factory, queue=None):
    from app.workers import tasks

    queue = queue or _Queue(session_factory)
    monkeypatch.setattr(scheduler, "SessionLocal", session_factory)
    monkeypatch.setattr(tasks, "run_report_task", queue)
    return queue


def test_public_next_run_is_strictly_after_now_and_invalid_cron_raises():
    next_run = scheduler.next_run_for("0 2 * * *", previous=NOW)

    assert next_run is not None
    assert next_run > NOW
    with pytest.raises(ValueError):
        scheduler.next_run_for("not a cron", previous=NOW)


def test_scheduler_registers_report_dispatcher_without_removing_existing_jobs():
    built = scheduler.build_scheduler()
    jobs = {job.id: job for job in built.get_jobs()}

    assert set(jobs) == {
        "scheduled-scan-dispatcher",
        "activity-status-recompute",
        "report-schedule-dispatcher",
    }
    report_job = jobs["report-schedule-dispatcher"]
    assert report_job.trigger.interval.total_seconds() == 60
    assert report_job.max_instances == 1


def test_dispatch_snapshots_fields_commits_before_enqueue_and_advances_after_now(
    monkeypatch, session_factory
):
    with session_factory() as db:
        schedule_id = _schedule(db, name="Original weekly")
    queue = _install(monkeypatch, session_factory)

    scheduler.process_due_reports(now=NOW)

    with session_factory() as db:
        schedule = db.get(ReportSchedule, schedule_id)
        runs = db.query(ReportRun).filter_by(schedule_id=schedule_id).all()
        assert len(runs) == 1
        run = runs[0]
        assert run.status == "pending"
        assert run.parameters == {
            "window_days": 2,
            "event_types": ["created"],
            "_format": "csv",
            "_schedule_name": "Original weekly",
            "_email_recipients": ["audit@example.com"],
        }
        assert schedule.parameters == {
            "window_days": 2,
            "event_types": ["created"],
        }
        assert _utc(run.window_start) == NOW - timedelta(days=2)
        assert _utc(run.window_end) == NOW
        assert _utc(schedule.last_run_at) == NOW
        assert schedule.last_success_at is None
        assert _utc(schedule.next_run_at) > NOW
    assert queue.calls == [run.id]
    assert queue.visible_statuses == ["pending"]


def test_missed_ticks_create_one_gap_free_run_and_do_not_replay(monkeypatch, session_factory):
    anchor = NOW - timedelta(days=10)
    with session_factory() as db:
        schedule_id = _schedule(db, name="Missed", last_success_at=anchor)
    queue = _install(monkeypatch, session_factory)

    scheduler.process_due_reports(now=NOW)
    scheduler.process_due_reports(now=NOW)

    with session_factory() as db:
        runs = db.query(ReportRun).filter_by(schedule_id=schedule_id).all()
        schedule = db.get(ReportSchedule, schedule_id)
        assert len(runs) == 1
        assert (_utc(runs[0].window_start), _utc(runs[0].window_end)) == (anchor, NOW)
        assert _utc(schedule.next_run_at) > NOW
    assert len(queue.calls) == 1


@pytest.mark.parametrize("window_days", [True, "7", -1, 366, None])
def test_invalid_first_window_is_terminal_without_coercion_or_hot_loop(
    monkeypatch, session_factory, window_days
):
    with session_factory() as db:
        schedule_id = _schedule(
            db,
            name=f"Invalid window {window_days!r}",
            parameters={"window_days": window_days},
        )
    queue = _install(monkeypatch, session_factory)

    scheduler.process_due_reports(now=NOW)

    with session_factory() as db:
        run = db.query(ReportRun).filter_by(schedule_id=schedule_id).one()
        schedule = db.get(ReportSchedule, schedule_id)
        assert run.status == "failed"
        assert run.error_detail == "Invalid report parameters."
        assert _utc(run.finished_at) == NOW
        assert _utc(schedule.next_run_at) > NOW
        assert schedule.last_success_at is None
    assert queue.calls == []


def test_anchored_window_ignores_irrelevant_invalid_window_days(
    monkeypatch, session_factory
):
    anchor = NOW - timedelta(days=4)
    with session_factory() as db:
        schedule_id = _schedule(
            db,
            name="Anchored raw window",
            parameters={"window_days": True},
            last_success_at=anchor,
        )
    queue = _install(monkeypatch, session_factory)

    scheduler.process_due_reports(now=NOW)

    with session_factory() as db:
        run = db.query(ReportRun).filter_by(schedule_id=schedule_id).one()
        assert run.status == "pending"
        assert run.parameters["window_days"] is True
        assert _utc(run.window_start) == anchor
    assert len(queue.calls) == 1


def test_nondictionary_parameters_are_terminal_instead_of_defaulted(
    monkeypatch, session_factory
):
    with session_factory() as db:
        schedule_id = _schedule(
            db,
            name="Invalid parameter container",
            parameters=["private@example.com"],
        )
    queue = _install(monkeypatch, session_factory)

    scheduler.process_due_reports(now=NOW)

    with session_factory() as db:
        run = db.query(ReportRun).filter_by(schedule_id=schedule_id).one()
        assert run.status == "failed"
        assert run.error_detail == "Invalid report parameters."
        assert run.parameters == {
            "_format": "csv",
            "_schedule_name": "Invalid parameter container",
            "_email_recipients": ["audit@example.com"],
        }
    assert queue.calls == []


def test_bad_cron_is_recorded_and_disabled_while_other_schedules_continue(
    monkeypatch, session_factory
):
    with session_factory() as db:
        bad_id = _schedule(db, name="Bad cron", cron="not a cron")
        good_id = _schedule(db, name="Good cron")
    queue = _install(monkeypatch, session_factory)

    scheduler.process_due_reports(now=NOW)

    with session_factory() as db:
        bad = db.get(ReportSchedule, bad_id)
        bad_run = db.query(ReportRun).filter_by(schedule_id=bad_id).one()
        good_run = db.query(ReportRun).filter_by(schedule_id=good_id).one()
        assert bad.enabled is False
        assert bad.next_run_at is None
        assert bad_run.status == "failed"
        assert bad_run.error_detail == "Invalid report schedule configuration."
        assert good_run.status == "pending"
    assert queue.calls == [good_run.id]


def test_ambiguous_queue_failure_leaves_committed_run_pending_and_continues(
    monkeypatch, session_factory
):
    with session_factory() as db:
        failed_id = _schedule(db, name="Queue fail")
        good_id = _schedule(db, name="Queue good")
    queue = _install(
        monkeypatch,
        session_factory,
        _Queue(session_factory, failing_name="Queue fail"),
    )

    scheduler.process_due_reports(now=NOW)

    with session_factory() as db:
        failed = db.query(ReportRun).filter_by(schedule_id=failed_id).one()
        good = db.query(ReportRun).filter_by(schedule_id=good_id).one()
        assert failed.status == "pending"
        assert failed.error_detail is None
        assert failed.finished_at is None
        assert good.status == "pending"
        assert _utc(db.get(ReportSchedule, failed_id).next_run_at) > NOW
    assert set(queue.calls) == {failed.id, good.id}

    generated = []
    monkeypatch.setattr(
        report_execution,
        "generate_report",
        lambda *_args, **_kwargs: generated.append(True)
        or ReportArtifact(
            rows=[],
            gzipped=gzip.compress(b"account_name\n", mtime=0),
            filename="account_lifecycle.csv",
            coverage={"coverage_pct": 100, "assets_total": 0, "assets_stale": 0},
        ),
    )
    with session_factory() as db:
        first = report_execution.execute_report_run(db, failed.id)
    with session_factory() as db:
        second = report_execution.execute_report_run(db, failed.id)

    assert first == second == {"status": "success", "rows": 0}
    assert generated == [True]


def test_only_enabled_due_schedules_are_claimed(monkeypatch, session_factory):
    with session_factory() as db:
        due_id = _schedule(db, name="Due")
        _schedule(db, name="Disabled", enabled=False)
        _schedule(db, name="Future", next_run_at=NOW + timedelta(hours=1))
        _schedule(db, name="Unset", next_run_at=None)
    queue = _install(monkeypatch, session_factory)

    scheduler.process_due_reports(now=NOW)

    with session_factory() as db:
        assert db.query(ReportRun).count() == 1
        assert db.query(ReportRun).one().schedule_id == due_id
    assert len(queue.calls) == 1


def test_committed_orphan_pending_run_is_reenqueued_after_dispatch_grace(
    monkeypatch, session_factory
):
    with session_factory() as db:
        run = ReportRun(
            schedule_id=None,
            report_type=ReportType.account_lifecycle,
            parameters={"_format": "csv", "_schedule_name": "Orphan"},
            window_start=NOW - timedelta(days=1),
            window_end=NOW,
            status="pending",
            created_at=NOW - timedelta(minutes=10),
        )
        db.add(run)
        db.commit()
        run_id = run.id
    queue = _install(monkeypatch, session_factory)

    scheduler.process_due_reports(now=NOW)

    assert queue.calls == [run_id]
    assert queue.visible_statuses == ["pending"]


def test_lease_expired_running_run_is_reset_and_reenqueued(monkeypatch, session_factory):
    with session_factory() as db:
        run = ReportRun(
            schedule_id=None,
            report_type=ReportType.account_lifecycle,
            parameters={"_format": "csv", "_schedule_name": "Stale worker"},
            window_start=NOW - timedelta(days=1),
            window_end=NOW,
            status="running",
            started_at=NOW - timedelta(hours=2),
            created_at=NOW - timedelta(hours=2),
        )
        db.add(run)
        db.commit()
        run_id = run.id
    queue = _install(monkeypatch, session_factory)

    scheduler.process_due_reports(now=NOW)

    with session_factory() as db:
        recovered = db.get(ReportRun, run_id)
        assert recovered.status == "pending"
        assert _utc(recovered.started_at) == NOW
        assert recovered.error_detail is None
    assert queue.calls == [run_id]


@pytest.mark.parametrize(
    ("delivery_status", "delivery_started_at"),
    [
        ("pending", None),
        ("sending", NOW - timedelta(hours=2)),
    ],
)
def test_delivery_pending_or_stale_sending_success_is_reenqueued_without_regeneration(
    monkeypatch,
    session_factory,
    delivery_status,
    delivery_started_at,
):
    from app.workers import tasks

    with session_factory() as db:
        run = ReportRun(
            schedule_id=None,
            report_type=ReportType.account_lifecycle,
            parameters={"_format": "csv", "_schedule_name": "Delivery recovery"},
            window_start=NOW - timedelta(days=1),
            window_end=NOW,
            status="success",
            finished_at=NOW - timedelta(minutes=10),
            delivery_status=delivery_status,
            delivery_started_at=delivery_started_at,
        )
        db.add(run)
        db.commit()
        run_id = run.id

    generation_queue = _Queue(session_factory)
    delivery_queue = _Queue(session_factory, task_prefix="report-delivery")
    monkeypatch.setattr(scheduler, "SessionLocal", session_factory)
    monkeypatch.setattr(tasks, "run_report_task", generation_queue)
    monkeypatch.setattr(tasks, "deliver_report_task", delivery_queue, raising=False)

    scheduler.process_due_reports(now=NOW)

    with session_factory() as db:
        recovered = db.get(ReportRun, run_id)
        assert recovered.status == "success"
        assert recovered.delivery_status == delivery_status
        if delivery_started_at is None:
            assert recovered.delivery_started_at is None
        else:
            assert _utc(recovered.delivery_started_at) == delivery_started_at
    assert generation_queue.calls == []
    assert delivery_queue.calls == [run_id]


def test_fresh_sending_delivery_is_not_reenqueued(monkeypatch, session_factory):
    from app.workers import tasks

    with session_factory() as db:
        run = ReportRun(
            schedule_id=None,
            report_type=ReportType.account_lifecycle,
            parameters={"_format": "csv", "_schedule_name": "Fresh delivery"},
            window_start=NOW - timedelta(days=1),
            window_end=NOW,
            status="success",
            finished_at=NOW - timedelta(minutes=10),
            delivery_status="sending",
            delivery_started_at=NOW - timedelta(minutes=5),
        )
        db.add(run)
        db.commit()

    generation_queue = _Queue(session_factory)
    delivery_queue = _Queue(session_factory, task_prefix="report-delivery")
    monkeypatch.setattr(scheduler, "SessionLocal", session_factory)
    monkeypatch.setattr(tasks, "run_report_task", generation_queue)
    monkeypatch.setattr(tasks, "deliver_report_task", delivery_queue, raising=False)

    scheduler.process_due_reports(now=NOW)

    assert generation_queue.calls == []
    assert delivery_queue.calls == []


def test_due_claim_statement_uses_postgres_skip_locked_and_rechecks_due_predicate():
    statement = scheduler._due_report_schedule_claim_statement(uuid.uuid4(), NOW)
    sql = str(statement.compile(dialect=postgresql.dialect())).upper()

    assert "FOR UPDATE SKIP LOCKED" in sql
    assert "REPORT_SCHEDULES.ENABLED IS TRUE" in sql
    assert "REPORT_SCHEDULES.NEXT_RUN_AT <=" in sql
