"""Durable broker-dispatch leases for report email delivery."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import create_engine
from sqlalchemy.dialects import postgresql
from sqlalchemy.orm import sessionmaker

import app.models  # noqa: F401
from app.db import Base
from app.models.enums import ReportType
from app.models.report_schedule import ReportRun
from app.services import report_execution, scheduler

NOW = datetime(2026, 8, 11, 6, 0, 30, tzinfo=UTC)


@pytest.fixture
def session_factory(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'delivery-dispatch.db'}")
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    yield factory
    engine.dispose()


def _utc(value):
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def _seed(
    session_factory,
    *,
    delivery_status="pending",
    delivery_started_at=None,
    finished_at=None,
):
    with session_factory() as db:
        run = ReportRun(
            schedule_id=None,
            report_type=ReportType.account_lifecycle,
            parameters={
                "_format": "csv",
                "_schedule_name": "Dispatch lease",
                "_email_recipients": ["audit@example.com"],
            },
            window_start=NOW - timedelta(days=1),
            window_end=NOW,
            status="success",
            finished_at=finished_at or NOW - timedelta(minutes=10),
            delivery_status=delivery_status,
            delivery_started_at=delivery_started_at,
        )
        db.add(run)
        db.commit()
        return run.id


class _Queue:
    def __init__(self, session_factory):
        self.session_factory = session_factory
        self.calls = []

    def apply_async(self, *, args, task_id):
        run_id = uuid.UUID(args[0])
        assert task_id == f"report-delivery-{run_id}"
        with self.session_factory() as db:
            run = db.get(ReportRun, run_id)
            assert run.delivery_status == "queued"
            assert run.delivery_started_at is not None
        self.calls.append(run_id)


def _install(monkeypatch, session_factory, queue):
    from app.workers import tasks

    monkeypatch.setattr(scheduler, "SessionLocal", session_factory)
    monkeypatch.setattr(tasks, "deliver_report_task", queue, raising=False)
    monkeypatch.setattr(
        tasks,
        "run_report_task",
        type("GenerationQueue", (), {"apply_async": lambda *_a, **_k: None})(),
    )


def test_expired_queued_lease_republishes_once_then_waits_for_next_grace(
    monkeypatch, session_factory
):
    run_id = _seed(
        session_factory,
        delivery_status="queued",
        delivery_started_at=NOW,
    )
    queue = _Queue(session_factory)
    _install(monkeypatch, session_factory, queue)

    scheduler.process_due_reports(now=NOW + timedelta(minutes=4))
    scheduler.process_due_reports(now=NOW + timedelta(minutes=6))
    scheduler.process_due_reports(now=NOW + timedelta(minutes=6))

    with session_factory() as db:
        run = db.get(ReportRun, run_id)
        assert run.delivery_status == "queued"
        assert _utc(run.delivery_started_at) == NOW + timedelta(minutes=6)
    assert queue.calls == [run_id]


def test_delivery_recovery_is_oldest_first_and_bounded(monkeypatch, session_factory):
    oldest = _seed(
        session_factory,
        finished_at=NOW - timedelta(minutes=30),
    )
    second = _seed(
        session_factory,
        finished_at=NOW - timedelta(minutes=20),
    )
    newest = _seed(
        session_factory,
        finished_at=NOW - timedelta(minutes=10),
    )
    queue = _Queue(session_factory)
    _install(monkeypatch, session_factory, queue)
    monkeypatch.setattr(scheduler, "_REPORT_DELIVERY_RECOVERY_BATCH", 2)

    scheduler.process_due_reports(now=NOW)

    assert queue.calls == [oldest, second]
    with session_factory() as db:
        assert db.get(ReportRun, newest).delivery_status == "pending"


def test_accepted_then_raised_publish_worker_consumes_queued_once(
    monkeypatch, session_factory
):
    run_id = _seed(session_factory)
    sends = []
    results = []
    monkeypatch.setattr(
        report_execution,
        "send_report_email",
        lambda **_kwargs: sends.append(run_id),
    )
    with session_factory() as db:
        assert report_execution.claim_report_delivery_for_dispatch(
            db,
            run_id,
            now=NOW,
        ) is True

    class AcceptedThenRaisedQueue:
        def apply_async(self, *, args, task_id):
            assert args == [str(run_id)]
            assert task_id == f"report-delivery-{run_id}"
            with session_factory() as db:
                results.append(
                    report_execution.deliver_report_run(
                        db,
                        run_id,
                        now=NOW + timedelta(seconds=1),
                    )
                )
            raise ConnectionError("broker acknowledgement lost")

    scheduler._enqueue_report_delivery(AcceptedThenRaisedQueue(), run_id)

    with session_factory() as db:
        run = db.get(ReportRun, run_id)
        assert run.delivery_status == "sent"
        assert _utc(run.delivery_started_at) == NOW + timedelta(seconds=1)
    assert results == [{"status": "success", "rows": 0}]
    assert sends == [run_id]


def test_recovery_candidate_statement_is_ordered_and_limited():
    statement = scheduler._recoverable_delivery_candidate_statement(NOW)
    sql = str(statement.compile(dialect=postgresql.dialect())).upper()

    assert "ORDER BY" in sql
    assert "LIMIT" in sql
