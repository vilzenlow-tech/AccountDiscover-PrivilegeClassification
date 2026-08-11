"""Opt-in PostgreSQL proofs for report schedule and run claims."""

from __future__ import annotations

import gzip
import os
import subprocess
import sys
import threading
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.engine import make_url
from sqlalchemy.orm import sessionmaker

import app.models  # noqa: F401
from app.models.enums import ReportType
from app.models.notification import Notification
from app.models.report_schedule import ReportRun, ReportSchedule
from app.services import report_execution, scheduler
from app.services.report_window import report_window as real_report_window
from app.services.reports import ReportArtifact

URL_ENV = "LIFECYCLE_BACKFILL_TEST_DATABASE_URL"
EXPECTED_DATABASE = "lifecycle_backfill_test"
BACKEND_DIR = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 8, 11, 6, 0, 30, tzinfo=UTC)


@pytest.fixture(scope="module")
def postgres_url():
    url = os.environ.get(URL_ENV)
    if not url:
        pytest.skip(f"set {URL_ENV} to run PostgreSQL report-lock coverage")
    parsed = make_url(url)
    if parsed.get_backend_name() != "postgresql" or parsed.database != EXPECTED_DATABASE:
        pytest.fail(f"{URL_ENV} must target disposable database {EXPECTED_DATABASE!r}")
    subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=BACKEND_DIR,
        env=os.environ | {"APP_ENV": "test", "DATABASE_URL": url},
        check=True,
        capture_output=True,
        text=True,
    )
    return url


class _Queue:
    def __init__(self):
        self.calls = []
        self.lock = threading.Lock()

    def apply_async(self, *, args, task_id):
        with self.lock:
            self.calls.append((args[0], task_id))


@pytest.mark.integration
def test_two_dispatchers_claim_one_due_schedule_and_enqueue_once(
    postgres_url, monkeypatch
):
    from app.workers import tasks

    engine = create_engine(postgres_url)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    monkeypatch.setattr(scheduler, "SessionLocal", factory)
    unique = uuid.uuid4().hex
    with factory() as db:
        schedule = ReportSchedule(
            name=f"pg-dispatch-{unique}",
            report_type=ReportType.account_lifecycle,
            cron="0 2 * * *",
            parameters={"window_days": 1},
            format="csv",
            enabled=True,
            email_recipients=[],
            next_run_at=NOW - timedelta(days=2),
        )
        db.add(schedule)
        db.commit()
        schedule_id = schedule.id

    entered = threading.Event()
    release = threading.Event()
    first_call = True
    call_lock = threading.Lock()

    def blocking_window(last_success_at, window_days, now):
        nonlocal first_call
        with call_lock:
            block = first_call
            first_call = False
        if block:
            entered.set()
            assert release.wait(timeout=5)
        return real_report_window(last_success_at, window_days, now)

    queue = _Queue()
    monkeypatch.setattr("app.services.report_window.report_window", blocking_window)
    monkeypatch.setattr(tasks, "run_report_task", queue)
    results = []

    def dispatch():
        scheduler.process_due_reports(now=NOW)
        results.append("done")

    first = threading.Thread(target=dispatch)
    second = threading.Thread(target=dispatch)
    try:
        first.start()
        assert entered.wait(timeout=5)
        second.start()
        second.join(timeout=2)
        assert not second.is_alive(), "SKIP LOCKED dispatcher blocked on claimed schedule"
        release.set()
        first.join(timeout=5)
        assert not first.is_alive()

        with factory() as db:
            runs = db.query(ReportRun).filter_by(schedule_id=schedule_id).all()
            assert len(runs) == 1
            assert runs[0].status == "pending"
            assert db.get(ReportSchedule, schedule_id).next_run_at > NOW
        assert len(queue.calls) == 1
        assert len(results) == 2
    finally:
        release.set()
        first.join(timeout=1)
        second.join(timeout=1)
        with factory() as db:
            db.query(ReportRun).filter_by(schedule_id=schedule_id).delete()
            db.query(ReportSchedule).filter_by(id=schedule_id).delete()
            db.commit()
        engine.dispose()


@pytest.mark.integration
def test_locked_pending_run_is_busy_and_cannot_execute_concurrently(
    postgres_url, monkeypatch
):
    engine = create_engine(postgres_url)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    unique = uuid.uuid4().hex
    with factory() as db:
        schedule = ReportSchedule(
            name=f"pg-run-{unique}",
            report_type=ReportType.account_lifecycle,
            cron="0 2 * * *",
            parameters={},
            format="csv",
            enabled=True,
        )
        db.add(schedule)
        db.flush()
        run = ReportRun(
            schedule_id=schedule.id,
            report_type=ReportType.account_lifecycle,
            parameters={"_format": "csv", "_schedule_name": "PG run"},
            window_start=NOW - timedelta(days=1),
            window_end=NOW,
            status="pending",
        )
        db.add(run)
        db.commit()
        schedule_id, run_id = schedule.id, run.id

    locker = factory()
    worker = factory()
    monkeypatch.setattr(
        report_execution,
        "generate_report",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            AssertionError("locked run regenerated")
        ),
    )
    try:
        claimed = locker.execute(
            report_execution._report_run_claim_statement(run_id)
        ).scalar_one()
        assert claimed.status == "pending"

        result = report_execution.execute_report_run(worker, run_id)

        assert result == {"status": "busy", "rows": 0}
        locker.rollback()
        with factory() as verify:
            assert verify.get(ReportRun, run_id).status == "pending"
    finally:
        locker.rollback()
        worker.rollback()
        locker.close()
        worker.close()
        with factory() as db:
            db.query(ReportRun).filter_by(id=run_id).delete()
            db.query(ReportSchedule).filter_by(id=schedule_id).delete()
            db.commit()
        engine.dispose()


@pytest.mark.integration
def test_two_dispatchers_share_one_delivery_dispatch_lease(
    postgres_url, monkeypatch
):
    from app.workers import tasks

    engine = create_engine(postgres_url)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    monkeypatch.setattr(scheduler, "SessionLocal", factory)
    with factory() as db:
        run = ReportRun(
            schedule_id=None,
            report_type=ReportType.account_lifecycle,
            parameters={
                "_format": "csv",
                "_schedule_name": "PG delivery dispatch",
                "_email_recipients": ["audit@example.com"],
            },
            window_start=NOW - timedelta(days=1),
            window_end=NOW,
            status="success",
            finished_at=NOW - timedelta(minutes=10),
            delivery_status="pending",
        )
        db.add(run)
        db.commit()
        run_id = run.id

    generation_queue = _Queue()
    delivery_queue = _Queue()
    monkeypatch.setattr(tasks, "run_report_task", generation_queue)
    monkeypatch.setattr(tasks, "deliver_report_task", delivery_queue, raising=False)
    workers = [
        threading.Thread(target=scheduler.process_due_reports, kwargs={"now": NOW})
        for _ in range(2)
    ]
    try:
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(timeout=5)
            assert not worker.is_alive()

        assert delivery_queue.calls == [
            (str(run_id), f"report-delivery-{run_id}")
        ]
        with factory() as db:
            run = db.get(ReportRun, run_id)
            assert run.delivery_status == "queued"
            assert run.delivery_started_at == NOW

        scheduler.process_due_reports(now=NOW + timedelta(minutes=6))
        scheduler.process_due_reports(now=NOW + timedelta(minutes=6))
        assert delivery_queue.calls == [
            (str(run_id), f"report-delivery-{run_id}"),
            (str(run_id), f"report-delivery-{run_id}"),
        ]
    finally:
        for worker in workers:
            worker.join(timeout=1)
        with factory() as db:
            db.query(ReportRun).filter_by(id=run_id).delete()
            db.commit()
        engine.dispose()


@pytest.mark.integration
@pytest.mark.parametrize("late_outcome", ["success", "failure"])
def test_recovered_attempt_is_fenced_from_stale_worker_completion(
    postgres_url, monkeypatch, late_outcome
):
    engine = create_engine(postgres_url)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    monkeypatch.setattr(scheduler, "SessionLocal", factory)
    with factory() as db:
        run = ReportRun(
            schedule_id=None,
            report_type=ReportType.account_lifecycle,
            parameters={"_format": "csv", "_schedule_name": "Fenced run"},
            window_start=NOW - timedelta(days=1),
            window_end=NOW,
            status="pending",
            created_at=NOW - timedelta(hours=2),
        )
        db.add(run)
        db.commit()
        run_id = run.id

    entered = threading.Event()
    release = threading.Event()
    delivered = []

    def blocked_generation(*_args, **_kwargs):
        entered.set()
        assert release.wait(timeout=5)
        if late_outcome == "failure":
            raise RuntimeError("superseded worker failed")
        return ReportArtifact(
            rows=[{"account_name": "stale"}],
            gzipped=gzip.compress(b"account_name\nstale\n", mtime=0),
            filename="stale.csv",
            coverage={"coverage_pct": 100},
        )

    monkeypatch.setattr(report_execution, "generate_report", blocked_generation)
    monkeypatch.setattr(
        report_execution,
        "send_report_email",
        lambda *_args, **_kwargs: delivered.append(True),
    )
    results = []

    def execute_stale_worker():
        with factory() as db:
            results.append(report_execution.execute_report_run(db, run_id))

    worker = threading.Thread(target=execute_stale_worker)
    try:
        worker.start()
        assert entered.wait(timeout=5)
        with factory() as db:
            claimed = db.get(ReportRun, run_id)
            assert claimed.status == "running"
            claimed.started_at = NOW - timedelta(hours=2)
            db.commit()

        assert scheduler._claim_recoverable_report_run(run_id, NOW) is True
        replacement_started_at = NOW + timedelta(seconds=1)
        with factory() as db:
            replacement = db.execute(
                report_execution._report_run_claim_statement(run_id)
            ).scalar_one()
            replacement.status = "running"
            replacement.started_at = replacement_started_at
            db.commit()

        release.set()
        worker.join(timeout=5)
        assert not worker.is_alive()

        with factory() as db:
            run = db.get(ReportRun, run_id)
            assert run.status == "running"
            assert run.started_at == replacement_started_at
            assert run.artifact_gzip is None
            assert run.error_detail is None
            failed = db.query(Notification).filter_by(kind="report.failed").all()
            assert all(item.context.get("report_run_id") != str(run_id) for item in failed)
        assert results == [{"status": "running", "rows": 0}]
        assert delivered == []
    finally:
        release.set()
        worker.join(timeout=1)
        with factory() as db:
            for notification in db.query(Notification).filter_by(kind="report.failed"):
                if notification.context.get("report_run_id") == str(run_id):
                    db.delete(notification)
            db.query(ReportRun).filter_by(id=run_id).delete()
            db.commit()
        engine.dispose()
