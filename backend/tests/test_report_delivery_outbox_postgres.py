"""Opt-in PostgreSQL proofs for claimed report email delivery."""

from __future__ import annotations

import gzip
import os
import subprocess
import sys
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.engine import make_url
from sqlalchemy.orm import sessionmaker

import app.models  # noqa: F401
from app.models.enums import ReportType
from app.models.notification import Notification
from app.models.report_schedule import ReportRun
from app.services import report_execution

URL_ENV = "LIFECYCLE_BACKFILL_TEST_DATABASE_URL"
EXPECTED_DATABASE = "lifecycle_backfill_test"
BACKEND_DIR = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 8, 11, 6, 0, 30, tzinfo=UTC)


@pytest.fixture(scope="module")
def postgres_url():
    url = os.environ.get(URL_ENV)
    if not url:
        pytest.skip(f"set {URL_ENV} to run PostgreSQL report-delivery coverage")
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


def _seed(factory, *, delivery_status="pending", delivery_started_at=None):
    with factory() as db:
        run = ReportRun(
            schedule_id=None,
            report_type=ReportType.account_lifecycle,
            parameters={
                "_format": "csv",
                "_schedule_name": "PostgreSQL delivery",
                "_email_recipients": ["audit@example.com"],
            },
            window_start=NOW - timedelta(days=1),
            window_end=NOW,
            status="success",
            started_at=NOW - timedelta(minutes=2),
            finished_at=NOW - timedelta(minutes=1),
            row_count=1,
            coverage_snapshot={"coverage_pct": 100, "assets_total": 1},
            artifact_gzip=gzip.compress(b"account_name\nalice\n", mtime=0),
            artifact_filename="account_lifecycle.csv",
            delivery_status=delivery_status,
            delivery_started_at=delivery_started_at,
        )
        db.add(run)
        db.commit()
        return run.id


def _cleanup(factory, run_id):
    with factory() as db:
        for notification in db.query(Notification):
            if (notification.context or {}).get("report_run_id") == str(run_id):
                db.delete(notification)
        db.query(ReportRun).filter_by(id=run_id).delete()
        db.commit()


@pytest.mark.integration
def test_two_delivery_workers_claim_one_queued_email_and_send_once(
    postgres_url, monkeypatch
):
    engine = create_engine(postgres_url)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    run_id = _seed(
        factory,
        delivery_status="queued",
        delivery_started_at=NOW - timedelta(seconds=1),
    )
    entered = threading.Event()
    release = threading.Event()
    sends = []

    def blocked_send(**_kwargs):
        sends.append(True)
        entered.set()
        assert release.wait(timeout=5)

    monkeypatch.setattr(report_execution, "send_report_email", blocked_send, raising=False)
    results = []

    def deliver(now):
        with factory() as db:
            results.append(report_execution.deliver_report_run(db, run_id, now=now))

    first = threading.Thread(target=deliver, args=(NOW,))
    second = threading.Thread(target=deliver, args=(NOW + timedelta(seconds=1),))
    try:
        first.start()
        assert entered.wait(timeout=5)
        second.start()
        second.join(timeout=2)
        assert not second.is_alive(), "fresh sending lease blocked duplicate worker"
        assert sends == [True]
        release.set()
        first.join(timeout=5)
        assert not first.is_alive()

        with factory() as db:
            run = db.get(ReportRun, run_id)
            assert run.delivery_status == "sent"
            assert run.delivery_error is None
        assert results == [
            {"status": "success", "rows": 1},
            {"status": "success", "rows": 1},
        ]
    finally:
        release.set()
        first.join(timeout=1)
        second.join(timeout=1)
        _cleanup(factory, run_id)
        engine.dispose()


@pytest.mark.integration
@pytest.mark.parametrize("late_error", [None, "SMTP delivery failed; email delivery skipped."])
def test_stale_delivery_worker_cannot_finish_replacement_attempt(
    postgres_url, monkeypatch, late_error
):
    engine = create_engine(postgres_url)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    run_id = _seed(factory)
    entered = threading.Event()
    release = threading.Event()
    calls = 0
    call_lock = threading.Lock()

    def controlled_send(**_kwargs):
        nonlocal calls
        with call_lock:
            calls += 1
            call = calls
        if call == 1:
            entered.set()
            assert release.wait(timeout=5)
            return late_error
        return None

    monkeypatch.setattr(report_execution, "send_report_email", controlled_send, raising=False)
    stale_results = []

    def stale_worker():
        with factory() as db:
            stale_results.append(
                report_execution.deliver_report_run(db, run_id, now=NOW)
            )

    worker = threading.Thread(target=stale_worker)
    try:
        worker.start()
        assert entered.wait(timeout=5)
        with factory() as db:
            run = db.get(ReportRun, run_id)
            run.delivery_started_at = NOW - timedelta(hours=2)
            db.commit()

        with factory() as db:
            replacement = report_execution.deliver_report_run(
                db,
                run_id,
                now=NOW + timedelta(seconds=1),
            )
        release.set()
        worker.join(timeout=5)
        assert not worker.is_alive()

        with factory() as db:
            run = db.get(ReportRun, run_id)
            assert run.delivery_status == "sent"
            assert run.delivery_error is None
            assert run.delivery_started_at == NOW + timedelta(seconds=1)
        assert replacement == {"status": "success", "rows": 1}
        assert stale_results == [{"status": "success", "rows": 1}]
        assert calls == 2
    finally:
        release.set()
        worker.join(timeout=1)
        _cleanup(factory, run_id)
        engine.dispose()
