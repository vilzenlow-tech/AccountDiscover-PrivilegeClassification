"""PostgreSQL proof that two dispatcher processes create exactly one scheduled job."""
from __future__ import annotations

import os
import subprocess
import sys
import threading
import time
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import create_engine, event, select
from sqlalchemy.engine import make_url
from sqlalchemy.orm import sessionmaker

import app.models  # noqa: F401
from app.models.asset import Asset
from app.models.enums import JobStatus, Platform, ScanMode
from app.models.job import DiscoveryJob, DiscoveryJobTarget, ScanProfile, ScheduledScan
from app.services import scheduler

URL_ENV = "LIFECYCLE_BACKFILL_TEST_DATABASE_URL"
EXPECTED_DATABASE = "lifecycle_backfill_test"
BACKEND_DIR = Path(__file__).resolve().parents[1]
WAIT = 10
RIVAL_DELAY = 0.5  # the rival's claim lands this long after the barrier, inside the hold


@pytest.fixture(scope="module")
def postgres_url():
    url = os.environ.get(URL_ENV)
    if not url:
        pytest.skip(f"set {URL_ENV} to run PostgreSQL scheduler claiming coverage")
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


@pytest.fixture
def pg_engine(postgres_url):
    engine = create_engine(postgres_url)
    yield engine
    engine.dispose()


@pytest.fixture
def pg_session_factory(pg_engine, monkeypatch):
    factory = sessionmaker(bind=pg_engine, expire_on_commit=False)
    monkeypatch.setattr(scheduler, "SessionLocal", factory)
    return factory


@pytest.fixture
def due_schedule_pg(pg_session_factory):
    tag = uuid.uuid4().hex[:12]
    with pg_session_factory() as db:
        asset = Asset(hostname=f"sched-{tag}", platform=Platform.windows, discovery_enabled=True)
        profile = ScanProfile(name=f"sched-profile-{tag}", platforms=[], mode=ScanMode.safe)
        db.add_all([asset, profile])
        db.flush()
        schedule = ScheduledScan(
            name=f"sched-{tag}",
            cron="0 0 * * *",
            profile_id=profile.id,
            scope={"all_enabled": True},
            enabled=True,
            next_run_at=datetime.now(UTC) - timedelta(minutes=1),
            requires_approval=False,
        )
        db.add(schedule)
        db.commit()
        ids = (asset.id, profile.id, schedule.id, schedule.name)
    yield ids
    asset_id, profile_id, schedule_id, name = ids
    with pg_session_factory() as db:
        job_ids = [job.id for job in _jobs_in(db, name)]
        if job_ids:
            db.query(DiscoveryJobTarget).filter(DiscoveryJobTarget.job_id.in_(job_ids)).delete(
                synchronize_session=False
            )
            db.query(DiscoveryJob).filter(DiscoveryJob.id.in_(job_ids)).delete(
                synchronize_session=False
            )
        db.query(ScheduledScan).filter_by(id=schedule_id).delete()
        db.query(ScanProfile).filter_by(id=profile_id).delete()
        db.query(Asset).filter_by(id=asset_id).delete()
        db.commit()


def _jobs_in(db, name):
    return list(
        db.scalars(select(DiscoveryJob).where(DiscoveryJob.notes.like(f"Scheduled scan: {name}%")))
    )


@pytest.mark.integration
def test_two_dispatchers_create_exactly_one_job(
    pg_engine, pg_session_factory, due_schedule_pg, monkeypatch
):
    from app.workers import tasks

    _asset_id, _profile_id, schedule_id, name = due_schedule_pg
    dispatched: list[str] = []
    monkeypatch.setattr(tasks.dispatch_job_task, "delay", lambda job_id: dispatched.append(job_id))

    listed = threading.Barrier(2, timeout=WAIT)  # both listed the id before either claims
    rival_claimed = threading.Event()  # a second thread has run its claim SELECT
    holds: list[tuple[bool, float]] = []  # (rival arrived in time, seconds held)

    original_claim = scheduler._claim_and_create_scan_job
    original_create_job = scheduler.create_job

    def claim_after_both_listed(sid, now):
        if sid == schedule_id:
            if listed.wait() == 1:
                time.sleep(RIVAL_DELAY)  # the rival claims late, while the winner holds
        return original_claim(sid, now)

    def create_job_while_rival_tries(*args, **kwargs):
        job = original_create_job(*args, **kwargs)
        # The winner holds the schedule row lock, uncommitted. Keep holding it
        # until the other dispatcher has run its own claim SELECT.
        started = time.monotonic()
        holds.append((rival_claimed.wait(WAIT), time.monotonic() - started))
        return job

    claim_selects: set[int] = set()

    def note_rival_claim(_conn, _cursor, statement, _params, _context, _many):
        # SELECTs only: the winner's own UPDATE ... WHERE scheduled_scans.id = must not count.
        if (
            statement.lstrip().upper().startswith("SELECT")
            and "WHERE scheduled_scans.id =" in statement
        ):
            claim_selects.add(threading.get_ident())
            if len(claim_selects) >= 2:
                rival_claimed.set()

    event.listen(pg_engine, "after_cursor_execute", note_rival_claim)
    monkeypatch.setattr(scheduler, "_claim_and_create_scan_job", claim_after_both_listed)
    monkeypatch.setattr(scheduler, "create_job", create_job_while_rival_tries)

    errors: list[BaseException] = []

    def run():
        try:
            scheduler.process_due_schedules()
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=run) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(WAIT * 3)
    assert not any(thread.is_alive() for thread in threads)
    assert errors == []

    with pg_session_factory() as db:
        jobs = _jobs_in(db, name)
    assert len(jobs) == 1
    assert jobs[0].status == JobStatus.pending
    assert dispatched == [str(jobs[0].id)]

    # The hold was real: the rival's claim SELECT ran while the winner's lock was open.
    assert len(holds) == 1
    arrived, held_for = holds[0]
    assert arrived, "the second dispatcher never ran its claim SELECT during the hold"
    assert held_for >= RIVAL_DELAY * 0.5, "the winner did not really hold the lock"
