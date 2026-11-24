"""Scheduled scan dispatcher: each due schedule is claimed atomically."""
from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import sessionmaker

import app.models  # noqa: F401
from app.db import Base
from app.models.asset import Asset
from app.models.enums import Platform, ScanMode
from app.models.job import DiscoveryJob, ScanProfile, ScheduledScan
from app.services import scheduler


@pytest.fixture
def session_factory(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'scan-claim.db'}")
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    yield factory
    engine.dispose()


@pytest.fixture
def db(session_factory):
    with session_factory() as session:
        yield session


@pytest.fixture
def celery_spy(monkeypatch, session_factory):
    from app.workers import tasks

    class Spy:
        def __init__(self):
            self.calls: list[str] = []

    spy = Spy()
    monkeypatch.setattr(scheduler, "SessionLocal", session_factory)
    monkeypatch.setattr(tasks.dispatch_job_task, "delay", lambda job_id: spy.calls.append(job_id))
    return spy


@pytest.fixture
def make_schedule(db):
    """Factory: make_schedule(name, *, due_for=timedelta, cron=..., **overrides)."""
    db.add(Asset(hostname="host-1", platform=Platform.windows, discovery_enabled=True))
    db.flush()

    def make(name="nightly", *, due_for=timedelta(minutes=1), cron="0 0 * * *", **overrides):
        profile = ScanProfile(name=f"{name}-profile", platforms=[], mode=ScanMode.safe)
        db.add(profile)
        db.flush()
        values = {
            "name": name,
            "cron": cron,
            "profile_id": profile.id,
            "scope": {"all_enabled": True},
            "enabled": True,
            "next_run_at": datetime.now(UTC) - due_for,
            "requires_approval": False,
        }
        values.update(overrides)
        schedule = ScheduledScan(**values)
        db.add(schedule)
        db.commit()
        return schedule

    return make


@pytest.fixture
def due_schedule(make_schedule):
    return make_schedule("nightly")


@pytest.fixture
def schedule_due_since(make_schedule):
    def factory(days=1, cron="*/5 * * * *"):
        return make_schedule("overdue", due_for=timedelta(days=days), cron=cron)

    return factory


def _aware(value):
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value


def job_count(db, note=None):
    db.rollback()
    stmt = select(func.count()).select_from(DiscoveryJob)
    if note is not None:
        stmt = stmt.where(DiscoveryJob.notes == note)
    return db.scalar(stmt)


def refreshed(db, schedule):
    db.rollback()
    db.expire_all()
    return db.get(ScheduledScan, schedule.id)


def test_due_schedule_creates_one_job_and_advances(db, due_schedule, celery_spy):
    scheduler.process_due_schedules()

    assert job_count(db, note=f"Scheduled scan: {due_schedule.name}") == 1
    assert _aware(refreshed(db, due_schedule).next_run_at) > datetime.now(UTC)
    assert len(celery_spy.calls) == 1


def test_overdue_by_many_periods_fires_once(db, schedule_due_since, celery_spy):
    schedule = schedule_due_since(days=1, cron="*/5 * * * *")

    scheduler.process_due_schedules()

    assert job_count(db) == 1
    assert _aware(refreshed(db, schedule).next_run_at) > datetime.now(UTC)
    assert len(celery_spy.calls) == 1


def test_requires_approval_advances_without_job(db, make_schedule, celery_spy):
    schedule = make_schedule("approval", requires_approval=True)

    scheduler.process_due_schedules()

    refreshed_schedule = refreshed(db, schedule)
    assert job_count(db) == 0
    assert refreshed_schedule.last_run_at is not None
    assert _aware(refreshed_schedule.next_run_at) > datetime.now(UTC)
    assert celery_spy.calls == []


def test_disabled_after_listing_is_skipped(db, session_factory, due_schedule, celery_spy, monkeypatch):
    original = scheduler._claim_and_create_scan_job

    def disable_then_claim(schedule_id, now):
        with session_factory() as other:
            other.get(ScheduledScan, schedule_id).enabled = False
            other.commit()
        return original(schedule_id, now)

    monkeypatch.setattr(scheduler, "_claim_and_create_scan_job", disable_then_claim)

    scheduler.process_due_schedules()

    assert job_count(db) == 0
    assert celery_spy.calls == []
