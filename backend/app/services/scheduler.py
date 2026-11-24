"""Lightweight scheduled scan dispatcher."""
from __future__ import annotations

import uuid
from copy import deepcopy
from datetime import UTC, datetime, timedelta, timezone

import structlog
from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.cron import CronTrigger
from sqlalchemy import and_, or_, select

from app.db import SessionLocal
from app.models.job import ScheduledScan
from app.services.scan_service import create_job
from app.services.schedule_coverage import eligible_asset_ids_for_schedule

SCHEDULE_TIMEZONE = timezone(timedelta(hours=8), "GMT+8")
log = structlog.get_logger()

_INVALID_CRON = "Invalid report schedule configuration."
_INVALID_PARAMETERS = "Invalid report parameters."
_REPORT_DISPATCH_GRACE = timedelta(minutes=5)
_REPORT_RUN_LEASE = timedelta(hours=1)
_REPORT_DELIVERY_RECOVERY_BATCH = 100


def _next_run(cron_expr: str, *, previous: datetime | None = None) -> datetime | None:
    trigger = CronTrigger.from_crontab(cron_expr, timezone=SCHEDULE_TIMEZONE)
    now = previous.astimezone(SCHEDULE_TIMEZONE) if previous else datetime.now(SCHEDULE_TIMEZONE)
    return trigger.get_next_fire_time(previous, now)


def next_run_for(cron_expr: str, *, previous: datetime | None = None) -> datetime | None:
    """Return the next GMT+8 cron fire time through the public scheduler API."""
    return _next_run(cron_expr, previous=previous)


def _due_scan_schedule_claim_statement(schedule_id: uuid.UUID, now: datetime):
    """Recheck and claim exactly one still-due scan schedule without waiting."""
    return (
        select(ScheduledScan)
        .where(
            ScheduledScan.id == schedule_id,
            ScheduledScan.enabled.is_(True),
            ScheduledScan.next_run_at.is_not(None),
            ScheduledScan.next_run_at <= now,
        )
        .with_for_update(skip_locked=True)
    )


def _claim_and_create_scan_job(schedule_id: uuid.UUID, now: datetime) -> uuid.UUID | None:
    """Claim one due schedule, advance it and create its job in one transaction.

    Returns the new job id, or None when the schedule was already claimed by
    another process, is no longer due, needs approval, or has nothing to scan.
    """
    with SessionLocal() as db:
        try:
            schedule = db.execute(
                _due_scan_schedule_claim_statement(schedule_id, now)
            ).scalar_one_or_none()
            if schedule is None:
                db.rollback()
                return None

            # previous=now (not the old next_run_at) so an overdue schedule fires once.
            schedule.last_run_at = now
            schedule.next_run_at = _next_run(schedule.cron, previous=now)
            if schedule.requires_approval:
                db.commit()
                return None

            asset_ids = eligible_asset_ids_for_schedule(db, schedule)
            if not asset_ids:
                db.commit()
                return None

            job = create_job(
                db,
                asset_ids=list(asset_ids),
                profile_id=schedule.profile_id,
                triggered_by="scheduler",
                triggered_kind="scheduled",
                note=f"Scheduled scan: {schedule.name}",
            )
            job_id = job.id
            db.commit()
            return job_id
        except Exception as exc:
            db.rollback()
            log.warning(
                "scan.schedule_claim_failed",
                schedule_id=str(schedule_id),
                error_type=type(exc).__name__,
                exc_info=True,
            )
            return None


def _dispatch_claimed_job(job_id: uuid.UUID) -> None:
    """Hand a committed scheduled job to Celery; mark it failed if the broker refuses.

    Runs after the claim transaction has committed. The schedule has already
    advanced, so a broker error must not leave a pending job nobody will run.
    """
    from app.models.enums import JobStatus
    from app.models.job import DiscoveryJob
    from app.services.audit import log_action
    from app.workers.tasks import dispatch_job_task

    try:
        dispatch_job_task.delay(str(job_id))
        return
    except Exception as exc:
        error_type = type(exc).__name__
        log.error(
            "scan.schedule_broker_failed",
            job_id=str(job_id),
            error_type=error_type,
            exc_info=True,
        )

    with SessionLocal() as db:
        try:
            job = db.get(DiscoveryJob, job_id)
            if job is None:
                db.rollback()
                return
            job.status = JobStatus.failed
            job.finished_at = datetime.now(UTC)
            message = f"Scheduled dispatch failed: {error_type}"
            job.notes = f"{job.notes}\n{message}" if job.notes else message
            log_action(
                db,
                "scan.schedule.dispatch_failed",
                subject_type="scan_job",
                subject_id=str(job_id),
            )
            db.commit()
        except Exception as exc:
            db.rollback()
            log.error(
                "scan.schedule_dispatch_mark_failed",
                job_id=str(job_id),
                error_type=type(exc).__name__,
                exc_info=True,
            )


def process_due_schedules() -> None:
    now = datetime.now(UTC)
    with SessionLocal() as db:
        candidate_ids = list(
            db.scalars(
                select(ScheduledScan.id)
                .where(
                    ScheduledScan.enabled.is_(True),
                    ScheduledScan.next_run_at.is_not(None),
                    ScheduledScan.next_run_at <= now,
                )
                .order_by(ScheduledScan.next_run_at.asc(), ScheduledScan.id)
            )
        )
        db.rollback()

    for schedule_id in candidate_ids:
        job_id = _claim_and_create_scan_job(schedule_id, now)
        if job_id is not None:
            _dispatch_claimed_job(job_id)


def recompute_activity_statuses() -> None:
    """Nightly re-tiering: accounts age into 30/90-day buckets between scans."""
    from app.services.activity import recompute_all_activity

    with SessionLocal() as db:
        recompute_all_activity(db)


def _due_report_schedule_claim_statement(schedule_id: uuid.UUID, now: datetime):
    """Recheck and claim exactly one still-due schedule without waiting."""
    from app.models.report_schedule import ReportSchedule

    return (
        select(ReportSchedule)
        .where(
            ReportSchedule.id == schedule_id,
            ReportSchedule.enabled.is_(True),
            ReportSchedule.next_run_at.is_not(None),
            ReportSchedule.next_run_at <= now,
        )
        .with_for_update(skip_locked=True)
    )


def _snapshot_parameters(schedule) -> dict:
    raw = schedule.parameters
    parameters = deepcopy(raw) if type(raw) is dict else {}
    parameters["_format"] = schedule.format
    parameters["_schedule_name"] = schedule.name
    parameters["_email_recipients"] = deepcopy(schedule.email_recipients or [])
    return parameters


def _aware_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if value.tzinfo is None or value.utcoffset() is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _failed_dispatch_run(schedule, parameters: dict, now: datetime, error: str):
    from app.models.report_schedule import ReportRun

    return ReportRun(
        schedule_id=schedule.id,
        report_type=schedule.report_type,
        parameters=parameters,
        window_start=now,
        window_end=now,
        status="failed",
        finished_at=now,
        error_detail=error,
    )


def prepare_report_run_snapshot(schedule, now: datetime) -> tuple[dict, datetime, datetime]:
    """Validate and freeze one schedule exactly as dispatcher execution does."""
    from app.services.report_window import report_window

    if type(schedule.parameters) is not dict:
        raise ValueError(_INVALID_PARAMETERS)
    parameters = _snapshot_parameters(schedule)
    window_start, window_end = report_window(
        _aware_utc(schedule.last_success_at),
        parameters.get("window_days", 1),
        now,
    )
    return parameters, window_start, window_end


def _claim_and_create_report_run(schedule_id: uuid.UUID, now: datetime) -> uuid.UUID | None:
    from app.models.report_schedule import ReportRun

    with SessionLocal() as db:
        try:
            schedule = db.execute(
                _due_report_schedule_claim_statement(schedule_id, now)
            ).scalar_one_or_none()
            if schedule is None:
                db.rollback()
                return None

            parameters = _snapshot_parameters(schedule)
            schedule.last_run_at = now
            try:
                next_run = next_run_for(schedule.cron, previous=now)
                if next_run is None or next_run <= now:
                    raise ValueError("cron has no future fire time")
            except ValueError as exc:
                schedule.enabled = False
                schedule.next_run_at = None
                db.add(_failed_dispatch_run(schedule, parameters, now, _INVALID_CRON))
                db.commit()
                log.warning(
                    "report.schedule_dispatch_failed",
                    schedule_id=str(schedule_id),
                    category="cron",
                    error_type=type(exc).__name__,
                )
                return None

            schedule.next_run_at = next_run
            try:
                parameters, window_start, window_end = prepare_report_run_snapshot(
                    schedule,
                    now,
                )
            except (OverflowError, TypeError, ValueError) as exc:
                db.add(
                    _failed_dispatch_run(
                        schedule,
                        parameters,
                        now,
                        _INVALID_PARAMETERS,
                    )
                )
                db.commit()
                log.warning(
                    "report.schedule_dispatch_failed",
                    schedule_id=str(schedule_id),
                    category="parameters",
                    error_type=type(exc).__name__,
                )
                return None

            run = ReportRun(
                schedule_id=schedule.id,
                report_type=schedule.report_type,
                parameters=parameters,
                window_start=window_start,
                window_end=window_end,
                status="pending",
                started_at=now,
            )
            db.add(run)
            db.commit()
            return run.id
        except Exception as exc:
            db.rollback()
            log.warning(
                "report.schedule_dispatch_failed",
                schedule_id=str(schedule_id),
                category="unexpected",
                error_type=type(exc).__name__,
            )
            return None


def _recoverable_report_run_predicate(now: datetime):
    from app.models.report_schedule import ReportRun

    dispatch_cutoff = now - _REPORT_DISPATCH_GRACE
    lease_cutoff = now - _REPORT_RUN_LEASE
    return or_(
        and_(
            ReportRun.status == "pending",
            ReportRun.created_at <= dispatch_cutoff,
            or_(
                ReportRun.started_at.is_(None),
                ReportRun.started_at <= dispatch_cutoff,
            ),
        ),
        and_(
            ReportRun.status == "running",
            ReportRun.started_at.is_not(None),
            ReportRun.started_at <= lease_cutoff,
        ),
    )


def _recoverable_delivery_predicate(now: datetime):
    from app.services.report_execution import report_delivery_dispatch_predicate

    dispatch_cutoff = now - _REPORT_DISPATCH_GRACE
    return report_delivery_dispatch_predicate(
        now,
        pending_before=dispatch_cutoff,
    )


def _recoverable_delivery_candidate_statement(now: datetime):
    from app.models.report_schedule import ReportRun

    return (
        select(ReportRun.id)
        .where(_recoverable_delivery_predicate(now))
        .order_by(
            ReportRun.finished_at,
            ReportRun.delivery_started_at,
            ReportRun.id,
        )
        .limit(_REPORT_DELIVERY_RECOVERY_BATCH)
    )


def _claim_recoverable_report_delivery(run_id: uuid.UUID, now: datetime) -> bool:
    from app.services.report_execution import claim_report_delivery_for_dispatch

    with SessionLocal() as db:
        return claim_report_delivery_for_dispatch(
            db,
            run_id,
            now=now,
            pending_before=now - _REPORT_DISPATCH_GRACE,
        )


def _claim_recoverable_report_run(run_id: uuid.UUID, now: datetime) -> bool:
    from app.models.report_schedule import ReportRun

    with SessionLocal() as db:
        try:
            run = db.execute(
                select(ReportRun)
                .where(
                    ReportRun.id == run_id,
                    _recoverable_report_run_predicate(now),
                )
                .with_for_update(skip_locked=True)
            ).scalar_one_or_none()
            if run is None:
                db.rollback()
                return False
            run.status = "pending"
            run.started_at = now
            run.finished_at = None
            run.error_detail = None
            run.delivery_error = None
            db.commit()
            return True
        except Exception as exc:
            db.rollback()
            log.warning(
                "report.run_recovery_failed",
                run_id=str(run_id),
                category="recovery_state",
                error_type=type(exc).__name__,
            )
            return False


def _enqueue_report_run(run_report_task, run_id: uuid.UUID) -> None:
    try:
        run_report_task.apply_async(
            args=[str(run_id)],
            task_id=f"report-run-{run_id}",
        )
    except Exception as exc:
        log.warning(
            "report.queue_failed",
            run_id=str(run_id),
            category="queue",
            error_type=type(exc).__name__,
        )


def _enqueue_report_delivery(deliver_report_task, run_id: uuid.UUID) -> None:
    try:
        deliver_report_task.apply_async(
            args=[str(run_id)],
            task_id=f"report-delivery-{run_id}",
        )
    except Exception as exc:
        log.warning(
            "report.delivery_queue_failed",
            run_id=str(run_id),
            category="queue",
            error_type=type(exc).__name__,
        )


def _recover_report_runs(now: datetime, run_report_task) -> None:
    from app.models.report_schedule import ReportRun

    with SessionLocal() as db:
        candidate_ids = list(
            db.scalars(
                select(ReportRun.id)
                .where(_recoverable_report_run_predicate(now))
                .order_by(ReportRun.created_at, ReportRun.id)
            )
        )
        db.rollback()

    for run_id in candidate_ids:
        if _claim_recoverable_report_run(run_id, now):
            _enqueue_report_run(run_report_task, run_id)


def _recover_report_deliveries(now: datetime, deliver_report_task) -> None:
    with SessionLocal() as db:
        candidate_ids = list(db.scalars(_recoverable_delivery_candidate_statement(now)))
        db.rollback()

    for run_id in candidate_ids:
        if _claim_recoverable_report_delivery(run_id, now):
            _enqueue_report_delivery(deliver_report_task, run_id)


def process_due_reports(*, now: datetime | None = None) -> None:
    """Claim each due report independently, commit it, then enqueue it."""
    from app.models.report_schedule import ReportSchedule
    from app.workers.tasks import deliver_report_task, run_report_task

    claimed_at = now or datetime.now(UTC)
    _recover_report_deliveries(claimed_at, deliver_report_task)
    _recover_report_runs(claimed_at, run_report_task)
    with SessionLocal() as db:
        candidate_ids = list(
            db.scalars(
                select(ReportSchedule.id)
                .where(
                    ReportSchedule.enabled.is_(True),
                    ReportSchedule.next_run_at.is_not(None),
                    ReportSchedule.next_run_at <= claimed_at,
                )
                .order_by(ReportSchedule.next_run_at, ReportSchedule.id)
            )
        )
        db.rollback()

    for schedule_id in candidate_ids:
        run_id = _claim_and_create_report_run(schedule_id, claimed_at)
        if run_id is None:
            continue
        _enqueue_report_run(run_report_task, run_id)


def build_scheduler() -> BackgroundScheduler:
    scheduler = BackgroundScheduler(timezone=SCHEDULE_TIMEZONE)
    scheduler.add_job(process_due_schedules, "interval", seconds=30, id="scheduled-scan-dispatcher", max_instances=1, replace_existing=True)
    scheduler.add_job(
        recompute_activity_statuses,
        CronTrigger(hour=1, minute=15, timezone=SCHEDULE_TIMEZONE),
        id="activity-status-recompute",
        max_instances=1,
        replace_existing=True,
    )
    scheduler.add_job(
        process_due_reports,
        "interval",
        seconds=60,
        id="report-schedule-dispatcher",
        max_instances=1,
        replace_existing=True,
    )
    return scheduler
