"""Idempotent execution of one frozen scheduled-report run."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import structlog
from sqlalchemy import and_, or_, select
from sqlalchemy.orm import Session

from app.models.notification import Notification
from app.models.report_schedule import ReportRun, ReportSchedule
from app.services.report_delivery import (
    email_delivery_requested,
    send_report_email,
    stage_report_notification,
)
from app.services.reports import generate_report

log = structlog.get_logger()

_GENERATION_FAILED = "Report generation failed."
_DELIVERY_FAILED = "Report delivery failed; email delivery skipped."
_DELIVERY_DISPATCH_GRACE = timedelta(minutes=5)
_DELIVERY_SEND_LEASE = timedelta(hours=1)


def _report_run_claim_statement(run_id: uuid.UUID):
    """Claim a pending run without waiting behind another worker."""
    return (
        select(ReportRun)
        .where(ReportRun.id == run_id, ReportRun.status == "pending")
        .with_for_update(skip_locked=True)
    )


def _report_delivery_claim_statement(run_id: uuid.UUID, now: datetime):
    """Claim queued, legacy pending, or send-lease-expired delivery."""
    return (
        select(ReportRun)
        .where(
            ReportRun.id == run_id,
            ReportRun.status == "success",
            or_(
                ReportRun.delivery_status == "queued",
                ReportRun.delivery_status == "pending",
                and_(
                    ReportRun.delivery_status == "sending",
                    ReportRun.delivery_started_at.is_not(None),
                    ReportRun.delivery_started_at <= now - _DELIVERY_SEND_LEASE,
                ),
            ),
        )
        .with_for_update(skip_locked=True)
        .execution_options(populate_existing=True)
    )


def report_delivery_dispatch_predicate(
    now: datetime,
    *,
    pending_before: datetime | None = None,
):
    """Return rows eligible for a fresh broker-dispatch lease."""
    pending = ReportRun.delivery_status == "pending"
    if pending_before is not None:
        pending = and_(
            pending,
            ReportRun.finished_at.is_not(None),
            ReportRun.finished_at <= pending_before,
        )
    return and_(
        ReportRun.status == "success",
        or_(
            pending,
            and_(
                ReportRun.delivery_status == "queued",
                or_(
                    ReportRun.delivery_started_at.is_(None),
                    ReportRun.delivery_started_at <= now - _DELIVERY_DISPATCH_GRACE,
                ),
            ),
            and_(
                ReportRun.delivery_status == "sending",
                ReportRun.delivery_started_at.is_not(None),
                ReportRun.delivery_started_at <= now - _DELIVERY_SEND_LEASE,
            ),
        ),
    )


def _report_delivery_dispatch_claim_statement(
    run_id: uuid.UUID,
    now: datetime,
    *,
    pending_before: datetime | None = None,
):
    return (
        select(ReportRun)
        .where(
            ReportRun.id == run_id,
            report_delivery_dispatch_predicate(
                now,
                pending_before=pending_before,
            ),
        )
        .with_for_update(skip_locked=True)
        .execution_options(populate_existing=True)
    )


def claim_report_delivery_for_dispatch(
    db: Session,
    run_id: uuid.UUID,
    *,
    now: datetime | None = None,
    pending_before: datetime | None = None,
) -> bool:
    """Persist a broker-dispatch lease before publishing delivery work."""
    claimed_at = now or datetime.now(UTC)
    try:
        run = db.execute(
            _report_delivery_dispatch_claim_statement(
                run_id,
                claimed_at,
                pending_before=pending_before,
            )
        ).scalar_one_or_none()
        if run is None:
            db.rollback()
            return False
        run.delivery_status = "queued"
        run.delivery_started_at = claimed_at
        run.delivery_error = None
        db.commit()
        return True
    except Exception as exc:
        db.rollback()
        log.warning(
            "report.delivery_dispatch_claim_failed",
            run_id=str(run_id),
            category="persistence",
            error_type=type(exc).__name__,
        )
        return False


def _locked_run_statement(run_id: uuid.UUID):
    return (
        select(ReportRun)
        .where(ReportRun.id == run_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )


def _locked_schedule_statement(schedule_id: uuid.UUID):
    return select(ReportSchedule).where(ReportSchedule.id == schedule_id).with_for_update()


def _comparable_utc(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _owns_attempt(run: ReportRun, started_at: datetime) -> bool:
    return (
        run.status == "running"
        and run.started_at is not None
        and _comparable_utc(run.started_at) == _comparable_utc(started_at)
    )


def _owns_delivery_attempt(run: ReportRun, started_at: datetime) -> bool:
    return (
        run.status == "success"
        and run.delivery_status == "sending"
        and run.delivery_started_at is not None
        and _comparable_utc(run.delivery_started_at) == _comparable_utc(started_at)
    )


def _existing_result(db: Session, run_id: uuid.UUID) -> dict:
    existing = db.get(ReportRun, run_id)
    if existing is None:
        db.rollback()
        return {"error": "run_not_found"}
    status = existing.status
    rows = existing.row_count or 0
    db.rollback()
    if status == "pending":
        return {"status": "busy", "rows": rows}
    return {"status": status, "rows": rows}


def _mark_generation_failed(
    db: Session,
    run_id: uuid.UUID,
    started_at: datetime,
    exc: Exception,
) -> dict:
    db.rollback()
    run = db.execute(_locked_run_statement(run_id)).scalar_one_or_none()
    if run is None:
        db.rollback()
        return {"error": "run_not_found"}
    if not _owns_attempt(run, started_at):
        result = {"status": run.status, "rows": run.row_count or 0}
        db.rollback()
        return result
    log.warning(
        "report.run_failed",
        run_id=str(run_id),
        category="generation",
        error_type=type(exc).__name__,
    )
    run.status = "failed"
    run.error_detail = _GENERATION_FAILED
    run.finished_at = datetime.now(UTC)
    run.artifact_gzip = None
    run.artifact_filename = None
    run.row_count = None
    run.coverage_snapshot = None
    run.delivery_error = None
    run.delivery_status = "not_requested"
    run.delivery_started_at = None
    db.add(
        Notification(
            kind="report.failed",
            severity="warning",
            title="Report failed",
            body="Scheduled report generation failed.",
            context={
                "report_run_id": str(run_id),
                "category": "generation",
            },
        )
    )
    result = {"status": run.status, "rows": run.row_count or 0}
    db.commit()
    return result


def execute_report_run(db: Session, run_id: uuid.UUID) -> dict:
    """Claim, generate, and durably finish one report before email."""
    run = db.execute(_report_run_claim_statement(run_id)).scalar_one_or_none()
    if run is None:
        return _existing_result(db, run_id)

    started_at = datetime.now(UTC)
    run.status = "running"
    run.started_at = started_at
    run.finished_at = None
    run.error_detail = None
    run.delivery_error = None
    db.commit()

    try:
        if type(run.parameters) is not dict:
            raise ValueError("invalid report parameter snapshot")
        parameters = dict(run.parameters)
        report_type = run.report_type
        window_start = run.window_start
        window_end = run.window_end
        snapshot_format = parameters.get("_format", "csv")
        snapshot_name = parameters.get("_schedule_name", "Ad-hoc report")
        artifact = generate_report(
            db,
            report_type=report_type,
            parameters=parameters,
            start=window_start,
            end=window_end,
            fmt=snapshot_format,
        )
    except Exception as exc:
        return _mark_generation_failed(db, run_id, started_at, exc)

    run = db.execute(_locked_run_statement(run_id)).scalar_one_or_none()
    if run is None:
        db.rollback()
        return {"error": "run_not_found"}
    if not _owns_attempt(run, started_at):
        result = {"status": run.status, "rows": run.row_count or 0}
        db.rollback()
        return result

    try:
        run.artifact_gzip = artifact.gzipped
        run.artifact_filename = artifact.filename
        run.row_count = len(artifact.rows)
        run.coverage_snapshot = artifact.coverage
        run.status = "success"
        run.error_detail = None
        run.delivery_error = None
        run.delivery_status = (
            "pending" if email_delivery_requested(parameters) else "not_requested"
        )
        run.delivery_started_at = None
        run.finished_at = datetime.now(UTC)
        stage_report_notification(
            db,
            run=run,
            schedule_name=snapshot_name,
            artifact=artifact,
        )
        if run.schedule_id is not None:
            schedule = db.execute(
                _locked_schedule_statement(run.schedule_id)
            ).scalar_one_or_none()
            if schedule is not None and (
                schedule.last_success_at is None
                or _comparable_utc(run.window_end)
                > _comparable_utc(schedule.last_success_at)
            ):
                schedule.last_success_at = run.window_end
        result = {"status": "success", "rows": run.row_count}
        db.commit()
        return result
    except Exception as exc:
        db.rollback()
        log.warning(
            "report.completion_failed",
            run_id=str(run_id),
            category="persistence",
            error_type=type(exc).__name__,
        )
        return _existing_result(db, run_id)


def _finish_report_delivery(
    db: Session,
    run_id: uuid.UUID,
    started_at: datetime,
    delivery_error: str | None,
) -> dict:
    run = db.execute(_locked_run_statement(run_id)).scalar_one_or_none()
    if run is None:
        db.rollback()
        return {"error": "run_not_found"}
    if not _owns_delivery_attempt(run, started_at):
        result = {"status": run.status, "rows": run.row_count or 0}
        db.rollback()
        return result

    run.delivery_status = "sent" if delivery_error is None else "failed"
    run.delivery_error = delivery_error
    result = {"status": run.status, "rows": run.row_count or 0}
    try:
        db.commit()
    except Exception as exc:
        db.rollback()
        log.warning(
            "report.delivery_completion_failed",
            run_id=str(run_id),
            category="persistence",
            error_type=type(exc).__name__,
        )
        return _existing_result(db, run_id)
    return result


def deliver_report_run(
    db: Session,
    run_id: uuid.UUID,
    *,
    now: datetime | None = None,
) -> dict:
    """Claim and finish only the email phase of a durable successful run."""
    started_at = now or datetime.now(UTC)
    run = db.execute(
        _report_delivery_claim_statement(run_id, started_at)
    ).scalar_one_or_none()
    if run is None:
        return _existing_result(db, run_id)

    run.delivery_status = "sending"
    run.delivery_started_at = started_at
    run.delivery_error = None
    try:
        db.commit()
    except Exception as exc:
        db.rollback()
        log.warning(
            "report.delivery_claim_failed",
            run_id=str(run_id),
            category="persistence",
            error_type=type(exc).__name__,
        )
        return _existing_result(db, run_id)

    parameters = run.parameters if type(run.parameters) is dict else {}
    schedule_name = parameters.get("_schedule_name", "Ad-hoc report")
    try:
        delivery_error = send_report_email(
            run=run,
            schedule_name=schedule_name,
        )
    except Exception as exc:
        log.warning(
            "report.delivery_failed",
            run_id=str(run_id),
            category="delivery",
            error_type=type(exc).__name__,
        )
        delivery_error = _DELIVERY_FAILED

    return _finish_report_delivery(db, run_id, started_at, delivery_error)
