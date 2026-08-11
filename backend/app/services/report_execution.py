"""Idempotent execution of one frozen scheduled-report run."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

import structlog
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.notification import Notification
from app.models.report_schedule import ReportRun, ReportSchedule
from app.services.report_delivery import deliver_report
from app.services.reports import generate_report

log = structlog.get_logger()

_GENERATION_FAILED = "Report generation failed."
_DELIVERY_FAILED = "Report delivery failed; email delivery skipped."


def _report_run_claim_statement(run_id: uuid.UUID):
    """Claim a pending run without waiting behind another worker."""
    return (
        select(ReportRun)
        .where(ReportRun.id == run_id, ReportRun.status == "pending")
        .with_for_update(skip_locked=True)
    )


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
    """Claim, generate, deliver, and atomically finish one report run."""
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

    run.artifact_gzip = artifact.gzipped
    run.artifact_filename = artifact.filename
    run.row_count = len(artifact.rows)
    run.coverage_snapshot = artifact.coverage
    run.status = "success"
    run.error_detail = None
    db.flush()

    try:
        delivery_error = deliver_report(
            db,
            run=run,
            schedule_name=snapshot_name,
            artifact=artifact,
        )
    except Exception as exc:
        log.warning(
            "report.delivery_failed",
            run_id=str(run_id),
            category="delivery",
            error_type=type(exc).__name__,
        )
        delivery_error = _DELIVERY_FAILED

    run.delivery_error = delivery_error
    run.finished_at = datetime.now(UTC)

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
