"""Report schedule CRUD, durable manual runs, history, and safe downloads."""

from __future__ import annotations

import gzip
import io
import uuid
import zlib
from contextlib import suppress
from datetime import UTC, datetime
from typing import Annotated

import structlog
from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.db import get_db
from app.models.notification import Notification
from app.models.report_schedule import ReportRun, ReportSchedule
from app.schemas.common import Page
from app.schemas.reports import (
    ReportNotificationOut,
    ReportRunOut,
    ReportScheduleCreate,
    ReportScheduleOut,
    ReportScheduleUpdate,
)
from app.security import Principal, require_permissions
from app.services.audit import log_action
from app.services.report_delivery import _filename
from app.services.reports import MAX_RAW_ARTIFACT_BYTES
from app.services.scheduler import next_run_for, prepare_report_run_snapshot

router = APIRouter(tags=["report-schedules"])
log = structlog.get_logger()

_MAX_DOWNLOAD_BYTES = MAX_RAW_ARTIFACT_BYTES
_DECOMPRESS_CHUNK_BYTES = 64 * 1024
MAX_PAGE_OFFSET = 100_000

Database = Annotated[Session, Depends(get_db)]
ReportReader = Annotated[Principal, Depends(require_permissions("reports:read"))]
ReportManager = Annotated[Principal, Depends(require_permissions("reports:manage"))]
ReportAdministrator = Annotated[
    Principal,
    Depends(require_permissions("reports:admin")),
]
ReportExporter = Annotated[
    Principal,
    Depends(require_permissions("reports:read", "reports:export")),
]


class _ArtifactTooLarge(Exception):
    pass


def _schedule_or_404(db: Session, schedule_id: uuid.UUID) -> ReportSchedule:
    schedule = db.get(ReportSchedule, schedule_id)
    if schedule is None:
        raise HTTPException(status_code=404, detail="Schedule not found")
    return schedule


def _future_next_run(cron: str) -> datetime:
    next_run = next_run_for(cron)
    if next_run is None:
        raise HTTPException(status_code=422, detail="Cron has no future fire time")
    return next_run


def _audit(
    db: Session,
    action: str,
    principal: Principal,
    *,
    subject_type: str,
    subject_id: uuid.UUID,
    context: dict | None = None,
) -> None:
    log_action(
        db,
        action,
        actor_id=principal.id,
        actor_email=principal.email,
        subject_type=subject_type,
        subject_id=str(subject_id),
        context=context,
    )


def _report_notification_out(notification: Notification) -> ReportNotificationOut:
    context = notification.context if type(notification.context) is dict else {}
    report_run_id = None
    raw_run_id = context.get("report_run_id")
    if type(raw_run_id) is str:
        with suppress(ValueError):
            report_run_id = uuid.UUID(raw_run_id)
    raw_filename = context.get("filename")
    filename = (
        _filename(raw_filename)
        if type(raw_filename) is str and raw_filename.strip()
        else None
    )
    return ReportNotificationOut(
        id=notification.id,
        title=notification.title,
        body=notification.body,
        created_at=notification.created_at,
        report_run_id=report_run_id,
        filename=filename,
    )


@router.get("/report-notifications", response_model=Page[ReportNotificationOut])
def list_report_notifications(
    db: Database,
    _: ReportReader,
    limit: int = Query(default=10, ge=1, le=200),
    offset: int = Query(default=0, ge=0, le=MAX_PAGE_OFFSET),
):
    query = db.query(Notification).filter(Notification.kind == "report.ready")
    total = query.count()
    notifications = (
        query.order_by(Notification.created_at.desc(), Notification.id.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    return Page(
        items=[_report_notification_out(item) for item in notifications],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get("/report-schedules", response_model=Page[ReportScheduleOut])
def list_schedules(
    db: Database,
    _: ReportReader,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0, le=MAX_PAGE_OFFSET),
):
    query = db.query(ReportSchedule)
    total = query.count()
    items = (
        query.order_by(ReportSchedule.created_at.desc(), ReportSchedule.id.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    return Page(items=items, total=total, limit=limit, offset=offset)


@router.post(
    "/report-schedules",
    response_model=ReportScheduleOut,
    status_code=status.HTTP_201_CREATED,
)
def create_schedule(
    body: ReportScheduleCreate,
    db: Database,
    principal: ReportManager,
):
    if db.query(ReportSchedule).filter(ReportSchedule.name == body.name).first():
        raise HTTPException(status_code=409, detail="Schedule name already exists")
    schedule = ReportSchedule(
        name=body.name,
        description=body.description,
        report_type=body.report_type,
        cron=body.cron,
        parameters=dict(body.parameters),
        format=body.format,
        enabled=True,
        email_recipients=body.email_recipients,
        next_run_at=_future_next_run(body.cron),
        created_by=principal.email,
    )
    try:
        db.add(schedule)
        db.flush()
        _audit(
            db,
            "report_schedule.create",
            principal,
            subject_type="report_schedule",
            subject_id=schedule.id,
            context={"cron": schedule.cron, "format": schedule.format},
        )
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="Schedule name already exists") from None
    db.refresh(schedule)
    return schedule


@router.patch("/report-schedules/{schedule_id}", response_model=ReportScheduleOut)
def update_schedule(
    schedule_id: uuid.UUID,
    body: ReportScheduleUpdate,
    db: Database,
    principal: ReportAdministrator,
):
    schedule = _schedule_or_404(db, schedule_id)
    was_enabled = schedule.enabled
    changes = body.model_dump(exclude_unset=True)
    for field_name, value in changes.items():
        setattr(schedule, field_name, value)
    if schedule.enabled is False:
        schedule.next_run_at = None
    elif "cron" in changes or (changes.get("enabled") is True and not was_enabled):
        schedule.next_run_at = _future_next_run(schedule.cron)
    _audit(
        db,
        "report_schedule.update",
        principal,
        subject_type="report_schedule",
        subject_id=schedule_id,
        context={"fields": sorted(changes)},
    )
    db.commit()
    db.refresh(schedule)
    return schedule


@router.delete(
    "/report-schedules/{schedule_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
def delete_schedule(
    schedule_id: uuid.UUID,
    db: Database,
    principal: ReportAdministrator,
) -> Response:
    schedule = _schedule_or_404(db, schedule_id)
    db.delete(schedule)
    _audit(
        db,
        "report_schedule.delete",
        principal,
        subject_type="report_schedule",
        subject_id=schedule_id,
    )
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post(
    "/report-schedules/{schedule_id}/run",
    response_model=ReportRunOut,
    status_code=status.HTTP_202_ACCEPTED,
)
def run_now(
    schedule_id: uuid.UUID,
    db: Database,
    principal: ReportManager,
):
    from app.workers.tasks import run_report_task

    schedule = _schedule_or_404(db, schedule_id)
    now = datetime.now(UTC)
    try:
        parameters, window_start, window_end = prepare_report_run_snapshot(
            schedule,
            now,
        )
    except (OverflowError, TypeError, ValueError) as exc:
        raise HTTPException(status_code=422, detail="Invalid stored report window") from exc
    run = ReportRun(
        schedule_id=schedule.id,
        report_type=schedule.report_type,
        parameters=parameters,
        window_start=window_start,
        window_end=window_end,
        status="pending",
    )
    db.add(run)
    db.flush()
    _audit(
        db,
        "report_schedule.run_now",
        principal,
        subject_type="report_schedule",
        subject_id=schedule_id,
        context={"report_run_id": str(run.id)},
    )
    db.commit()
    db.refresh(run)
    try:
        run_report_task.apply_async(
            args=[str(run.id)],
            task_id=f"report-run-{run.id}",
        )
    except Exception as exc:
        log.warning(
            "report.queue_failed",
            run_id=str(run.id),
            category="queue",
            error_type=type(exc).__name__,
        )
    return run


@router.get(
    "/report-schedules/{schedule_id}/runs",
    response_model=Page[ReportRunOut],
)
def list_runs(
    schedule_id: uuid.UUID,
    db: Database,
    _: ReportReader,
    limit: int = Query(default=25, ge=1, le=200),
    offset: int = Query(default=0, ge=0, le=MAX_PAGE_OFFSET),
):
    _schedule_or_404(db, schedule_id)
    query = db.query(ReportRun).filter(ReportRun.schedule_id == schedule_id)
    total = query.count()
    items = (
        query.order_by(ReportRun.created_at.desc(), ReportRun.id.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    return Page(items=items, total=total, limit=limit, offset=offset)


def _decompress_artifact(compressed: bytes) -> bytes:
    output = bytearray()
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(compressed), mode="rb") as archive:
            while True:
                chunk = archive.read(_DECOMPRESS_CHUNK_BYTES)
                if not chunk:
                    break
                if len(output) + len(chunk) > _MAX_DOWNLOAD_BYTES:
                    raise _ArtifactTooLarge
                output.extend(chunk)
    except _ArtifactTooLarge:
        raise
    except (gzip.BadGzipFile, EOFError, OSError, zlib.error) as exc:
        raise ValueError("invalid report artifact") from exc
    return bytes(output)


def _download_name(run: ReportRun) -> tuple[str, str]:
    requested = run.artifact_filename
    if type(requested) is not str or not requested:
        snapshot_format = (
            run.parameters.get("_format") if type(run.parameters) is dict else "csv"
        )
        extension = "xlsx" if snapshot_format == "xlsx" else "csv"
        requested = f"report_{run.id}.{extension}"
    normalized = _filename(requested)
    extension = ".xlsx" if normalized.casefold().endswith(".xlsx") else ".csv"
    stem = normalized[: -len(extension)] if normalized.casefold().endswith(extension) else normalized
    safe_stem = "".join(
        character
        if character.isascii() and (character.isalnum() or character in "._- ")
        else "_"
        for character in stem
    ).strip(" .")
    safe_stem = safe_stem[: 180 - len(extension)] or f"report_{run.id}"
    filename = f"{safe_stem}{extension}"
    media_type = (
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
        if extension == ".xlsx"
        else "text/csv"
    )
    return filename, media_type


@router.get("/report-runs/{run_id}/download")
def download_run(
    run_id: uuid.UUID,
    db: Database,
    principal: ReportExporter,
) -> Response:
    run = db.get(ReportRun, run_id)
    if run is None or not run.artifact_gzip:
        raise HTTPException(status_code=404, detail="Report artifact not found")
    try:
        raw = _decompress_artifact(run.artifact_gzip)
    except _ArtifactTooLarge:
        raise HTTPException(status_code=413, detail="Report artifact exceeds download limit") from None
    except ValueError:
        raise HTTPException(status_code=422, detail="Report artifact is invalid") from None
    filename, media_type = _download_name(run)
    _audit(
        db,
        "report_run.download",
        principal,
        subject_type="report_run",
        subject_id=run_id,
        context={"filename": filename, "size": len(raw)},
    )
    db.commit()
    return Response(
        content=raw,
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Content-Length": str(len(raw)),
        },
    )
