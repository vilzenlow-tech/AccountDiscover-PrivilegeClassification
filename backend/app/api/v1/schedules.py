"""Scheduled scan CRUD."""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from apscheduler.triggers.cron import CronTrigger
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.db import get_db
from app.models.job import ScanProfile, ScheduledScan
from app.schemas.common import Page
from app.schemas.scan import ScheduleCoverageOut, ScheduledScanIn, ScheduledScanOut
from app.security import Principal, get_current_principal, require_roles
from app.services.audit import log_action
from app.services.schedule_coverage import compute_schedule_coverage

router = APIRouter(prefix="/schedules", tags=["schedules"])
SCHEDULE_TIMEZONE = timezone(timedelta(hours=8), "GMT+8")

# Daily at 02:00 GMT+8: frequent enough that a new privileged account is seen
# within a day, quiet enough not to disturb business hours.
DEFAULT_DISCOVERY_CRON = "0 2 * * *"
DEFAULT_DISCOVERY_NAME = "Daily discovery (all enabled assets)"


def _next_run_for(cron_expr: str) -> datetime:
    try:
        trigger = CronTrigger.from_crontab(cron_expr, timezone=SCHEDULE_TIMEZONE)
    except ValueError as exc:
        raise HTTPException(400, f"Invalid cron expression: {exc}") from exc
    next_run = trigger.get_next_fire_time(None, datetime.now(SCHEDULE_TIMEZONE))
    if not next_run:
        raise HTTPException(400, "Cron expression does not yield a next run time")
    return next_run


@router.get("/coverage", response_model=ScheduleCoverageOut)
def schedule_coverage(
    db: Session = Depends(get_db),
    _: Principal = Depends(get_current_principal),
):
    """How much of the estate has automatic recurring discovery.

    Scan coverage says assets are stale; this says whether anything is going to
    fix that without a human launching a scan.
    """
    return compute_schedule_coverage(db)


@router.post("/enable-default", response_model=ScheduledScanOut, status_code=201)
def enable_default_schedule(
    db: Session = Depends(get_db),
    p: Principal = Depends(require_roles("admin", "security_analyst")),
):
    """Create or repair the canonical daily discovery schedule."""
    profile = (
        db.query(ScanProfile)
        .filter(ScanProfile.name == "Full Scan")
        .first()
    )
    if profile is None or profile.platforms or profile.probe_selection not in (None, {}):
        raise HTTPException(
            400,
            "No unrestricted Full Scan profile exists. Seed or repair the default profiles first "
            "(POST /api/v1/scan-profiles/seed-defaults).",
        )

    schedule = (
        db.query(ScheduledScan)
        .filter(ScheduledScan.name == DEFAULT_DISCOVERY_NAME)
        .first()
    )
    if schedule is not None:
        already_correct = (
            schedule.profile_id == profile.id
            and schedule.cron == DEFAULT_DISCOVERY_CRON
            and schedule.scope == {"all_enabled": True}
            and schedule.enabled is True
            and schedule.requires_approval is False
            and schedule.next_run_at is not None
        )
        if already_correct:
            raise HTTPException(409, "The default discovery schedule already exists")
        schedule.description = "Created from the lifecycle detection-readiness prompt."
        schedule.cron = DEFAULT_DISCOVERY_CRON
        schedule.profile_id = profile.id
        schedule.scope = {"all_enabled": True}
        schedule.enabled = True
        schedule.requires_approval = False
        schedule.next_run_at = _next_run_for(DEFAULT_DISCOVERY_CRON)
    else:
        schedule = ScheduledScan(
            name=DEFAULT_DISCOVERY_NAME,
            description="Created from the lifecycle detection-readiness prompt.",
            cron=DEFAULT_DISCOVERY_CRON,
            profile_id=profile.id,
            scope={"all_enabled": True},
            enabled=True,
            requires_approval=False,
            next_run_at=_next_run_for(DEFAULT_DISCOVERY_CRON),
        )
    try:
        db.add(schedule)
        db.flush()
        log_action(
            db,
            "schedule.enable_default",
            actor_id=p.id,
            actor_email=p.email,
            subject_type="scheduled_scan",
            subject_id=str(schedule.id),
            context={"cron": DEFAULT_DISCOVERY_CRON, "profile": profile.name},
        )
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            409, "The default discovery schedule already exists"
        ) from None
    db.refresh(schedule)
    return schedule


@router.get("", response_model=Page[ScheduledScanOut])
def list_schedules(limit: int = 50, offset: int = 0, db: Session = Depends(get_db), _: Principal = Depends(get_current_principal)):
    q = db.query(ScheduledScan)
    return Page(items=[ScheduledScanOut.model_validate(s) for s in q.offset(offset).limit(limit)], total=q.count(), limit=limit, offset=offset)


@router.post("", response_model=ScheduledScanOut, status_code=201)
def create_schedule(body: ScheduledScanIn, db: Session = Depends(get_db), p: Principal = Depends(require_roles("admin", "security_analyst"))):
    row = ScheduledScan(**body.model_dump(), next_run_at=_next_run_for(body.cron) if body.enabled else None)
    db.add(row)
    log_action(db, "schedule.created", actor_id=p.id, actor_email=p.email)
    db.commit()
    db.refresh(row)
    return ScheduledScanOut.model_validate(row)


@router.put("/{schedule_id}", response_model=ScheduledScanOut)
def update_schedule(schedule_id: uuid.UUID, body: ScheduledScanIn, db: Session = Depends(get_db), p: Principal = Depends(require_roles("admin", "security_analyst"))):
    row = db.query(ScheduledScan).filter(ScheduledScan.id == schedule_id).first()
    if not row:
        raise HTTPException(404, "Not found")
    for k, v in body.model_dump().items():
        setattr(row, k, v)
    row.next_run_at = _next_run_for(body.cron) if body.enabled else None
    log_action(db, "schedule.updated", actor_id=p.id, actor_email=p.email, subject_id=str(schedule_id))
    db.commit()
    db.refresh(row)
    return ScheduledScanOut.model_validate(row)


@router.delete("/{schedule_id}", status_code=204)
def delete_schedule(schedule_id: uuid.UUID, db: Session = Depends(get_db), p: Principal = Depends(require_roles("admin"))):
    row = db.query(ScheduledScan).filter(ScheduledScan.id == schedule_id).first()
    if not row:
        raise HTTPException(404, "Not found")
    db.delete(row)
    db.commit()
