"""Celery tasks for scan execution."""
from __future__ import annotations

import uuid

import structlog

from app.db import SessionLocal
from app.workers.celery_app import celery

log = structlog.get_logger("adpct.worker")


@celery.task(bind=True, max_retries=3, default_retry_delay=30, name="adpct.run_target")
def run_target_task(self, job_target_id: str) -> dict:
    from app.models.job import DiscoveryJobTarget
    from app.services.scan_service import finalize_job, run_target

    tid = uuid.UUID(job_target_id)
    with SessionLocal() as db:
        try:
            run_target(db, tid)
            db.commit()
            # Check if all targets for this job are done.
            target = db.query(DiscoveryJobTarget).filter(DiscoveryJobTarget.id == tid).first()
            if target:
                from app.models.enums import JobStatus
                from app.models.job import DiscoveryJobTarget as DJT
                job_targets = db.query(DJT).filter(DJT.job_id == target.job_id).all()
                all_done = all(
                    t.status
                    in (JobStatus.success, JobStatus.partial_success, JobStatus.failed, JobStatus.cancelled, JobStatus.timed_out)
                    for t in job_targets
                )
                if all_done:
                    finalize_job(db, target.job_id)
                    db.commit()
            return {"status": "done", "job_target_id": job_target_id}
        except Exception as exc:
            db.rollback()
            log.exception("task.error", job_target_id=job_target_id)
            raise self.retry(exc=exc)


@celery.task(name="adpct.dispatch_job")
def dispatch_job_task(job_id: str) -> dict:
    """Fan-out: enqueue one run_target_task per target in the job."""
    from datetime import UTC, datetime

    from app.models.enums import JobStatus
    from app.models.job import DiscoveryJob, DiscoveryJobTarget

    jid = uuid.UUID(job_id)
    with SessionLocal() as db:
        job = db.query(DiscoveryJob).filter(DiscoveryJob.id == jid).first()
        if not job:
            return {"error": "job_not_found"}
        job.status = JobStatus.running
        job.started_at = datetime.now(UTC)
        db.flush()
        targets = db.query(DiscoveryJobTarget).filter(DiscoveryJobTarget.job_id == jid).all()
        for t in targets:
            t.status = JobStatus.queued
        db.commit()
        for t in targets:
            run_target_task.delay(str(t.id))
    return {"status": "dispatched", "targets": len(targets)}


@celery.task(name="adpct.purge_authentication_activity")
def purge_authentication_activity_task() -> dict:
    from app.services.authentication import purge_expired_authentication_activities

    with SessionLocal() as db:
        try:
            return {"deleted": purge_expired_authentication_activities(db)}
        except Exception:
            db.rollback()
            log.exception("authentication_activity.purge_failed")
            raise


@celery.task(name="adpct.run_report", autoretry_for=())
def run_report_task(run_id: str) -> dict:
    """Execute a committed report run without automatic retries."""
    if type(run_id) is not str:
        return {"error": "invalid_run_id"}
    try:
        parsed_id = uuid.UUID(run_id)
    except (TypeError, ValueError):
        return {"error": "invalid_run_id"}

    from app.services.report_execution import (
        claim_report_delivery_for_dispatch,
        execute_report_run,
    )

    with SessionLocal() as db:
        result = execute_report_run(db, parsed_id)
        delivery_claimed = claim_report_delivery_for_dispatch(db, parsed_id)

    if delivery_claimed:
        try:
            deliver_report_task.apply_async(
                args=[str(parsed_id)],
                task_id=f"report-delivery-{parsed_id}",
            )
        except Exception as exc:
            log.warning(
                "report.delivery_queue_failed",
                run_id=str(parsed_id),
                category="queue",
                error_type=type(exc).__name__,
            )
    return result


@celery.task(name="adpct.deliver_report", autoretry_for=())
def deliver_report_task(run_id: str) -> dict:
    """Claim and attempt durable report email without automatic retries."""
    if type(run_id) is not str:
        return {"error": "invalid_run_id"}
    try:
        parsed_id = uuid.UUID(run_id)
    except (TypeError, ValueError):
        return {"error": "invalid_run_id"}

    from app.services.report_execution import deliver_report_run

    with SessionLocal() as db:
        return deliver_report_run(db, parsed_id)
