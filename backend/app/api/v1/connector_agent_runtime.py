"""Connector Agent Framework API.

Two audiences:
  1. Console UI  — CRUD, approval, revocation, job dispatch, logs view
  2. Agent       — enrollment, heartbeat, config pull, job poll, result/log upload

Agent endpoints require:
  - Authorization: Bearer <agent_token>
  - X-Connector-ID: <uuid>

Console endpoints require normal user JWT.
"""
from __future__ import annotations

import uuid
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, Header, HTTPException, status
from sqlalchemy.orm import Session

from app.db import get_db
from app.models.connector_agent import (
    ConnectorAgentHeartbeat,
    ConnectorAgentJob,
    ConnectorAgentLog,
)
from app.models.enums import ConnectorAgentJobStatus, ConnectorAgentStatus
from app.schemas.connector_agent import (
    ConnectorAgentJobOut,
    ConnectorJobOut,
    HeartbeatRequest,
    HeartbeatResponse,
    JobStatusUpdate,
    LogUploadRequest,
    ResultUploadRequest,
    ResultUploadResponse,
)


from app.api.v1.connector_agents import (
    _authenticate_agent,
)

router = APIRouter(tags=["connector-agents"])

# ── Agent runtime endpoints (require agent Bearer token + X-Connector-ID) ──────

@router.post("/connector-agents/{agent_id}/heartbeat",
             response_model=HeartbeatResponse)
def agent_heartbeat(
    agent_id: uuid.UUID,
    body: HeartbeatRequest,
    db: Session = Depends(get_db),
    authorization: str | None = Header(default=None),
    x_connector_id: str | None = Header(default=None),
):
    """Agent sends heartbeat. Console responds with optional commands."""
    agent = _authenticate_agent(x_connector_id, authorization, db)
    if agent.id != agent_id:
        raise HTTPException(status_code=403, detail="Connector ID mismatch")

    now = datetime.now(UTC)
    # Record heartbeat
    hb = ConnectorAgentHeartbeat(
        agent_id=agent.id,
        received_at=now,
        agent_timestamp=body.agent_timestamp,
        agent_version=body.agent_version,
        status=body.status,
        active_jobs=body.active_jobs,
        queued_results=body.queued_results,
        queue_size_mb=body.queue_size_mb,
        cpu_percent=body.cpu_percent,
        memory_mb=body.memory_mb,
        disk_free_mb=body.disk_free_mb,
        error_count=body.error_count,
        payload=body.payload,
    )
    db.add(hb)

    # Update agent last seen
    agent.last_heartbeat_at = now
    agent.last_seen_at = now
    if body.agent_version:
        agent.agent_version = body.agent_version
    if body.status == "error":
        agent.status = ConnectorAgentStatus.error
    elif agent.status in (ConnectorAgentStatus.approved, ConnectorAgentStatus.offline,
                           ConnectorAgentStatus.stale, ConnectorAgentStatus.error):
        agent.status = ConnectorAgentStatus.online

    # Get settings config version (use updated_at epoch as version integer)
    config_version = None
    if agent.settings:
        config_version = int(agent.settings.updated_at.timestamp())

    db.commit()
    return HeartbeatResponse(
        acknowledged=True,
        server_time=now,
        config_version=config_version,
    )


@router.get("/connector-agents/{agent_id}/config")
def agent_pull_config(
    agent_id: uuid.UUID,
    db: Session = Depends(get_db),
    authorization: str | None = Header(default=None),
    x_connector_id: str | None = Header(default=None),
):
    """Agent pulls its latest console-managed configuration."""
    agent = _authenticate_agent(x_connector_id, authorization, db)
    if agent.id != agent_id:
        raise HTTPException(status_code=403, detail="Connector ID mismatch")

    settings = agent.settings
    if not settings:
        return {"config": {}, "version": 0}

    config = {
        "connector_id": str(agent.id),
        "polling": {
            "heartbeat_interval_seconds": settings.heartbeat_interval_seconds,
            "job_poll_interval_seconds": settings.job_poll_interval_seconds,
            "config_refresh_interval_seconds": settings.config_refresh_interval_seconds,
        },
        "retry": {
            "max_attempts": settings.retry_max_attempts,
            "backoff_base_seconds": settings.retry_backoff_base_seconds,
            "backoff_max_seconds": settings.retry_backoff_max_seconds,
        },
        "execution": {
            "job_timeout_seconds": settings.job_timeout_seconds,
            "max_concurrent_jobs": settings.max_concurrent_jobs,
            "result_chunk_size_mb": settings.result_chunk_size_mb,
        },
        "security": {
            "verify_console_certificate": settings.verify_console_certificate,
            "verify_console_fingerprint": settings.verify_console_fingerprint,
            "console_fingerprint": settings.console_fingerprint,
            "token_rotation_days": settings.token_rotation_days,
        },
        "storage": {
            "offline_queue_max_mb": settings.offline_queue_max_mb,
            "result_retention_hours": settings.result_retention_hours,
            "log_retention_days": settings.log_retention_days,
        },
        "proxy": settings.proxy_config or {},
        "logging": {
            "level": settings.log_level,
            "sanitize_secrets": settings.sanitize_secrets_in_logs,
        },
        "scope": {
            "allowed_scan_profiles": settings.allowed_scan_profiles or [],
            "allowed_scan_modes": settings.allowed_scan_modes or ["safe"],
            "allowed_environments": settings.allowed_environments or [],
            "allowed_tags": settings.allowed_tags or [],
            "denied_tags": settings.denied_tags or [],
            "max_targets_per_job": settings.max_targets_per_job,
        },
        "upgrade": {
            "auto_upgrade": settings.auto_upgrade,
            "channel": settings.upgrade_channel,
        },
        "is_enabled": agent.is_enabled,
        "config_version": int(settings.updated_at.timestamp()),
    }
    return {"config": config, "version": int(settings.updated_at.timestamp())}


@router.get("/connector-agents/{agent_id}/jobs/pending",
            response_model=list[ConnectorJobOut])
def agent_poll_jobs(
    agent_id: uuid.UUID,
    db: Session = Depends(get_db),
    authorization: str | None = Header(default=None),
    x_connector_id: str | None = Header(default=None),
):
    """Agent polls for pending jobs it should execute."""
    agent = _authenticate_agent(x_connector_id, authorization, db)
    if agent.id != agent_id:
        raise HTTPException(status_code=403, detail="Connector ID mismatch")

    now = datetime.now(UTC)
    jobs = (
        db.query(ConnectorAgentJob)
        .filter(
            ConnectorAgentJob.agent_id == agent_id,
            ConnectorAgentJob.status == ConnectorAgentJobStatus.pending,
        )
        .filter(
            (ConnectorAgentJob.expires_at == None) |  # noqa: E711
            (ConnectorAgentJob.expires_at > now)
        )
        .order_by(ConnectorAgentJob.priority, ConnectorAgentJob.created_at)
        .limit(10)
        .all()
    )
    return [ConnectorJobOut.model_validate(j) for j in jobs]


@router.patch("/connector-agents/{agent_id}/jobs/{job_id}/status",
              response_model=ConnectorAgentJobOut)
def agent_update_job_status(
    agent_id: uuid.UUID,
    job_id: uuid.UUID,
    body: JobStatusUpdate,
    db: Session = Depends(get_db),
    authorization: str | None = Header(default=None),
    x_connector_id: str | None = Header(default=None),
):
    """Agent updates job status and progress."""
    agent = _authenticate_agent(x_connector_id, authorization, db)
    if agent.id != agent_id:
        raise HTTPException(status_code=403, detail="Connector ID mismatch")

    job = db.query(ConnectorAgentJob).filter(
        ConnectorAgentJob.id == job_id,
        ConnectorAgentJob.agent_id == agent_id,
    ).first()
    if not job:
        raise HTTPException(status_code=404, detail="Job not found")
    if job.status == ConnectorAgentJobStatus.cancelled:
        # Return the cancelled status — agent should stop processing
        return ConnectorAgentJobOut.model_validate(job)

    from app.services.connector_result_validation import gate_completion
    if job.payload.get("schema_version") == 2:
        terminal = {"success", "partial_success", "failed", "cancelled", "timed_out"}
        if job.status.value in terminal and body.status != job.status:
            raise HTTPException(409, "Completed jobs cannot be reopened")
        if body.status.value in {"accepted", "running"} and job.expires_at and job.expires_at.replace(tzinfo=UTC) <= datetime.now(UTC):
            raise HTTPException(409, "Job expired")
    gate_completion(db, job, body.status)
    now = datetime.now(UTC)
    job.status = body.status
    job.progress_pct = body.progress_pct
    if body.progress_message:
        job.progress_message = body.progress_message
    if body.targets_total is not None:
        job.targets_total = body.targets_total
    if body.targets_done is not None:
        job.targets_done = body.targets_done
    if body.targets_failed is not None:
        job.targets_failed = body.targets_failed
    if body.error_message:
        job.error_message = body.error_message
    if job.payload.get("schema_version") == 2 and job.result_id and body.status.value in {"success", "partial_success", "failed"}:
        from app.models.connector_agent import ConnectorAgentResult
        validated = db.get(ConnectorAgentResult, job.result_id)
        if validated and validated.processed_at and not validated.processing_error:
            for field in ("targets_total", "targets_done", "targets_failed"):
                setattr(job, field, (validated.payload or {}).get(field, 0))
            job.progress_pct = 100

    if body.status == ConnectorAgentJobStatus.accepted and not job.accepted_at:
        job.accepted_at = now
    if body.status == ConnectorAgentJobStatus.running and not job.started_at:
        job.started_at = now
    if body.status in (
        ConnectorAgentJobStatus.success,
        ConnectorAgentJobStatus.partial_success,
        ConnectorAgentJobStatus.failed,
        ConnectorAgentJobStatus.timed_out,
    ):
        job.completed_at = now

    db.commit()
    db.refresh(job)
    return ConnectorAgentJobOut.model_validate(job)


@router.post("/connector-agents/{agent_id}/results",
             response_model=ResultUploadResponse,
             status_code=status.HTTP_202_ACCEPTED)
def agent_upload_result(
    agent_id: uuid.UUID,
    body: ResultUploadRequest,
    db: Session = Depends(get_db),
    authorization: str | None = Header(default=None),
    x_connector_id: str | None = Header(default=None),
):
    """Agent uploads scan result (single or chunked)."""
    agent = _authenticate_agent(x_connector_id, authorization, db)
    if agent.id != agent_id:
        raise HTTPException(status_code=403, detail="Connector ID mismatch")

    from app.services.connector_result_upload import upload_result
    try:
        result = upload_result(db, agent, body)
    except Exception:
        db.rollback()
        raise
    return ResultUploadResponse(
        result_id=result.id,
        chunks_received=result.chunks_received,
        is_complete=result.is_complete,
        validated_status=(result.payload or {}).get("status") if result.processed_at and not result.processing_error else None,
    )


@router.post("/connector-agents/{agent_id}/logs",
             status_code=status.HTTP_202_ACCEPTED)
def agent_upload_logs(
    agent_id: uuid.UUID,
    body: LogUploadRequest,
    db: Session = Depends(get_db),
    authorization: str | None = Header(default=None),
    x_connector_id: str | None = Header(default=None),
):
    """Agent uploads a batch of diagnostic log entries."""
    agent = _authenticate_agent(x_connector_id, authorization, db)
    if agent.id != agent_id:
        raise HTTPException(status_code=403, detail="Connector ID mismatch")

    now = datetime.now(UTC)
    for entry in body.entries:
        db.add(ConnectorAgentLog(
            agent_id=agent_id,
            job_id=entry.job_id,
            level=entry.level,
            message=entry.message,
            context=entry.context,
            agent_timestamp=entry.timestamp,
            received_at=now,
        ))
    db.commit()
    return {"accepted": len(body.entries)}
