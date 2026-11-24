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

import hashlib
import json
import uuid
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.db import get_db
from app.models.connector_agent import (
    ConnectorAgentHeartbeat,
    ConnectorAgentJob,
    ConnectorAgentLog,
)
from app.models.enums import ConnectorAgentJobStatus, ConnectorAgentStatus
from app.schemas.common import Page
from app.schemas.connector_agent import (
    ConnectorAgentHeartbeatOut,
    ConnectorAgentJobOut,
    DispatchJobRequest,
)
from app.security import Principal, get_current_principal
from app.services.audit import log_action


from app.api.v1.connector_agents import (
    _CONNECTOR_MANAGER, _get_agent_or_404,
)

router = APIRouter(tags=["connector-agents"])

# ── Jobs (console side) ────────────────────────────────────────────────────────

@router.get("/connector-agents/{agent_id}/jobs", response_model=Page[ConnectorAgentJobOut])
def list_agent_jobs(
    agent_id: uuid.UUID,
    status_filter: str | None = Query(default=None, alias="status"),
    limit: int = 50,
    offset: int = 0,
    db: Session = Depends(get_db),
    _: Principal = Depends(get_current_principal),
):
    _get_agent_or_404(agent_id, db)
    q = db.query(ConnectorAgentJob).filter(ConnectorAgentJob.agent_id == agent_id)
    if status_filter:
        q = q.filter(ConnectorAgentJob.status == status_filter)
    total = q.count()
    jobs = q.order_by(ConnectorAgentJob.created_at.desc()).offset(offset).limit(limit).all()
    return Page(
        items=[ConnectorAgentJobOut.model_validate(j) for j in jobs],
        total=total, limit=limit, offset=offset,
    )


@router.post("/connector-agents/{agent_id}/jobs",
             response_model=ConnectorAgentJobOut,
             status_code=status.HTTP_201_CREATED)
def dispatch_job(
    agent_id: uuid.UUID,
    body: DispatchJobRequest,
    db: Session = Depends(get_db),
    p: Principal = Depends(_CONNECTOR_MANAGER),
):
    """Dispatch a scan job to a specific connector agent."""
    agent = _get_agent_or_404(agent_id, db)
    if agent.status == ConnectorAgentStatus.revoked or not agent.is_enabled:
        raise HTTPException(status_code=409, detail="Cannot dispatch job to disabled/revoked connector")

    from app.services.connector_job_dispatch import prepare_payload
    payload = prepare_payload(db, agent, body.payload)
    payload_str = json.dumps(payload, sort_keys=True)
    checksum = hashlib.sha256(payload_str.encode()).hexdigest()

    expires_at = datetime.now(UTC) + timedelta(seconds=3600) if payload.get("schema_version") == 2 else None
    if body.expires_in_seconds:
        expires_at = datetime.now(UTC) + timedelta(seconds=body.expires_in_seconds)

    job = ConnectorAgentJob(
        agent_id=agent_id,
        job_type=body.job_type,
        payload=payload,
        payload_checksum=checksum,
        priority=body.priority,
        expires_at=expires_at,
        created_by=p.email,
    )
    db.add(job)
    db.flush()
    log_action(db, "connector.job_dispatched", actor_id=p.id, actor_email=p.email,
               subject_type="connector_agent_job", subject_id=str(job.id),
               context={"agent_id": str(agent_id), "job_type": body.job_type.value})
    db.commit()
    db.refresh(job)
    return ConnectorAgentJobOut.model_validate(job)


@router.post("/connector-agents/{agent_id}/jobs/{job_id}/cancel",
             response_model=ConnectorAgentJobOut)
def cancel_job(
    agent_id: uuid.UUID,
    job_id: uuid.UUID,
    db: Session = Depends(get_db),
    p: Principal = Depends(_CONNECTOR_MANAGER),
):
    job = db.query(ConnectorAgentJob).filter(
        ConnectorAgentJob.id == job_id,
        ConnectorAgentJob.agent_id == agent_id,
    ).first()
    if not job:
        raise HTTPException(status_code=404, detail="Job not found")
    if job.status in (ConnectorAgentJobStatus.success,
                       ConnectorAgentJobStatus.failed,
                       ConnectorAgentJobStatus.cancelled):
        raise HTTPException(status_code=409, detail="Job already completed")
    job.status = ConnectorAgentJobStatus.cancelled
    job.cancel_requested_by = p.email
    job.cancel_requested_at = datetime.now(UTC)
    job.completed_at = datetime.now(UTC)
    log_action(db, "connector.job_cancelled", actor_id=p.id, actor_email=p.email,
               subject_type="connector_agent_job", subject_id=str(job.id))
    db.commit()
    db.refresh(job)
    return ConnectorAgentJobOut.model_validate(job)


# ── Heartbeats & Logs (read-only console views) ────────────────────────────────

@router.get("/connector-agents/{agent_id}/heartbeats",
            response_model=list[ConnectorAgentHeartbeatOut])
def get_agent_heartbeats(
    agent_id: uuid.UUID,
    limit: int = Query(default=20, le=100),
    db: Session = Depends(get_db),
    _: Principal = Depends(get_current_principal),
):
    _get_agent_or_404(agent_id, db)
    heartbeats = (
        db.query(ConnectorAgentHeartbeat)
        .filter(ConnectorAgentHeartbeat.agent_id == agent_id)
        .order_by(ConnectorAgentHeartbeat.received_at.desc())
        .limit(limit)
        .all()
    )
    return [ConnectorAgentHeartbeatOut.model_validate(h) for h in heartbeats]


@router.get("/connector-agents/{agent_id}/logs")
def get_agent_logs(
    agent_id: uuid.UUID,
    level: str | None = None,
    job_id: uuid.UUID | None = None,
    limit: int = Query(default=100, le=1000),
    db: Session = Depends(get_db),
    _: Principal = Depends(get_current_principal),
):
    _get_agent_or_404(agent_id, db)
    q = db.query(ConnectorAgentLog).filter(ConnectorAgentLog.agent_id == agent_id)
    if level:
        q = q.filter(ConnectorAgentLog.level == level)
    if job_id:
        q = q.filter(ConnectorAgentLog.job_id == job_id)
    logs = q.order_by(ConnectorAgentLog.received_at.desc()).limit(limit).all()
    return [
        {
            "id": str(l.id),
            "level": l.level,
            "message": l.message,
            "context": l.context,
            "job_id": str(l.job_id) if l.job_id else None,
            "agent_timestamp": l.agent_timestamp.isoformat() if l.agent_timestamp else None,
            "received_at": l.received_at.isoformat(),
        }
        for l in logs
    ]


# ═══════════════════════════════════════════════════════════════════════════════
# AGENT-FACING ENDPOINTS
# ═══════════════════════════════════════════════════════════════════════════════

