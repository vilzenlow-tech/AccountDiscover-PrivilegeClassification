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
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.db import get_db
from app.models.connector_agent import (
    ConnectorAgent,
    ConnectorAgentSettings,
    ConnectorEnrollmentToken,
)
from app.models.enums import ConnectorAgentStatus
from app.schemas.common import Page
from app.schemas.connector_agent import (
    ApproveConnectorRequest,
    ConnectorAgentCreate,
    ConnectorAgentOut,
    ConnectorAgentSettingsIn,
    ConnectorAgentSettingsOut,
    ConnectorAgentUpdate,
    GenerateEnrollmentTokenRequest,
    GenerateEnrollmentTokenResponse,
    RevokeConnectorRequest,
    TokenRotateResponse,
)
from app.security import Principal, get_current_principal
from app.services.audit import log_action


from app.api.v1.connector_agents import (
    _CONNECTOR_ADMIN, _CONNECTOR_MANAGER, _generate_token,
    _get_agent_or_404, _resolve_agent_status,
)

router = APIRouter(tags=["connector-agents"])

# ── Enrollment token management ────────────────────────────────────────────────

@router.post("/connector-agents/enrollment-tokens",
             response_model=GenerateEnrollmentTokenResponse,
             status_code=status.HTTP_201_CREATED)
def generate_enrollment_token(
    body: GenerateEnrollmentTokenRequest,
    db: Session = Depends(get_db),
    p: Principal = Depends(_CONNECTOR_ADMIN),
):
    """Generate a one-time enrollment token to register a new connector agent."""
    token, token_hash, token_prefix = _generate_token()
    expires_at = datetime.now(UTC) + timedelta(seconds=body.expires_in_seconds)
    record = ConnectorEnrollmentToken(
        token_hash=token_hash,
        token_prefix=token_prefix,
        expected_hostname=body.expected_hostname,
        expected_site=body.expected_site,
        expected_environment=body.expected_environment,
        auto_approve=body.auto_approve,
        expires_at=expires_at,
        created_by=p.email,
    )
    db.add(record)
    db.flush()
    log_action(db, "connector.enrollment_token.generated",
               actor_id=p.id, actor_email=p.email,
               subject_type="enrollment_token", subject_id=str(record.id),
               context={"prefix": token_prefix, "auto_approve": body.auto_approve,
                        "expires_at": expires_at.isoformat()})
    db.commit()
    return GenerateEnrollmentTokenResponse(
        token=token, token_prefix=token_prefix,
        expires_at=expires_at, auto_approve=body.auto_approve,
    )


# ── Connector list + detail ────────────────────────────────────────────────────

@router.get("/connector-agents", response_model=Page[ConnectorAgentOut])
def list_connector_agents(
    search: str | None = None,
    site: str | None = None,
    environment: str | None = None,
    status_filter: str | None = Query(default=None, alias="status"),
    limit: int = 50,
    offset: int = 0,
    db: Session = Depends(get_db),
    _: Principal = Depends(get_current_principal),
):
    q = db.query(ConnectorAgent)
    if search:
        q = q.filter(
            ConnectorAgent.name.ilike(f"%{search}%") |
            ConnectorAgent.hostname.ilike(f"%{search}%")
        )
    if site:
        q = q.filter(ConnectorAgent.site == site)
    if environment:
        q = q.filter(ConnectorAgent.environment == environment)
    total = q.count()
    agents = q.order_by(ConnectorAgent.name).offset(offset).limit(limit).all()

    # Resolve live status based on heartbeat recency
    out = []
    for a in agents:
        live_status = _resolve_agent_status(a)
        a.status = live_status
        if status_filter and live_status.value != status_filter:
            continue
        out.append(ConnectorAgentOut.model_validate(a))
    return Page(items=out, total=total, limit=limit, offset=offset)


@router.post("/connector-agents",
             response_model=ConnectorAgentOut,
             status_code=status.HTTP_201_CREATED)
def create_connector_agent(
    body: ConnectorAgentCreate,
    db: Session = Depends(get_db),
    p: Principal = Depends(_CONNECTOR_ADMIN),
):
    """Pre-create a connector agent record before deployment."""
    if db.query(ConnectorAgent).filter(ConnectorAgent.name == body.name).first():
        raise HTTPException(status_code=409, detail=f"Connector '{body.name}' already exists")
    agent = ConnectorAgent(
        name=body.name, description=body.description,
        site=body.site, location=body.location, environment=body.environment,
        status=ConnectorAgentStatus.pending,
        created_by=p.email, updated_by=p.email,
    )
    db.add(agent)
    db.flush()
    # Create default settings
    db.add(ConnectorAgentSettings(agent_id=agent.id, updated_by=p.email))
    log_action(db, "connector.created", actor_id=p.id, actor_email=p.email,
               subject_type="connector_agent", subject_id=str(agent.id),
               context={"name": agent.name})
    db.commit()
    db.refresh(agent)
    return ConnectorAgentOut.model_validate(agent)


@router.get("/connector-agents/{agent_id}", response_model=ConnectorAgentOut)
def get_connector_agent(
    agent_id: uuid.UUID,
    db: Session = Depends(get_db),
    _: Principal = Depends(get_current_principal),
):
    agent = _get_agent_or_404(agent_id, db)
    agent.status = _resolve_agent_status(agent)
    return ConnectorAgentOut.model_validate(agent)


@router.patch("/connector-agents/{agent_id}", response_model=ConnectorAgentOut)
def update_connector_agent(
    agent_id: uuid.UUID,
    body: ConnectorAgentUpdate,
    db: Session = Depends(get_db),
    p: Principal = Depends(_CONNECTOR_MANAGER),
):
    agent = _get_agent_or_404(agent_id, db)
    changes: dict = {}
    for field in ("name", "description", "site", "location", "environment", "is_enabled"):
        val = getattr(body, field)
        if val is not None:
            changes[field] = val
            setattr(agent, field, val)
    agent.updated_by = p.email
    log_action(db, "connector.updated", actor_id=p.id, actor_email=p.email,
               subject_type="connector_agent", subject_id=str(agent.id),
               context={"changes": changes})
    db.commit()
    db.refresh(agent)
    agent.status = _resolve_agent_status(agent)
    return ConnectorAgentOut.model_validate(agent)


@router.post("/connector-agents/{agent_id}/approve", response_model=ConnectorAgentOut)
def approve_connector(
    agent_id: uuid.UUID,
    body: ApproveConnectorRequest,
    db: Session = Depends(get_db),
    p: Principal = Depends(_CONNECTOR_ADMIN),
):
    """Approve a pending connector. Issues a bearer token."""
    agent = _get_agent_or_404(agent_id, db)
    if agent.status not in (ConnectorAgentStatus.pending, ConnectorAgentStatus.approved):
        raise HTTPException(status_code=409, detail="Connector is not in pending state")

    token, token_hash, token_prefix = _generate_token()
    agent.token_hash = token_hash
    agent.token_prefix = token_prefix
    agent.status = ConnectorAgentStatus.approved
    agent.approved_by = p.email
    agent.approved_at = datetime.now(UTC)
    agent.updated_by = p.email

    log_action(db, "connector.approved", actor_id=p.id, actor_email=p.email,
               subject_type="connector_agent", subject_id=str(agent.id),
               context={"name": agent.name, "notes": body.notes})
    db.commit()
    db.refresh(agent)
    agent.status = _resolve_agent_status(agent)
    out = ConnectorAgentOut.model_validate(agent)
    # We embed the token in the response once — caller must forward to the operator
    out.token_prefix = token_prefix
    return out


@router.post("/connector-agents/{agent_id}/revoke", response_model=ConnectorAgentOut)
def revoke_connector(
    agent_id: uuid.UUID,
    body: RevokeConnectorRequest,
    db: Session = Depends(get_db),
    p: Principal = Depends(_CONNECTOR_ADMIN),
):
    agent = _get_agent_or_404(agent_id, db)
    if agent.status == ConnectorAgentStatus.revoked:
        raise HTTPException(status_code=409, detail="Connector already revoked")
    agent.status = ConnectorAgentStatus.revoked
    agent.is_enabled = False
    agent.revoked_by = p.email
    agent.revoked_at = datetime.now(UTC)
    agent.revocation_reason = body.reason
    # Do NOT clear token_hash — the status check in _authenticate_agent returns
    # 403 (Forbidden) for revoked agents, which is more informative than 401.
    agent.updated_by = p.email
    log_action(db, "connector.revoked", actor_id=p.id, actor_email=p.email,
               subject_type="connector_agent", subject_id=str(agent.id),
               context={"name": agent.name, "reason": body.reason})
    db.commit()
    db.refresh(agent)
    return ConnectorAgentOut.model_validate(agent)


@router.post("/connector-agents/{agent_id}/disable", response_model=ConnectorAgentOut)
def disable_connector(
    agent_id: uuid.UUID,
    db: Session = Depends(get_db),
    p: Principal = Depends(_CONNECTOR_MANAGER),
):
    agent = _get_agent_or_404(agent_id, db)
    agent.is_enabled = False
    agent.updated_by = p.email
    log_action(db, "connector.disabled", actor_id=p.id, actor_email=p.email,
               subject_type="connector_agent", subject_id=str(agent.id))
    db.commit()
    db.refresh(agent)
    agent.status = _resolve_agent_status(agent)
    return ConnectorAgentOut.model_validate(agent)


@router.post("/connector-agents/{agent_id}/enable", response_model=ConnectorAgentOut)
def enable_connector(
    agent_id: uuid.UUID,
    db: Session = Depends(get_db),
    p: Principal = Depends(_CONNECTOR_MANAGER),
):
    agent = _get_agent_or_404(agent_id, db)
    if agent.status == ConnectorAgentStatus.revoked:
        raise HTTPException(status_code=409, detail="Revoked connectors cannot be re-enabled")
    agent.is_enabled = True
    agent.updated_by = p.email
    log_action(db, "connector.enabled", actor_id=p.id, actor_email=p.email,
               subject_type="connector_agent", subject_id=str(agent.id))
    db.commit()
    db.refresh(agent)
    agent.status = _resolve_agent_status(agent)
    return ConnectorAgentOut.model_validate(agent)


@router.post("/connector-agents/{agent_id}/rotate-token", response_model=TokenRotateResponse)
def rotate_agent_token(
    agent_id: uuid.UUID,
    db: Session = Depends(get_db),
    p: Principal = Depends(_CONNECTOR_ADMIN),
):
    """Issue a new bearer token, immediately invalidating the old one."""
    agent = _get_agent_or_404(agent_id, db)
    if agent.status == ConnectorAgentStatus.revoked:
        raise HTTPException(status_code=409, detail="Revoked connector")
    token, token_hash, token_prefix = _generate_token()
    agent.token_hash = token_hash
    agent.token_prefix = token_prefix
    agent.updated_by = p.email
    log_action(db, "connector.token_rotated", actor_id=p.id, actor_email=p.email,
               subject_type="connector_agent", subject_id=str(agent.id))
    db.commit()
    settings = agent.settings
    rotation_days = settings.token_rotation_days if settings else 90
    return TokenRotateResponse(
        token=token,
        token_prefix=token_prefix,
        expires_at=datetime.now(UTC) + timedelta(days=rotation_days),
    )


# ── Settings (console manages, agent reads) ────────────────────────────────────

@router.get("/connector-agents/{agent_id}/settings", response_model=ConnectorAgentSettingsOut)
def get_connector_settings(
    agent_id: uuid.UUID,
    db: Session = Depends(get_db),
    _: Principal = Depends(get_current_principal),
):
    agent = _get_agent_or_404(agent_id, db)
    if not agent.settings:
        raise HTTPException(status_code=404, detail="Settings not configured")
    return ConnectorAgentSettingsOut.model_validate(agent.settings)


@router.put("/connector-agents/{agent_id}/settings", response_model=ConnectorAgentSettingsOut)
def update_connector_settings(
    agent_id: uuid.UUID,
    body: ConnectorAgentSettingsIn,
    db: Session = Depends(get_db),
    p: Principal = Depends(_CONNECTOR_MANAGER),
):
    agent = _get_agent_or_404(agent_id, db)
    if not agent.settings:
        s = ConnectorAgentSettings(agent_id=agent.id)
        db.add(s)
        db.flush()
        agent.settings = s
    s = agent.settings
    for field, val in body.model_dump().items():
        setattr(s, field, val)
    s.updated_by = p.email
    log_action(db, "connector.settings_updated", actor_id=p.id, actor_email=p.email,
               subject_type="connector_agent", subject_id=str(agent.id))
    db.commit()
    db.refresh(s)
    return ConnectorAgentSettingsOut.model_validate(s)


